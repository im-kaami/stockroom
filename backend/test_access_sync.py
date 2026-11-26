"""Focused security, transport, state-machine, and lifecycle tests for backend/access_sync.py.

Runs real AccessSyncWorker, AccountService, and FastAPI routes against local synthetic
HTTPS/HTTP receivers (self-signed X.509 cert + private CA bundle) without requiring Docker,
live PostgreSQL, or any external network calls.
"""
import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import ssl
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from access_sync import (
    LOCK_SYNC_STATE_SQL,
    MAX_BODY_BYTES,
    MAX_MEMBERS,
    MAX_RESPONSE_BYTES,
    MAX_SECRET_LENGTH,
    MAX_URL_LENGTH,
    MIN_SECRET_LENGTH,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    UPDATE_ALLOCATED_GENERATION_SQL,
    UPDATE_SYNC_ERROR_SQL,
    UPDATE_SYNC_SUCCESS_SQL,
    AccessSyncDeliveryError,
    AccessSyncRosterError,
    AccessSyncWorker,
    build_access_sync_payload,
    deliver_roster_snapshot,
    load_access_sync_settings,
    record_sync_failure,
    record_sync_success,
    sign_access_sync_request,
    snapshot_roster_and_allocate_generation,
)
from accounts import AccountService
from auth import AuthService, AuthSettings, token_digest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request
from test_accounts import (
    CaptureMailer,
    FakeAccountDB,
    _FakeConn,
    _FakeCursor,
    asgi_call,
    extract_fragment_token,
)

VALID_WORKSPACE_ID = "fb431662923a49198a8743db1e4f138e"
VALID_SECRET = "S" * MIN_SECRET_LENGTH


def _generate_localhost_cert(directory: str, prefix: str = "access-sync") -> tuple[str, str]:
    """Create a self-signed X.509 cert valid for 127.0.0.1 and localhost."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, f"{prefix}-ca.pem")
    key_path = os.path.join(directory, f"{prefix}-key.pem")
    with open(cert_path, "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as handle:
        handle.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


class _SyntheticSyncServer:
    """Local HTTPS or HTTP receiver simulating InsightForge's /api/org/workspaces/{id}/members/sync."""

    def __init__(self, *, cert_path: str | None = None, key_path: str | None = None, workspace_id: str = VALID_WORKSPACE_ID):
        self.workspace_id = workspace_id
        self.requests: list[dict] = []
        self.redirect_target_hits = 0
        self.status_code = 200
        self.response_factory = None
        self.response_body: bytes | None = None
        self.redirect_location: str | None = None
        self.delay_seconds = 0.0
        self.on_request = None
        self._lock = threading.Lock()

        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length > 0 else b""
                tls_version = self.connection.version() if hasattr(self.connection, "version") else None

                if self.path == "/redirect-target":
                    with parent._lock:
                        parent.redirect_target_hits += 1
                    body = b'{"redirected":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                callback = parent.on_request
                if callback is not None:
                    callback(raw_body)

                delay = parent.delay_seconds
                if delay > 0:
                    time.sleep(delay)

                with parent._lock:
                    parent.requests.append({
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "raw_body": raw_body,
                        "tls_version": tls_version,
                    })
                    status = parent.status_code
                    location = parent.redirect_location
                    factory = parent.response_factory
                    custom_body = parent.response_body

                if factory is not None:
                    body = factory(raw_body)
                elif custom_body is not None:
                    body = custom_body
                else:
                    try:
                        parsed = json.loads(raw_body.decode("utf-8"))
                        generation = parsed.get("generation", 1)
                        member_count = len(parsed.get("members", []))
                    except Exception:
                        generation = 1
                        member_count = 0
                    body = json.dumps({
                        "changed": True,
                        "stale_ignored": False,
                        "workspace_id": parent.workspace_id,
                        "generation": generation,
                        "added": member_count,
                        "updated": 0,
                        "removed": 0,
                        "revoked_sessions": 0,
                        "total_managed_members": member_count,
                        "active_members": member_count,
                    }).encode("utf-8")

                try:
                    self.send_response(status)
                    if location is not None:
                        self.send_header("Location", location)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            def do_GET(self):
                if self.path == "/redirect-target":
                    with parent._lock:
                        parent.redirect_target_hits += 1
                body = b"{}"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.scheme = "http"
        if cert_path and key_path:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
            self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)
            self.scheme = "https"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.port}/api/org/workspaces/{self.workspace_id}/members/sync"

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class _SyncConn(_FakeConn):
    """Fake DB connection tracking active transaction depth and supporting rollback semantics."""

    def __init__(self, db: "FakeSyncAccountDB"):
        super().__init__(db)
        self._sync_db = db

    def __enter__(self):
        self._sync_db.active_tx_depth += 1
        return self

    def __exit__(self, exc_type, exc, tb):
        self._sync_db.active_tx_depth -= 1
        if exc_type is None:
            self._sync_db.commit_count += 1
        return False

    def cursor(self):
        return _SyncCursor(self._sync_db)


class _SyncCursor(_FakeCursor):
    """Extends FakeAccountDB cursor with org_access_sync_state & trigger behavior."""

    def execute(self, sql: str, params=()):
        q = " ".join(sql.split())
        now = datetime.datetime.now(datetime.timezone.utc)
        db: FakeSyncAccountDB = self._db

        if q == " ".join(LOCK_SYNC_STATE_SQL.split()):
            self._rows = [dict(db.sync_state)] if db.sync_state is not None else []
            self.rowcount = len(self._rows)
            return

        if q.startswith("SELECT id, email, role, can_manage_accounts FROM public.app_users"):
            rows = [
                {
                    "id": u["id"],
                    "email": u["email"],
                    "role": u["role"],
                    "can_manage_accounts": u["can_manage_accounts"],
                }
                for u in db.users.values()
                if not u["disabled"] and u["email"] is not None and u["email_verified_at"] is not None
            ]
            rows.sort(key=lambda r: r["id"])
            self._rows = rows
            self.rowcount = len(rows)
            return

        if q.startswith("SELECT user_id, issuer, subject FROM public.app_user_oidc_identities"):
            rows = [
                {"user_id": uid, "issuer": issuer, "subject": subject}
                for (issuer, subject), uid in db.oidc_identities.items()
            ]
            rows.sort(key=lambda r: (r["user_id"], r["issuer"].encode("utf-8"), r["subject"].encode("utf-8")))
            self._rows = rows
            self.rowcount = len(rows)
            return

        if q == " ".join(UPDATE_ALLOCATED_GENERATION_SQL.split()):
            (gen,) = params
            db.sync_state["last_allocated_generation"] = int(gen)
            db.sync_state["updated_at"] = now
            self._rows = []
            self.rowcount = 1
            return

        if q == " ".join(UPDATE_SYNC_ERROR_SQL.split()):
            (err,) = params
            db.sync_state["dirty"] = True
            db.sync_state["last_error"] = err
            db.sync_state["updated_at"] = now
            self._rows = []
            self.rowcount = 1
            return

        if q.startswith("UPDATE public.org_access_sync_state SET last_synced_generation = GREATEST"):
            gen, dv1, dv2 = params
            st = db.sync_state
            st["last_synced_generation"] = max(int(st["last_synced_generation"]), int(gen))
            st["last_synced_dirty_version"] = max(int(st["last_synced_dirty_version"]), int(dv1))
            st["last_synced_at"] = now
            st["last_error"] = None
            st["dirty"] = int(st["dirty_version"]) > max(int(st["last_synced_dirty_version"]), int(dv2))
            st["updated_at"] = now
            self._rows = [dict(st)]
            self.rowcount = 1
            return

        # Track whether mutations mirror trigger 0007 dirty marking
        before_snapshot = {
            uid: (u["disabled"], u["email"], u["email_verified_at"], u["role"], u["can_manage_accounts"])
            for uid, u in db.users.items()
        }
        before_oidc = dict(db.oidc_identities)
        super().execute(sql, params)
        after_snapshot = {
            uid: (u["disabled"], u["email"], u["email_verified_at"], u["role"], u["can_manage_accounts"])
            for uid, u in db.users.items()
        }
        if after_snapshot != before_snapshot or db.oidc_identities != before_oidc:
            db.mark_dirty()


class FakeSyncAccountDB(FakeAccountDB):
    """In-memory relational model including schema 7 public.org_access_sync_state."""

    _pw_hash_cache: dict[str, str] = {}

    def __init__(self, *, initial_dirty: bool = True):
        super().__init__()
        self.active_tx_depth = 0
        self.commit_count = 0
        self.sync_state: dict | None = {
            "id": 1,
            "dirty": initial_dirty,
            "dirty_version": 1,
            "last_allocated_generation": 0,
            "last_synced_generation": 0,
            "last_synced_dirty_version": 0,
            "last_synced_at": None,
            "last_error": None,
            "updated_at": datetime.datetime.now(datetime.timezone.utc),
        }

    def mark_dirty(self) -> int:
        self.sync_state["dirty"] = True
        self.sync_state["dirty_version"] += 1
        self.sync_state["updated_at"] = datetime.datetime.now(datetime.timezone.utc)
        return self.sync_state["dirty_version"]

    def add_user(self, username, display_name, role, password, **kwargs) -> dict:
        cached = self._pw_hash_cache.get(password)
        if cached is None:
            row = super().add_user(username, display_name, role, password, **kwargs)
            self._pw_hash_cache[password] = row["password_hash"]
            self.mark_dirty()
            return row
        with patch("test_accounts.hash_password", return_value=cached):
            row = super().add_user(username, display_name, role, password, **kwargs)
        self.mark_dirty()
        return row

    def link_oidc(self, issuer: str, subject: str, user_id: int) -> None:
        self.oidc_identities[(issuer, subject)] = user_id
        self.mark_dirty()

    def connect(self):
        return _SyncConn(self)


def _auth_settings(*, cookie_secure: bool = True) -> AuthSettings:
    scheme = "https" if cookie_secure else "http"
    origin = f"{scheme}://127.0.0.1:3190"
    return AuthSettings(
        cookie_secure=cookie_secure,
        cookie_name="__Host-stockroom_session" if cookie_secure else "stockroom_session",
        allowed_origins=frozenset({origin}),
        idle_seconds=7200,
        absolute_seconds=43200,
    )


class SettingsValidationTests(unittest.TestCase):
    def test_disabled_by_default_and_ignores_invalid_url_or_secret(self):
        with patch.dict(os.environ, {"ORG_ACCESS_SYNC_URL": "not-a-url", "ORG_ACCESS_SYNC_SECRET": "short"}, clear=True):
            settings = load_access_sync_settings(_auth_settings(cookie_secure=True))
        self.assertFalse(settings.enabled)
        self.assertEqual(settings.url, "")
        self.assertEqual(settings.secret, "")

    def test_invalid_enabled_boolean_rejected(self):
        with patch.dict(os.environ, {"ORG_ACCESS_SYNC_ENABLED": "yes"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "ORG_ACCESS_SYNC_ENABLED"):
                load_access_sync_settings(_auth_settings())

    def test_url_and_workspace_validation(self):
        base_env = {
            "ORG_ACCESS_SYNC_ENABLED": "true",
            "ORG_ACCESS_SYNC_SECRET": VALID_SECRET,
        }
        valid_https = f"https://insights.mihbuild.tech/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync"
        with patch.dict(os.environ, {**base_env, "ORG_ACCESS_SYNC_URL": valid_https}, clear=True):
            settings = load_access_sync_settings(_auth_settings(cookie_secure=True))
        self.assertTrue(settings.enabled)
        self.assertEqual(settings.workspace_id, VALID_WORKSPACE_ID)
        self.assertEqual(settings.target_host, "insights.mihbuild.tech")

        bad_urls = [
            ("", True),
            ("ftp://insights.mihbuild.tech/api/org/workspaces/abcd1234/members/sync", True),
            (f"http://127.0.0.1:8080/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            (f"http://insights.mihbuild.tech/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", False),
            (f"https://insights.mihbuild.tech/api/org/workspaces/short/members/sync", True),
            (f"https://insights.mihbuild.tech/api/org/workspaces/{'a' * 129}/members/sync", True),
            (f"https://insights.mihbuild.tech/api/org/workspaces/{VALID_WORKSPACE_ID}/members/other", True),
            (f"https://user:pass@insights.mihbuild.tech/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            (f"https://insights.mihbuild.tech/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync?foo=bar", True),
            (f"https://insights.mihbuild.tech/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync#frag", True),
            (f"https://insights.mihbuild.tech/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync\n", True),
            (f"https://169.254.169.254/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            (f"https://0.0.0.0/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            (f"https://224.0.0.1/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            (f"https://[::ffff:169.254.169.254]/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            (f"https://[fe80::1%25eth0]/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            (f"https://2130706433/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            (f"https://0x7f.0.0.1/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync", True),
            ("https://insights.mihbuild.tech/api/org/workspaces/" + ("a" * 500) + "/members/sync", True),
        ]
        for url, secure in bad_urls:
            with patch.dict(os.environ, {**base_env, "ORG_ACCESS_SYNC_URL": url}, clear=True):
                with self.assertRaises(RuntimeError, msg=f"Expected failure for URL {url!r} (secure={secure})"):
                    load_access_sync_settings(_auth_settings(cookie_secure=secure))

        # Loopback HTTP allowed when AUTH_COOKIE_SECURE=false
        for loopback in ("127.0.0.1", "localhost", "[::1]"):
            loop_url = f"http://{loopback}:9000/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync"
            with patch.dict(os.environ, {**base_env, "ORG_ACCESS_SYNC_URL": loop_url}, clear=True):
                s = load_access_sync_settings(_auth_settings(cookie_secure=False))
                self.assertEqual(s.url, loop_url)

    def test_secret_and_ca_file_and_bounds_validation(self):
        url = f"https://insights.mihbuild.tech/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync"
        base = {"ORG_ACCESS_SYNC_ENABLED": "true", "ORG_ACCESS_SYNC_URL": url}

        for bad_secret in ("", "too-short", "x" * (MAX_SECRET_LENGTH + 1), f" {VALID_SECRET}", f"{VALID_SECRET}\n"):
            with patch.dict(os.environ, {**base, "ORG_ACCESS_SYNC_SECRET": bad_secret}, clear=True):
                with self.assertRaises(RuntimeError):
                    load_access_sync_settings(_auth_settings())

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_ca = os.path.join(tmpdir, "not-a-cert.pem")
            with open(bad_ca, "w", encoding="utf-8") as handle:
                handle.write("not a pem cert")
            with patch.dict(
                os.environ,
                {**base, "ORG_ACCESS_SYNC_SECRET": VALID_SECRET, "ORG_ACCESS_SYNC_CA_FILE": bad_ca},
                clear=True,
            ):
                with self.assertRaises(RuntimeError):
                    load_access_sync_settings(_auth_settings())

            cert_path, _ = _generate_localhost_cert(tmpdir)
            with patch.dict(
                os.environ,
                {
                    **base,
                    "ORG_ACCESS_SYNC_SECRET": VALID_SECRET,
                    "ORG_ACCESS_SYNC_CA_FILE": cert_path,
                    "ORG_ACCESS_SYNC_TIMEOUT_SECONDS": "10",
                    "ORG_ACCESS_SYNC_POLL_SECONDS": "15",
                    "ORG_ACCESS_SYNC_RECONCILE_SECONDS": "120",
                },
                clear=True,
            ):
                s = load_access_sync_settings(_auth_settings())
                self.assertEqual(s.ca_file, cert_path)
                self.assertEqual(s.timeout_seconds, 10)
                self.assertEqual(s.poll_seconds, 15)
                self.assertEqual(s.reconcile_seconds, 120)

        with patch.dict(
            os.environ,
            {**base, "ORG_ACCESS_SYNC_SECRET": VALID_SECRET, "ORG_ACCESS_SYNC_RECONCILE_SECONDS": "5"},
            clear=True,
        ):
            with self.assertRaises(RuntimeError):
                load_access_sync_settings(_auth_settings())


class SnapshotAndPayloadTests(unittest.TestCase):
    def _settings(self, *, reconcile_seconds: int = 900) -> object:
        url = f"https://127.0.0.1:8443/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync"
        with patch.dict(
            os.environ,
            {
                "ORG_ACCESS_SYNC_ENABLED": "true",
                "ORG_ACCESS_SYNC_URL": url,
                "ORG_ACCESS_SYNC_SECRET": VALID_SECRET,
                "ORG_ACCESS_SYNC_RECONCILE_SECONDS": str(reconcile_seconds),
            },
            clear=True,
        ):
            return load_access_sync_settings(_auth_settings())

    def test_snapshot_eligibility_role_mapping_oidc_sort_and_tx_commit(self):
        db = FakeSyncAccountDB()
        u1 = db.add_user("alice", "Alice", "operator", "Passphrase-One-1!", can_manage_accounts=True, email="Alice.Admin@Example.COM", email_verified=True)
        u2 = db.add_user("bob", "Bob", "viewer", "Passphrase-Two-2!", email="bob@example.com", email_verified=True)
        # Ineligible users: disabled, unverified email, missing email
        db.add_user("disabled-user", "Disabled", "operator", "Passphrase-Three-3!", email="disabled@example.com", email_verified=True, disabled=True)
        db.add_user("unverified", "Unverified", "viewer", "Passphrase-Four-4!", email="unverified@example.com", email_verified=False)
        db.add_user("noemail", "NoEmail", "viewer", "Passphrase-Five-5!", email=None, email_verified=False)

        db.link_oidc("https://login.microsoftonline.com/tenant/v2.0", "sub-2", u1["id"])
        db.link_oidc("https://accounts.google.com", "sub-b", u1["id"])
        db.link_oidc("https://accounts.google.com", "sub-a", u1["id"])

        settings = self._settings()
        commits_before = db.commit_count
        snapshot = snapshot_roster_and_allocate_generation(db.connect, settings)

        self.assertIsNotNone(snapshot)
        self.assertEqual(db.active_tx_depth, 0)
        self.assertGreater(db.commit_count, commits_before)
        self.assertEqual(snapshot.generation, 1)
        self.assertEqual(db.sync_state["last_allocated_generation"], 1)
        self.assertEqual(snapshot.member_count, 2)

        parsed = json.loads(snapshot.raw_body.decode("utf-8"))
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["workspace_id"], VALID_WORKSPACE_ID)
        self.assertEqual(parsed["generation"], 1)
        self.assertRegex(parsed["captured_at"], r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
        self.assertEqual(
            parsed["members"],
            [
                {
                    "source_user_id": str(u1["id"]),
                    "email": "alice.admin@example.com",
                    "role": "viewer",
                    "oidc_identities": [
                        {"issuer": "https://accounts.google.com", "subject": "sub-a"},
                        {"issuer": "https://accounts.google.com", "subject": "sub-b"},
                        {"issuer": "https://login.microsoftonline.com/tenant/v2.0", "subject": "sub-2"},
                    ],
                },
                {
                    "source_user_id": str(u2["id"]),
                    "email": "bob@example.com",
                    "role": "viewer",
                    "oidc_identities": [],
                },
            ],
        )

    def test_empty_roster_allowed_and_dirty_reconcile_gating(self):
        db = FakeSyncAccountDB(initial_dirty=True)
        settings = self._settings(reconcile_seconds=900)
        now = datetime.datetime(2026, 11, 23, 17, 30, 0, tzinfo=datetime.timezone.utc)

        snap1 = snapshot_roster_and_allocate_generation(db.connect, settings, now=now)
        self.assertIsNotNone(snap1)
        self.assertEqual(snap1.member_count, 0)
        self.assertEqual(snap1.payload["members"], [])

        record_sync_success(db.connect, snap1)
        db.sync_state["last_synced_at"] = now
        self.assertFalse(db.sync_state["dirty"])

        # Within reconcile interval and not dirty -> skipped
        skipped = snapshot_roster_and_allocate_generation(
            db.connect, settings, force=False, now=now + datetime.timedelta(seconds=60)
        )
        self.assertIsNone(skipped)

        # Force=True overrides clean state
        forced = snapshot_roster_and_allocate_generation(
            db.connect, settings, force=True, now=now + datetime.timedelta(seconds=60)
        )
        self.assertIsNotNone(forced)
        self.assertEqual(forced.generation, 2)

        # Elapsed >= reconcile_seconds overrides clean state
        due = snapshot_roster_and_allocate_generation(
            db.connect, settings, force=False, now=now + datetime.timedelta(seconds=901)
        )
        self.assertIsNotNone(due)
        self.assertEqual(due.generation, 3)

    def test_roster_bounds_and_duplicate_email_fail_cleanly_without_incrementing_generation(self):
        db = FakeSyncAccountDB()
        db.add_user("u1", "User 1", "viewer", "Passphrase-One-1!", email="dup@example.com", email_verified=True)
        db.add_user("u2", "User 2", "viewer", "Passphrase-Two-2!", email="dup@example.com", email_verified=True)

        settings = self._settings()
        with self.assertRaises(AccessSyncRosterError) as ctx:
            snapshot_roster_and_allocate_generation(db.connect, settings)
        self.assertEqual(ctx.exception.category, "duplicate_member_email")
        self.assertEqual(db.sync_state["last_allocated_generation"], 0)
        self.assertTrue(db.sync_state["dirty"])
        self.assertEqual(db.sync_state["last_error"], "duplicate_member_email")
        self.assertNotIn("dup@example.com", str(db.sync_state["last_error"]))

        # Over 99 members
        db2 = FakeSyncAccountDB()
        for idx in range(MAX_MEMBERS + 1):
            db2.add_user(f"user{idx}", f"User {idx}", "viewer", "Passphrase-One-1!", email=f"user{idx}@example.com", email_verified=True)
        with self.assertRaises(AccessSyncRosterError) as ctx2:
            snapshot_roster_and_allocate_generation(db2.connect, settings)
        self.assertEqual(ctx2.exception.category, "member_limit_exceeded")
        self.assertEqual(db2.sync_state["last_allocated_generation"], 0)
        self.assertEqual(db2.sync_state["last_error"], "member_limit_exceeded")

        # Over 256 KiB payload body
        giant_members = [
            {
                "source_user_id": str(i),
                "email": f"u{i}@example.com",
                "role": "viewer",
                "oidc_identities": [{"issuer": "https://issuer.example", "subject": "x" * 3500}],
            }
            for i in range(MAX_MEMBERS)
        ]
        with self.assertRaises(AccessSyncRosterError) as ctx3:
            build_access_sync_payload(VALID_WORKSPACE_ID, 1, "2026-11-23T17:30:00Z", giant_members)
        self.assertEqual(ctx3.exception.category, "payload_too_large")

    def test_signature_computed_over_exact_utf8_bytes(self):
        members = [
            {
                "source_user_id": "1",
                "email": "user@example.com",
                "role": "viewer",
                "oidc_identities": [{"issuer": "https://idp.example", "subject": "sub-\u00e9-\u2603"}],
            }
        ]
        _, raw_body = build_access_sync_payload(VALID_WORKSPACE_ID, 7, "2026-11-23T17:30:00Z", members)
        self.assertNotIn(b"\\u00e9", raw_body)
        self.assertIn("sub-\u00e9-\u2603".encode("utf-8"), raw_body)
        sig = sign_access_sync_request(VALID_SECRET, 1795455000, raw_body)
        expected = "sha256=" + hmac.new(
            VALID_SECRET.encode("utf-8"),
            b"1795455000." + raw_body,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(sig, expected)
        self.assertRegex(sig, r"\Asha256=[0-9a-f]{64}\Z")


class LoopbackDeliveryAndRaceTests(unittest.TestCase):
    def _auth_for_tests(self, db: FakeSyncAccountDB, *, cookie_secure: bool = True) -> AuthService:
        auth = AuthService(db.connect)
        auth._settings = _auth_settings(cookie_secure=cookie_secure)
        return auth

    def _enable_env(self, server: _SyntheticSyncServer, *, ca_file: str = "", timeout: int = 2) -> dict[str, str]:
        env = {
            "ORG_ACCESS_SYNC_ENABLED": "true",
            "ORG_ACCESS_SYNC_URL": server.url,
            "ORG_ACCESS_SYNC_SECRET": VALID_SECRET,
            "ORG_ACCESS_SYNC_TIMEOUT_SECONDS": str(timeout),
            "ORG_ACCESS_SYNC_POLL_SECONDS": "1",
            "ORG_ACCESS_SYNC_RECONCILE_SECONDS": "900",
        }
        if ca_file:
            env["ORG_ACCESS_SYNC_CA_FILE"] = ca_file
        return env

    def test_https_wire_contract_tls_verification_and_responses(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir)
            server = _SyntheticSyncServer(cert_path=cert_path, key_path=key_path)
            try:
                db = FakeSyncAccountDB()
                db.add_user("alice", "Alice", "operator", "Passphrase-One-1!", email="secret-alice@example.com", email_verified=True)

                tx_depth_during_http = []
                server.on_request = lambda _body: tx_depth_during_http.append(db.active_tx_depth)

                with patch.dict(os.environ, self._enable_env(server, ca_file=cert_path), clear=True):
                    worker = AccessSyncWorker(db.connect, self._auth_for_tests(db, cookie_secure=True))
                    worker.start(start_thread=False)
                    outcome = worker.run_once(force=False)

                self.assertEqual(tx_depth_during_http, [0])
                self.assertTrue(outcome["synced"])
                self.assertEqual(outcome["generation"], 1)
                self.assertEqual(outcome["member_count"], 1)
                self.assertTrue(outcome["changed"])
                self.assertFalse(outcome["stale_ignored"])
                self.assertFalse(outcome["dirty"])
                self.assertFalse(db.sync_state["dirty"])
                self.assertEqual(db.sync_state["last_synced_generation"], 1)
                self.assertIsNone(db.sync_state["last_error"])

                self.assertEqual(len(server.requests), 1)
                req = server.requests[0]
                self.assertIn(req["tls_version"], ("TLSv1.2", "TLSv1.3"))
                self.assertEqual(req["path"], f"/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync")
                self.assertEqual(req["headers"]["content-type"], "application/json")
                self.assertEqual(req["headers"]["accept"], "application/json")
                self.assertNotIn("content-encoding", req["headers"])
                ts = req["headers"][TIMESTAMP_HEADER.lower()]
                sig = req["headers"][SIGNATURE_HEADER.lower()]
                expected_sig = sign_access_sync_request(VALID_SECRET, int(ts), req["raw_body"])
                self.assertEqual(sig, expected_sig)

                # Test changed=False and stale_ignored=True both clear dirty cleanly
                server.response_factory = lambda raw: json.dumps({
                    "changed": False,
                    "stale_ignored": True,
                    "workspace_id": VALID_WORKSPACE_ID,
                    "generation": json.loads(raw.decode("utf-8"))["generation"],
                    "added": 0,
                    "updated": 0,
                    "removed": 0,
                    "revoked_sessions": 0,
                    "total_managed_members": 1,
                    "active_members": 1,
                }).encode("utf-8")
                db.mark_dirty()
                with patch.dict(os.environ, self._enable_env(server, ca_file=cert_path), clear=True):
                    outcome2 = worker.run_once(force=False)
                self.assertFalse(outcome2["changed"])
                self.assertTrue(outcome2["stale_ignored"])
                self.assertFalse(db.sync_state["dirty"])
            finally:
                server.close()

    def test_untrusted_tls_cert_fails_closed_without_leaking_secrets_or_emails(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir, prefix="server")
            wrong_ca_path, _ = _generate_localhost_cert(tmpdir, prefix="wrong")
            server = _SyntheticSyncServer(cert_path=cert_path, key_path=key_path)
            try:
                db = FakeSyncAccountDB()
                db.add_user("alice", "Alice", "viewer", "Passphrase-One-1!", email="private-email@example.com", email_verified=True)

                with patch.dict(os.environ, self._enable_env(server, ca_file=wrong_ca_path), clear=True):
                    worker = AccessSyncWorker(db.connect, self._auth_for_tests(db, cookie_secure=True))
                    worker.start(start_thread=False)
                    with self.assertLogs("uvicorn.error", level="WARNING") as logs:
                        with self.assertRaises(AccessSyncDeliveryError) as ctx:
                            worker.run_once(force=False)

                self.assertEqual(ctx.exception.category, "tls_error")
                self.assertTrue(db.sync_state["dirty"])
                self.assertEqual(db.sync_state["last_error"], "tls_error")
                combined_logs = "\n".join(logs.output)
                self.assertNotIn("private-email@example.com", combined_logs)
                self.assertNotIn(VALID_SECRET, combined_logs)
            finally:
                server.close()

    def test_delivery_failures_redirects_proxies_response_caps_and_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir)
            server = _SyntheticSyncServer(cert_path=cert_path, key_path=key_path)
            try:
                db = FakeSyncAccountDB()
                db.add_user("alice", "Alice", "viewer", "Passphrase-One-1!", email="secret-alice@example.com", email_verified=True)

                env = self._enable_env(server, ca_file=cert_path, timeout=1)
                # Inject broken env proxies to prove ProxyHandler({}) bypasses them
                env["HTTPS_PROXY"] = "http://127.0.0.1:9"
                env["HTTP_PROXY"] = "http://127.0.0.1:9"

                with patch.dict(os.environ, env, clear=True):
                    worker = AccessSyncWorker(db.connect, self._auth_for_tests(db, cookie_secure=True))
                    worker.start(start_thread=False)

                    # 1. Proxy ignored -> 200 succeeds
                    res = worker.run_once(force=True)
                    self.assertTrue(res["synced"])

                    # 2. 409 conflict
                    server.status_code = 409
                    with self.assertRaises(AccessSyncDeliveryError) as c409:
                        worker.run_once(force=True)
                    self.assertEqual(c409.exception.category, "http_status_409")
                    self.assertTrue(db.sync_state["dirty"])
                    self.assertEqual(db.sync_state["last_error"], "http_status_409")

                    # 3. 302 redirect refused without hitting target
                    server.status_code = 302
                    server.redirect_location = "/redirect-target"
                    with self.assertRaises(AccessSyncDeliveryError) as c302:
                        worker.run_once(force=True)
                    self.assertEqual(c302.exception.category, "http_redirect_refused")
                    self.assertEqual(server.redirect_target_hits, 0)
                    server.redirect_location = None

                    # 4. Response larger than 64 KiB rejected
                    server.status_code = 200
                    server.response_factory = lambda _raw: b'{"changed":true,"stale_ignored":false,"pad":"' + (b"a" * (MAX_RESPONSE_BYTES + 100)) + b'"}'
                    with self.assertRaises(AccessSyncDeliveryError) as cbig:
                        worker.run_once(force=True)
                    self.assertEqual(cbig.exception.category, "response_too_large")

                    # 5. Mismatched generation / workspace_id rejected
                    server.response_factory = lambda _raw: json.dumps({
                        "changed": True,
                        "stale_ignored": False,
                        "workspace_id": "wrong_workspace",
                        "generation": 999999,
                    }).encode("utf-8")
                    with self.assertRaises(AccessSyncDeliveryError) as cbad:
                        worker.run_once(force=True)
                    self.assertEqual(cbad.exception.category, "invalid_response_contract")

                    # 6. Timeout handled cleanly
                    server.response_factory = None
                    server.delay_seconds = 1.6
                    with self.assertRaises(AccessSyncDeliveryError) as ctime:
                        worker.run_once(force=True)
                    self.assertEqual(ctime.exception.category, "timeout")
                    server.delay_seconds = 0.0
            finally:
                server.close()

    def test_concurrent_mutation_during_inflight_http_keeps_dirty_true(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir)
            server = _SyntheticSyncServer(cert_path=cert_path, key_path=key_path)
            try:
                db = FakeSyncAccountDB()
                db.add_user("alice", "Alice", "viewer", "Passphrase-One-1!", email="alice@example.com", email_verified=True)

                mutated = {"done": False}

                def mutate_mid_flight(_raw_body):
                    if not mutated["done"]:
                        mutated["done"] = True
                        db.add_user("bob", "Bob", "operator", "Passphrase-Two-2!", email="bob@example.com", email_verified=True)

                server.on_request = mutate_mid_flight

                with patch.dict(os.environ, self._enable_env(server, ca_file=cert_path), clear=True):
                    worker = AccessSyncWorker(db.connect, self._auth_for_tests(db, cookie_secure=True))
                    worker.start(start_thread=False)

                    # First pass snapshots only Alice (generation=1, dirty_version=2), then mid-flight Bob raises dirty_version=3
                    outcome1 = worker.run_once(force=False)
                    self.assertEqual(outcome1["generation"], 1)
                    self.assertEqual(outcome1["member_count"], 1)
                    self.assertTrue(outcome1["dirty"])
                    self.assertTrue(db.sync_state["dirty"])

                    # Second pass snapshots both Alice and Bob (generation=2, dirty_version=3) and clears dirty
                    outcome2 = worker.run_once(force=False)
                    self.assertEqual(outcome2["generation"], 2)
                    self.assertEqual(outcome2["member_count"], 2)
                    self.assertFalse(outcome2["dirty"])
                    self.assertFalse(db.sync_state["dirty"])
            finally:
                server.close()

    def test_background_worker_wakes_on_notify_and_clears_dirty(self):
        server = _SyntheticSyncServer()  # loopback HTTP for AUTH_COOKIE_SECURE=false
        try:
            db = FakeSyncAccountDB(initial_dirty=False)
            done = threading.Event()

            def on_req(_raw):
                done.set()

            server.on_request = on_req
            db.sync_state["last_synced_at"] = datetime.datetime.now(datetime.timezone.utc)

            with patch.dict(os.environ, self._enable_env(server), clear=True):
                worker = AccessSyncWorker(db.connect, self._auth_for_tests(db, cookie_secure=False))
                worker.start(start_thread=True)
                try:
                    # Clean initially after initial check -> mutate & notify
                    time.sleep(0.15)
                    done.clear()
                    db.add_user("alice", "Alice", "viewer", "Passphrase-One-1!", email="alice@example.com", email_verified=True)
                    worker.notify()
                    self.assertTrue(done.wait(timeout=3.0), "Background worker did not deliver after notify()")
                    # Give record_sync_success a moment to commit
                    deadline = time.time() + 2.0
                    while db.sync_state["dirty"] and time.time() < deadline:
                        time.sleep(0.05)
                    self.assertFalse(db.sync_state["dirty"])
                finally:
                    worker.stop(timeout=3.0)
        finally:
            server.close()

    def test_background_worker_backoff_schedule_and_recovery(self):
        db = FakeSyncAccountDB(initial_dirty=True)
        url = f"http://127.0.0.1:9999/api/org/workspaces/{VALID_WORKSPACE_ID}/members/sync"
        env = {
            "ORG_ACCESS_SYNC_ENABLED": "true",
            "ORG_ACCESS_SYNC_URL": url,
            "ORG_ACCESS_SYNC_SECRET": VALID_SECRET,
            "ORG_ACCESS_SYNC_POLL_SECONDS": "11",
        }
        waits: list[float] = []
        with patch.dict(os.environ, env, clear=True):
            worker = AccessSyncWorker(db.connect, self._auth_for_tests(db, cookie_secure=False))
            worker.start(start_thread=False)

            outcomes = [
                AccessSyncDeliveryError("http_status_500", http_status=500),
                AccessSyncDeliveryError("http_status_503", http_status=503),
                AccessSyncDeliveryError("timeout"),
                {"enabled": True, "synced": True, "dirty": False},
            ]

            def fake_run_once(*, force=False):
                del force
                nxt = outcomes.pop(0)
                if isinstance(nxt, Exception):
                    raise nxt
                if not outcomes:
                    pass
                return nxt

            def fake_wait(timeout=None):
                waits.append(timeout)
                if len(waits) >= 4:
                    worker._stop_event.set()
                return False

            with patch.object(worker, "run_once", side_effect=fake_run_once), patch.object(
                worker._wake_event, "wait", side_effect=fake_wait
            ):
                worker._run_loop()

        self.assertEqual(waits, [2, 4, 8, 11])


class FastApiRouteAndAccountHooksTests(unittest.TestCase):
    def _build_app(self, db: FakeSyncAccountDB, server: _SyntheticSyncServer | None, *, sync_enabled: bool):
        auth = AuthService(db.connect)
        auth._settings = _auth_settings(cookie_secure=False)
        mailer = CaptureMailer(auth, enabled=True)
        worker = AccessSyncWorker(db.connect, auth)
        accounts = AccountService(db.connect, auth, mailer, access_sync_worker=worker)

        app = FastAPI()
        app.include_router(auth.router)
        app.include_router(accounts.router)

        @app.middleware("http")
        async def gate(request: Request, call_next):
            return auth.gate(request) or await call_next(request)

        if sync_enabled and server is not None:
            env = {
                "ORG_ACCESS_SYNC_ENABLED": "true",
                "ORG_ACCESS_SYNC_URL": server.url,
                "ORG_ACCESS_SYNC_SECRET": VALID_SECRET,
                "ORG_ACCESS_SYNC_TIMEOUT_SECONDS": "2",
            }
        else:
            env = {"ORG_ACCESS_SYNC_ENABLED": "false"}

        return app, auth, mailer, worker, env

    def _login(self, app: FastAPI, username: str, password: str) -> tuple[dict[str, str], str]:
        resp = asgi_call(
            app,
            "POST",
            "/api/session",
            headers={"Origin": "http://127.0.0.1:3190"},
            json_body={"username": username, "password": password},
        )
        self.assertEqual(resp["status"], 200, resp)
        return resp["cookies"], resp["json"]["csrf_token"]

    def test_admin_endpoint_guards_disabled_and_enabled_and_failure_503(self):
        server = _SyntheticSyncServer()
        try:
            db = FakeSyncAccountDB()
            db.add_user("admin", "Admin", "operator", "Admin-Pass-1234!", can_manage_accounts=True, email="admin@example.com", email_verified=True)
            db.add_user("operator", "Operator", "operator", "Oper-Pass-1234!", can_manage_accounts=False, email="op@example.com", email_verified=True)

            # Disabled mode returns 200 {"enabled": false, "synced": false}
            app_dis, _, _, worker_dis, env_dis = self._build_app(db, None, sync_enabled=False)
            with patch.dict(os.environ, env_dis, clear=True):
                worker_dis.start(start_thread=False)
                admin_cookies, admin_csrf = self._login(app_dis, "admin", "Admin-Pass-1234!")
                res_dis = asgi_call(
                    app_dis,
                    "POST",
                    "/api/admin/access-sync",
                    headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": admin_csrf},
                    cookies=admin_cookies,
                )
                self.assertEqual(res_dis["status"], 200)
                self.assertEqual(res_dis["json"], {"enabled": False, "synced": False})

            # Enabled mode enforces auth/CSRF/can_manage_accounts and returns sync summary
            app, _, _, worker, env = self._build_app(db, server, sync_enabled=True)
            with patch.dict(os.environ, env, clear=True):
                worker.start(start_thread=False)
                admin_cookies, admin_csrf = self._login(app, "admin", "Admin-Pass-1234!")
                op_cookies, op_csrf = self._login(app, "operator", "Oper-Pass-1234!")

                # Anonymous -> 401
                anon = asgi_call(
                    app,
                    "POST",
                    "/api/admin/access-sync",
                    headers={"Origin": "http://127.0.0.1:3190"},
                )
                self.assertEqual(anon["status"], 401)

                # Bad Origin -> 403
                bad_origin = asgi_call(
                    app,
                    "POST",
                    "/api/admin/access-sync",
                    headers={"Origin": "https://evil.example", "X-CSRF-Token": admin_csrf},
                    cookies=admin_cookies,
                )
                self.assertEqual(bad_origin["status"], 403)

                # Missing CSRF -> 403
                bad_csrf = asgi_call(
                    app,
                    "POST",
                    "/api/admin/access-sync",
                    headers={"Origin": "http://127.0.0.1:3190"},
                    cookies=admin_cookies,
                )
                self.assertEqual(bad_csrf["status"], 403)

                # Operator without can_manage_accounts -> 403
                non_admin = asgi_call(
                    app,
                    "POST",
                    "/api/admin/access-sync",
                    headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": op_csrf},
                    cookies=op_cookies,
                )
                self.assertEqual(non_admin["status"], 403)

                # Authorized account admin -> 200
                ok = asgi_call(
                    app,
                    "POST",
                    "/api/admin/access-sync",
                    headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": admin_csrf},
                    cookies=admin_cookies,
                )
                self.assertEqual(ok["status"], 200)
                self.assertTrue(ok["json"]["enabled"])
                self.assertTrue(ok["json"]["synced"])
                self.assertEqual(ok["json"]["member_count"], 2)
                self.assertNotIn("admin@example.com", json.dumps(ok["json"]))

                # Delivery failure -> 503 with sanitized error
                server.status_code = 500
                fail = asgi_call(
                    app,
                    "POST",
                    "/api/admin/access-sync",
                    headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": admin_csrf},
                    cookies=admin_cookies,
                )
                self.assertEqual(fail["status"], 503)
                self.assertIn("http_status_500", fail["json"]["detail"])
                self.assertNotIn("admin@example.com", fail["json"]["detail"])
                self.assertNotIn(VALID_SECRET, fail["json"]["detail"])
        finally:
            server.close()

    def test_account_lifecycle_hooks_notify_after_commit(self):
        db = FakeSyncAccountDB(initial_dirty=False)
        admin = db.add_user("admin", "Admin", "operator", "Admin-Pass-1234!", can_manage_accounts=True, email="admin@example.com", email_verified=True)
        target = db.add_user("worker", "Worker", "viewer", "Worker-Pass-1234!", email=None, email_verified=False)

        app, _, mailer, worker, _ = self._build_app(db, None, sync_enabled=False)
        notify_events: list[int] = []
        with patch.object(worker, "notify", side_effect=lambda: notify_events.append(db.active_tx_depth)):
            admin_cookies, admin_csrf = self._login(app, "admin", "Admin-Pass-1234!")
            worker_cookies, worker_csrf = self._login(app, "worker", "Worker-Pass-1234!")

            # 1. Disable & enable notify after commit
            res_dis = asgi_call(
                app,
                "POST",
                f"/api/admin/accounts/{target['id']}/disable",
                headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
            )
            self.assertEqual(res_dis["status"], 200)

            res_en = asgi_call(
                app,
                "POST",
                f"/api/admin/accounts/{target['id']}/enable",
                headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
            )
            self.assertEqual(res_en["status"], 200)

            # 2. Role change notifies only when role actually changes
            res_role = asgi_call(
                app,
                "PATCH",
                f"/api/admin/accounts/{target['id']}/role",
                headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
                json_body={"role": "operator"},
            )
            self.assertEqual(res_role["status"], 200)
            count_before_noop = len(notify_events)
            res_role_noop = asgi_call(
                app,
                "PATCH",
                f"/api/admin/accounts/{target['id']}/role",
                headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
                json_body={"role": "operator"},
            )
            self.assertEqual(res_role_noop["status"], 200)
            self.assertEqual(len(notify_events), count_before_noop)

            # 3. Verify email notifies after commit
            worker_cookies, worker_csrf = self._login(app, "worker", "Worker-Pass-1234!")
            res_vreq = asgi_call(
                app,
                "POST",
                "/api/account/email/verification-request",
                headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": worker_csrf},
                cookies=worker_cookies,
                json_body={"email": "worker@example.com"},
            )
            self.assertEqual(res_vreq["status"], 202)
            vtoken = extract_fragment_token(mailer.sent[-1]["body"], "verify-email")
            res_ver = asgi_call(
                app,
                "POST",
                "/api/auth/email/verify",
                headers={"Origin": "http://127.0.0.1:3190"},
                json_body={"token": vtoken},
            )
            self.assertEqual(res_ver["status"], 200)

            # 4. Invite accept notifies after commit
            res_inv = asgi_call(
                app,
                "POST",
                "/api/admin/invites",
                headers={"Origin": "http://127.0.0.1:3190", "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
                json_body={
                    "username": "newbie",
                    "display_name": "Newbie",
                    "email": "newbie@example.com",
                    "role": "viewer",
                },
            )
            self.assertEqual(res_inv["status"], 201)
            itoken = extract_fragment_token(mailer.sent[-1]["body"], "accept-invite")
            res_acc = asgi_call(
                app,
                "POST",
                "/api/auth/invites/accept",
                headers={"Origin": "http://127.0.0.1:3190"},
                json_body={"token": itoken, "password": "Newbie-Pass-1234!"},
            )
            self.assertEqual(res_acc["status"], 201)

        # Every notification fired AFTER the transaction committed (tx depth == 0)
        self.assertEqual(notify_events, [0, 0, 0, 0, 0])


if __name__ == "__main__":
    unittest.main()
