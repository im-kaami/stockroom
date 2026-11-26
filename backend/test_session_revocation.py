"""Focused security, transport, and lifecycle tests for backend/session_revocation.py.

Runs real SessionRevocationService against a local synthetic HTTPS/HTTP receiver (self-signed
X.509 cert + private CA bundle) and full AuthService + AccountService over FastAPI ASGI without
any external network calls or live PostgreSQL instance.
"""
import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from accounts import AccountService
from auth import AuthService, AuthSettings
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request
from session_revocation import (
    MAX_CONCURRENT_REVOCATIONS,
    MAX_RESPONSE_BYTES,
    MAX_SECRET_LENGTH,
    MAX_URL_LENGTH,
    MIN_SECRET_LENGTH,
    OIDC_IDENTITIES_SQL,
    REVOCATION_EVENTS,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    SessionRevocationService,
    build_revocation_payload,
    fetch_user_oidc_identities,
    load_revocation_settings,
    sign_revocation_request,
)
from test_accounts import (
    CaptureMailer,
    FakeAccountDB,
    _FakeConn,
    _FakeCursor,
    asgi_call,
    extract_fragment_token,
)

VALID_SECRET = "s" * MIN_SECRET_LENGTH


def _generate_localhost_cert(directory: str) -> tuple[str, str]:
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
    cert_path = os.path.join(directory, "revocation-ca.pem")
    key_path = os.path.join(directory, "revocation-key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


class _SyntheticRevocationServer:
    """Local HTTPS or HTTP webhook receiver recording raw bytes, headers, and TLS metadata."""

    def __init__(self, *, cert_path: str | None = None, key_path: str | None = None):
        self.requests: list[dict] = []
        self.redirect_target_hits = 0
        self.status_code = 200
        self.response_body = b'{"ok":true}'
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
                    callback()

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
                    body = parent.response_body
                    location = parent.redirect_location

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
        return f"{self.scheme}://127.0.0.1:{self.port}/internal/revocations"

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class _TrackingConn(_FakeConn):
    """Fake DB connection tracking active transaction depth and commits."""

    def __init__(self, db: "TrackingAccountDB"):
        super().__init__(db)
        self._tracking_db = db

    def __enter__(self):
        self._tracking_db.active_tx_depth += 1
        return self

    def __exit__(self, exc_type, exc, tb):
        self._tracking_db.active_tx_depth -= 1
        if exc_type is None:
            self._tracking_db.commit_count += 1
        return False

    def cursor(self):
        return _TrackingCursor(self._tracking_db)


class _TrackingCursor(_FakeCursor):
    """Extends FakeAccountDB cursor with OIDC identity lookup query support."""

    def execute(self, sql: str, params=()):
        q = " ".join(sql.split())
        if q == " ".join(OIDC_IDENTITIES_SQL.split()):
            (uid,) = params
            matches = [
                {"issuer": issuer, "subject": subject}
                for (issuer, subject), mapped_uid in self._db.oidc_identities.items()
                if mapped_uid == uid
            ]
            matches.sort(key=lambda row: (row["issuer"].encode("utf-8"), row["subject"].encode("utf-8")))
            self._rows = matches
            self.rowcount = len(matches)
            return
        return super().execute(sql, params)


class TrackingAccountDB(FakeAccountDB):
    """FakeAccountDB tracking active transaction depth and OIDC links."""

    def __init__(self):
        super().__init__()
        self.active_tx_depth = 0
        self.commit_count = 0

    def link_oidc(self, issuer: str, subject: str, user_id: int) -> None:
        self.oidc_identities[(issuer, subject)] = user_id

    def connect(self):
        return _TrackingConn(self)


class RevocationConfigTests(unittest.TestCase):
    def setUp(self):
        self.secure_auth = AuthSettings(
            cookie_secure=True,
            cookie_name="__Host-stockroom_session",
            allowed_origins=frozenset({"https://stockroom.example.com"}),
            idle_seconds=7200,
            absolute_seconds=43200,
        )
        self.local_auth = AuthSettings(
            cookie_secure=False,
            cookie_name="stockroom_session",
            allowed_origins=frozenset({"http://127.0.0.1:3100", "http://localhost:3100"}),
            idle_seconds=7200,
            absolute_seconds=43200,
        )

    def test_disabled_by_default_ignores_other_vars(self):
        with patch.dict(os.environ, {}, clear=True):
            settings = load_revocation_settings(self.secure_auth)
        self.assertFalse(settings.enabled)
        self.assertEqual(settings.url, "")
        self.assertEqual(settings.secret, "")

        # Even if bogus URL/secret exist while disabled, disabled returns cleanly.
        env = {
            "ORG_SESSION_REVOKE_ENABLED": "false",
            "ORG_SESSION_REVOKE_URL": "not-a-url",
            "ORG_SESSION_REVOKE_SECRET": "short",
        }
        with patch.dict(os.environ, env, clear=True):
            settings = load_revocation_settings(self.secure_auth)
        self.assertFalse(settings.enabled)

    def test_invalid_enabled_boolean_rejected(self):
        for bad in ("yes", "1", "on", "truthy"):
            with patch.dict(os.environ, {"ORG_SESSION_REVOKE_ENABLED": bad}, clear=True):
                with self.assertRaisesRegex(RuntimeError, "ORG_SESSION_REVOKE_ENABLED must be 'true' or 'false'"):
                    load_revocation_settings(self.secure_auth)

    def test_missing_and_malformed_urls_rejected(self):
        cases = [
            ("", "is required"),
            ("ftp://peer.example.com/revoke", "http:// or https://"),
            ("https:///revoke", "valid host"),
            ("https://peer.example.com", "non-empty path"),
            ("https://peer.example.com/revoke?foo=bar", "query string or fragment"),
            ("https://peer.example.com/revoke?", "query string or fragment"),
            ("https://peer.example.com/revoke#frag", "query string or fragment"),
            ("https://user:pass@peer.example.com/revoke", "embedded credentials"),
            ("https://user@peer.example.com/revoke", "embedded credentials"),
            ("https://peer.example.com/revoke\r\nX-Injected: 1", "whitespace or control"),
            (" https://peer.example.com/revoke", "whitespace or control"),
            ("https://peer.example.com/revoke ", "whitespace or control"),
            ("https://peer.example.com/" + ("a" * MAX_URL_LENGTH), "must not exceed"),
            ("https://peer.example.com:99999/revoke", "not a valid URL|port"),
        ]
        for bad_url, pattern in cases:
            with self.subTest(url=bad_url):
                env = {
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": bad_url,
                    "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                }
                with patch.dict(os.environ, env, clear=True):
                    with self.assertRaisesRegex(RuntimeError, pattern):
                        load_revocation_settings(self.secure_auth)

    def test_production_requires_https_even_for_loopback(self):
        for url in ("http://peer.example.com/revoke", "http://127.0.0.1:9000/revoke", "http://localhost:9000/revoke"):
            with self.subTest(url=url):
                env = {
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": url,
                    "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                }
                with patch.dict(os.environ, env, clear=True):
                    with self.assertRaisesRegex(RuntimeError, "must use https:// while AUTH_COOKIE_SECURE is true"):
                        load_revocation_settings(self.secure_auth)

        env_ok = {
            "ORG_SESSION_REVOKE_ENABLED": "true",
            "ORG_SESSION_REVOKE_URL": "https://peer.example.com/internal/revoke",
            "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
        }
        with patch.dict(os.environ, env_ok, clear=True):
            settings = load_revocation_settings(self.secure_auth)
        self.assertTrue(settings.enabled)
        self.assertEqual(settings.target_host, "peer.example.com")
        self.assertEqual(settings.timeout_seconds, 3)

    def test_dev_allows_http_only_for_loopback_hosts(self):
        for ok_url, expected_host in (
            ("http://127.0.0.1:9000/revoke", "127.0.0.1"),
            ("http://localhost:9000/revoke", "localhost"),
            ("http://[::1]:9000/revoke", "::1"),
            ("https://peer.example.com/revoke", "peer.example.com"),
        ):
            with self.subTest(url=ok_url):
                env = {
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": ok_url,
                    "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                }
                with patch.dict(os.environ, env, clear=True):
                    settings = load_revocation_settings(self.local_auth)
                self.assertEqual(settings.target_host, expected_host)

        for bad_url in ("http://peer.example.com/revoke", "http://10.0.0.5:9000/revoke", "http://192.168.1.5/revoke"):
            with self.subTest(url=bad_url):
                env = {
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": bad_url,
                    "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                }
                with patch.dict(os.environ, env, clear=True):
                    with self.assertRaisesRegex(RuntimeError, "only for loopback hosts"):
                        load_revocation_settings(self.local_auth)

    def test_link_local_imds_unspecified_multicast_and_noncanonical_ips_rejected(self):
        bad_hosts = [
            "https://169.254.169.254/latest/meta-data",
            "https://[fe80::1]/revoke",
            "https://[::ffff:169.254.169.254]/revoke",
            "https://0.0.0.0/revoke",
            "https://[::]/revoke",
            "https://[::ffff:0.0.0.0]/revoke",
            "https://224.0.0.1/revoke",
            "https://[ff02::1]/revoke",
            "https://2852039166/revoke",
            "https://0xa9fea9fe/revoke",
            "https://[fe80::1%25eth0]/revoke",
        ]
        for url in bad_hosts:
            with self.subTest(url=url):
                env = {
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": url,
                    "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                }
                with patch.dict(os.environ, env, clear=True):
                    with self.assertRaises(RuntimeError):
                        load_revocation_settings(self.secure_auth)

    def test_secret_validation(self):
        bad_secrets = [
            ("", "is required"),
            ("a" * (MIN_SECRET_LENGTH - 1), "must be 32 to 512 characters"),
            ("a" * (MAX_SECRET_LENGTH + 1), "must be 32 to 512 characters"),
            (" " + VALID_SECRET, "leading or trailing whitespace"),
            (VALID_SECRET + "\n", "leading or trailing whitespace"),
            ("a" * 16 + "\r" + "b" * 16, "control characters"),
            ("a" * 16 + "\x7f" + "b" * 16, "control characters"),
        ]
        for secret, pattern in bad_secrets:
            with self.subTest(secret_len=len(secret)):
                env = {
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": "https://peer.example.com/revoke",
                    "ORG_SESSION_REVOKE_SECRET": secret,
                }
                with patch.dict(os.environ, env, clear=True):
                    with self.assertRaisesRegex(RuntimeError, pattern):
                        load_revocation_settings(self.secure_auth)

        for ok_secret in ("x" * MIN_SECRET_LENGTH, "y" * MAX_SECRET_LENGTH):
            env = {
                "ORG_SESSION_REVOKE_ENABLED": "true",
                "ORG_SESSION_REVOKE_URL": "https://peer.example.com/revoke",
                "ORG_SESSION_REVOKE_SECRET": ok_secret,
            }
            with patch.dict(os.environ, env, clear=True):
                settings = load_revocation_settings(self.secure_auth)
            self.assertEqual(settings.secret, ok_secret)

    def test_timeout_bounds(self):
        for bad_timeout in ("0", "-1", "11", "abc", "3.5"):
            env = {
                "ORG_SESSION_REVOKE_ENABLED": "true",
                "ORG_SESSION_REVOKE_URL": "https://peer.example.com/revoke",
                "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                "ORG_SESSION_REVOKE_TIMEOUT_SECONDS": bad_timeout,
            }
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaises(RuntimeError):
                    load_revocation_settings(self.secure_auth)

        for ok_timeout in ("1", "3", "10"):
            env = {
                "ORG_SESSION_REVOKE_ENABLED": "true",
                "ORG_SESSION_REVOKE_URL": "https://peer.example.com/revoke",
                "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                "ORG_SESSION_REVOKE_TIMEOUT_SECONDS": ok_timeout,
            }
            with patch.dict(os.environ, env, clear=True):
                settings = load_revocation_settings(self.secure_auth)
            self.assertEqual(settings.timeout_seconds, int(ok_timeout))

    def test_ca_file_validation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, _ = _generate_localhost_cert(tmpdir)
            bad_pem = os.path.join(tmpdir, "bad.pem")
            with open(bad_pem, "w", encoding="utf-8") as f:
                f.write("not a pem certificate")
            empty_pem = os.path.join(tmpdir, "empty.pem")
            with open(empty_pem, "w", encoding="utf-8") as f:
                f.write("")

            for bad_ca in (
                os.path.join(tmpdir, "missing.pem"),
                tmpdir,
                bad_pem,
                empty_pem,
                cert_path + "\n",
            ):
                with self.subTest(ca=bad_ca):
                    env = {
                        "ORG_SESSION_REVOKE_ENABLED": "true",
                        "ORG_SESSION_REVOKE_URL": "https://peer.example.com/revoke",
                        "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                        "ORG_SESSION_REVOKE_CA_FILE": bad_ca,
                    }
                    with patch.dict(os.environ, env, clear=True):
                        with self.assertRaises(RuntimeError):
                            load_revocation_settings(self.secure_auth)

            env_ok = {
                "ORG_SESSION_REVOKE_ENABLED": "true",
                "ORG_SESSION_REVOKE_URL": "https://peer.example.com/revoke",
                "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
                "ORG_SESSION_REVOKE_CA_FILE": cert_path,
            }
            with patch.dict(os.environ, env_ok, clear=True):
                settings = load_revocation_settings(self.secure_auth)
            self.assertEqual(settings.ca_file, cert_path)


class RevocationPayloadAndSigningTests(unittest.TestCase):
    def test_compact_utf8_payload_and_uuid4_event_id(self):
        for event in sorted(REVOCATION_EVENTS):
            event_id, raw_body = build_revocation_payload(
                event,
                [("https://idp.example.com", "sub-α-1"), ("https://idp2.example.com", "sub-2")],
            )
            parsed_uuid = uuid.UUID(event_id)
            self.assertEqual(parsed_uuid.version, 4)
            text = raw_body.decode("utf-8")
            self.assertNotIn(" ", text)
            self.assertIn("sub-α-1", text)
            expected = (
                f'{{"event_id":"{event_id}","event":"{event}",'
                f'"oidc_identities":[{{"issuer":"https://idp.example.com","subject":"sub-α-1"}},'
                f'{{"issuer":"https://idp2.example.com","subject":"sub-2"}}]}}'
            ).encode("utf-8")
            self.assertEqual(raw_body, expected)

    def test_unsupported_event_rejected(self):
        with self.assertRaises(ValueError):
            build_revocation_payload("login", [("https://idp.example.com", "sub-1")])

    def test_hmac_sha256_signature_over_timestamp_dot_raw_body(self):
        secret = "super-secret-signing-key-0123456789abcdef"
        timestamp = 1735689600
        _, raw_body = build_revocation_payload(
            "logout",
            [("https://idp.example.com", "subject-42")],
            event_id="11111111-2222-4333-8444-555555555555",
        )
        sig = sign_revocation_request(secret, timestamp, raw_body)
        expected_hex = hmac.new(
            secret.encode("utf-8"),
            b"1735689600." + raw_body,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(sig, f"sha256={expected_hex}")

    def test_fetch_user_oidc_identities_supports_dict_and_tuple_rows(self):
        class FakeCursor:
            def __init__(self, rows):
                self._rows = rows
                self.executed = None

            def execute(self, sql, params):
                self.executed = (sql, params)

            def fetchall(self):
                return self._rows

        cur_dict = FakeCursor([{"issuer": "https://a", "subject": "1"}, {"issuer": "https://b", "subject": "2"}])
        self.assertEqual(
            fetch_user_oidc_identities(cur_dict, 7),
            [("https://a", "1"), ("https://b", "2")],
        )
        self.assertEqual(cur_dict.executed, (OIDC_IDENTITIES_SQL, (7,)))

        cur_tuple = FakeCursor([("https://a", "1"), ("https://b", "2")])
        self.assertEqual(
            fetch_user_oidc_identities(cur_tuple, 8),
            [("https://a", "1"), ("https://b", "2")],
        )


class RevocationTransportTests(unittest.TestCase):
    def _make_service(self, env: dict[str, str]) -> SessionRevocationService:
        auth = AuthService(connect=lambda: None)
        with patch.dict(os.environ, env, clear=True):
            auth.start()
            revoker = SessionRevocationService(auth)
            revoker.start()
        return revoker

    def test_https_real_tls_exact_headers_body_and_hmac(self):
        secret = "top-secret-hmac-key-for-https-test-9876543210"
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir)
            server = _SyntheticRevocationServer(cert_path=cert_path, key_path=key_path)
            try:
                env = {
                    "AUTH_COOKIE_SECURE": "true",
                    "AUTH_ALLOWED_ORIGINS": "https://stockroom.example.com",
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": server.url,
                    "ORG_SESSION_REVOKE_SECRET": secret,
                    "ORG_SESSION_REVOKE_TIMEOUT_SECONDS": "3",
                    "ORG_SESSION_REVOKE_CA_FILE": cert_path,
                    # Ensure env proxies are ignored by ProxyHandler({})
                    "HTTPS_PROXY": "http://127.0.0.1:1",
                    "HTTP_PROXY": "http://127.0.0.1:1",
                }
                revoker = self._make_service(env)
                # HTTPS mode must omit HTTPHandler from the opener
                handler_types = [type(h) for h in revoker._opener.handlers]
                self.assertNotIn(urllib.request.HTTPHandler, handler_types)
                self.assertIn(urllib.request.HTTPSHandler, handler_types)

                ok = revoker.revoke_identities(
                    event="logout",
                    identities=[("https://idp.example.com", "user-oidc-sub-1")],
                )
                self.assertTrue(ok)
                self.assertEqual(len(server.requests), 1)
                rec = server.requests[0]
                self.assertIn(rec["tls_version"], ("TLSv1.2", "TLSv1.3"))
                self.assertEqual(rec["path"], "/internal/revocations")
                self.assertEqual(rec["headers"]["content-type"], "application/json; charset=utf-8")
                self.assertEqual(rec["headers"]["accept"], "application/json")
                ts_str = rec["headers"][TIMESTAMP_HEADER.lower()]
                sig = rec["headers"][SIGNATURE_HEADER.lower()]
                ts = int(ts_str)
                self.assertAlmostEqual(ts, int(time.time()), delta=15)

                expected_sig = sign_revocation_request(secret, ts, rec["raw_body"])
                self.assertEqual(sig, expected_sig)

                payload = json.loads(rec["raw_body"].decode("utf-8"))
                self.assertEqual(payload["event"], "logout")
                self.assertEqual(uuid.UUID(payload["event_id"]).version, 4)
                self.assertEqual(
                    payload["oidc_identities"],
                    [{"issuer": "https://idp.example.com", "subject": "user-oidc-sub-1"}],
                )
                # Exact compact JSON (no whitespace)
                self.assertEqual(
                    rec["raw_body"],
                    json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
                )
            finally:
                server.close()

    def test_untrusted_tls_cert_fails_open_with_sanitized_log(self):
        secret = "untrusted-cert-secret-0123456789abcdef012345"
        issuer = "https://idp.secret-tenant.example/issuer"
        subject = "sensitive-subject-value-999"
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir)
            server = _SyntheticRevocationServer(cert_path=cert_path, key_path=key_path)
            try:
                env = {
                    "AUTH_COOKIE_SECURE": "true",
                    "AUTH_ALLOWED_ORIGINS": "https://stockroom.example.com",
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": server.url,
                    "ORG_SESSION_REVOKE_SECRET": secret,
                    # Deliberately omit ORG_SESSION_REVOKE_CA_FILE so self-signed cert fails TLS verification.
                }
                revoker = self._make_service(env)
                with self.assertLogs("uvicorn.error", level=logging.WARNING) as logs:
                    ok = revoker.revoke_identities(event="logout", identities=[(issuer, subject)])
                self.assertFalse(ok)
                self.assertEqual(len(server.requests), 0)
                joined = "\n".join(logs.output)
                self.assertIn("Session revocation failed", joined)
                for sensitive in (secret, "sha256=", issuer, subject):
                    self.assertNotIn(sensitive, joined)
            finally:
                server.close()

    def test_redirect_rejected_non_2xx_timeout_unreachable_and_sanitized_logs(self):
        secret = "webhook-secret-key-never-logged-1234567890"
        issuer = "https://idp.internal.test"
        subject = "sensitive-oidc-sub-abc"
        sensitive_body = b"SENSITIVE_RESPONSE_BODY_LEAK_CHECK" + (b"x" * (MAX_RESPONSE_BYTES * 2))

        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _generate_localhost_cert(tmpdir)
            server = _SyntheticRevocationServer(cert_path=cert_path, key_path=key_path)
            try:
                env = {
                    "AUTH_COOKIE_SECURE": "true",
                    "AUTH_ALLOWED_ORIGINS": "https://stockroom.example.com",
                    "ORG_SESSION_REVOKE_ENABLED": "true",
                    "ORG_SESSION_REVOKE_URL": server.url,
                    "ORG_SESSION_REVOKE_SECRET": secret,
                    "ORG_SESSION_REVOKE_TIMEOUT_SECONDS": "1",
                    "ORG_SESSION_REVOKE_CA_FILE": cert_path,
                }
                revoker = self._make_service(env)

                # 1. 302 redirect must NOT be followed and must fail open with sanitized log
                server.status_code = 302
                server.redirect_location = f"https://127.0.0.1:{server.port}/redirect-target?leak=SHOULD_NOT_LOG"
                server.response_body = sensitive_body
                with self.assertLogs("uvicorn.error", level=logging.WARNING) as logs:
                    ok = revoker.revoke_identities(event="role_changed", identities=[(issuer, subject)])
                self.assertFalse(ok)
                self.assertEqual(server.redirect_target_hits, 0)
                joined = "\n".join(logs.output)
                self.assertIn("status=302", joined)
                for forbidden in (secret, "sha256=", issuer, subject, "SENSITIVE_RESPONSE_BODY", "SHOULD_NOT_LOG"):
                    self.assertNotIn(forbidden, joined)

                # 2. 500 error fails open, bounded read, sanitized log
                server.status_code = 500
                server.redirect_location = None
                server.response_body = sensitive_body
                with self.assertLogs("uvicorn.error", level=logging.WARNING) as logs:
                    ok = revoker.revoke_identities(event="account_disabled", identities=[(issuer, subject)])
                self.assertFalse(ok)
                joined = "\n".join(logs.output)
                self.assertIn("status=500", joined)
                for forbidden in (secret, "sha256=", issuer, subject, "SENSITIVE_RESPONSE_BODY"):
                    self.assertNotIn(forbidden, joined)

                # 3. Timeout fails open with sanitized log
                server.status_code = 200
                server.response_body = b'{"ok":true}'
                server.delay_seconds = 1.6
                with self.assertLogs("uvicorn.error", level=logging.WARNING) as logs:
                    ok = revoker.revoke_identities(event="sessions_revoked", identities=[(issuer, subject)])
                self.assertFalse(ok)
                joined = "\n".join(logs.output)
                self.assertIn("Session revocation failed", joined)
                for forbidden in (secret, "sha256=", issuer, subject):
                    self.assertNotIn(forbidden, joined)
            finally:
                server.delay_seconds = 0.0
                server.close()

        # 4. Unreachable endpoint (server already closed) fails open
        with self.assertLogs("uvicorn.error", level=logging.WARNING) as logs:
            ok = revoker.revoke_identities(event="password_reset", identities=[(issuer, subject)])
        self.assertFalse(ok)
        joined = "\n".join(logs.output)
        self.assertIn("Session revocation failed", joined)
        for forbidden in (secret, "sha256=", issuer, subject):
            self.assertNotIn(forbidden, joined)

    def test_empty_identities_and_disabled_service_make_zero_calls(self):
        server = _SyntheticRevocationServer()
        try:
            env_enabled = {
                "AUTH_COOKIE_SECURE": "false",
                "AUTH_ALLOWED_ORIGINS": "http://127.0.0.1:3100",
                "ORG_SESSION_REVOKE_ENABLED": "true",
                "ORG_SESSION_REVOKE_URL": server.url,
                "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
            }
            revoker = self._make_service(env_enabled)
            # Loopback http:// installs HTTPHandler
            self.assertIn(urllib.request.HTTPHandler, [type(h) for h in revoker._opener.handlers])
            self.assertTrue(revoker.revoke_identities(event="logout", identities=[]))
            self.assertEqual(len(server.requests), 0)

            env_disabled = {
                "AUTH_COOKIE_SECURE": "false",
                "AUTH_ALLOWED_ORIGINS": "http://127.0.0.1:3100",
                "ORG_SESSION_REVOKE_ENABLED": "false",
            }
            disabled_revoker = self._make_service(env_disabled)
            self.assertIsNone(disabled_revoker._opener)
            with patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("must not open socket")):
                self.assertTrue(
                    disabled_revoker.revoke_identities(
                        event="logout",
                        identities=[("https://idp.example.com", "sub-1")],
                    )
                )
        finally:
            server.close()

    def test_concurrency_semaphore_cap_fails_open(self):
        server = _SyntheticRevocationServer()
        try:
            env = {
                "AUTH_COOKIE_SECURE": "false",
                "AUTH_ALLOWED_ORIGINS": "http://127.0.0.1:3100",
                "ORG_SESSION_REVOKE_ENABLED": "true",
                "ORG_SESSION_REVOKE_URL": server.url,
                "ORG_SESSION_REVOKE_SECRET": VALID_SECRET,
            }
            revoker = self._make_service(env)
            for _ in range(MAX_CONCURRENT_REVOCATIONS):
                self.assertTrue(revoker._semaphore.acquire(blocking=False))
            try:
                with patch("session_revocation.SEMAPHORE_WAIT_SECONDS", 0.05):
                    with self.assertLogs("uvicorn.error", level=logging.WARNING) as logs:
                        ok = revoker.revoke_identities(
                            event="logout",
                            identities=[("https://idp.example.com", "sub-cap-1")],
                        )
                self.assertFalse(ok)
                self.assertEqual(len(server.requests), 0)
                joined = "\n".join(logs.output)
                self.assertIn("error=ConcurrencyLimit", joined)
                self.assertNotIn("sub-cap-1", joined)
                self.assertNotIn(VALID_SECRET, joined)
            finally:
                for _ in range(MAX_CONCURRENT_REVOCATIONS):
                    revoker._semaphore.release()
        finally:
            server.close()


class RevocationLifecycleIntegrationTests(unittest.TestCase):
    ORIGIN = "http://127.0.0.1:3190"
    SECRET = "integration-shared-hmac-secret-0123456789abcdef"

    def setUp(self):
        self._saved_env = dict(os.environ)
        self._tmpdir = tempfile.TemporaryDirectory()
        self.cert_path, self.key_path = _generate_localhost_cert(self._tmpdir.name)
        self.server = _SyntheticRevocationServer(cert_path=self.cert_path, key_path=self.key_path)

        self.db = TrackingAccountDB()
        self.admin = self.db.add_user(
            "rootadmin", "Root Admin", "operator", "Admin-Pass-1234!",
            can_manage_accounts=True, email="rootadmin@example.test", email_verified=True,
        )
        self.oidc_user = self.db.add_user(
            "alice", "Alice OIDC", "operator", "Alice-Pass-1234!",
            email="alice@example.test", email_verified=True,
        )
        # Link two OIDC identities in unsorted order to verify deterministic sorting
        self.db.link_oidc("https://idp-b.example.test", "sub-b", self.oidc_user["id"])
        self.db.link_oidc("https://idp-a.example.test", "sub-a", self.oidc_user["id"])

        self.pw_only_user = self.db.add_user(
            "bob", "Bob PasswordOnly", "viewer", "Bob-Pass-1234!",
            email="bob@example.test", email_verified=True,
        )

    def tearDown(self):
        self.server.close()
        self._tmpdir.cleanup()
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _build_app(self, *, revoke_enabled: bool = True, timeout_seconds: int = 3):
        os.environ["AUTH_COOKIE_SECURE"] = "false"
        os.environ["AUTH_ALLOWED_ORIGINS"] = self.ORIGIN
        os.environ["ORG_SESSION_REVOKE_ENABLED"] = "true" if revoke_enabled else "false"
        if revoke_enabled:
            os.environ["ORG_SESSION_REVOKE_URL"] = self.server.url
            os.environ["ORG_SESSION_REVOKE_SECRET"] = self.SECRET
            os.environ["ORG_SESSION_REVOKE_TIMEOUT_SECONDS"] = str(timeout_seconds)
            os.environ["ORG_SESSION_REVOKE_CA_FILE"] = self.cert_path
        else:
            for key in (
                "ORG_SESSION_REVOKE_URL",
                "ORG_SESSION_REVOKE_SECRET",
                "ORG_SESSION_REVOKE_TIMEOUT_SECONDS",
                "ORG_SESSION_REVOKE_CA_FILE",
            ):
                os.environ.pop(key, None)

        auth = AuthService(self.db.connect)
        revoker = SessionRevocationService(auth)
        auth.set_revocation_service(revoker)
        mailer = CaptureMailer(auth, enabled=True, public_base_url=self.ORIGIN)
        accounts = AccountService(self.db.connect, auth, mailer, revoker)

        auth.start()
        revoker.start()
        mailer.start()

        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        app.include_router(auth.router)
        app.include_router(accounts.router)

        @app.middleware("http")
        async def auth_gate(request: Request, call_next):
            response = auth.gate(request) or await call_next(request)
            if request.url.path.startswith("/api"):
                response.headers["Cache-Control"] = "no-store"
            return response

        return app, auth, mailer, revoker

    def _login(self, app: FastAPI, username: str, password: str, *, cookies: dict[str, str] | None = None):
        res = asgi_call(
            app,
            "POST",
            "/api/session",
            headers={"Origin": self.ORIGIN},
            cookies=cookies,
            json_body={"username": username, "password": password},
        )
        self.assertEqual(res["status"], 200, res)
        return res["cookies"], res["json"]["csrf_token"]

    def _assert_revocation_event(self, rec: dict, expected_event: str):
        ts = int(rec["headers"][TIMESTAMP_HEADER.lower()])
        sig = rec["headers"][SIGNATURE_HEADER.lower()]
        self.assertEqual(sig, sign_revocation_request(self.SECRET, ts, rec["raw_body"]))
        payload = json.loads(rec["raw_body"].decode("utf-8"))
        self.assertEqual(payload["event"], expected_event)
        self.assertEqual(
            payload["oidc_identities"],
            [
                {"issuer": "https://idp-a.example.test", "subject": "sub-a"},
                {"issuer": "https://idp-b.example.test", "subject": "sub-b"},
            ],
        )

    def test_all_six_lifecycle_hooks_commit_before_http_and_emit_expected_events(self):
        app, _, mailer, _ = self._build_app(revoke_enabled=True)
        observed_tx_depths: list[int] = []
        observed_commit_counts: list[int] = []

        def record_db_state():
            observed_tx_depths.append(self.db.active_tx_depth)
            observed_commit_counts.append(self.db.commit_count)

        self.server.on_request = record_db_state

        # 1. logout
        alice_cookies, alice_csrf = self._login(app, "alice", "Alice-Pass-1234!")
        commits_before = self.db.commit_count
        res = asgi_call(
            app,
            "DELETE",
            "/api/session",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": alice_csrf},
            cookies=alice_cookies,
        )
        self.assertEqual(res["status"], 204)
        self.assertEqual(len(self.server.requests), 1)
        self._assert_revocation_event(self.server.requests[-1], "logout")
        self.assertEqual(observed_tx_depths[-1], 0)
        self.assertGreater(observed_commit_counts[-1], commits_before)

        # 2. password_changed
        alice_cookies, alice_csrf = self._login(app, "alice", "Alice-Pass-1234!")
        commits_before = self.db.commit_count
        res = asgi_call(
            app,
            "POST",
            "/api/account/password",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": alice_csrf},
            cookies=alice_cookies,
            json_body={
                "current_password": "Alice-Pass-1234!",
                "new_password": "Alice-New-Pass-5678!",
            },
        )
        self.assertEqual(res["status"], 200)
        self.assertEqual(len(self.server.requests), 2)
        self._assert_revocation_event(self.server.requests[-1], "password_changed")
        self.assertEqual(observed_tx_depths[-1], 0)
        self.assertGreater(observed_commit_counts[-1], commits_before)

        # 3. password_reset
        res = asgi_call(
            app,
            "POST",
            "/api/auth/password-reset/request",
            headers={"Origin": self.ORIGIN},
            json_body={"email": "alice@example.test"},
        )
        self.assertEqual(res["status"], 202)
        reset_token = extract_fragment_token(mailer.sent[-1]["body"], "reset-password")

        # Invalid token must NOT fire revocation
        bad_res = asgi_call(
            app,
            "POST",
            "/api/auth/password-reset/confirm",
            headers={"Origin": self.ORIGIN},
            json_body={"token": "x" * 32, "new_password": "Alice-Reset-9999!"},
        )
        self.assertEqual(bad_res["status"], 400)
        self.assertEqual(len(self.server.requests), 2)

        commits_before = self.db.commit_count
        res = asgi_call(
            app,
            "POST",
            "/api/auth/password-reset/confirm",
            headers={"Origin": self.ORIGIN},
            json_body={"token": reset_token, "new_password": "Alice-Reset-9999!"},
        )
        self.assertEqual(res["status"], 200)
        self.assertEqual(len(self.server.requests), 3)
        self._assert_revocation_event(self.server.requests[-1], "password_reset")
        self.assertEqual(observed_tx_depths[-1], 0)
        self.assertGreater(observed_commit_counts[-1], commits_before)

        # Admin actions below run while Alice has ZERO local Stockroom sessions (sessions_revoked == 0)
        admin_cookies, admin_csrf = self._login(app, "rootadmin", "Admin-Pass-1234!")
        self.assertFalse(any(s["user_id"] == self.oidc_user["id"] for s in self.db.sessions.values()))

        # 4. role_changed: no-op same role skips revocation; actual role change fires even with 0 local sessions
        noop_res = asgi_call(
            app,
            "PATCH",
            f"/api/admin/accounts/{self.oidc_user['id']}/role",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
            json_body={"role": "operator"},
        )
        self.assertEqual(noop_res["status"], 200)
        self.assertEqual(len(self.server.requests), 3)

        commits_before = self.db.commit_count
        res = asgi_call(
            app,
            "PATCH",
            f"/api/admin/accounts/{self.oidc_user['id']}/role",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
            json_body={"role": "viewer"},
        )
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["json"]["sessions_revoked"], 0)
        self.assertEqual(len(self.server.requests), 4)
        self._assert_revocation_event(self.server.requests[-1], "role_changed")
        self.assertEqual(observed_tx_depths[-1], 0)
        self.assertGreater(observed_commit_counts[-1], commits_before)

        # 5. sessions_revoked: fires even with 0 local sessions
        commits_before = self.db.commit_count
        res = asgi_call(
            app,
            "POST",
            f"/api/admin/accounts/{self.oidc_user['id']}/revoke-sessions",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
        )
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["json"]["sessions_revoked"], 0)
        self.assertEqual(len(self.server.requests), 5)
        self._assert_revocation_event(self.server.requests[-1], "sessions_revoked")
        self.assertEqual(observed_tx_depths[-1], 0)
        self.assertGreater(observed_commit_counts[-1], commits_before)

        # 6. account_disabled: fires even with 0 local sessions
        commits_before = self.db.commit_count
        res = asgi_call(
            app,
            "POST",
            f"/api/admin/accounts/{self.oidc_user['id']}/disable",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
        )
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["json"]["sessions_revoked"], 0)
        self.assertEqual(len(self.server.requests), 6)
        self._assert_revocation_event(self.server.requests[-1], "account_disabled")
        self.assertEqual(observed_tx_depths[-1], 0)
        self.assertGreater(observed_commit_counts[-1], commits_before)

        # enable and unlock must NOT fire revocation
        enable_res = asgi_call(
            app,
            "POST",
            f"/api/admin/accounts/{self.oidc_user['id']}/enable",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
        )
        self.assertEqual(enable_res["status"], 200)
        unlock_res = asgi_call(
            app,
            "POST",
            f"/api/admin/accounts/{self.oidc_user['id']}/unlock",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
        )
        self.assertEqual(unlock_res["status"], 200)
        self.assertEqual(len(self.server.requests), 6)

    def test_no_calls_for_password_only_login_replace_anonymous_expired_or_csrf_failed_logout(self):
        app, _, _, _ = self._build_app(revoke_enabled=True)

        # Password-only user triggers zero calls across logout, password change, role change, revoke, disable
        bob_cookies, bob_csrf = self._login(app, "bob", "Bob-Pass-1234!")
        self.assertEqual(
            asgi_call(
                app,
                "DELETE",
                "/api/session",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": bob_csrf},
                cookies=bob_cookies,
            )["status"],
            204,
        )
        admin_cookies, admin_csrf = self._login(app, "rootadmin", "Admin-Pass-1234!")
        self.assertEqual(
            asgi_call(
                app,
                "PATCH",
                f"/api/admin/accounts/{self.pw_only_user['id']}/role",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
                json_body={"role": "operator"},
            )["status"],
            200,
        )
        self.assertEqual(
            asgi_call(
                app,
                "POST",
                f"/api/admin/accounts/{self.pw_only_user['id']}/revoke-sessions",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
            )["status"],
            200,
        )
        self.assertEqual(
            asgi_call(
                app,
                "POST",
                f"/api/admin/accounts/{self.pw_only_user['id']}/disable",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
            )["status"],
            200,
        )
        self.assertEqual(len(self.server.requests), 0)

        # Login session replacement for OIDC-linked user must NOT fire revocation
        alice_cookies1, alice_csrf1 = self._login(app, "alice", "Alice-Pass-1234!")
        alice_cookies2, alice_csrf2 = self._login(app, "alice", "Alice-Pass-1234!", cookies=alice_cookies1)
        self.assertEqual(len(self.server.requests), 0)

        # Anonymous logout (no cookie) must NOT fire revocation
        self.assertEqual(
            asgi_call(app, "DELETE", "/api/session", headers={"Origin": self.ORIGIN})["status"],
            204,
        )
        self.assertEqual(len(self.server.requests), 0)

        # CSRF-failed logout must return 403 and NOT fire revocation
        self.assertEqual(
            asgi_call(
                app,
                "DELETE",
                "/api/session",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": "wrong-csrf"},
                cookies=alice_cookies2,
            )["status"],
            403,
        )
        self.assertEqual(len(self.server.requests), 0)

        # Expired session logout must NOT fire revocation
        for s in self.db.sessions.values():
            if s["user_id"] == self.oidc_user["id"]:
                s["expires_at"] = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=5)
        self.assertEqual(
            asgi_call(
                app,
                "DELETE",
                "/api/session",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": alice_csrf2},
                cookies=alice_cookies2,
            )["status"],
            204,
        )
        self.assertEqual(len(self.server.requests), 0)

        # Already-logged-out (double logout) must NOT fire a second revocation
        alice_cookies3, alice_csrf3 = self._login(app, "alice", "Alice-Pass-1234!")
        self.assertEqual(
            asgi_call(
                app,
                "DELETE",
                "/api/session",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": alice_csrf3},
                cookies=alice_cookies3,
            )["status"],
            204,
        )
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(
            asgi_call(
                app,
                "DELETE",
                "/api/session",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": alice_csrf3},
                cookies=alice_cookies3,
            )["status"],
            204,
        )
        self.assertEqual(len(self.server.requests), 1)

    def test_stockroom_succeeds_when_receiver_returns_500_or_times_out(self):
        app, _, _, _ = self._build_app(revoke_enabled=True, timeout_seconds=1)
        admin_cookies, admin_csrf = self._login(app, "rootadmin", "Admin-Pass-1234!")

        # Receiver returns 500 -> logout & disable still succeed and commit locally
        self.server.status_code = 500
        alice_cookies, alice_csrf = self._login(app, "alice", "Alice-Pass-1234!")
        with self.assertLogs("uvicorn.error", level=logging.WARNING):
            logout_res = asgi_call(
                app,
                "DELETE",
                "/api/session",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": alice_csrf},
                cookies=alice_cookies,
            )
        self.assertEqual(logout_res["status"], 204)
        self.assertFalse(any(s["user_id"] == self.oidc_user["id"] for s in self.db.sessions.values()))

        # Receiver times out -> admin disable still succeeds and commits locally
        self.server.status_code = 200
        self.server.delay_seconds = 1.5
        try:
            with self.assertLogs("uvicorn.error", level=logging.WARNING):
                disable_res = asgi_call(
                    app,
                    "POST",
                    f"/api/admin/accounts/{self.oidc_user['id']}/disable",
                    headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                    cookies=admin_cookies,
                )
        finally:
            self.server.delay_seconds = 0.0
        self.assertEqual(disable_res["status"], 200)
        self.assertTrue(self.db.users[self.oidc_user["id"]]["disabled"])


if __name__ == "__main__":
    unittest.main()
