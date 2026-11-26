"""Automatic organization access roster sync client and background worker for InsightForge.

Security boundaries:
  - Uses only the Python standard library (hmac, hashlib, ipaddress, json, ssl, urllib.request).
  - Disabled by default (ORG_ACCESS_SYNC_ENABLED=false). When disabled, no config beyond the
    boolean flag is read, no background thread starts, and zero outbound sockets are opened.
  - Strict URL validation at startup: must match /api/org/workspaces/<workspace_id>/members/sync
    with workspace_id matching ^[A-Za-z0-9_-]{8,128}$; requires https:// whenever
    AUTH_COOKIE_SECURE=true; allows http:// only for loopback hosts (127.0.0.1, localhost, ::1)
    when AUTH_COOKIE_SECURE=false; rejects embedded credentials, query/fragment, control
    characters, zone IDs, non-canonical numeric IPs, and link-local/unspecified/multicast IPs.
  - TLS 1.2+ with hostname and certificate verification enforced (optional private CA bundle
    validated at startup). HTTP redirects and environment proxies are disabled; HTTPHandler is
    omitted from the OpenerDirector unless the validated URL scheme is http.
  - Snapshot and monotonic generation allocation commit in a short DB transaction BEFORE any
    outbound HTTP call; post-delivery state updates commit in a separate short transaction using
    dirty_version comparison so concurrent account mutations never lose dirty=TRUE.
  - Requests are authenticated with HMAC-SHA256 over "{timestamp}.{raw_body}" and logs/errors
    record ONLY sanitized telemetry (never emails, secrets, signatures, or response bodies).
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from auth import AuthService, AuthSettings, LOOPBACK_HOSTS, _integer, normalize_email

logger = logging.getLogger("uvicorn.error")

SCHEMA_VERSION = 1
TIMESTAMP_HEADER = "X-Stockroom-Timestamp"
SIGNATURE_HEADER = "X-Stockroom-Signature"

DEFAULT_TIMEOUT_SECONDS = 5
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 30

DEFAULT_POLL_SECONDS = 5
MIN_POLL_SECONDS = 1
MAX_POLL_SECONDS = 60

DEFAULT_RECONCILE_SECONDS = 900
MIN_RECONCILE_SECONDS = 30
MAX_RECONCILE_SECONDS = 86400

MIN_SECRET_LENGTH = 32
MAX_SECRET_LENGTH = 512
MAX_URL_LENGTH = 512
MAX_BODY_BYTES = 262_144
MAX_MEMBERS = 99
MAX_SOURCE_USER_ID_LENGTH = 128
MAX_RESPONSE_BYTES = 65_536

BACKOFF_SCHEDULE_SECONDS = (2, 4, 8, 16, 30, 60)
RESPONSE_COUNT_KEYS = (
    "added",
    "updated",
    "removed",
    "revoked_sessions",
    "total_managed_members",
    "active_members",
)

_SYNC_PATH_RE = re.compile(r"\A/api/org/workspaces/([A-Za-z0-9_-]{8,128})/members/sync\Z")
_NUMERIC_HOST_RE = re.compile(r"\A(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}\Z")

LOCK_SYNC_STATE_SQL = (
    "SELECT dirty, dirty_version, last_allocated_generation, last_synced_generation, "
    "last_synced_dirty_version, last_synced_at "
    "FROM public.org_access_sync_state WHERE id = 1 FOR UPDATE"
)
ELIGIBLE_USERS_SQL = (
    "SELECT id, email, role, can_manage_accounts "
    "FROM public.app_users "
    "WHERE disabled = FALSE AND email IS NOT NULL AND email_verified_at IS NOT NULL "
    "ORDER BY id ASC"
)
ALL_OIDC_IDENTITIES_SQL = (
    'SELECT user_id, issuer, subject FROM public.app_user_oidc_identities '
    'ORDER BY user_id ASC, issuer COLLATE "C" ASC, subject COLLATE "C" ASC'
)
UPDATE_ALLOCATED_GENERATION_SQL = (
    "UPDATE public.org_access_sync_state "
    "SET last_allocated_generation = %s, updated_at = NOW() "
    "WHERE id = 1"
)
UPDATE_SYNC_ERROR_SQL = (
    "UPDATE public.org_access_sync_state "
    "SET dirty = TRUE, last_error = %s, updated_at = NOW() "
    "WHERE id = 1"
)
UPDATE_SYNC_SUCCESS_SQL = (
    "UPDATE public.org_access_sync_state "
    "SET last_synced_generation = GREATEST(last_synced_generation, %s), "
    "last_synced_dirty_version = GREATEST(last_synced_dirty_version, %s), "
    "last_synced_at = NOW(), "
    "last_error = NULL, "
    "dirty = (dirty_version > GREATEST(last_synced_dirty_version, %s)), "
    "updated_at = NOW() "
    "WHERE id = 1 "
    "RETURNING dirty, dirty_version, last_allocated_generation, "
    "last_synced_generation, last_synced_dirty_version, last_synced_at"
)


class AccessSyncError(Exception):
    """Sanitized access-sync error carrying only a safe error category."""

    def __init__(self, category: str, *, http_status: int | None = None):
        super().__init__(category)
        self.category = category
        self.http_status = http_status


class AccessSyncRosterError(AccessSyncError):
    """Raised when local roster validation or payload bounds fail."""


class AccessSyncDeliveryError(AccessSyncError):
    """Raised when outbound HTTP delivery or response validation fails."""


@dataclass(frozen=True)
class AccessSyncSettings:
    enabled: bool
    url: str = ""
    workspace_id: str = ""
    secret: str = ""
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    poll_seconds: int = DEFAULT_POLL_SECONDS
    reconcile_seconds: int = DEFAULT_RECONCILE_SECONDS
    ca_file: str = ""
    target_host: str = ""


@dataclass(frozen=True)
class RosterSnapshot:
    workspace_id: str
    generation: int
    dirty_version: int
    captured_at: str
    member_count: int
    raw_body: bytes
    payload: dict


@dataclass(frozen=True)
class DeliveryResult:
    workspace_id: str
    generation: int
    changed: bool
    stale_ignored: bool
    http_status: int
    counts: dict[str, int]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses 3xx redirects on outbound access-sync requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are not allowed for access sync requests",
            headers,
            fp,
        )


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_target_host(host: str) -> None:
    if "%" in host:
        raise RuntimeError("ORG_ACCESS_SYNC_URL hostname must not contain a zone identifier")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if _NUMERIC_HOST_RE.match(host):
            raise RuntimeError("ORG_ACCESS_SYNC_URL must not use a non-canonical numeric IP host") from None
        return

    candidates = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)
    for addr in candidates:
        if addr.is_link_local:
            raise RuntimeError("ORG_ACCESS_SYNC_URL must not target a link-local IP address")
        if addr.is_unspecified:
            raise RuntimeError("ORG_ACCESS_SYNC_URL must not target an unspecified IP address")
        if addr.is_multicast:
            raise RuntimeError("ORG_ACCESS_SYNC_URL must not target a multicast IP address")


def _validate_access_sync_url(raw_url: str, *, cookie_secure: bool) -> tuple[str, str, str]:
    """Validate ORG_ACCESS_SYNC_URL and return (url, lowercase_host, workspace_id)."""
    if not raw_url:
        raise RuntimeError("ORG_ACCESS_SYNC_URL is required while ORG_ACCESS_SYNC_ENABLED is true")
    if len(raw_url) > MAX_URL_LENGTH:
        raise RuntimeError(f"ORG_ACCESS_SYNC_URL must not exceed {MAX_URL_LENGTH} characters")
    if _has_control_chars(raw_url) or any(ch.isspace() for ch in raw_url):
        raise RuntimeError("ORG_ACCESS_SYNC_URL must not contain whitespace or control characters")
    if "?" in raw_url or "#" in raw_url:
        raise RuntimeError("ORG_ACCESS_SYNC_URL must not include a query string or fragment")

    try:
        parts = urlsplit(raw_url)
        port = parts.port
    except ValueError:
        raise RuntimeError("ORG_ACCESS_SYNC_URL is not a valid URL") from None

    if parts.scheme not in ("http", "https"):
        raise RuntimeError("ORG_ACCESS_SYNC_URL must use http:// or https://")
    if not parts.hostname:
        raise RuntimeError("ORG_ACCESS_SYNC_URL must include a valid host")
    if port is not None and not (1 <= port <= 65535):
        raise RuntimeError("ORG_ACCESS_SYNC_URL port must be between 1 and 65535")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise RuntimeError("ORG_ACCESS_SYNC_URL must not contain embedded credentials")
    if parts.query or parts.fragment:
        raise RuntimeError("ORG_ACCESS_SYNC_URL must not include a query string or fragment")

    match = _SYNC_PATH_RE.match(parts.path)
    if match is None:
        raise RuntimeError(
            "ORG_ACCESS_SYNC_URL path must match /api/org/workspaces/<workspace_id>/members/sync"
        )
    workspace_id = match.group(1)

    host = parts.hostname.lower()
    _validate_target_host(host)

    if cookie_secure and parts.scheme != "https":
        raise RuntimeError("ORG_ACCESS_SYNC_URL must use https:// while AUTH_COOKIE_SECURE is true")
    if not cookie_secure and parts.scheme == "http" and host not in LOOPBACK_HOSTS:
        raise RuntimeError(
            "ORG_ACCESS_SYNC_URL may use http:// only for loopback hosts while AUTH_COOKIE_SECURE is false"
        )

    return raw_url, host, workspace_id


def _build_ssl_context(ca_file: str) -> ssl.SSLContext:
    cafile_arg = ca_file or None
    try:
        context = ssl.create_default_context(cafile=cafile_arg)
    except (ssl.SSLError, OSError, ValueError):
        raise RuntimeError("ORG_ACCESS_SYNC_CA_FILE must be a readable valid PEM CA certificate file") from None
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    if ca_file and context.cert_store_stats().get("x509", 0) < 1:
        raise RuntimeError("ORG_ACCESS_SYNC_CA_FILE does not contain any PEM CA certificates")
    return context


def load_access_sync_settings(auth_settings: AuthSettings) -> AccessSyncSettings:
    raw_enabled = os.environ.get("ORG_ACCESS_SYNC_ENABLED", "false").strip().lower()
    if raw_enabled not in ("true", "false"):
        raise RuntimeError("ORG_ACCESS_SYNC_ENABLED must be 'true' or 'false'")
    if raw_enabled == "false":
        return AccessSyncSettings(enabled=False)

    raw_url = os.environ.get("ORG_ACCESS_SYNC_URL", "")
    url, target_host, workspace_id = _validate_access_sync_url(
        raw_url,
        cookie_secure=auth_settings.cookie_secure,
    )

    secret = os.environ.get("ORG_ACCESS_SYNC_SECRET", "")
    if not secret:
        raise RuntimeError("ORG_ACCESS_SYNC_SECRET is required while ORG_ACCESS_SYNC_ENABLED is true")
    if secret != secret.strip():
        raise RuntimeError("ORG_ACCESS_SYNC_SECRET must not have leading or trailing whitespace")
    if _has_control_chars(secret):
        raise RuntimeError("ORG_ACCESS_SYNC_SECRET must not contain control characters")
    if not (MIN_SECRET_LENGTH <= len(secret) <= MAX_SECRET_LENGTH):
        raise RuntimeError(
            f"ORG_ACCESS_SYNC_SECRET must be {MIN_SECRET_LENGTH} to {MAX_SECRET_LENGTH} characters"
        )

    timeout_seconds = _integer(
        "ORG_ACCESS_SYNC_TIMEOUT_SECONDS",
        DEFAULT_TIMEOUT_SECONDS,
        MIN_TIMEOUT_SECONDS,
        MAX_TIMEOUT_SECONDS,
    )
    poll_seconds = _integer(
        "ORG_ACCESS_SYNC_POLL_SECONDS",
        DEFAULT_POLL_SECONDS,
        MIN_POLL_SECONDS,
        MAX_POLL_SECONDS,
    )
    reconcile_seconds = _integer(
        "ORG_ACCESS_SYNC_RECONCILE_SECONDS",
        DEFAULT_RECONCILE_SECONDS,
        MIN_RECONCILE_SECONDS,
        MAX_RECONCILE_SECONDS,
    )

    raw_ca_file = os.environ.get("ORG_ACCESS_SYNC_CA_FILE", "")
    if _has_control_chars(raw_ca_file):
        raise RuntimeError("ORG_ACCESS_SYNC_CA_FILE must not contain control characters")
    ca_file = raw_ca_file.strip()
    if ca_file:
        if not os.path.isfile(ca_file):
            raise RuntimeError("ORG_ACCESS_SYNC_CA_FILE must point to an existing readable CA certificate file")
        try:
            with open(ca_file, "rb") as handle:
                handle.read(1)
        except OSError:
            raise RuntimeError("ORG_ACCESS_SYNC_CA_FILE must point to an existing readable CA certificate file") from None
        _build_ssl_context(ca_file)

    return AccessSyncSettings(
        enabled=True,
        url=url,
        workspace_id=workspace_id,
        secret=secret,
        timeout_seconds=timeout_seconds,
        poll_seconds=poll_seconds,
        reconcile_seconds=reconcile_seconds,
        ca_file=ca_file,
        target_host=target_host,
    )


def build_access_sync_payload(
    workspace_id: str,
    generation: int,
    captured_at: str,
    members: Sequence[dict],
) -> tuple[dict, bytes]:
    """Validate bounds and serialize the compact UTF-8 JSON sync payload once."""
    if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
        raise AccessSyncRosterError("invalid_generation")
    if len(members) > MAX_MEMBERS:
        raise AccessSyncRosterError("member_limit_exceeded")

    payload = {
        "schema_version": SCHEMA_VERSION,
        "workspace_id": workspace_id,
        "generation": generation,
        "captured_at": captured_at,
        "members": list(members),
    }
    raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw_body) > MAX_BODY_BYTES:
        raise AccessSyncRosterError("payload_too_large")
    return payload, raw_body


def sign_access_sync_request(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Compute the X-Stockroom-Signature HMAC-SHA256 header value over exact UTF-8 JSON bytes."""
    signing_input = f"{timestamp}.".encode("ascii") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _row_get(row, key: str, idx: int):
    if isinstance(row, dict):
        return row[key]
    return row[idx]


def snapshot_roster_and_allocate_generation(
    connect,
    settings: AccessSyncSettings,
    *,
    force: bool = False,
    now: datetime | None = None,
) -> RosterSnapshot | None:
    """Atomically snapshot eligible members and allocate a monotonic generation before HTTP."""
    current_now = _as_utc(now if now is not None else datetime.now(timezone.utc))
    captured_at = current_now.strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        with connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(LOCK_SYNC_STATE_SQL)
                state = cursor.fetchone()
                if state is None:
                    raise RuntimeError("org_access_sync_state singleton row (id=1) is missing")

                dirty = bool(state["dirty"])
                dirty_version = int(state["dirty_version"])
                last_allocated_generation = int(state["last_allocated_generation"])
                last_synced_at = state["last_synced_at"]

                due_reconcile = False
                if last_synced_at is None:
                    due_reconcile = True
                else:
                    elapsed = (current_now - _as_utc(last_synced_at)).total_seconds()
                    if elapsed >= settings.reconcile_seconds:
                        due_reconcile = True

                if not (force or dirty or due_reconcile):
                    return None

                cursor.execute(ELIGIBLE_USERS_SQL)
                user_rows = cursor.fetchall()

                if len(user_rows) > MAX_MEMBERS:
                    raise AccessSyncRosterError("member_limit_exceeded")

                identities_by_user: dict[int, list[dict[str, str]]] = {}
                if user_rows:
                    cursor.execute(ALL_OIDC_IDENTITIES_SQL)
                    for id_row in cursor.fetchall():
                        uid = int(_row_get(id_row, "user_id", 0))
                        issuer = str(_row_get(id_row, "issuer", 1))
                        subject = str(_row_get(id_row, "subject", 2))
                        identities_by_user.setdefault(uid, []).append({
                            "issuer": issuer,
                            "subject": subject,
                        })
                    for uid in identities_by_user:
                        identities_by_user[uid].sort(
                            key=lambda item: (item["issuer"].encode("utf-8"), item["subject"].encode("utf-8"))
                        )

                seen_emails: set[str] = set()
                seen_user_ids: set[str] = set()
                members: list[dict] = []
                for row in user_rows:
                    uid = int(_row_get(row, "id", 0))
                    source_user_id = str(uid)
                    if not source_user_id or len(source_user_id) > MAX_SOURCE_USER_ID_LENGTH or source_user_id in seen_user_ids:
                        raise AccessSyncRosterError("invalid_source_user_id")
                    seen_user_ids.add(source_user_id)

                    normalized = normalize_email(_row_get(row, "email", 1))
                    if normalized is None:
                        raise AccessSyncRosterError("invalid_member_email")
                    if normalized in seen_emails:
                        raise AccessSyncRosterError("duplicate_member_email")
                    seen_emails.add(normalized)

                    members.append({
                        "source_user_id": source_user_id,
                        "email": normalized,
                        "role": "viewer",
                        "oidc_identities": identities_by_user.get(uid, []),
                    })

                generation = last_allocated_generation + 1
                payload, raw_body = build_access_sync_payload(
                    settings.workspace_id,
                    generation,
                    captured_at,
                    members,
                )

                cursor.execute(UPDATE_ALLOCATED_GENERATION_SQL, (generation,))
    except AccessSyncRosterError as exc:
        record_sync_failure(connect, exc.category)
        raise

    return RosterSnapshot(
        workspace_id=settings.workspace_id,
        generation=generation,
        dirty_version=dirty_version,
        captured_at=captured_at,
        member_count=len(members),
        raw_body=raw_body,
        payload=payload,
    )


def build_access_sync_opener(settings: AccessSyncSettings) -> tuple[ssl.SSLContext, urllib.request.OpenerDirector]:
    ssl_context = _build_ssl_context(settings.ca_file)
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler({}))
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPSHandler(context=ssl_context))
    if urlsplit(settings.url).scheme == "http":
        opener.add_handler(urllib.request.HTTPHandler())
    return ssl_context, opener


def _classify_transport_exception(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, ssl.SSLError):
            return "tls_error"
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return "timeout"
        return "connection_error"
    if isinstance(exc, (http.client.HTTPException, OSError)):
        return "transport_error"
    return "unknown_error"


def deliver_roster_snapshot(
    snapshot: RosterSnapshot,
    settings: AccessSyncSettings,
    *,
    opener: urllib.request.OpenerDirector | None = None,
    timestamp: int | None = None,
) -> DeliveryResult:
    """Deliver a pre-serialized RosterSnapshot over hardened HTTP/HTTPS and validate 200 OK JSON."""
    if len(snapshot.raw_body) > MAX_BODY_BYTES:
        raise AccessSyncRosterError("payload_too_large")
    if opener is None:
        _, opener = build_access_sync_opener(settings)

    ts = int(time.time()) if timestamp is None else int(timestamp)
    signature = sign_access_sync_request(settings.secret, ts, snapshot.raw_body)

    request = urllib.request.Request(
        settings.url,
        data=snapshot.raw_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            TIMESTAMP_HEADER: str(ts),
            SIGNATURE_HEADER: signature,
        },
    )

    try:
        with opener.open(request, timeout=settings.timeout_seconds) as response:
            status = getattr(response, "status", response.getcode())
            resp_bytes = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        try:
            if exc.fp is not None:
                exc.read(MAX_RESPONSE_BYTES)
        except (OSError, http.client.HTTPException):
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        if 300 <= exc.code < 400:
            raise AccessSyncDeliveryError("http_redirect_refused", http_status=exc.code) from None
        raise AccessSyncDeliveryError(f"http_status_{exc.code}", http_status=exc.code) from None
    except (urllib.error.URLError, http.client.HTTPException, ssl.SSLError, TimeoutError, OSError) as exc:
        raise AccessSyncDeliveryError(_classify_transport_exception(exc)) from None

    if status != 200:
        raise AccessSyncDeliveryError(f"http_status_{status}", http_status=status)

    if len(resp_bytes) > MAX_RESPONSE_BYTES:
        raise AccessSyncDeliveryError("response_too_large", http_status=status)

    try:
        data = json.loads(resp_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AccessSyncDeliveryError("invalid_json_response", http_status=status) from None

    if not isinstance(data, dict):
        raise AccessSyncDeliveryError("invalid_json_response", http_status=status)

    changed = data.get("changed")
    stale_ignored = data.get("stale_ignored")
    resp_workspace_id = data.get("workspace_id")
    resp_generation = data.get("generation")

    if (
        not isinstance(changed, bool)
        or not isinstance(stale_ignored, bool)
        or resp_workspace_id != settings.workspace_id
        or not isinstance(resp_generation, int)
        or isinstance(resp_generation, bool)
        or resp_generation != snapshot.generation
    ):
        raise AccessSyncDeliveryError("invalid_response_contract", http_status=status)

    counts: dict[str, int] = {}
    for key in RESPONSE_COUNT_KEYS:
        if key in data:
            val = data[key]
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                raise AccessSyncDeliveryError("invalid_response_contract", http_status=status)
            counts[key] = val

    return DeliveryResult(
        workspace_id=resp_workspace_id,
        generation=resp_generation,
        changed=changed,
        stale_ignored=stale_ignored,
        http_status=status,
        counts=counts,
    )


def record_sync_success(connect, snapshot: RosterSnapshot) -> dict:
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(LOCK_SYNC_STATE_SQL)
            if cursor.fetchone() is None:
                raise RuntimeError("org_access_sync_state singleton row (id=1) is missing")
            cursor.execute(
                UPDATE_SYNC_SUCCESS_SQL,
                (snapshot.generation, snapshot.dirty_version, snapshot.dirty_version),
            )
            updated = cursor.fetchone()
    return dict(updated) if updated is not None else {}


def record_sync_failure(connect, category: str) -> None:
    safe_category = "".join(ch for ch in str(category) if 32 <= ord(ch) < 127).strip()[:128] or "sync_failed"
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(LOCK_SYNC_STATE_SQL)
            if cursor.fetchone() is None:
                raise RuntimeError("org_access_sync_state singleton row (id=1) is missing")
            cursor.execute(UPDATE_SYNC_ERROR_SQL, (safe_category,))


class AccessSyncWorker:
    """Background worker and on-demand coordinator for InsightForge access roster sync."""

    def __init__(self, connect, auth_service: AuthService, settings_loader=load_access_sync_settings):
        self._connect = connect
        self._auth = auth_service
        self._settings_loader = settings_loader
        self._settings: AccessSyncSettings | None = None
        self._ssl_context: ssl.SSLContext | None = None
        self._opener: urllib.request.OpenerDirector | None = None
        self._lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def settings(self) -> AccessSyncSettings:
        if self._settings is not None:
            return self._settings
        with self._lock:
            if self._settings is None:
                self._settings = self._settings_loader(self._auth.settings)
            return self._settings

    @property
    def enabled(self) -> bool:
        return self.settings.enabled

    def _ensure_transport(self) -> tuple[AccessSyncSettings, urllib.request.OpenerDirector | None]:
        settings = self.settings
        if not settings.enabled:
            return settings, None
        if self._opener is not None:
            return settings, self._opener
        with self._lock:
            if self._opener is None:
                self._ssl_context, self._opener = build_access_sync_opener(settings)
            return settings, self._opener

    def start(self, *, start_thread: bool = True) -> AccessSyncSettings:
        """Validate configuration, build TLS/HTTP opener, and start the background worker when enabled."""
        settings, _ = self._ensure_transport()
        if not settings.enabled or not start_thread:
            return settings
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._stop_event.clear()
                self._wake_event.clear()
                self._thread = threading.Thread(
                    target=self._run_loop,
                    name="org-access-sync",
                    daemon=True,
                )
                self._thread.start()
        return settings

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            thread = self._thread
            self._stop_event.set()
            self._wake_event.set()
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        with self._lock:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None

    def notify(self) -> None:
        """Best-effort wake-up for the background worker after an account commit."""
        try:
            if self.enabled:
                self._wake_event.set()
        except Exception:
            pass

    def run_once(self, *, force: bool = False) -> dict:
        """Run one snapshot + delivery cycle under the sync lock."""
        settings, opener = self._ensure_transport()
        if not settings.enabled or opener is None:
            return {"enabled": False, "synced": False}

        with self._sync_lock:
            try:
                snapshot = snapshot_roster_and_allocate_generation(
                    self._connect,
                    settings,
                    force=force,
                )
            except AccessSyncRosterError as exc:
                logger.warning(
                    "Org access sync failed: workspace_id=%s error=%s",
                    settings.workspace_id,
                    exc.category,
                )
                raise

            if snapshot is None:
                return {"enabled": True, "synced": False, "dirty": False}

            try:
                result = deliver_roster_snapshot(snapshot, settings, opener=opener)
            except AccessSyncError as exc:
                try:
                    record_sync_failure(self._connect, exc.category)
                except Exception as db_exc:
                    logger.warning(
                        "Org access sync failure state update failed: workspace_id=%s error=%s",
                        settings.workspace_id,
                        type(db_exc).__name__,
                    )
                logger.warning(
                    "Org access sync failed: workspace_id=%s generation=%s members=%s status=%s error=%s",
                    settings.workspace_id,
                    snapshot.generation,
                    snapshot.member_count,
                    exc.http_status if exc.http_status is not None else "none",
                    exc.category,
                )
                raise

            updated_state = record_sync_success(self._connect, snapshot)
            still_dirty = bool(updated_state.get("dirty", False))
            logger.info(
                "Org access sync completed: workspace_id=%s generation=%s members=%s status=%s changed=%s stale_ignored=%s dirty=%s",
                result.workspace_id,
                result.generation,
                snapshot.member_count,
                result.http_status,
                result.changed,
                result.stale_ignored,
                still_dirty,
            )
            response = {
                "enabled": True,
                "synced": True,
                "workspace_id": result.workspace_id,
                "generation": result.generation,
                "member_count": snapshot.member_count,
                "changed": result.changed,
                "stale_ignored": result.stale_ignored,
                "dirty": still_dirty,
            }
            for key, value in result.counts.items():
                response[key] = value
            return response

    def sync_now(self, *, force: bool = True) -> dict:
        """Synchronously trigger an immediate sync cycle for the admin endpoint."""
        return self.run_once(force=force)

    def _run_loop(self) -> None:
        settings = self.settings
        failure_streak = 0
        # Perform an initial check immediately at startup so pending dirty state or initial sync runs promptly.
        while not self._stop_event.is_set():
            still_dirty = False
            try:
                outcome = self.run_once(force=False)
                failure_streak = 0
                still_dirty = bool(outcome.get("dirty", False))
            except AccessSyncError:
                failure_streak += 1
            except Exception as exc:
                failure_streak += 1
                logger.warning(
                    "Org access sync loop error: workspace_id=%s error=%s",
                    settings.workspace_id,
                    type(exc).__name__,
                )

            if self._stop_event.is_set():
                break

            if still_dirty and failure_streak == 0:
                continue

            if failure_streak > 0:
                wait_seconds = BACKOFF_SCHEDULE_SECONDS[
                    min(failure_streak - 1, len(BACKOFF_SCHEDULE_SECONDS) - 1)
                ]
            else:
                wait_seconds = settings.poll_seconds

            self._wake_event.wait(timeout=wait_seconds)
            self._wake_event.clear()
