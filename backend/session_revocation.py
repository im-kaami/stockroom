"""Outbound server-to-server session revocation webhook client.

Security boundaries:
  - Uses only the Python standard library (hmac, hashlib, ipaddress, json, ssl, urllib.request).
  - Disabled by default (ORG_SESSION_REVOKE_ENABLED=false). When disabled, no config beyond the
    boolean flag is read and zero outbound sockets are opened.
  - Strict URL validation at startup: requires https:// whenever AUTH_COOKIE_SECURE=true; allows
    http:// only for loopback hosts (127.0.0.1, localhost, ::1) when AUTH_COOKIE_SECURE=false;
    rejects embedded credentials, query/fragment, empty path, control characters, and link-local,
    unspecified, or multicast IP literals.
  - TLS 1.2+ with hostname and certificate verification enforced (optional private CA bundle
    validated at startup). HTTP redirects and environment proxies are disabled; HTTPHandler is
    omitted from the OpenerDirector unless the validated URL scheme is http.
  - Requests are authenticated with HMAC-SHA256 over "{timestamp}.{raw_body}" and carry only
    admin-linked OIDC (issuer, subject) identities.
  - Strictly fail-open after Stockroom's local DB transaction commits: network, TLS, timeout,
    HTTP error, or concurrency-cap failures log a single sanitized warning and return False so
    Stockroom's own security state change always succeeds.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from auth import AuthService, AuthSettings, LOOPBACK_HOSTS, _integer

logger = logging.getLogger("uvicorn.error")

REVOCATION_EVENTS = frozenset({
    "logout",
    "password_changed",
    "password_reset",
    "account_disabled",
    "role_changed",
    "sessions_revoked",
})
TIMESTAMP_HEADER = "X-Stockroom-Timestamp"
SIGNATURE_HEADER = "X-Stockroom-Signature"
DEFAULT_TIMEOUT_SECONDS = 3
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 10
MIN_SECRET_LENGTH = 32
MAX_SECRET_LENGTH = 512
MAX_URL_LENGTH = 512
MAX_RESPONSE_BYTES = 4096
MAX_CONCURRENT_REVOCATIONS = 8
SEMAPHORE_WAIT_SECONDS = 0.25

OIDC_IDENTITIES_SQL = (
    'SELECT issuer, subject FROM public.app_user_oidc_identities '
    'WHERE user_id = %s ORDER BY issuer COLLATE "C", subject COLLATE "C"'
)

_NUMERIC_HOST_RE = re.compile(r"\A(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}\Z")


@dataclass(frozen=True)
class SessionRevocationSettings:
    enabled: bool
    url: str = ""
    secret: str = ""
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    ca_file: str = ""
    target_host: str = ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses 3xx redirects on outbound session revocation requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are not allowed for session revocation requests",
            headers,
            fp,
        )


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_target_host(host: str) -> None:
    if "%" in host:
        raise RuntimeError("ORG_SESSION_REVOKE_URL hostname must not contain a zone identifier")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if _NUMERIC_HOST_RE.match(host):
            raise RuntimeError("ORG_SESSION_REVOKE_URL must not use a non-canonical numeric IP host") from None
        return

    candidates = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)
    for addr in candidates:
        if addr.is_link_local:
            raise RuntimeError("ORG_SESSION_REVOKE_URL must not target a link-local IP address")
        if addr.is_unspecified:
            raise RuntimeError("ORG_SESSION_REVOKE_URL must not target an unspecified IP address")
        if addr.is_multicast:
            raise RuntimeError("ORG_SESSION_REVOKE_URL must not target a multicast IP address")


def _validate_revocation_url(raw_url: str, *, cookie_secure: bool) -> tuple[str, str]:
    """Validate ORG_SESSION_REVOKE_URL and return (url, lowercase_host)."""
    if not raw_url:
        raise RuntimeError("ORG_SESSION_REVOKE_URL is required while ORG_SESSION_REVOKE_ENABLED is true")
    if len(raw_url) > MAX_URL_LENGTH:
        raise RuntimeError(f"ORG_SESSION_REVOKE_URL must not exceed {MAX_URL_LENGTH} characters")
    if _has_control_chars(raw_url) or any(ch.isspace() for ch in raw_url):
        raise RuntimeError("ORG_SESSION_REVOKE_URL must not contain whitespace or control characters")
    if "?" in raw_url or "#" in raw_url:
        raise RuntimeError("ORG_SESSION_REVOKE_URL must not include a query string or fragment")

    try:
        parts = urlsplit(raw_url)
        port = parts.port
    except ValueError:
        raise RuntimeError("ORG_SESSION_REVOKE_URL is not a valid URL") from None

    if parts.scheme not in ("http", "https"):
        raise RuntimeError("ORG_SESSION_REVOKE_URL must use http:// or https://")
    if not parts.hostname:
        raise RuntimeError("ORG_SESSION_REVOKE_URL must include a valid host")
    if port is not None and not (1 <= port <= 65535):
        raise RuntimeError("ORG_SESSION_REVOKE_URL port must be between 1 and 65535")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise RuntimeError("ORG_SESSION_REVOKE_URL must not contain embedded credentials")
    if parts.query or parts.fragment:
        raise RuntimeError("ORG_SESSION_REVOKE_URL must not include a query string or fragment")
    if not parts.path or not parts.path.startswith("/"):
        raise RuntimeError("ORG_SESSION_REVOKE_URL must include a non-empty path starting with '/'")

    host = parts.hostname.lower()
    _validate_target_host(host)

    if cookie_secure and parts.scheme != "https":
        raise RuntimeError("ORG_SESSION_REVOKE_URL must use https:// while AUTH_COOKIE_SECURE is true")
    if not cookie_secure and parts.scheme == "http" and host not in LOOPBACK_HOSTS:
        raise RuntimeError(
            "ORG_SESSION_REVOKE_URL may use http:// only for loopback hosts while AUTH_COOKIE_SECURE is false"
        )

    return raw_url, host


def _build_ssl_context(ca_file: str) -> ssl.SSLContext:
    cafile_arg = ca_file or None
    try:
        context = ssl.create_default_context(cafile=cafile_arg)
    except (ssl.SSLError, OSError, ValueError):
        raise RuntimeError("ORG_SESSION_REVOKE_CA_FILE must be a readable valid PEM CA certificate file") from None
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    if ca_file and context.cert_store_stats().get("x509", 0) < 1:
        raise RuntimeError("ORG_SESSION_REVOKE_CA_FILE does not contain any PEM CA certificates")
    return context


def load_revocation_settings(auth_settings: AuthSettings) -> SessionRevocationSettings:
    raw_enabled = os.environ.get("ORG_SESSION_REVOKE_ENABLED", "false").strip().lower()
    if raw_enabled not in ("true", "false"):
        raise RuntimeError("ORG_SESSION_REVOKE_ENABLED must be 'true' or 'false'")
    if raw_enabled == "false":
        return SessionRevocationSettings(enabled=False)

    raw_url = os.environ.get("ORG_SESSION_REVOKE_URL", "")
    url, target_host = _validate_revocation_url(raw_url, cookie_secure=auth_settings.cookie_secure)

    secret = os.environ.get("ORG_SESSION_REVOKE_SECRET", "")
    if not secret:
        raise RuntimeError("ORG_SESSION_REVOKE_SECRET is required while ORG_SESSION_REVOKE_ENABLED is true")
    if secret != secret.strip():
        raise RuntimeError("ORG_SESSION_REVOKE_SECRET must not have leading or trailing whitespace")
    if _has_control_chars(secret):
        raise RuntimeError("ORG_SESSION_REVOKE_SECRET must not contain control characters")
    if not (MIN_SECRET_LENGTH <= len(secret) <= MAX_SECRET_LENGTH):
        raise RuntimeError(
            f"ORG_SESSION_REVOKE_SECRET must be {MIN_SECRET_LENGTH} to {MAX_SECRET_LENGTH} characters"
        )

    timeout_seconds = _integer(
        "ORG_SESSION_REVOKE_TIMEOUT_SECONDS",
        DEFAULT_TIMEOUT_SECONDS,
        MIN_TIMEOUT_SECONDS,
        MAX_TIMEOUT_SECONDS,
    )

    raw_ca_file = os.environ.get("ORG_SESSION_REVOKE_CA_FILE", "")
    if _has_control_chars(raw_ca_file):
        raise RuntimeError("ORG_SESSION_REVOKE_CA_FILE must not contain control characters")
    ca_file = raw_ca_file.strip()
    if ca_file:
        if not os.path.isfile(ca_file):
            raise RuntimeError("ORG_SESSION_REVOKE_CA_FILE must point to an existing readable CA certificate file")
        try:
            with open(ca_file, "rb") as handle:
                handle.read(1)
        except OSError:
            raise RuntimeError("ORG_SESSION_REVOKE_CA_FILE must point to an existing readable CA certificate file") from None
        _build_ssl_context(ca_file)

    return SessionRevocationSettings(
        enabled=True,
        url=url,
        secret=secret,
        timeout_seconds=timeout_seconds,
        ca_file=ca_file,
        target_host=target_host,
    )


def build_revocation_payload(
    event: str,
    identities: Sequence[tuple[str, str]],
    *,
    event_id: str | None = None,
) -> tuple[str, bytes]:
    """Validate event and serialize the compact UTF-8 JSON revocation payload once."""
    if event not in REVOCATION_EVENTS:
        raise ValueError(f"Unsupported revocation event: {event!r}")
    resolved_event_id = str(uuid.uuid4()) if event_id is None else event_id
    if not isinstance(resolved_event_id, str) or not resolved_event_id or _has_control_chars(resolved_event_id):
        raise ValueError("event_id must be a non-empty string without control characters")
    body = {
        "event_id": resolved_event_id,
        "event": event,
        "oidc_identities": [
            {"issuer": issuer, "subject": subject}
            for issuer, subject in identities
        ],
    }
    raw_body = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return resolved_event_id, raw_body


def sign_revocation_request(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Compute the X-Stockroom-Signature HMAC-SHA256 header value."""
    signing_input = f"{timestamp}.".encode("ascii") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def fetch_user_oidc_identities(cursor, user_id: int) -> list[tuple[str, str]]:
    """Fetch deterministic sorted (issuer, subject) tuples linked to user_id."""
    cursor.execute(OIDC_IDENTITIES_SQL, (user_id,))
    rows = cursor.fetchall()
    result: list[tuple[str, str]] = []
    for row in rows:
        if isinstance(row, dict):
            result.append((row["issuer"], row["subject"]))
        else:
            result.append((row[0], row[1]))
    return result


class SessionRevocationService:
    """Best-effort, fail-open outbound session revocation notifier."""

    def __init__(self, auth_service: AuthService, settings_loader=load_revocation_settings):
        self._auth = auth_service
        self._settings_loader = settings_loader
        self._settings: SessionRevocationSettings | None = None
        self._ssl_context: ssl.SSLContext | None = None
        self._opener: urllib.request.OpenerDirector | None = None
        self._lock = threading.Lock()
        self._semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_REVOCATIONS)

    @property
    def settings(self) -> SessionRevocationSettings:
        if self._settings is not None:
            return self._settings
        with self._lock:
            if self._settings is None:
                self._settings = self._settings_loader(self._auth.settings)
            return self._settings

    @property
    def enabled(self) -> bool:
        return self.settings.enabled

    def _build_opener(self, settings: SessionRevocationSettings) -> tuple[ssl.SSLContext, urllib.request.OpenerDirector]:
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

    def _ensure_transport(self) -> tuple[SessionRevocationSettings, urllib.request.OpenerDirector | None]:
        settings = self.settings
        if not settings.enabled:
            return settings, None
        if self._opener is not None:
            return settings, self._opener
        with self._lock:
            if self._opener is None:
                self._ssl_context, self._opener = self._build_opener(settings)
            return settings, self._opener

    def start(self) -> SessionRevocationSettings:
        """Validate configuration and pre-build the TLS context and HTTP opener at startup."""
        settings, _ = self._ensure_transport()
        return settings

    def revoke_identities(self, *, event: str, identities: Sequence[tuple[str, str]]) -> bool:
        """Notify the configured peer of a revocation event; fail-open on all transport errors."""
        if event not in REVOCATION_EVENTS:
            raise ValueError(f"Unsupported revocation event: {event!r}")
        settings, opener = self._ensure_transport()
        if not settings.enabled or not identities or opener is None:
            return True

        event_id, raw_body = build_revocation_payload(event, identities)
        timestamp = int(time.time())
        signature = sign_revocation_request(settings.secret, timestamp, raw_body)

        if not self._semaphore.acquire(timeout=SEMAPHORE_WAIT_SECONDS):
            logger.warning(
                "Session revocation skipped: event=%s event_id=%s target_host=%s error=ConcurrencyLimit",
                event,
                event_id,
                settings.target_host,
            )
            return False

        try:
            request = urllib.request.Request(
                settings.url,
                data=raw_body,
                method="POST",
                headers={
                    "Content-Type": "application/json; charset=utf-8",
                    "Accept": "application/json",
                    TIMESTAMP_HEADER: str(timestamp),
                    SIGNATURE_HEADER: signature,
                },
            )
            with opener.open(request, timeout=settings.timeout_seconds) as response:
                status = getattr(response, "status", response.getcode())
                response.read(MAX_RESPONSE_BYTES)
            if 200 <= status < 300:
                return True
            logger.warning(
                "Session revocation rejected: event=%s event_id=%s target_host=%s status=%s",
                event,
                event_id,
                settings.target_host,
                status,
            )
            return False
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
            logger.warning(
                "Session revocation failed: event=%s event_id=%s target_host=%s status=%s",
                event,
                event_id,
                settings.target_host,
                exc.code,
            )
            return False
        except (urllib.error.URLError, http.client.HTTPException, ssl.SSLError, TimeoutError, OSError) as exc:
            logger.warning(
                "Session revocation failed: event=%s event_id=%s target_host=%s error=%s",
                event,
                event_id,
                settings.target_host,
                type(exc).__name__,
            )
            return False
        finally:
            self._semaphore.release()
