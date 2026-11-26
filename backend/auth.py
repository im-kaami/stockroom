"""Authentication for the inventory API: opaque server-side sessions, CSRF and Argon2id hashes.

Design, in short:
  - A session is a random opaque token (secrets.token_urlsafe(32)) kept in an HttpOnly cookie.
    Only its SHA-256 digest (32 bytes) is stored in public.auth_sessions, so a database read
    never reveals a usable token. Idle and absolute lifetimes are enforced from database time.
  - Unsafe requests (POST/PUT/PATCH/DELETE) must come from an allow-listed Origin. A request
    with no Origin header is accepted only when the browser says Sec-Fetch-Site: same-origin.
    Signed-in unsafe requests also need the X-CSRF-Token value issued with the session.
  - Login failures are counted per username (known or not) in public.auth_login_throttle, so the
    limit cannot be used to tell real accounts from unknown ones.
  - Identity always comes from the session row. No request header or body field is trusted.
  - A session stores the account's password_changed_at exactly as it was read together with the
    password hash that sign-in verified (auth_sessions.user_password_changed_at, migration 0004).
    It is valid only while that value equals the account's current one, so a password reset
    invalidates every session that did not come from the new password, whatever the timing.
"""
import hashlib
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import psycopg
from argon2 import PasswordHasher
from argon2 import profiles
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger("uvicorn.error")

SECURE_COOKIE_NAME = "__Host-stockroom_session"
LOCAL_COOKIE_NAME = "stockroom_session"
CSRF_HEADER = "x-csrf-token"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ANONYMOUS_API_GET_PATHS = frozenset({
    "/api/auth/config",
    "/api/auth/oidc/config",
    "/api/auth/oidc/start",
    "/api/auth/oidc/callback",
})
ANONYMOUS_API_POST_PATHS = frozenset({
    "/api/session",
    "/api/auth/password-reset/request",
    "/api/auth/password-reset/confirm",
    "/api/auth/email/verify",
    "/api/auth/invites/inspect",
    "/api/auth/invites/accept",
})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
USERNAME_MAX_LENGTH = 64
EMAIL_MAX_LENGTH = 254
USERNAME_RE = re.compile(r"\A[a-z0-9._-]{3,64}\Z")
EMAIL_RE = re.compile(r"\A[^@\s]+@[^@\s]+\.[^@\s]+\Z")

LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_LOCK_SECONDS = 15 * 60
LAST_SEEN_INTERVAL_SECONDS = 60
HASH_CONCURRENCY = 4
HASH_WAIT_SECONDS = 10
CLEANUP_INTERVAL_SECONDS = 600

# Argon2id with the RFC 9106 low-memory profile (t=3, m=64 MiB, p=4). Parameters are explicit
# so a library upgrade cannot silently change the cost of new hashes. Every stored hash carries
# its own parameters, so existing hashes keep verifying if these values are tuned later.
_hasher = PasswordHasher.from_parameters(profiles.RFC_9106_LOW_MEMORY)
_hash_slots = threading.BoundedSemaphore(HASH_CONCURRENCY)


class HashBusy(Exception):
    """All password-hashing slots stayed busy for too long."""


def _with_hash_slot(work):
    # At most HASH_CONCURRENCY hashes run at once: each one needs 64 MiB, and an unbounded
    # flood of sign-in attempts must not be able to exhaust the container's memory.
    if not _hash_slots.acquire(timeout=HASH_WAIT_SECONDS):
        raise HashBusy()
    try:
        return work()
    finally:
        _hash_slots.release()


def hash_password(password: str) -> str:
    return _with_hash_slot(lambda: _hasher.hash(password))


def verify_password(stored_hash: str, password: str) -> bool:
    def check():
        try:
            return _hasher.verify(stored_hash, password)
        except (VerificationError, InvalidHashError):
            return False
    return _with_hash_slot(check)


def normalize_email(raw: str | None) -> str | None:
    """Normalize and validate an email address; returns lowercase email or None."""
    if raw is None:
        return None
    cleaned = raw.strip().lower()
    if not (3 <= len(cleaned) <= EMAIL_MAX_LENGTH):
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        return None
    if not EMAIL_RE.match(cleaned):
        return None
    return cleaned


def password_problem(password: str, username: str | None = None, email: str | None = None) -> str | None:
    """Policy for NEW passwords (12-256 chars, no control chars, not username/email). Returns reason or None."""
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        return f"Password must be {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters long"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        return "Password must not contain control characters"
    if username is not None and password.casefold() == username.strip().casefold():
        return "Password must not be the username"
    if email is not None and password.casefold() == email.strip().casefold():
        return "Password must not be the email address"
    return None


def token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def throttle_key(username: str) -> str:
    """varchar(64) key for the login throttle. Anything that is not a plausible username
    (wrong characters or length) is keyed by its own SHA-256 so arbitrary input stays bounded."""
    if 3 <= len(username) <= USERNAME_MAX_LENGTH and all(c in "abcdefghijklmnopqrstuvwxyz0123456789._-" for c in username):
        return username
    return hashlib.sha256(username.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuthSettings:
    cookie_secure: bool
    cookie_name: str
    allowed_origins: frozenset
    idle_seconds: int
    absolute_seconds: int


def _integer(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be a whole number") from None
    if not low <= value <= high:
        raise RuntimeError(f"{name} must be between {low} and {high}")
    return value


def _origin(value: str) -> tuple[str, str]:
    """Returns (normalized origin, hostname) or raises RuntimeError."""
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise RuntimeError("AUTH_ALLOWED_ORIGINS contains an invalid origin") from None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password \
            or parts.path or parts.query or parts.fragment:
        raise RuntimeError("AUTH_ALLOWED_ORIGINS entries must look like https://host[:port] (no path)")
    host = parts.hostname.lower()
    netloc = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{netloc}" + (f":{port}" if port is not None else ""), host


def load_settings() -> AuthSettings:
    secure_value = os.environ.get("AUTH_COOKIE_SECURE", "true").strip().lower()
    if secure_value not in ("true", "false"):
        raise RuntimeError("AUTH_COOKIE_SECURE must be 'true' or 'false'")
    secure = secure_value == "true"

    origins = set()
    for entry in os.environ.get("AUTH_ALLOWED_ORIGINS", "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        normalized, host = _origin(entry)
        if secure and not normalized.startswith("https://"):
            raise RuntimeError("AUTH_ALLOWED_ORIGINS must be https:// origins while AUTH_COOKIE_SECURE is true")
        if not secure and host not in LOOPBACK_HOSTS:
            raise RuntimeError("Insecure cookies (AUTH_COOKIE_SECURE=false) are allowed only for loopback origins")
        origins.add(normalized)
    if not origins:
        raise RuntimeError("Set AUTH_ALLOWED_ORIGINS to the browser origin(s) that may use this API")

    idle = _integer("AUTH_IDLE_TIMEOUT_MINUTES", 120, 5, 24 * 60) * 60
    absolute = _integer("AUTH_ABSOLUTE_TIMEOUT_HOURS", 12, 1, 24 * 14) * 3600
    if idle > absolute:
        raise RuntimeError("The idle timeout must not exceed the absolute session lifetime")
    return AuthSettings(secure, SECURE_COOKIE_NAME if secure else LOCAL_COOKIE_NAME, frozenset(origins), idle, absolute)


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=EMAIL_MAX_LENGTH)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class SessionUser(BaseModel):
    id: int
    username: str
    display_name: str
    role: str
    can_manage_accounts: bool = False
    email: str | None = None
    email_verified: bool = False


class SessionInfo(BaseModel):
    user: SessionUser
    csrf_token: str


@dataclass(frozen=True)
class AuthUser:
    id: int
    username: str
    display_name: str
    role: str
    csrf_token: str
    can_manage_accounts: bool = False
    email: str | None = None
    email_verified: bool = False

    def public(self) -> dict:
        return {
            "user": {
                "id": self.id,
                "username": self.username,
                "display_name": self.display_name,
                "role": self.role,
                "can_manage_accounts": self.can_manage_accounts,
                "email": self.email,
                "email_verified": self.email_verified,
            },
            "csrf_token": self.csrf_token,
        }


class AuthService:
    """Owns the session endpoints and the dependencies that protect every other route."""

    def __init__(self, connect, revocation_service=None):
        self._connect = connect
        self._revoker = revocation_service
        self._settings = None
        self._dummy_hash = None
        self._lock = threading.Lock()
        self._next_cleanup = 0.0
        self.router = APIRouter()
        self.router.add_api_route("/api/session", self.login, methods=["POST"], response_model=SessionInfo)
        self.router.add_api_route("/api/session", self.current_session, methods=["GET"], response_model=SessionInfo)
        self.router.add_api_route("/api/session", self.logout, methods=["DELETE"], status_code=204, response_class=Response)

    def set_revocation_service(self, revocation_service):
        self._revoker = revocation_service

    # ---- configuration -------------------------------------------------------------------

    @property
    def settings(self) -> AuthSettings:
        if self._settings is not None:
            return self._settings
        with self._lock:
            if self._settings is None:
                self._settings = load_settings()
            return self._settings

    def start(self):
        """Fail fast on bad configuration, and pay the one-off dummy-hash cost before traffic."""
        settings = self.settings
        with self._lock:
            if self._dummy_hash is None:
                self._dummy_hash = _hasher.hash(secrets.token_urlsafe(32))
        return settings

    def _dummy(self) -> str:
        self.start()
        return self._dummy_hash

    # ---- cookies -------------------------------------------------------------------------

    def _cookie(self, value: str, max_age: int) -> str:
        settings = self.settings
        # No Domain attribute (required for the __Host- prefix): the cookie is host-only.
        return (f"{settings.cookie_name}={value}; Max-Age={max_age}; Path=/; HttpOnly; SameSite=Strict"
                + ("; Secure" if settings.cookie_secure else ""))

    def session_cookie_header(self, token: str) -> str:
        return self._cookie(token, self.settings.absolute_seconds)

    def clear_session_cookie_header(self) -> str:
        return self._clear_cookie()

    def _clear_cookie(self) -> str:
        return self._cookie("", 0)

    def session_token(self, request: Request) -> str | None:
        return request.cookies.get(self.settings.cookie_name) or None

    # ---- request gates used by middleware ------------------------------------------------

    def origin_allowed(self, request: Request) -> bool:
        origin = request.headers.get("origin")
        if origin is not None:
            return origin in self.settings.allowed_origins
        return request.headers.get("sec-fetch-site") == "same-origin"

    def gate(self, request: Request) -> JSONResponse | None:
        """Cheap pre-checks that need no database. Returns a response to stop the request."""
        path = request.url.path
        if request.method in UNSAFE_METHODS and not self.origin_allowed(request):
            return JSONResponse(status_code=403, content={"detail": "Request origin not allowed"})
        if path.startswith("/api") and path != "/api/session" \
                and not (request.method in ("GET", "HEAD") and path in ANONYMOUS_API_GET_PATHS) \
                and not (request.method == "POST" and path in ANONYMOUS_API_POST_PATHS) \
                and self.session_token(request) is None:
            return JSONResponse(status_code=401, content={"detail": "Sign in required"})
        return None

    # ---- sessions ------------------------------------------------------------------------

    def _find_session(self, token: str | None) -> AuthUser | None:
        if not token or len(token) > 128:
            return None
        digest = token_digest(token)
        settings = self.settings
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT u.id, u.username, u.display_name, u.role, u.can_manage_accounts,
                              u.email, (u.email_verified_at IS NOT NULL) AS email_verified,
                              s.csrf_token,
                              (s.last_seen_at < now() - make_interval(secs => %s::double precision)) AS touch
                    FROM public.auth_sessions s JOIN public.app_users u ON u.id = s.user_id
                    WHERE s.token_hash = %s AND s.expires_at > now()
                      AND s.last_seen_at > now() - make_interval(secs => %s::double precision)
                      AND NOT u.disabled
                      AND s.user_password_changed_at = u.password_changed_at""",
                    (LAST_SEEN_INTERVAL_SECONDS, digest, settings.idle_seconds),
                )
                row = cursor.fetchone()
                if row is None:
                    return None
                if row["touch"]:
                    # last_seen_at moves at most once a minute, so reads do not turn into a write each.
                    cursor.execute(
                        """UPDATE public.auth_sessions SET last_seen_at = now()
                        WHERE token_hash = %s AND last_seen_at < now() - make_interval(secs => %s::double precision)""",
                        (digest, LAST_SEEN_INTERVAL_SECONDS),
                    )
        return AuthUser(
            row["id"],
            row["username"],
            row["display_name"],
            row["role"],
            row["csrf_token"],
            bool(row.get("can_manage_accounts", False)),
            row.get("email"),
            bool(row.get("email_verified", False)),
        )

    def authenticate(self, request: Request) -> AuthUser:
        token = self.session_token(request)
        user = self._find_session(token)
        if user is None:
            headers = {"Set-Cookie": self._clear_cookie()} if token else None
            raise HTTPException(status_code=401, detail="Sign in required", headers=headers)
        return user

    @staticmethod
    def check_csrf(request: Request, user: AuthUser):
        if request.method not in UNSAFE_METHODS:
            return
        supplied = request.headers.get(CSRF_HEADER, "")
        if not supplied or not secrets.compare_digest(supplied.encode("utf-8"), user.csrf_token.encode("utf-8")):
            raise HTTPException(status_code=403, detail="Missing or invalid CSRF token")

    def require_viewer(self, request: Request) -> AuthUser:
        """Dependency for every read route; also enforces the CSRF token on unsafe methods."""
        user = self.authenticate(request)
        self.check_csrf(request, user)
        return user

    def require_operator(self, request: Request) -> AuthUser:
        user = self.require_viewer(request)
        if user.role != "operator":
            raise HTTPException(status_code=403, detail="This action needs the operator role")
        return user

    def require_account_admin(self, request: Request) -> AuthUser:
        user = self.require_viewer(request)
        if not user.can_manage_accounts:
            raise HTTPException(status_code=403, detail="This action needs account management access")
        return user

    # ---- endpoints -----------------------------------------------------------------------

    def issue_session_for_account(self, cursor, account: dict, old_digest: bytes | None) -> tuple[str, AuthUser] | None:
        """Create a session row bound to the account's current password revision and revoke any presented old session."""
        settings = self.settings
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        # The session records the password revision that was read together with the verified
        # account state. If the account changed in between (reset, disable), no row is inserted;
        # a reset that commits after this statement leaves a session whose stored revision no
        # longer matches, which lookup rejects.
        cursor.execute(
            """INSERT INTO public.auth_sessions
                   (token_hash, user_id, csrf_token, user_password_changed_at, created_at, last_seen_at, expires_at)
            SELECT %s, u.id, %s, u.password_changed_at, now(), now(), now() + make_interval(secs => %s::double precision)
            FROM public.app_users u
            WHERE u.id = %s AND u.password_changed_at = %s AND NOT u.disabled
            RETURNING token_hash""",
            (token_digest(token), csrf, settings.absolute_seconds, account["id"], account["password_changed_at"]),
        )
        if cursor.fetchone() is None:
            return None
        if old_digest is not None:
            cursor.execute("DELETE FROM public.auth_sessions WHERE token_hash = %s", (old_digest,))
        email = account.get("email")
        email_verified = bool(account.get("email_verified_at") is not None or account.get("email_verified", False))
        return token, AuthUser(
            account["id"],
            account["username"],
            account["display_name"],
            account["role"],
            csrf,
            bool(account.get("can_manage_accounts", False)),
            email,
            email_verified,
        )

    def trigger_cleanup(self):
        self._cleanup_if_due()

    def current_session(self, request: Request):
        return JSONResponse(self.require_viewer(request).public())

    def login(self, credentials: Credentials, request: Request):
        identifier = credentials.username.strip().lower()
        is_email = "@" in identifier
        normalized_email = normalize_email(identifier) if is_email else None
        old_token = self.session_token(request)
        old_digest = token_digest(old_token) if old_token else None
        failed = False
        retry_after = None
        session = None

        with self._connect() as connection:
            with connection.cursor() as cursor:
                if is_email:
                    if normalized_email is not None:
                        cursor.execute(
                            """SELECT id, username, display_name, role, password_hash, disabled,
                                      password_changed_at, can_manage_accounts, email, email_verified_at
                            FROM public.app_users
                            WHERE email = %s AND email_verified_at IS NOT NULL""",
                            (normalized_email,),
                        )
                        account = cursor.fetchone()
                    else:
                        account = None
                else:
                    cursor.execute(
                        """SELECT id, username, display_name, role, password_hash, disabled,
                                  password_changed_at, can_manage_accounts, email, email_verified_at
                        FROM public.app_users WHERE username = %s""",
                        (identifier,),
                    )
                    account = cursor.fetchone()

                # Lock all throttle keys associated with this attempt in deterministic sorted order
                # so username and verified-email sign-in attempts share one 5-attempt budget and
                # concurrent attempts can never deadlock.
                keys = {throttle_key(normalized_email if normalized_email is not None else identifier)}
                if account is not None:
                    keys.add(throttle_key(account["username"]))
                    if account.get("email") and account.get("email_verified_at") is not None:
                        keys.add(throttle_key(account["email"]))
                ordered_keys = sorted(keys)

                states = []
                for k in ordered_keys:
                    cursor.execute(
                        """INSERT INTO public.auth_login_throttle AS t (username_key, failure_count, window_started_at)
                        VALUES (%s, 0, now())
                        ON CONFLICT (username_key) DO UPDATE SET failure_count = t.failure_count
                        RETURNING t.failure_count,
                                  (t.window_started_at <= now() - make_interval(secs => %s::double precision)) AS window_expired,
                                  (t.locked_until IS NOT NULL AND t.locked_until > now()) AS locked,
                                  GREATEST(1, CEIL(EXTRACT(EPOCH FROM (t.locked_until - now()))))::int AS retry_after""",
                        (k, LOGIN_WINDOW_SECONDS),
                    )
                    row_state = cursor.fetchone()
                    if row_state is None:  # cannot happen; refuse rather than guess
                        raise HTTPException(status_code=503, detail="Sign-in is busy. Try again shortly.")
                    states.append((k, row_state))

                locked_states = [s for _, s in states if s["locked"]]
                if locked_states:
                    retry_after = max(s["retry_after"] for s in locked_states)
                else:
                    # Unknown users cost the same Argon2 work as known ones.
                    stored = account["password_hash"] if account else self._dummy()
                    try:
                        verified = verify_password(stored, credentials.password)
                    except HashBusy:
                        raise HTTPException(status_code=503, detail="Sign-in is busy. Try again shortly.") from None
                    if account is not None and verified and not account["disabled"]:
                        session = self.issue_session_for_account(cursor, account, old_digest)
                    if session is not None:
                        for k in ordered_keys:
                            cursor.execute(
                                """UPDATE public.auth_login_throttle
                                SET failure_count = 0, window_started_at = now(), locked_until = NULL
                                WHERE username_key = %s""",
                                (k,),
                            )
                    else:
                        failed = True
                        count = max(1 if s["window_expired"] else s["failure_count"] + 1 for _, s in states)
                        if count >= LOGIN_MAX_FAILURES:
                            for k in ordered_keys:
                                cursor.execute(
                                    """UPDATE public.auth_login_throttle
                                    SET failure_count = 0, window_started_at = now(),
                                        locked_until = now() + make_interval(secs => %s::double precision)
                                    WHERE username_key = %s""",
                                    (LOGIN_LOCK_SECONDS, k),
                                )
                        else:
                            for k, s in states:
                                reset_window = bool(s["window_expired"] or s["failure_count"] == 0)
                                cursor.execute(
                                    """UPDATE public.auth_login_throttle
                                    SET failure_count = %s, locked_until = NULL,
                                        window_started_at = CASE WHEN %s THEN now() ELSE window_started_at END
                                    WHERE username_key = %s""",
                                    (count, reset_window, k),
                                )
        # The transaction has committed here, so a recorded failure survives the error response.

        if retry_after is not None:
            raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again later.",
                                headers={"Retry-After": str(retry_after)})
        if failed or session is None:
            raise HTTPException(status_code=401, detail="Invalid username or password")

        self._cleanup_if_due()
        token, user = session
        response = JSONResponse(user.public())
        response.headers.append("Set-Cookie", self.session_cookie_header(token))
        return response

    def logout(self, request: Request):
        token = self.session_token(request)
        identities: list[tuple[str, str]] = []
        revoker = self._revoker
        if token and len(token) <= 128:
            user = self._find_session(token)
            if user is not None:
                self.check_csrf(request, user)
            with self._connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute("DELETE FROM public.auth_sessions WHERE token_hash = %s", (token_digest(token),))
                    if user is not None and revoker is not None and revoker.enabled and cursor.rowcount > 0:
                        from session_revocation import fetch_user_oidc_identities

                        identities = fetch_user_oidc_identities(cursor, user.id)
        if identities and revoker is not None:
            revoker.revoke_identities(event="logout", identities=identities)
        return Response(status_code=204, headers={"Set-Cookie": self._clear_cookie()})

    # ---- housekeeping --------------------------------------------------------------------

    def _cleanup_if_due(self):
        """Best effort, at most every few minutes per process: drop expired sessions, throttle rows, OIDC states, tokens, and old invites."""
        now = time.monotonic()
        with self._lock:
            if now < self._next_cleanup:
                return
            self._next_cleanup = now + CLEANUP_INTERVAL_SECONDS
        settings = self.settings
        try:
            with self._connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """DELETE FROM public.auth_sessions WHERE expires_at <= now()
                        OR last_seen_at <= now() - make_interval(secs => %s::double precision)""",
                        (settings.idle_seconds,),
                    )
                    cursor.execute(
                        """DELETE FROM public.auth_login_throttle
                        WHERE window_started_at <= now() - make_interval(secs => %s::double precision)
                          AND (locked_until IS NULL OR locked_until <= now())""",
                        (LOGIN_WINDOW_SECONDS,),
                    )
                    for stmt in (
                        "DELETE FROM public.auth_oidc_states WHERE expires_at <= now()",
                        "DELETE FROM public.auth_action_tokens WHERE expires_at <= now()",
                        """DELETE FROM public.auth_action_throttle
                           WHERE window_started_at <= now() - interval '1 day'
                             AND (locked_until IS NULL OR locked_until <= now())""",
                        """DELETE FROM public.auth_account_invites
                           WHERE (accepted_at IS NOT NULL AND accepted_at <= now() - interval '7 days')
                              OR (revoked_at IS NOT NULL AND revoked_at <= now() - interval '7 days')
                              OR (accepted_at IS NULL AND revoked_at IS NULL AND expires_at <= now() - interval '7 days')""",
                    ):
                        try:
                            with connection.transaction():
                                cursor.execute(stmt)
                        except psycopg.errors.UndefinedTable:
                            pass
        except psycopg.Error as error:
            logger.warning("Authentication housekeeping failed (%s)", type(error).__name__)
