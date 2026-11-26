"""Optional OpenID Connect (OIDC) sign-in for already-provisioned Stockroom accounts.

Security boundaries:
  - Disabled by default (AUTH_OIDC_ENABLED=false). Password sign-in stays untouched.
  - Authorization Code Flow with PKCE (S256), server-side state, nonce, and an HttpOnly
    SameSite=Lax browser-binding cookie scoped to /api/auth/oidc/callback.
  - Exact configured issuer and exact configured redirect URI; all server-to-server OIDC
    calls disable HTTP redirects, enforce timeouts and size caps, and validate URL schemes.
  - ID token verification uses PyJWT + cryptography against provider JWKS with an explicit
    asymmetric algorithm allowlist (never alg=none or HMAC).
  - Account lookup uses ONLY admin-managed (issuer, subject) rows in
    public.app_user_oidc_identities. No email/username matching, no auto-provisioning.
  - Successful OIDC login reuses AuthService.issue_session_for_account so session cookies,
    CSRF tokens, disabled checks, fixation prevention, and password revision invalidation
    behave identically to password sign-in.
"""
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

import jwt
import psycopg
from auth import AuthService, AuthSettings, LOOPBACK_HOSTS, _integer, _origin, token_digest
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

logger = logging.getLogger("uvicorn.error")

CALLBACK_PATH = "/api/auth/oidc/callback"
START_PATH = "/api/auth/oidc/start"
CONFIG_PATH = "/api/auth/oidc/config"

SECURE_FLOW_COOKIE_NAME = "__Secure-stockroom_oidc"
LOCAL_FLOW_COOKIE_NAME = "stockroom_oidc"

ALLOWED_ID_TOKEN_ALGS = frozenset({
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
})
ALG_KEY_TYPES = {
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA",
    "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "EC", "ES384": "EC", "ES512": "EC",
}

METADATA_TTL_SECONDS = 900
JWKS_TTL_SECONDS = 900
JWKS_MIN_REFRESH_INTERVAL_SECONDS = 30
MAX_OIDC_RESPONSE_BYTES = 262_144
MAX_ID_TOKEN_LENGTH = 16_384
SCOPE_TOKEN_RE = re.compile(r"\A[A-Za-z0-9._:/-]+\Z")


class OidcError(Exception):
    """Expected OIDC protocol, provider, or token validation failure."""

    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code = code
        self.reason = reason


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses 3xx redirects on server-to-server OIDC discovery, JWKS, and token requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirects are not allowed for OIDC requests", headers, fp)


_HTTP_OPENER = urllib.request.build_opener(_NoRedirectHandler())


@dataclass(frozen=True)
class OidcSettings:
    enabled: bool
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""
    redirect_uri: str = ""
    discovery_url: str = ""
    provider_name: str = "Single Sign-On"
    scopes: str = "openid"
    state_ttl_seconds: int = 300
    http_timeout_seconds: int = 10
    clock_skew_seconds: int = 60
    token_auth_method: str = "client_secret_post"


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_url(value: str, label: str, *, cookie_secure: bool, allow_query: bool = False) -> urllib.parse.SplitResult:
    if not value or len(value) > 512 or value != value.strip() or _has_control_chars(value) or any(ch.isspace() for ch in value):
        raise RuntimeError(f"{label} must be a valid URL without whitespace or control characters")
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        raise RuntimeError(f"{label} is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password or parts.fragment:
        raise RuntimeError(f"{label} must be an http(s) URL without credentials or fragment")
    if not allow_query and parts.query:
        raise RuntimeError(f"{label} must not include a query string")
    host = parts.hostname.lower()
    if cookie_secure and parts.scheme != "https":
        raise RuntimeError(f"{label} must use https:// while AUTH_COOKIE_SECURE is true")
    if not cookie_secure and parts.scheme != "https" and host not in LOOPBACK_HOSTS:
        raise RuntimeError(f"{label} may use http:// only for loopback hosts while AUTH_COOKIE_SECURE is false")
    return parts


def _normalized_origin_from_parts(parts: urllib.parse.SplitResult) -> str:
    host = parts.hostname.lower()
    netloc = f"[{host}]" if ":" in host else host
    port = parts.port
    return f"{parts.scheme}://{netloc}" + (f":{port}" if port is not None else "")


def load_oidc_settings(auth_settings: AuthSettings) -> OidcSettings:
    enabled_raw = os.environ.get("AUTH_OIDC_ENABLED", "false").strip().lower()
    if enabled_raw not in ("true", "false"):
        raise RuntimeError("AUTH_OIDC_ENABLED must be 'true' or 'false'")
    if enabled_raw == "false":
        return OidcSettings(enabled=False)

    issuer = os.environ.get("AUTH_OIDC_ISSUER", "").strip()
    _validate_url(issuer, "AUTH_OIDC_ISSUER", cookie_secure=auth_settings.cookie_secure)

    client_id = os.environ.get("AUTH_OIDC_CLIENT_ID", "").strip()
    if not client_id or len(client_id) > 256 or _has_control_chars(client_id):
        raise RuntimeError("AUTH_OIDC_CLIENT_ID must be set (1-256 characters) when AUTH_OIDC_ENABLED is true")

    client_secret = os.environ.get("AUTH_OIDC_CLIENT_SECRET", "")
    if not client_secret or len(client_secret) > 512 or _has_control_chars(client_secret):
        raise RuntimeError("AUTH_OIDC_CLIENT_SECRET must be set (1-512 characters) when AUTH_OIDC_ENABLED is true")

    redirect_uri = os.environ.get("AUTH_OIDC_REDIRECT_URI", "").strip()
    redirect_parts = _validate_url(redirect_uri, "AUTH_OIDC_REDIRECT_URI", cookie_secure=auth_settings.cookie_secure)
    if redirect_parts.path != CALLBACK_PATH:
        raise RuntimeError(f"AUTH_OIDC_REDIRECT_URI path must be exactly {CALLBACK_PATH}")
    redirect_origin = _normalized_origin_from_parts(redirect_parts)
    # Validate origin normalization matches AuthService's allowed_origins exactly.
    normalized_check, _ = _origin(redirect_origin)
    if normalized_check not in auth_settings.allowed_origins:
        raise RuntimeError("AUTH_OIDC_REDIRECT_URI origin must be listed in AUTH_ALLOWED_ORIGINS")

    discovery_raw = os.environ.get("AUTH_OIDC_DISCOVERY_URL", "").strip()
    discovery_url = discovery_raw if discovery_raw else f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    _validate_url(discovery_url, "AUTH_OIDC_DISCOVERY_URL", cookie_secure=auth_settings.cookie_secure)

    provider_name = os.environ.get("AUTH_OIDC_PROVIDER_NAME", "Single Sign-On").strip()
    if not provider_name or len(provider_name) > 60 or _has_control_chars(provider_name):
        raise RuntimeError("AUTH_OIDC_PROVIDER_NAME must be 1 to 60 characters without control characters")

    scopes_raw = os.environ.get("AUTH_OIDC_SCOPES", "openid").strip()
    scope_tokens = []
    for token in scopes_raw.split():
        if not SCOPE_TOKEN_RE.match(token):
            raise RuntimeError("AUTH_OIDC_SCOPES contains an invalid scope token")
        if token not in scope_tokens:
            scope_tokens.append(token)
    if "openid" not in scope_tokens:
        raise RuntimeError("AUTH_OIDC_SCOPES must include 'openid'")
    scopes = " ".join(scope_tokens)
    if len(scopes) > 200:
        raise RuntimeError("AUTH_OIDC_SCOPES must not exceed 200 characters")

    token_auth_method = os.environ.get("AUTH_OIDC_TOKEN_AUTH_METHOD", "client_secret_post").strip().lower()
    if token_auth_method not in ("client_secret_post", "client_secret_basic"):
        raise RuntimeError("AUTH_OIDC_TOKEN_AUTH_METHOD must be 'client_secret_post' or 'client_secret_basic'")

    state_ttl = _integer("AUTH_OIDC_STATE_TTL_SECONDS", 300, 60, 900)
    http_timeout = _integer("AUTH_OIDC_HTTP_TIMEOUT_SECONDS", 10, 2, 30)
    clock_skew = _integer("AUTH_OIDC_CLOCK_SKEW_SECONDS", 60, 0, 300)

    return OidcSettings(
        enabled=True,
        issuer=issuer,
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
        discovery_url=discovery_url,
        provider_name=provider_name,
        scopes=scopes,
        state_ttl_seconds=state_ttl,
        http_timeout_seconds=http_timeout,
        clock_skew_seconds=clock_skew,
        token_auth_method=token_auth_method,
    )


def pkce_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class OidcService:
    """Owns the optional OIDC login endpoints and server-side token validation."""

    def __init__(self, connect, auth_service: AuthService, settings_loader=load_oidc_settings):
        self._connect = connect
        self._auth = auth_service
        self._settings_loader = settings_loader
        self._settings: OidcSettings | None = None
        self._lock = threading.Lock()
        self._metadata: dict | None = None
        self._metadata_expires_at = 0.0
        self._jwks: jwt.PyJWKSet | None = None
        self._jwks_expires_at = 0.0
        self._jwks_last_refresh = 0.0
        self.router = APIRouter()
        self.router.add_api_route(CONFIG_PATH, self.config, methods=["GET"])
        self.router.add_api_route(START_PATH, self.start_login, methods=["GET"])
        self.router.add_api_route(CALLBACK_PATH, self.callback, methods=["GET"])

    @property
    def settings(self) -> OidcSettings:
        if self._settings is not None:
            return self._settings
        with self._lock:
            if self._settings is None:
                self._settings = self._settings_loader(self._auth.settings)
            return self._settings

    def start(self) -> OidcSettings:
        """Validate OIDC configuration at application startup (no network calls required)."""
        return self.settings

    # ---- flow binding cookie -------------------------------------------------------------

    def _flow_cookie_name(self) -> str:
        return SECURE_FLOW_COOKIE_NAME if self._auth.settings.cookie_secure else LOCAL_FLOW_COOKIE_NAME

    def _flow_cookie(self, value: str, max_age: int) -> str:
        secure_attr = "; Secure" if self._auth.settings.cookie_secure else ""
        # SameSite=Lax is required so the browser includes this binding cookie on the top-level
        # cross-site GET redirect back from the identity provider to CALLBACK_PATH.
        return f"{self._flow_cookie_name()}={value}; Max-Age={max_age}; Path={CALLBACK_PATH}; HttpOnly; SameSite=Lax{secure_attr}"

    def _clear_flow_cookie(self) -> str:
        return self._flow_cookie("", 0)

    def _error_redirect(self, code: str) -> RedirectResponse:
        response = RedirectResponse(url=f"/?auth_error={urllib.parse.quote(code, safe='')}", status_code=303)
        response.headers.append("Set-Cookie", self._clear_flow_cookie())
        return response

    # ---- OIDC provider HTTP & validation helpers -----------------------------------------

    def _fetch_json(self, url: str, *, data: bytes | None = None, headers: dict[str, str] | None = None) -> dict:
        settings = self.settings
        req_headers = {"Accept": "application/json"}
        if headers:
            req_headers.update(headers)
        request = urllib.request.Request(url, data=data, headers=req_headers, method="POST" if data is not None else "GET")
        try:
            with _HTTP_OPENER.open(request, timeout=settings.http_timeout_seconds) as response:
                status = getattr(response, "status", response.getcode())
                if status != 200:
                    raise OidcError("oidc_unavailable", f"OIDC provider returned HTTP {status}")
                raw = response.read(MAX_OIDC_RESPONSE_BYTES + 1)
                if len(raw) > MAX_OIDC_RESPONSE_BYTES:
                    raise OidcError("oidc_unavailable", "OIDC provider response exceeded size limit")
        except OidcError:
            raise
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as error:
            raise OidcError("oidc_unavailable", f"OIDC provider request failed ({type(error).__name__})") from None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise OidcError("oidc_unavailable", "OIDC provider returned invalid JSON") from None
        if not isinstance(parsed, dict):
            raise OidcError("oidc_unavailable", "OIDC provider JSON payload must be an object")
        return parsed

    def _get_metadata(self, *, force: bool = False) -> dict:
        now = time.monotonic()
        with self._lock:
            if not force and self._metadata is not None and now < self._metadata_expires_at:
                return self._metadata

        settings = self.settings
        cookie_secure = self._auth.settings.cookie_secure
        doc = self._fetch_json(settings.discovery_url)
        if doc.get("issuer") != settings.issuer:
            raise OidcError("oidc_failed", "OIDC discovery issuer does not match configured AUTH_OIDC_ISSUER")

        validated = {"issuer": settings.issuer}
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            raw_url = doc.get(key)
            if not isinstance(raw_url, str):
                raise OidcError("oidc_failed", f"OIDC discovery document is missing {key}")
            try:
                _validate_url(raw_url, key, cookie_secure=cookie_secure, allow_query=(key == "authorization_endpoint"))
            except RuntimeError as error:
                raise OidcError("oidc_failed", str(error)) from None
            validated[key] = raw_url

        with self._lock:
            self._metadata = validated
            self._metadata_expires_at = time.monotonic() + METADATA_TTL_SECONDS
        return validated

    def _get_jwks(self, jwks_uri: str, *, force: bool = False) -> jwt.PyJWKSet:
        now = time.monotonic()
        with self._lock:
            if not force and self._jwks is not None and now < self._jwks_expires_at:
                return self._jwks
            if force and self._jwks is not None and (now - self._jwks_last_refresh) < JWKS_MIN_REFRESH_INTERVAL_SECONDS:
                return self._jwks

        doc = self._fetch_json(jwks_uri)
        keys = doc.get("keys")
        if not isinstance(keys, list) or not keys:
            raise OidcError("oidc_failed", "OIDC JWKS document has no keys")
        try:
            jwk_set = jwt.PyJWKSet.from_dict(doc)
        except Exception:
            raise OidcError("oidc_failed", "OIDC JWKS document could not be parsed") from None

        now = time.monotonic()
        with self._lock:
            self._jwks = jwk_set
            self._jwks_expires_at = now + JWKS_TTL_SECONDS
            self._jwks_last_refresh = now
        return jwk_set

    @staticmethod
    def _select_signing_key(jwk_set: jwt.PyJWKSet, *, kid: str | None, alg: str):
        expected_kty = ALG_KEY_TYPES.get(alg)
        candidates = []
        for jwk in jwk_set.keys:
            use = getattr(jwk, "public_key_use", None)
            if use is not None and use != "sig":
                continue
            jwk_alg = getattr(jwk, "algorithm_name", None)
            if jwk_alg is not None and jwk_alg != alg:
                continue
            kty = getattr(jwk, "key_type", None)
            if expected_kty is not None and kty is not None and kty != expected_kty:
                continue
            if kid is not None:
                if getattr(jwk, "key_id", None) == kid:
                    candidates.append(jwk)
            else:
                candidates.append(jwk)
        if len(candidates) == 1:
            return candidates[0]
        return None

    def _exchange_code(self, token_endpoint: str, *, code: str, code_verifier: str) -> str:
        settings = self.settings
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": settings.redirect_uri,
            "code_verifier": code_verifier,
        }
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if settings.token_auth_method == "client_secret_basic":
            basic_user = urllib.parse.quote(settings.client_id, safe="")
            basic_pass = urllib.parse.quote(settings.client_secret, safe="")
            encoded = base64.b64encode(f"{basic_user}:{basic_pass}".encode("ascii")).decode("ascii")
            headers["Authorization"] = f"Basic {encoded}"
        else:
            form["client_id"] = settings.client_id
            form["client_secret"] = settings.client_secret

        payload = self._fetch_json(token_endpoint, data=urlencode(form).encode("utf-8"), headers=headers)
        id_token = payload.get("id_token")
        if not isinstance(id_token, str) or not id_token or len(id_token) > MAX_ID_TOKEN_LENGTH:
            raise OidcError("oidc_failed", "OIDC token response did not contain a valid id_token")
        return id_token

    def _verify_id_token(self, id_token: str, *, expected_nonce: str, jwks_uri: str) -> tuple[str, str]:
        settings = self.settings
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError:
            raise OidcError("oidc_failed", "OIDC ID token header is invalid") from None

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in ALLOWED_ID_TOKEN_ALGS:
            raise OidcError("oidc_failed", "OIDC ID token uses a disallowed signing algorithm")

        kid = header.get("kid")
        if kid is not None and (not isinstance(kid, str) or not kid.strip()):
            raise OidcError("oidc_failed", "OIDC ID token kid header is invalid")

        jwk_set = self._get_jwks(jwks_uri, force=False)
        signing_key = self._select_signing_key(jwk_set, kid=kid, alg=alg)
        if signing_key is None and kid is not None:
            jwk_set = self._get_jwks(jwks_uri, force=True)
            signing_key = self._select_signing_key(jwk_set, kid=kid, alg=alg)
        if signing_key is None:
            raise OidcError("oidc_failed", "No matching OIDC signing key found in JWKS")

        try:
            claims = jwt.decode(
                id_token,
                key=signing_key.key,
                algorithms=[alg],
                audience=settings.client_id,
                issuer=settings.issuer,
                leeway=settings.clock_skew_seconds,
                options={
                    "require": ["iss", "sub", "aud", "exp", "iat", "nonce"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except jwt.PyJWTError as error:
            raise OidcError("oidc_failed", f"OIDC ID token verification failed ({type(error).__name__})") from None

        if claims.get("iss") != settings.issuer:
            raise OidcError("oidc_failed", "OIDC ID token issuer mismatch")

        aud = claims.get("aud")
        azp = claims.get("azp")
        if isinstance(aud, list) and len(aud) > 1:
            if not isinstance(azp, str) or azp != settings.client_id:
                raise OidcError("oidc_failed", "OIDC ID token azp claim is missing or does not match client_id")
        elif azp is not None:
            if not isinstance(azp, str) or azp != settings.client_id:
                raise OidcError("oidc_failed", "OIDC ID token azp claim does not match client_id")

        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not secrets.compare_digest(nonce.encode("utf-8"), expected_nonce.encode("utf-8")):
            raise OidcError("oidc_failed", "OIDC ID token nonce mismatch")

        subject = claims.get("sub")
        if not isinstance(subject, str) or not 1 <= len(subject) <= 255 or subject != subject.strip() or _has_control_chars(subject):
            raise OidcError("oidc_failed", "OIDC ID token subject is invalid")

        return settings.issuer, subject

    # ---- HTTP endpoints ------------------------------------------------------------------

    def config(self):
        settings = self.settings
        if not settings.enabled:
            return JSONResponse({"enabled": False})
        return JSONResponse({
            "enabled": True,
            "provider_name": settings.provider_name,
            "start_url": START_PATH,
        })

    def start_login(self):
        settings = self.settings
        if not settings.enabled:
            raise HTTPException(status_code=404, detail="OIDC sign-in is not enabled")

        try:
            metadata = self._get_metadata()
        except OidcError as error:
            logger.warning("OIDC login start failed: %s", error.reason)
            return self._error_redirect(error.code)

        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(64)
        binding = secrets.token_urlsafe(32)
        challenge = pkce_s256_challenge(code_verifier)

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """INSERT INTO public.auth_oidc_states
                           (state_hash, binding_hash, nonce, code_verifier, created_at, expires_at)
                    VALUES (%s, %s, %s, %s, now(), now() + make_interval(secs => %s::double precision))""",
                    (token_digest(state), token_digest(binding), nonce, code_verifier, settings.state_ttl_seconds),
                )

        auth_endpoint = metadata["authorization_endpoint"]
        sep = "&" if "?" in auth_endpoint else "?"
        authorize_url = auth_endpoint + sep + urlencode({
            "response_type": "code",
            "client_id": settings.client_id,
            "redirect_uri": settings.redirect_uri,
            "scope": settings.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })

        self._auth.trigger_cleanup()
        response = RedirectResponse(url=authorize_url, status_code=302)
        response.headers.append("Set-Cookie", self._flow_cookie(binding, settings.state_ttl_seconds))
        return response

    def callback(self, request: Request):
        settings = self.settings
        if not settings.enabled:
            raise HTTPException(status_code=404, detail="OIDC sign-in is not enabled")

        params = request.query_params
        provider_error = params.get("error")
        state = params.get("state", "")
        if provider_error:
            if state and len(state) <= 256:
                try:
                    with self._connect() as connection:
                        with connection.cursor() as cursor:
                            cursor.execute("DELETE FROM public.auth_oidc_states WHERE state_hash = %s", (token_digest(state),))
                except psycopg.Error:
                    pass
            code = "oidc_cancelled" if provider_error in ("access_denied", "interaction_required", "login_required") else "oidc_failed"
            return self._error_redirect(code)

        code = params.get("code", "")
        binding = request.cookies.get(self._flow_cookie_name(), "")
        if not code or len(code) > 4096 or not state or len(state) > 256 or not binding or len(binding) > 256:
            return self._error_redirect("oidc_state_invalid")

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """DELETE FROM public.auth_oidc_states
                    WHERE state_hash = %s AND expires_at > now()
                    RETURNING binding_hash, nonce, code_verifier""",
                    (token_digest(state),),
                )
                flow = cursor.fetchone()

        if flow is None or not secrets.compare_digest(bytes(flow["binding_hash"]), token_digest(binding)):
            return self._error_redirect("oidc_state_invalid")

        try:
            metadata = self._get_metadata()
            id_token = self._exchange_code(metadata["token_endpoint"], code=code, code_verifier=flow["code_verifier"])
            issuer, subject = self._verify_id_token(id_token, expected_nonce=flow["nonce"], jwks_uri=metadata["jwks_uri"])
        except OidcError as error:
            logger.warning("OIDC callback failed: %s", error.reason)
            return self._error_redirect(error.code)

        old_token = self._auth.session_token(request)
        old_digest = token_digest(old_token) if old_token else None
        issued = None
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT u.id, u.username, u.display_name, u.role, u.disabled, u.password_changed_at,
                              u.can_manage_accounts, u.email, u.email_verified_at
                    FROM public.app_user_oidc_identities oidc
                    JOIN public.app_users u ON u.id = oidc.user_id
                    WHERE oidc.issuer = %s AND oidc.subject = %s""",
                    (issuer, subject),
                )
                account = cursor.fetchone()
                if account is not None and not account["disabled"]:
                    issued = self._auth.issue_session_for_account(cursor, account, old_digest)

        if issued is None:
            logger.warning("OIDC sign-in refused: unmapped or disabled account for configured issuer")
            return self._error_redirect("oidc_account_unavailable")

        self._auth.trigger_cleanup()
        token, _ = issued
        response = RedirectResponse(url="/", status_code=303)
        response.headers.append("Set-Cookie", self._auth.session_cookie_header(token))
        response.headers.append("Set-Cookie", self._clear_flow_cookie())
        return response
