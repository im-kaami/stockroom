"""Focused regression tests for optional Stockroom OIDC sign-in (backend/oidc.py).

Runs against a real local HTTP mock OIDC issuer with generated RSA and EC keys,
real PyJWT + cryptography verification, real AuthService + OidcService, and the
FastAPI middleware/router stack (no live database or network required).
"""
import asyncio
import base64
import hashlib
import json
import os
import secrets
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import jwt
from auth import AuthService, hash_password, token_digest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import FastAPI, Request
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from oidc import OidcService, load_oidc_settings, pkce_s256_challenge


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _generate_rsa_key(kid: str):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return private_key, jwk


def _generate_ec_key(kid: str):
    private_key = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(ECAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    jwk["alg"] = "ES256"
    return private_key, jwk


class FakeDatabase:
    """In-memory database implementing the auth/OIDC queries used by AuthService and OidcService."""

    def __init__(self):
        self.users: dict[int, dict] = {}
        self.oidc_identities: dict[tuple[str, str], int] = {}
        self.sessions: dict[bytes, dict] = {}
        self.oidc_states: dict[bytes, dict] = {}
        self.throttle: dict[str, dict] = {}
        self._next_user_id = 1

    def add_user(self, username: str, display_name: str, role: str, password: str, *, disabled: bool = False) -> dict:
        uid = self._next_user_id
        self._next_user_id += 1
        user = {
            "id": uid,
            "username": username,
            "display_name": display_name,
            "role": role,
            "password_hash": hash_password(password),
            "disabled": disabled,
            "password_changed_at": datetime.now(timezone.utc),
            "can_manage_accounts": False,
            "email": None,
            "email_verified_at": None,
        }
        self.users[uid] = user
        return user

    def link_oidc(self, issuer: str, subject: str, user_id: int):
        self.oidc_identities[(issuer, subject)] = user_id

    def connect(self):
        return _FakeConnection(self)


class _FakeConnection:
    def __init__(self, db: FakeDatabase):
        self._db = db

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def transaction(self):
        return self

    def cursor(self):
        return _FakeCursor(self._db)


class _FakeCursor:
    def __init__(self, db: FakeDatabase):
        self._db = db
        self._rows: list[dict] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)

    def execute(self, sql: str, params=()):
        q = " ".join(sql.split())
        now = datetime.now(timezone.utc)
        self._rows = []

        if q.startswith("INSERT INTO public.auth_oidc_states"):
            state_hash, binding_hash, nonce, code_verifier, ttl = params
            self._db.oidc_states[bytes(state_hash)] = {
                "binding_hash": bytes(binding_hash),
                "nonce": nonce,
                "code_verifier": code_verifier,
                "created_at": now,
                "expires_at": now + timedelta(seconds=float(ttl)),
            }
            return

        if q.startswith("DELETE FROM public.auth_oidc_states WHERE state_hash = %s AND expires_at > now()"):
            (state_hash,) = params
            row = self._db.oidc_states.pop(bytes(state_hash), None)
            if row is not None and row["expires_at"] > now:
                self._rows = [{
                    "binding_hash": row["binding_hash"],
                    "nonce": row["nonce"],
                    "code_verifier": row["code_verifier"],
                }]
            return

        if q.startswith("DELETE FROM public.auth_oidc_states WHERE state_hash = %s"):
            (state_hash,) = params
            self._db.oidc_states.pop(bytes(state_hash), None)
            return

        if q.startswith("DELETE FROM public.auth_oidc_states WHERE expires_at <= now()"):
            expired = [k for k, v in self._db.oidc_states.items() if v["expires_at"] <= now]
            for k in expired:
                self._db.oidc_states.pop(k, None)
            return

        if "FROM public.app_user_oidc_identities oidc JOIN public.app_users u" in q:
            issuer, subject = params
            uid = self._db.oidc_identities.get((issuer, subject))
            if uid is not None and uid in self._db.users:
                self._rows = [dict(self._db.users[uid])]
            return

        if q.startswith("INSERT INTO public.auth_sessions"):
            digest, csrf, lifetime, user_id, expected_pw_changed = params
            user = self._db.users.get(user_id)
            if user is not None and not user["disabled"] and user["password_changed_at"] == expected_pw_changed:
                self._db.sessions[bytes(digest)] = {
                    "token_hash": bytes(digest),
                    "user_id": user_id,
                    "csrf_token": csrf,
                    "created_at": now,
                    "last_seen_at": now,
                    "expires_at": now + timedelta(seconds=float(lifetime)),
                    "user_password_changed_at": user["password_changed_at"],
                }
                self._rows = [{"token_hash": bytes(digest)}]
            return

        if q.startswith("DELETE FROM public.auth_sessions WHERE token_hash = %s"):
            (digest,) = params
            self._db.sessions.pop(bytes(digest), None)
            return

        if q.startswith("DELETE FROM public.auth_sessions WHERE expires_at <= now()"):
            (idle_seconds,) = params
            cutoff = now - timedelta(seconds=float(idle_seconds))
            dead = [k for k, s in self._db.sessions.items() if s["expires_at"] <= now or s["last_seen_at"] <= cutoff]
            for k in dead:
                self._db.sessions.pop(k, None)
            return

        if "FROM public.auth_sessions s JOIN public.app_users u" in q:
            touch_secs, digest, idle_secs = params
            sess = self._db.sessions.get(bytes(digest))
            if sess is not None:
                user = self._db.users.get(sess["user_id"])
                if (
                    user is not None
                    and not user["disabled"]
                    and sess["expires_at"] > now
                    and sess["last_seen_at"] > now - timedelta(seconds=float(idle_secs))
                    and sess["user_password_changed_at"] == user["password_changed_at"]
                ):
                    self._rows = [{
                        "id": user["id"],
                        "username": user["username"],
                        "display_name": user["display_name"],
                        "role": user["role"],
                        "can_manage_accounts": user.get("can_manage_accounts", False),
                        "email": user.get("email"),
                        "email_verified": user.get("email_verified_at") is not None,
                        "csrf_token": sess["csrf_token"],
                        "touch": sess["last_seen_at"] < now - timedelta(seconds=float(touch_secs)),
                    }]
            return

        if q.startswith("UPDATE public.auth_sessions SET last_seen_at = now()"):
            digest, _ = params
            if bytes(digest) in self._db.sessions:
                self._db.sessions[bytes(digest)]["last_seen_at"] = now
            return

        if "FROM public.app_users WHERE username = %s" in q:
            (username,) = params
            for user in self._db.users.values():
                if user["username"] == username:
                    self._rows = [dict(user)]
                    break
            return

        if "FROM public.app_users WHERE email = %s AND email_verified_at IS NOT NULL" in q:
            (email,) = params
            for user in self._db.users.values():
                if user.get("email") == email and user.get("email_verified_at") is not None:
                    self._rows = [dict(user)]
                    break
            return

        if q.startswith("INSERT INTO public.auth_login_throttle"):
            key, window_secs = params
            row = self._db.throttle.get(key)
            if row is None:
                row = {"failure_count": 0, "window_started_at": now, "locked_until": None}
                self._db.throttle[key] = row
            locked = row["locked_until"] is not None and row["locked_until"] > now
            retry_after = max(1, int((row["locked_until"] - now).total_seconds())) if locked else None
            self._rows = [{
                "failure_count": row["failure_count"],
                "window_expired": row["window_started_at"] <= now - timedelta(seconds=float(window_secs)),
                "locked": locked,
                "retry_after": retry_after,
            }]
            return

        if q.startswith("UPDATE public.auth_login_throttle"):
            if "SET failure_count = 0, window_started_at = now(), locked_until = NULL" in q:
                (key,) = params
                self._db.throttle[key] = {"failure_count": 0, "window_started_at": now, "locked_until": None}
            elif "locked_until = now() + make_interval" in q:
                lock_secs, key = params
                self._db.throttle[key] = {
                    "failure_count": 0,
                    "window_started_at": now,
                    "locked_until": now + timedelta(seconds=float(lock_secs)),
                }
            else:
                count, expired, key = params
                row = self._db.throttle.setdefault(key, {"failure_count": 0, "window_started_at": now, "locked_until": None})
                row["failure_count"] = count
                row["locked_until"] = None
                if expired:
                    row["window_started_at"] = now
            return

        if "FROM public.auth_login_throttle WHERE username_key = %s" in q:
            (key,) = params
            row = self._db.throttle.get(key)
            if row is not None:
                self._rows = [dict(row)]
            return

        if q.startswith("DELETE FROM public.auth_login_throttle"):
            if params and len(params) == 1 and "username_key = %s" in q:
                self._db.throttle.pop(params[0], None)
            elif params and len(params) == 1 and "username_key = ANY(%s)" in q:
                for key in params[0]:
                    self._db.throttle.pop(key, None)
            return

        if q.startswith(("DELETE FROM public.auth_action_tokens", "DELETE FROM public.auth_action_throttle", "DELETE FROM public.auth_account_invites")):
            return

        raise NotImplementedError(f"Unhandled SQL in FakeDatabase: {q}")


class MockOidcProvider:
    """Real local HTTP OIDC issuer with configurable claims, keys, and fault injection."""

    def __init__(self):
        self.rsa_priv_1, self.rsa_jwk_1 = _generate_rsa_key("rsa-1")
        self.rsa_priv_2, self.rsa_jwk_2 = _generate_rsa_key("rsa-2")
        self.ec_priv_1, self.ec_jwk_1 = _generate_ec_key("ec-1")
        self.untrusted_priv, _ = _generate_rsa_key("untrusted")

        self.client_id = "stockroom-client"
        self.client_secret = "mock-client-secret-value-for-tests"
        self.redirect_uri = "http://127.0.0.1:3190/api/auth/oidc/callback"

        self.jwks_keys = [self.rsa_jwk_1, self.ec_jwk_1]
        self.discovery_issuer_override = None
        self.redirect_on_path = None
        self.expected_auth_method = "client_secret_post"
        self.codes: dict[str, dict] = {}
        self.token_requests: list[dict] = []
        self.jwks_hits = 0

        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send_json(self, status: int, payload: dict):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if provider.redirect_on_path == self.path:
                    self.send_response(302)
                    self.send_header("Location", f"{provider.base_url}/other")
                    self.end_headers()
                    return
                if self.path == "/.well-known/openid-configuration":
                    self._send_json(200, {
                        "issuer": provider.discovery_issuer_override or provider.issuer,
                        "authorization_endpoint": f"{provider.base_url}/authorize",
                        "token_endpoint": f"{provider.base_url}/token",
                        "jwks_uri": f"{provider.base_url}/jwks",
                    })
                    return
                if self.path == "/jwks":
                    provider.jwks_hits += 1
                    self._send_json(200, {"keys": list(provider.jwks_keys)})
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self):
                if provider.redirect_on_path == self.path:
                    self.send_response(302)
                    self.send_header("Location", f"{provider.base_url}/other")
                    self.end_headers()
                    return
                if self.path != "/token":
                    self._send_json(404, {"error": "not_found"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length).decode("utf-8")
                form = {k: v[0] for k, v in parse_qs(raw_body, keep_blank_values=True).items()}
                auth_header = self.headers.get("Authorization", "")
                provider.token_requests.append({"form": form, "authorization": auth_header})

                if provider.expected_auth_method == "client_secret_basic":
                    expected_basic = "Basic " + base64.b64encode(
                        f"{provider.client_id}:{provider.client_secret}".encode("utf-8")
                    ).decode("ascii")
                    if auth_header != expected_basic:
                        self._send_json(401, {"error": "invalid_client"})
                        return
                else:
                    if form.get("client_id") != provider.client_id or form.get("client_secret") != provider.client_secret:
                        self._send_json(401, {"error": "invalid_client"})
                        return

                code = form.get("code", "")
                entry = provider.codes.pop(code, None)
                if entry is None:
                    self._send_json(400, {"error": "invalid_grant"})
                    return
                if form.get("grant_type") != "authorization_code":
                    self._send_json(400, {"error": "unsupported_grant_type"})
                    return
                if form.get("redirect_uri") != entry["redirect_uri"]:
                    self._send_json(400, {"error": "invalid_grant"})
                    return
                verifier = form.get("code_verifier", "")
                if pkce_s256_challenge(verifier) != entry["code_challenge"]:
                    self._send_json(400, {"error": "invalid_grant"})
                    return

                self._send_json(200, {
                    "token_type": "Bearer",
                    "access_token": "unused-access-token",
                    "id_token": entry["id_token"],
                })

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.issuer = self.base_url
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def issue_code(self, *, redirect_uri: str, code_challenge: str, id_token: str) -> str:
        code = "code-" + secrets.token_urlsafe(16)
        self.codes[code] = {
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "id_token": id_token,
        }
        return code

    def sign_id_token(
        self,
        *,
        sub: str = "oidc-sub-alice",
        nonce: str,
        iss: str | None = None,
        aud=None,
        azp: str | None = None,
        alg: str = "RS256",
        kid: str | None = "rsa-1",
        key=None,
        exp_offset: int = 300,
        nbf_offset: int | None = None,
        iat_offset: int = 0,
        extra_claims: dict | None = None,
        omit_sub: bool = False,
    ) -> str:
        now = int(time.time())
        claims = {
            "iss": iss if iss is not None else self.issuer,
            "aud": aud if aud is not None else self.client_id,
            "iat": now + iat_offset,
            "exp": now + exp_offset,
            "nonce": nonce,
        }
        if not omit_sub:
            claims["sub"] = sub
        if azp is not None:
            claims["azp"] = azp
        if nbf_offset is not None:
            claims["nbf"] = now + nbf_offset
        if extra_claims:
            claims.update(extra_claims)

        if alg == "none":
            header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
            payload = _b64url(json.dumps(claims).encode("utf-8"))
            return f"{header}.{payload}."

        if key is None:
            if alg == "ES256":
                key = self.ec_priv_1
                kid = kid or "ec-1"
            elif alg == "HS256":
                key = self.client_secret
                kid = None
            else:
                key = self.rsa_priv_1
        headers = {"kid": kid} if kid else None
        return jwt.encode(claims, key, algorithm=alg, headers=headers)


def asgi_call(app: FastAPI, method: str, target: str, *, headers: dict | None = None, cookies: dict | None = None, body: bytes = b""):
    """Synchronously invoke a FastAPI ASGI app without sockets or external HTTP clients."""
    parts = urlsplit(target)
    req_headers = []
    for k, v in (headers or {}).items():
        req_headers.append((k.lower().encode("latin-1"), str(v).encode("latin-1")))
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        req_headers.append((b"cookie", cookie_str.encode("latin-1")))
    if body:
        req_headers.append((b"content-length", str(len(body)).encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": parts.path,
        "raw_path": parts.path.encode("ascii"),
        "query_string": parts.query.encode("ascii"),
        "headers": req_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 3190),
    }

    sent_body = False
    status_code = 500
    resp_headers: list[tuple[str, str]] = []
    chunks: list[bytes] = []

    async def receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
            for k, v in message.get("headers", []):
                resp_headers.append((k.decode("latin-1"), v.decode("latin-1")))
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    asyncio.run(app(scope, receive, send))
    raw_body = b"".join(chunks)
    header_map = {}
    set_cookies = []
    for k, v in resp_headers:
        if k.lower() == "set-cookie":
            set_cookies.append(v)
        header_map[k.lower()] = v
    parsed_cookies = {}
    for line in set_cookies:
        c = SimpleCookie()
        c.load(line)
        for name, morsel in c.items():
            parsed_cookies[name] = morsel.value
    return {
        "status": status_code,
        "headers": header_map,
        "set_cookies": set_cookies,
        "cookies": parsed_cookies,
        "body": raw_body,
        "json": json.loads(raw_body.decode("utf-8")) if header_map.get("content-type", "").startswith("application/json") and raw_body else None,
    }


class OidcTests(unittest.TestCase):
    ORIGIN = "http://127.0.0.1:3190"

    def setUp(self):
        self._saved_env = dict(os.environ)
        for key in list(os.environ):
            if key.startswith("AUTH_"):
                os.environ.pop(key, None)
        self.provider = MockOidcProvider()
        self.db = FakeDatabase()
        self.alice = self.db.add_user("alice", "Alice Operator", "operator", "Alice-Password-1234!")
        self.bob = self.db.add_user("bob@example.test", "Bob Viewer", "viewer", "Bob-Password-1234!")
        self.disabled_user = self.db.add_user("carol", "Carol Disabled", "viewer", "Carol-Password-1234!", disabled=True)
        self.db.link_oidc(self.provider.issuer, "oidc-sub-alice", self.alice["id"])
        self.db.link_oidc(self.provider.issuer, "oidc-sub-carol", self.disabled_user["id"])

    def tearDown(self):
        self.provider.close()
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _build_app(self, *, oidc_enabled: bool = True, extra_env: dict | None = None):
        env = {
            "AUTH_COOKIE_SECURE": "false",
            "AUTH_ALLOWED_ORIGINS": self.ORIGIN,
            "AUTH_OIDC_ENABLED": "true" if oidc_enabled else "false",
        }
        if oidc_enabled:
            env.update({
                "AUTH_OIDC_ISSUER": self.provider.issuer,
                "AUTH_OIDC_CLIENT_ID": self.provider.client_id,
                "AUTH_OIDC_CLIENT_SECRET": self.provider.client_secret,
                "AUTH_OIDC_REDIRECT_URI": self.provider.redirect_uri,
                "AUTH_OIDC_PROVIDER_NAME": "Shared Test IdP",
                "AUTH_OIDC_SCOPES": "openid",
                "AUTH_OIDC_TOKEN_AUTH_METHOD": self.provider.expected_auth_method,
            })
        if extra_env:
            env.update(extra_env)
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

        auth = AuthService(self.db.connect)
        oidc = OidcService(self.db.connect, auth)
        auth.start()
        oidc.start()

        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        app.include_router(auth.router)
        app.include_router(oidc.router)

        @app.middleware("http")
        async def auth_gate(request: Request, call_next):
            response = auth.gate(request) or await call_next(request)
            if request.url.path.startswith("/api"):
                response.headers["Cache-Control"] = "no-store"
            return response

        return app, auth, oidc

    def _start_flow(self, app: FastAPI):
        resp = asgi_call(app, "GET", "/api/auth/oidc/start")
        self.assertEqual(resp["status"], 302)
        self.assertEqual(resp["headers"].get("cache-control"), "no-store")
        loc = urlsplit(resp["headers"]["location"])
        q = {k: v[0] for k, v in parse_qs(loc.query).items()}
        self.assertEqual(q["response_type"], "code")
        self.assertEqual(q["client_id"], self.provider.client_id)
        self.assertEqual(q["redirect_uri"], self.provider.redirect_uri)
        self.assertEqual(q["code_challenge_method"], "S256")
        binding_cookie = resp["cookies"].get("stockroom_oidc")
        self.assertTrue(binding_cookie)
        # Verify flow cookie attributes
        flow_header = resp["set_cookies"][0].lower()
        self.assertIn("httponly", flow_header)
        self.assertIn("samesite=lax", flow_header)
        self.assertIn("path=/api/auth/oidc/callback", flow_header)
        return q, {"stockroom_oidc": binding_cookie}

    def test_disabled_by_default_and_password_login_preserved(self):
        app, _, _ = self._build_app(oidc_enabled=False)
        cfg = asgi_call(app, "GET", "/api/auth/oidc/config")
        self.assertEqual(cfg["status"], 200)
        self.assertEqual(cfg["json"], {"enabled": False})
        self.assertEqual(cfg["headers"].get("cache-control"), "no-store")
        self.assertEqual(asgi_call(app, "GET", "/api/auth/oidc/start")["status"], 404)
        self.assertEqual(asgi_call(app, "GET", "/api/auth/oidc/callback")["status"], 404)

        # Password login continues to work identically.
        login = asgi_call(
            app,
            "POST",
            "/api/session",
            headers={"Origin": self.ORIGIN, "Content-Type": "application/json"},
            body=json.dumps({"username": "alice", "password": "Alice-Password-1234!"}).encode("utf-8"),
        )
        self.assertEqual(login["status"], 200)
        self.assertEqual(login["json"]["user"]["username"], "alice")

    def test_config_validation_fail_fast(self):
        cases = [
            ("missing issuer", {"AUTH_OIDC_ISSUER": None}),
            ("missing client_id", {"AUTH_OIDC_CLIENT_ID": None}),
            ("missing client_secret", {"AUTH_OIDC_CLIENT_SECRET": None}),
            ("missing redirect_uri", {"AUTH_OIDC_REDIRECT_URI": None}),
            ("wrong callback path", {"AUTH_OIDC_REDIRECT_URI": f"{self.ORIGIN}/wrong/callback"}),
            ("redirect origin not allowed", {"AUTH_OIDC_REDIRECT_URI": "http://127.0.0.1:9999/api/auth/oidc/callback"}),
            ("missing openid scope", {"AUTH_OIDC_SCOPES": "profile email"}),
            ("bad token auth method", {"AUTH_OIDC_TOKEN_AUTH_METHOD": "private_key_jwt"}),
            (
                "http issuer when cookie_secure=true",
                {
                    "AUTH_COOKIE_SECURE": "true",
                    "AUTH_ALLOWED_ORIGINS": "https://stockroom.example.com",
                    "AUTH_OIDC_REDIRECT_URI": "https://stockroom.example.com/api/auth/oidc/callback",
                    "AUTH_OIDC_ISSUER": "http://idp.example.com",
                },
            ),
        ]
        for label, overrides in cases:
            with self.subTest(label=label):
                with self.assertRaises(RuntimeError):
                    self._build_app(oidc_enabled=True, extra_env=overrides)

        # Valid HTTPS config with AUTH_COOKIE_SECURE=true succeeds and uses __Secure- flow cookie.
        os.environ["AUTH_COOKIE_SECURE"] = "true"
        os.environ["AUTH_ALLOWED_ORIGINS"] = "https://stockroom.example.com"
        os.environ["AUTH_OIDC_ENABLED"] = "true"
        os.environ["AUTH_OIDC_ISSUER"] = "https://idp.example.com/tenant"
        os.environ["AUTH_OIDC_CLIENT_ID"] = "cid"
        os.environ["AUTH_OIDC_CLIENT_SECRET"] = "csec"
        os.environ["AUTH_OIDC_REDIRECT_URI"] = "https://stockroom.example.com/api/auth/oidc/callback"
        auth = AuthService(self.db.connect)
        auth.start()
        oidc_settings = load_oidc_settings(auth.settings)
        self.assertTrue(oidc_settings.enabled)
        self.assertEqual(oidc_settings.discovery_url, "https://idp.example.com/tenant/.well-known/openid-configuration")

    def test_happy_path_rs256_and_es256_and_client_secret_basic_and_password_preserved(self):
        for alg, method in (("RS256", "client_secret_post"), ("ES256", "client_secret_basic")):
            with self.subTest(alg=alg, method=method):
                self.provider.expected_auth_method = method
                app, _, _ = self._build_app(oidc_enabled=True)

                cfg = asgi_call(app, "GET", "/api/auth/oidc/config")
                self.assertEqual(cfg["status"], 200)
                self.assertEqual(cfg["json"], {
                    "enabled": True,
                    "provider_name": "Shared Test IdP",
                    "start_url": "/api/auth/oidc/start",
                })

                q, flow_cookies = self._start_flow(app)
                self.assertEqual(len(self.db.oidc_states), 1)
                id_token = self.provider.sign_id_token(
                    sub="oidc-sub-alice",
                    nonce=q["nonce"],
                    alg=alg,
                    kid="ec-1" if alg == "ES256" else "rsa-1",
                )
                code = self.provider.issue_code(
                    redirect_uri=q["redirect_uri"],
                    code_challenge=q["code_challenge"],
                    id_token=id_token,
                )

                cb = asgi_call(app, "GET", f"/api/auth/oidc/callback?code={code}&state={q['state']}", cookies=flow_cookies)
                self.assertEqual(cb["status"], 303)
                self.assertEqual(cb["headers"]["location"], "/")
                self.assertEqual(len(self.db.oidc_states), 0, "state row must be single-use and deleted")

                # Session cookie must match normal credential session cookie attributes (SameSite=Strict, HttpOnly, Path=/).
                session_cookie_line = [c for c in cb["set_cookies"] if c.startswith("stockroom_session=")][0]
                self.assertIn("HttpOnly", session_cookie_line)
                self.assertIn("SameSite=Strict", session_cookie_line)
                self.assertIn("Path=/", session_cookie_line)
                clear_flow_line = [c for c in cb["set_cookies"] if c.startswith("stockroom_oidc=")][0]
                self.assertIn("Max-Age=0", clear_flow_line)

                session_token = cb["cookies"]["stockroom_session"]
                me = asgi_call(app, "GET", "/api/session", cookies={"stockroom_session": session_token})
                self.assertEqual(me["status"], 200)
                self.assertEqual(me["json"]["user"]["username"], "alice")
                self.assertEqual(me["json"]["user"]["role"], "operator")
                csrf = me["json"]["csrf_token"]

                # Logout with CSRF works identically.
                out = asgi_call(
                    app,
                    "DELETE",
                    "/api/session",
                    headers={"Origin": self.ORIGIN, "X-CSRF-Token": csrf},
                    cookies={"stockroom_session": session_token},
                )
                self.assertEqual(out["status"], 204)
                self.assertEqual(asgi_call(app, "GET", "/api/session", cookies={"stockroom_session": session_token})["status"], 401)

        # Password sign-in still works when OIDC is enabled.
        app, _, _ = self._build_app(oidc_enabled=True)
        pw_login = asgi_call(
            app,
            "POST",
            "/api/session",
            headers={"Origin": self.ORIGIN, "Content-Type": "application/json"},
            body=json.dumps({"username": "alice", "password": "Alice-Password-1234!"}).encode("utf-8"),
        )
        self.assertEqual(pw_login["status"], 200)

    def test_fixation_prevention_and_password_revision_and_disabled_account(self):
        app, _, _ = self._build_app(oidc_enabled=True)

        # Create an existing password session first.
        pw = asgi_call(
            app,
            "POST",
            "/api/session",
            headers={"Origin": self.ORIGIN, "Content-Type": "application/json"},
            body=json.dumps({"username": "alice", "password": "Alice-Password-1234!"}).encode("utf-8"),
        )
        old_token = pw["cookies"]["stockroom_session"]

        # Complete OIDC callback while presenting the old session cookie -> old token is revoked, new token issued.
        q, flow_cookies = self._start_flow(app)
        id_token = self.provider.sign_id_token(sub="oidc-sub-alice", nonce=q["nonce"])
        code = self.provider.issue_code(redirect_uri=q["redirect_uri"], code_challenge=q["code_challenge"], id_token=id_token)
        cb = asgi_call(
            app,
            "GET",
            f"/api/auth/oidc/callback?code={code}&state={q['state']}",
            cookies={**flow_cookies, "stockroom_session": old_token},
        )
        self.assertEqual(cb["status"], 303)
        new_token = cb["cookies"]["stockroom_session"]
        self.assertNotEqual(new_token, old_token)
        self.assertEqual(asgi_call(app, "GET", "/api/session", cookies={"stockroom_session": old_token})["status"], 401)
        self.assertEqual(asgi_call(app, "GET", "/api/session", cookies={"stockroom_session": new_token})["status"], 200)

        # Password revision change invalidates the OIDC-issued session (same rule as migration 0004).
        self.alice["password_changed_at"] = self.alice["password_changed_at"] + timedelta(seconds=5)
        after_pw_reset = asgi_call(app, "GET", "/api/session", cookies={"stockroom_session": new_token})
        self.assertEqual(after_pw_reset["status"], 401)

        # Disabled mapped account is refused at OIDC callback.
        q2, flow_cookies2 = self._start_flow(app)
        id_token2 = self.provider.sign_id_token(sub="oidc-sub-carol", nonce=q2["nonce"])
        code2 = self.provider.issue_code(redirect_uri=q2["redirect_uri"], code_challenge=q2["code_challenge"], id_token=id_token2)
        cb2 = asgi_call(app, "GET", f"/api/auth/oidc/callback?code={code2}&state={q2['state']}", cookies=flow_cookies2)
        self.assertEqual(cb2["status"], 303)
        self.assertEqual(cb2["headers"]["location"], "/?auth_error=oidc_account_unavailable")
        self.assertNotIn("stockroom_session", cb2["cookies"])

    def test_no_email_matching_and_no_auto_provisioning(self):
        app, _, _ = self._build_app(oidc_enabled=True)
        users_before = len(self.db.users)
        mappings_before = len(self.db.oidc_identities)

        q, flow_cookies = self._start_flow(app)
        # Subject is NOT mapped, even though email and preferred_username match existing active user bob@example.test!
        id_token = self.provider.sign_id_token(
            sub="unmapped-sub-bob",
            nonce=q["nonce"],
            extra_claims={"email": "bob@example.test", "email_verified": True, "preferred_username": "bob@example.test"},
        )
        code = self.provider.issue_code(redirect_uri=q["redirect_uri"], code_challenge=q["code_challenge"], id_token=id_token)
        cb = asgi_call(app, "GET", f"/api/auth/oidc/callback?code={code}&state={q['state']}", cookies=flow_cookies)
        self.assertEqual(cb["status"], 303)
        self.assertEqual(cb["headers"]["location"], "/?auth_error=oidc_account_unavailable")
        self.assertNotIn("stockroom_session", cb["cookies"])
        self.assertEqual(len(self.db.users), users_before, "no auto-provisioning allowed")
        self.assertEqual(len(self.db.oidc_identities), mappings_before, "no implicit identity linking allowed")

    def test_state_binding_replay_expiry_and_provider_cancel(self):
        app, _, _ = self._build_app(oidc_enabled=True)

        # Missing binding cookie -> rejected without consuming state.
        q, flow_cookies = self._start_flow(app)
        cb_missing_cookie = asgi_call(app, "GET", f"/api/auth/oidc/callback?code=abc&state={q['state']}")
        self.assertEqual(cb_missing_cookie["status"], 303)
        self.assertEqual(cb_missing_cookie["headers"]["location"], "/?auth_error=oidc_state_invalid")

        # Wrong binding cookie -> rejected and state consumed.
        cb_wrong_cookie = asgi_call(
            app,
            "GET",
            f"/api/auth/oidc/callback?code=abc&state={q['state']}",
            cookies={"stockroom_oidc": "wrong-binding-token"},
        )
        self.assertEqual(cb_wrong_cookie["status"], 303)
        self.assertEqual(cb_wrong_cookie["headers"]["location"], "/?auth_error=oidc_state_invalid")

        # Replay of consumed state -> rejected.
        id_token = self.provider.sign_id_token(sub="oidc-sub-alice", nonce=q["nonce"])
        code = self.provider.issue_code(redirect_uri=q["redirect_uri"], code_challenge=q["code_challenge"], id_token=id_token)
        cb_replay = asgi_call(app, "GET", f"/api/auth/oidc/callback?code={code}&state={q['state']}", cookies=flow_cookies)
        self.assertEqual(cb_replay["status"], 303)
        self.assertEqual(cb_replay["headers"]["location"], "/?auth_error=oidc_state_invalid")

        # Expired state -> rejected.
        q_exp, cookies_exp = self._start_flow(app)
        self.db.oidc_states[token_digest(q_exp["state"])]["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
        cb_exp = asgi_call(app, "GET", f"/api/auth/oidc/callback?code=abc&state={q_exp['state']}", cookies=cookies_exp)
        self.assertEqual(cb_exp["status"], 303)
        self.assertEqual(cb_exp["headers"]["location"], "/?auth_error=oidc_state_invalid")

        # Provider access_denied -> deletes state and redirects oidc_cancelled.
        q_cancel, cookies_cancel = self._start_flow(app)
        cb_cancel = asgi_call(
            app,
            "GET",
            f"/api/auth/oidc/callback?error=access_denied&state={q_cancel['state']}",
            cookies=cookies_cancel,
        )
        self.assertEqual(cb_cancel["status"], 303)
        self.assertEqual(cb_cancel["headers"]["location"], "/?auth_error=oidc_cancelled")
        self.assertNotIn(token_digest(q_cancel["state"]), self.db.oidc_states)

    def test_token_validation_security_rejections_and_azp_and_jwks_rotation(self):
        app, _, oidc = self._build_app(oidc_enabled=True)

        bad_cases = [
            ("wrong nonce", lambda q: self.provider.sign_id_token(nonce="wrong-nonce")),
            ("wrong issuer", lambda q: self.provider.sign_id_token(nonce=q["nonce"], iss="https://evil.issuer.example")),
            ("wrong audience", lambda q: self.provider.sign_id_token(nonce=q["nonce"], aud="other-client")),
            ("multi aud missing azp", lambda q: self.provider.sign_id_token(nonce=q["nonce"], aud=[self.provider.client_id, "other"])),
            ("multi aud wrong azp", lambda q: self.provider.sign_id_token(nonce=q["nonce"], aud=[self.provider.client_id, "other"], azp="other")),
            ("alg none", lambda q: self.provider.sign_id_token(nonce=q["nonce"], alg="none")),
            ("alg HS256 downgrade", lambda q: self.provider.sign_id_token(nonce=q["nonce"], alg="HS256")),
            ("untrusted key signature", lambda q: self.provider.sign_id_token(nonce=q["nonce"], key=self.provider.untrusted_priv, kid="rsa-1")),
            ("expired token", lambda q: self.provider.sign_id_token(nonce=q["nonce"], exp_offset=-120)),
            ("future nbf", lambda q: self.provider.sign_id_token(nonce=q["nonce"], nbf_offset=300)),
            ("missing sub", lambda q: self.provider.sign_id_token(nonce=q["nonce"], omit_sub=True)),
        ]
        for label, build_token in bad_cases:
            with self.subTest(case=label):
                q, flow_cookies = self._start_flow(app)
                code = self.provider.issue_code(
                    redirect_uri=q["redirect_uri"],
                    code_challenge=q["code_challenge"],
                    id_token=build_token(q),
                )
                cb = asgi_call(app, "GET", f"/api/auth/oidc/callback?code={code}&state={q['state']}", cookies=flow_cookies)
                self.assertEqual(cb["status"], 303, label)
                self.assertEqual(cb["headers"]["location"], "/?auth_error=oidc_failed", label)
                self.assertNotIn("stockroom_session", cb["cookies"], label)

        # Multi-audience with matching azp succeeds.
        q_azp, cookies_azp = self._start_flow(app)
        token_azp = self.provider.sign_id_token(
            nonce=q_azp["nonce"],
            aud=[self.provider.client_id, "secondary-audience"],
            azp=self.provider.client_id,
        )
        code_azp = self.provider.issue_code(redirect_uri=q_azp["redirect_uri"], code_challenge=q_azp["code_challenge"], id_token=token_azp)
        cb_azp = asgi_call(app, "GET", f"/api/auth/oidc/callback?code={code_azp}&state={q_azp['state']}", cookies=cookies_azp)
        self.assertEqual(cb_azp["status"], 303)
        self.assertEqual(cb_azp["headers"]["location"], "/")
        self.assertIn("stockroom_session", cb_azp["cookies"])

        # JWKS rotation: add rsa-2, expire refresh throttle, sign with rsa-2 -> refreshes JWKS and succeeds.
        self.provider.jwks_keys = [self.provider.rsa_jwk_2]
        oidc._jwks_last_refresh = 0.0
        q_rot, cookies_rot = self._start_flow(app)
        token_rot = self.provider.sign_id_token(nonce=q_rot["nonce"], key=self.provider.rsa_priv_2, kid="rsa-2")
        code_rot = self.provider.issue_code(redirect_uri=q_rot["redirect_uri"], code_challenge=q_rot["code_challenge"], id_token=token_rot)
        cb_rot = asgi_call(app, "GET", f"/api/auth/oidc/callback?code={code_rot}&state={q_rot['state']}", cookies=cookies_rot)
        self.assertEqual(cb_rot["status"], 303)
        self.assertEqual(cb_rot["headers"]["location"], "/")
        self.assertIn("stockroom_session", cb_rot["cookies"])

    def test_discovery_issuer_mismatch_and_redirects_blocked(self):
        # Discovery issuer mismatch must be rejected.
        self.provider.discovery_issuer_override = "https://wrong-issuer.example"
        app, _, _ = self._build_app(oidc_enabled=True)
        resp = asgi_call(app, "GET", "/api/auth/oidc/start")
        self.assertEqual(resp["status"], 303)
        self.assertEqual(resp["headers"]["location"], "/?auth_error=oidc_failed")

        # HTTP 302 redirect on token endpoint is blocked by _NoRedirectHandler.
        self.provider.discovery_issuer_override = None
        app2, _, _ = self._build_app(oidc_enabled=True)
        q, flow_cookies = self._start_flow(app2)
        self.provider.redirect_on_path = "/token"
        cb = asgi_call(app2, "GET", f"/api/auth/oidc/callback?code=any&state={q['state']}", cookies=flow_cookies)
        self.assertEqual(cb["status"], 303)
        self.assertEqual(cb["headers"]["location"], "/?auth_error=oidc_unavailable")
        self.assertNotIn("stockroom_session", cb["cookies"])


if __name__ == "__main__":
    unittest.main()
