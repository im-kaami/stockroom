"""Focused security regression tests for Stockroom account lifecycle (backend/accounts.py & backend/auth.py).

Runs real AuthService + MailService (with synthetic capture transport) + AccountService
over FastAPI ASGI without requiring a live PostgreSQL instance or external SMTP server.
"""
import asyncio
import hashlib
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlsplit

import psycopg
from accounts import AccountService
from auth import AuthService, hash_password, throttle_key
from fastapi import FastAPI, Request
from mailer import MailDeliveryError, MailService, MailSettings


def asgi_call(
    app: FastAPI,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict | None = None,
) -> dict:
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:3190")]
    body = b""
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        raw_headers.append((b"content-type", b"application/json"))
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        raw_headers.append((b"cookie", cookie_str.encode("latin-1")))

    parsed = urlsplit(path)
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": parsed.path,
        "raw_path": parsed.path.encode("ascii"),
        "query_string": parsed.query.encode("ascii"),
        "headers": raw_headers,
        "client": ("127.0.0.1", 55000),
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

    set_cookies = [v for k, v in resp_headers if k.lower() == "set-cookie"]
    parsed_cookies: dict[str, str] = {}
    for header in set_cookies:
        jar = SimpleCookie()
        jar.load(header)
        for name, morsel in jar.items():
            parsed_cookies[name] = morsel.value

    raw_body = b"".join(chunks)
    parsed_json = None
    if raw_body:
        try:
            parsed_json = json.loads(raw_body.decode("utf-8"))
        except Exception:
            parsed_json = None

    return {
        "status": status_code,
        "headers": {k.lower(): v for k, v in resp_headers},
        "set_cookies": set_cookies,
        "cookies": parsed_cookies,
        "body": raw_body,
        "json": parsed_json,
    }


class CaptureMailer(MailService):
    """MailService subclass capturing outgoing messages in memory with optional fault injection."""

    def __init__(self, auth_service: AuthService, *, enabled: bool = True, public_base_url: str = "http://127.0.0.1:3190"):
        super().__init__(auth_service)
        self._custom_enabled = enabled
        self._custom_settings = MailSettings(
            enabled=enabled,
            public_base_url=public_base_url,
            from_address="stockroom@example.test",
            from_name="Stockroom",
            smtp_host="mail.test" if enabled else "",
            smtp_port=587,
            smtp_security="starttls",
            smtp_username="",
            smtp_password="",
            smtp_timeout_seconds=5,
            smtp_ca_file="",
            invite_ttl_hours=72,
            email_verify_ttl_minutes=60,
            password_reset_ttl_minutes=30,
        )
        self.sent: list[dict] = []
        self.fail_next = False

    def start(self) -> MailSettings:
        self._settings = self._custom_settings
        return self._settings

    @property
    def settings(self) -> MailSettings:
        return self._custom_settings

    @property
    def enabled(self) -> bool:
        return self._custom_enabled

    def _send_plain_text(self, *, to_email: str, subject: str, body: str) -> None:
        if not self._custom_enabled:
            raise MailDeliveryError("Mail disabled")
        if self.fail_next:
            self.fail_next = False
            raise MailDeliveryError("Injected SMTP delivery failure")
        self.sent.append({"to": to_email, "subject": subject, "body": body})


def extract_fragment_token(body: str, fragment_route: str) -> str:
    marker = f"/#{fragment_route}?token="
    idx = body.find(marker)
    if idx < 0:
        raise AssertionError(f"Expected {marker} in message body: {body!r}")
    rest = body[idx + len(marker):]
    return rest.split()[0].strip()


class FakeAccountDB:
    """In-memory relational model of schema 6 tables used by AuthService and AccountService."""

    def __init__(self):
        self.users: dict[int, dict] = {}
        self.sessions: dict[bytes, dict] = {}
        self.login_throttle: dict[str, dict] = {}
        self.action_throttle: dict[tuple[str, str], dict] = {}
        self.action_tokens: dict[bytes, dict] = {}
        self.invites: dict[str, dict] = {}
        self.oidc_identities: dict[tuple[str, str], int] = {}
        self._next_user_id = 1

    def add_user(
        self,
        username: str,
        display_name: str,
        role: str,
        password: str,
        *,
        can_manage_accounts: bool = False,
        email: str | None = None,
        email_verified: bool = False,
        disabled: bool = False,
        invited_by_user_id: int | None = None,
    ) -> dict:
        uid = self._next_user_id
        self._next_user_id += 1
        now = datetime.now(timezone.utc)
        row = {
            "id": uid,
            "username": username,
            "display_name": display_name,
            "role": role,
            "password_hash": hash_password(password),
            "disabled": disabled,
            "can_manage_accounts": can_manage_accounts,
            "email": email,
            "email_verified_at": now if (email and email_verified) else None,
            "invited_by_user_id": invited_by_user_id,
            "created_at": now,
            "password_changed_at": now,
        }
        self.users[uid] = row
        return row

    def connect(self):
        return _FakeConn(self)


class _FakeConn:
    def __init__(self, db: FakeAccountDB):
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
    def __init__(self, db: FakeAccountDB):
        self._db = db
        self._rows: list[dict] = []
        self.rowcount = 0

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
        self.rowcount = 0

        # ---- app_users queries ----
        if "SELECT 1 FROM public.app_users WHERE username = %s OR (email = %s AND email_verified_at IS NOT NULL)" in q:
            username, email = params
            for u in self._db.users.values():
                if u["username"] == username or (u["email"] == email and u["email_verified_at"] is not None):
                    self._rows = [{"?column?": 1}]
                    break
            return

        if "FROM public.app_users WHERE username = %s" in q:
            (username,) = params
            for u in self._db.users.values():
                if u["username"] == username:
                    self._rows = [dict(u)]
                    break
            return

        if "FROM public.app_users WHERE email = %s AND email_verified_at IS NOT NULL AND id <> %s" in q:
            email, exclude_id = params
            for u in self._db.users.values():
                if u["email"] == email and u["email_verified_at"] is not None and u["id"] != exclude_id:
                    self._rows = [{"id": u["id"]}]
                    break
            return

        if "FROM public.app_users WHERE email = %s AND email_verified_at IS NOT NULL" in q:
            (email,) = params
            for u in self._db.users.values():
                if u["email"] == email and u["email_verified_at"] is not None:
                    self._rows = [dict(u)]
                    break
            return

        if "FROM public.app_users WHERE id = %s" in q:
            (uid,) = params
            u = self._db.users.get(uid)
            if u is not None:
                self._rows = [dict(u)]
            return

        if "FROM public.app_users u LEFT JOIN public.app_users inv" in q:
            rows = []
            for u in sorted(self._db.users.values(), key=lambda x: x["username"]):
                inv = self._db.users.get(u["invited_by_user_id"]) if u["invited_by_user_id"] else None
                active_sessions = sum(
                    1 for s in self._db.sessions.values()
                    if s["user_id"] == u["id"] and s["expires_at"] > now
                )
                oidc_count = sum(1 for uid in self._db.oidc_identities.values() if uid == u["id"])
                locked = False
                t_user = self._db.login_throttle.get(u["username"])
                if t_user and t_user["locked_until"] and t_user["locked_until"] > now:
                    locked = True
                if u["email"] and u["email_verified_at"] is not None:
                    ek = hashlib.sha256(u["email"].encode("utf-8")).hexdigest()
                    t_email = self._db.login_throttle.get(ek)
                    if t_email and t_email["locked_until"] and t_email["locked_until"] > now:
                        locked = True
                rows.append({
                    **u,
                    "email_verified": u["email_verified_at"] is not None,
                    "invited_by_username": inv["username"] if inv else None,
                    "active_sessions": active_sessions,
                    "oidc_linked_count": oidc_count,
                    "locked": locked,
                })
            self._rows = rows
            return

        if q.startswith("INSERT INTO public.app_users"):
            username, display_name, role, pw_hash, email, invited_by = params
            for u in self._db.users.values():
                if u["username"] == username or (u["email"] == email and u["email_verified_at"] is not None):
                    raise psycopg.errors.UniqueViolation("duplicate username or verified email")
            uid = self._db._next_user_id
            self._db._next_user_id += 1
            row = {
                "id": uid,
                "username": username,
                "display_name": display_name,
                "role": role,
                "password_hash": pw_hash,
                "disabled": False,
                "can_manage_accounts": False,
                "email": email,
                "email_verified_at": now,
                "invited_by_user_id": invited_by,
                "created_at": now,
                "password_changed_at": now,
            }
            self._db.users[uid] = row
            self._rows = [dict(row)]
            return

        if q.startswith("UPDATE public.app_users SET password_hash = %s"):
            new_hash, uid = params
            u = self._db.users[uid]
            next_ts = max(now, u["password_changed_at"] + timedelta(microseconds=1))
            u["password_hash"] = new_hash
            u["password_changed_at"] = next_ts
            if "RETURNING" in q:
                self._rows = [dict(u)]
            return

        if q.startswith("UPDATE public.app_users SET email = %s, email_verified_at = now()"):
            target_email, uid = params
            for other in self._db.users.values():
                if other["id"] != uid and other["email"] == target_email and other["email_verified_at"] is not None:
                    raise psycopg.errors.UniqueViolation("duplicate verified email")
            u = self._db.users[uid]
            u["email"] = target_email
            u["email_verified_at"] = now
            return

        if q.startswith("UPDATE public.app_users SET role = %s WHERE id = %s"):
            role, uid = params
            self._db.users[uid]["role"] = role
            self.rowcount = 1
            return

        if q.startswith("UPDATE public.app_users SET disabled = true WHERE id = %s"):
            (uid,) = params
            self._db.users[uid]["disabled"] = True
            self.rowcount = 1
            return

        if q.startswith("UPDATE public.app_users SET disabled = false WHERE id = %s"):
            (uid,) = params
            self._db.users[uid]["disabled"] = False
            self.rowcount = 1
            return

        # ---- auth_sessions ----
        if q.startswith("INSERT INTO public.auth_sessions"):
            digest, csrf, lifetime, uid, expected_pw_changed = params
            u = self._db.users.get(uid)
            if u is not None and not u["disabled"] and u["password_changed_at"] == expected_pw_changed:
                self._db.sessions[bytes(digest)] = {
                    "token_hash": bytes(digest),
                    "user_id": uid,
                    "csrf_token": csrf,
                    "created_at": now,
                    "last_seen_at": now,
                    "expires_at": now + timedelta(seconds=float(lifetime)),
                    "user_password_changed_at": u["password_changed_at"],
                }
                self._rows = [{"token_hash": bytes(digest)}]
            return

        if "FROM public.auth_sessions s JOIN public.app_users u" in q:
            touch_secs, digest, idle_secs = params
            s = self._db.sessions.get(bytes(digest))
            if s is not None:
                u = self._db.users.get(s["user_id"])
                if (
                    u is not None
                    and not u["disabled"]
                    and s["expires_at"] > now
                    and s["last_seen_at"] > now - timedelta(seconds=float(idle_secs))
                    and s["user_password_changed_at"] == u["password_changed_at"]
                ):
                    self._rows = [{
                        "id": u["id"],
                        "username": u["username"],
                        "display_name": u["display_name"],
                        "role": u["role"],
                        "can_manage_accounts": u["can_manage_accounts"],
                        "email": u["email"],
                        "email_verified": u["email_verified_at"] is not None,
                        "csrf_token": s["csrf_token"],
                        "touch": s["last_seen_at"] < now - timedelta(seconds=float(touch_secs)),
                    }]
            return

        if q.startswith("UPDATE public.auth_sessions SET last_seen_at = now()"):
            digest, _ = params
            if bytes(digest) in self._db.sessions:
                self._db.sessions[bytes(digest)]["last_seen_at"] = now
            return

        if q.startswith("DELETE FROM public.auth_sessions WHERE token_hash = %s"):
            (digest,) = params
            self.rowcount = 1 if self._db.sessions.pop(bytes(digest), None) is not None else 0
            return

        if q.startswith("DELETE FROM public.auth_sessions WHERE user_id = %s"):
            (uid,) = params
            dead = [k for k, s in self._db.sessions.items() if s["user_id"] == uid]
            for k in dead:
                self._db.sessions.pop(k, None)
            self.rowcount = len(dead)
            return

        if q.startswith("DELETE FROM public.auth_sessions WHERE expires_at <= now()"):
            (idle_secs,) = params
            cutoff = now - timedelta(seconds=float(idle_secs))
            dead = [k for k, s in self._db.sessions.items() if s["expires_at"] <= now or s["last_seen_at"] <= cutoff]
            for k in dead:
                self._db.sessions.pop(k, None)
            return

        # ---- auth_login_throttle ----
        if q.startswith("INSERT INTO public.auth_login_throttle"):
            key, window_secs = params
            row = self._db.login_throttle.get(key)
            if row is None:
                row = {"failure_count": 0, "window_started_at": now, "locked_until": None}
                self._db.login_throttle[key] = row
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
                self._db.login_throttle[key] = {"failure_count": 0, "window_started_at": now, "locked_until": None}
            elif "locked_until = now() + make_interval" in q:
                lock_secs, key = params
                self._db.login_throttle[key] = {
                    "failure_count": 0,
                    "window_started_at": now,
                    "locked_until": now + timedelta(seconds=float(lock_secs)),
                }
            else:
                count, expired, key = params
                row = self._db.login_throttle.setdefault(key, {"failure_count": 0, "window_started_at": now, "locked_until": None})
                row["failure_count"] = count
                row["locked_until"] = None
                if expired:
                    row["window_started_at"] = now
            return

        if q.startswith("DELETE FROM public.auth_login_throttle WHERE username_key = ANY(%s)"):
            (keys,) = params
            removed = 0
            for k in keys:
                if self._db.login_throttle.pop(k, None) is not None:
                    removed += 1
            self.rowcount = removed
            return

        if q.startswith("DELETE FROM public.auth_login_throttle"):
            return

        # ---- auth_action_throttle ----
        if q.startswith("INSERT INTO public.auth_action_throttle"):
            scope, key, window_secs = params
            row = self._db.action_throttle.get((scope, key))
            if row is None:
                row = {"attempt_count": 0, "window_started_at": now, "locked_until": None}
                self._db.action_throttle[(scope, key)] = row
            locked = row["locked_until"] is not None and row["locked_until"] > now
            retry_after = max(1, int((row["locked_until"] - now).total_seconds())) if locked else None
            self._rows = [{
                "attempt_count": row["attempt_count"],
                "window_expired": row["window_started_at"] <= now - timedelta(seconds=float(window_secs)),
                "locked": locked,
                "retry_after": retry_after,
            }]
            return

        if "FROM public.auth_action_throttle WHERE scope = %s AND throttle_key = %s" in q:
            scope, key = params
            row = self._db.action_throttle.get((scope, key))
            if row and row["locked_until"] and row["locked_until"] > now:
                self._rows = [{"retry_after": max(1, int((row["locked_until"] - now).total_seconds()))}]
            return

        if q.startswith("UPDATE public.auth_action_throttle SET attempt_count = 0"):
            lock_secs, scope, key = params
            self._db.action_throttle[(scope, key)] = {
                "attempt_count": 0,
                "window_started_at": now,
                "locked_until": now + timedelta(seconds=float(lock_secs)),
            }
            return

        if q.startswith("UPDATE public.auth_action_throttle SET attempt_count = %s"):
            count, reset_win, scope, key = params
            row = self._db.action_throttle.setdefault((scope, key), {"attempt_count": 0, "window_started_at": now, "locked_until": None})
            row["attempt_count"] = count
            row["locked_until"] = None
            if reset_win:
                row["window_started_at"] = now
            return

        if q.startswith("DELETE FROM public.auth_action_throttle WHERE scope = 'password_change'"):
            (key,) = params
            self._db.action_throttle.pop(("password_change", key), None)
            return

        if q.startswith("DELETE FROM public.auth_action_throttle"):
            return

        # ---- auth_action_tokens ----
        if q.startswith("DELETE FROM public.auth_action_tokens WHERE user_id = %s AND purpose = 'email_verify'"):
            (uid,) = params
            dead = [k for k, t in self._db.action_tokens.items() if t["user_id"] == uid and t["purpose"] == "email_verify"]
            for k in dead:
                self._db.action_tokens.pop(k, None)
            return

        if q.startswith("DELETE FROM public.auth_action_tokens WHERE user_id = %s AND purpose = 'password_reset'"):
            (uid,) = params
            dead = [k for k, t in self._db.action_tokens.items() if t["user_id"] == uid and t["purpose"] == "password_reset"]
            for k in dead:
                self._db.action_tokens.pop(k, None)
            return

        if q.startswith("DELETE FROM public.auth_action_tokens WHERE user_id = %s"):
            (uid,) = params
            dead = [k for k, t in self._db.action_tokens.items() if t["user_id"] == uid]
            for k in dead:
                self._db.action_tokens.pop(k, None)
            return

        if q.startswith("DELETE FROM public.auth_action_tokens WHERE token_hash = %s AND purpose = 'email_verify'"):
            (digest,) = params
            tok = self._db.action_tokens.get(bytes(digest))
            if tok and tok["purpose"] == "email_verify" and tok["expires_at"] > now:
                self._db.action_tokens.pop(bytes(digest))
                self._rows = [dict(tok)]
            return

        if q.startswith("DELETE FROM public.auth_action_tokens WHERE token_hash = %s AND purpose = 'password_reset'"):
            (digest,) = params
            tok = self._db.action_tokens.get(bytes(digest))
            if tok and tok["purpose"] == "password_reset" and tok["expires_at"] > now:
                self._db.action_tokens.pop(bytes(digest))
                self._rows = [dict(tok)]
            return

        if q.startswith("DELETE FROM public.auth_action_tokens WHERE token_hash = %s"):
            (digest,) = params
            self._db.action_tokens.pop(bytes(digest), None)
            return

        if q.startswith("DELETE FROM public.auth_action_tokens WHERE expires_at <= now()"):
            return

        if q.startswith("INSERT INTO public.auth_action_tokens"):
            if "'email_verify'" in q:
                digest, uid, target_email, pw_changed, ttl_mins = params
                self._db.action_tokens[bytes(digest)] = {
                    "token_hash": bytes(digest),
                    "purpose": "email_verify",
                    "user_id": uid,
                    "target_email": target_email,
                    "user_password_changed_at": pw_changed,
                    "expires_at": now + timedelta(minutes=int(ttl_mins)),
                }
            else:
                digest, uid, pw_changed, ttl_mins = params
                self._db.action_tokens[bytes(digest)] = {
                    "token_hash": bytes(digest),
                    "purpose": "password_reset",
                    "user_id": uid,
                    "target_email": None,
                    "user_password_changed_at": pw_changed,
                    "expires_at": now + timedelta(minutes=int(ttl_mins)),
                }
            return

        if "FROM public.auth_action_tokens t JOIN public.app_users u" in q:
            (digest,) = params
            tok = self._db.action_tokens.get(bytes(digest))
            if tok and tok["purpose"] == "password_reset" and tok["expires_at"] > now:
                u = self._db.users.get(tok["user_id"])
                if u is not None:
                    self._rows = [{
                        "user_id": tok["user_id"],
                        "user_password_changed_at": tok["user_password_changed_at"],
                        "username": u["username"],
                        "email": u["email"],
                        "disabled": u["disabled"],
                        "password_changed_at": u["password_changed_at"],
                    }]
            return

        # ---- auth_account_invites ----
        if "FROM public.auth_account_invites i JOIN public.app_users inv" in q:
            rows = []
            for inv in sorted(self._db.invites.values(), key=lambda x: x["created_at"], reverse=True):
                if inv["accepted_at"] is None and inv["revoked_at"] is None:
                    creator = self._db.users[inv["invited_by_user_id"]]
                    rows.append({
                        **inv,
                        "invited_by_username": creator["username"],
                        "expired": inv["expires_at"] <= now,
                    })
            self._rows = rows
            return

        if "FROM public.auth_account_invites WHERE token_hash = %s" in q:
            (digest,) = params
            for inv in self._db.invites.values():
                if (
                    inv["token_hash"] == bytes(digest)
                    and inv["accepted_at"] is None
                    and inv["revoked_at"] is None
                    and inv["expires_at"] > now
                ):
                    self._rows = [dict(inv)]
                    break
            return

        if "FROM public.auth_account_invites WHERE id = %s AND accepted_at IS NULL AND revoked_at IS NULL" in q:
            (invite_id,) = params
            inv = self._db.invites.get(invite_id)
            if inv and inv["accepted_at"] is None and inv["revoked_at"] is None:
                self._rows = [dict(inv)]
            return

        if q.startswith("UPDATE public.auth_account_invites SET revoked_at = now() WHERE accepted_at IS NULL AND revoked_at IS NULL AND expires_at <= now()"):
            username, email = params
            for inv in self._db.invites.values():
                if (
                    inv["accepted_at"] is None
                    and inv["revoked_at"] is None
                    and inv["expires_at"] <= now
                    and (inv["username"] == username or inv["email"] == email)
                ):
                    inv["revoked_at"] = now
            return

        if q.startswith("UPDATE public.auth_account_invites SET revoked_at = now() WHERE id = %s"):
            (invite_id,) = params
            inv = self._db.invites.get(invite_id)
            if inv and inv["accepted_at"] is None and inv["revoked_at"] is None:
                inv["revoked_at"] = now
                self._rows = [{"id": invite_id}]
            return

        if q.startswith("UPDATE public.auth_account_invites SET accepted_at = now()"):
            accepted_uid, invite_id = params
            inv = self._db.invites[invite_id]
            inv["accepted_at"] = now
            inv["accepted_user_id"] = accepted_uid
            return

        if q.startswith("UPDATE public.auth_account_invites SET token_hash = %s, expires_at = now()"):
            new_digest, ttl_hours, invite_id = params
            inv = self._db.invites[invite_id]
            inv["token_hash"] = bytes(new_digest)
            inv["expires_at"] = now + timedelta(hours=int(ttl_hours))
            self._rows = [dict(inv)]
            return

        if q.startswith("UPDATE public.auth_account_invites SET token_hash = %s, expires_at = %s"):
            prev_hash, prev_expires, invite_id = params
            inv = self._db.invites.get(invite_id)
            if inv and inv["accepted_at"] is None and inv["revoked_at"] is None:
                inv["token_hash"] = bytes(prev_hash)
                inv["expires_at"] = prev_expires
            return

        if q.startswith("INSERT INTO public.auth_account_invites"):
            invite_id, digest, username, display_name, email, role, invited_by, ttl_hours = params
            for inv in self._db.invites.values():
                if inv["accepted_at"] is None and inv["revoked_at"] is None:
                    if inv["username"] == username or inv["email"] == email:
                        raise psycopg.errors.UniqueViolation("duplicate active invite")
            row = {
                "id": invite_id,
                "token_hash": bytes(digest),
                "username": username,
                "display_name": display_name,
                "email": email,
                "role": role,
                "invited_by_user_id": invited_by,
                "created_at": now,
                "expires_at": now + timedelta(hours=int(ttl_hours)),
                "accepted_at": None,
                "accepted_user_id": None,
                "revoked_at": None,
            }
            self._db.invites[invite_id] = row
            self._rows = [dict(row)]
            return

        if q.startswith("DELETE FROM public.auth_account_invites WHERE id = %s"):
            (invite_id,) = params
            self._db.invites.pop(invite_id, None)
            return

        if q.startswith("DELETE FROM public.auth_account_invites"):
            return

        if q.startswith("DELETE FROM public.auth_oidc_states"):
            return

        raise NotImplementedError(f"Unhandled SQL in FakeAccountDB: {q}")


class TestAccountLifecycle(unittest.TestCase):
    ORIGIN = "http://127.0.0.1:3190"

    def setUp(self):
        self._saved_env = dict(os.environ)
        os.environ["AUTH_COOKIE_SECURE"] = "false"
        os.environ["AUTH_ALLOWED_ORIGINS"] = self.ORIGIN
        self.db = FakeAccountDB()
        self.admin = self.db.add_user(
            "rootadmin", "Root Admin", "operator", "Admin-Pass-1234!",
            can_manage_accounts=True, email="rootadmin@example.test", email_verified=True,
        )
        self.peer_admin = self.db.add_user(
            "peeradmin", "Peer Admin", "viewer", "PeerAdmin-Pass-1234!",
            can_manage_accounts=True, email="peeradmin@example.test", email_verified=True,
        )
        self.operator = self.db.add_user(
            "alice", "Alice Ops", "operator", "Alice-Pass-1234!",
            email="alice@example.test", email_verified=True,
        )
        self.viewer = self.db.add_user(
            "bob", "Bob Viewer", "viewer", "Bob-Pass-1234!",
        )
        self.disabled_user = self.db.add_user(
            "carol", "Carol Disabled", "viewer", "Carol-Pass-1234!",
            email="carol@example.test", email_verified=True, disabled=True,
        )

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _build_app(self, *, mail_enabled: bool = True):
        auth = AuthService(self.db.connect)
        auth.start()
        mailer = CaptureMailer(auth, enabled=mail_enabled, public_base_url=self.ORIGIN)
        mailer.start()
        accounts = AccountService(self.db.connect, auth, mailer)

        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        app.include_router(auth.router)
        app.include_router(accounts.router)

        @app.middleware("http")
        async def auth_gate(request: Request, call_next):
            response = auth.gate(request) or await call_next(request)
            if request.url.path.startswith("/api"):
                response.headers["Cache-Control"] = "no-store"
            return response

        return app, auth, mailer, accounts

    def _sign_in(self, app: FastAPI, username: str, password: str) -> tuple[dict, dict, str]:
        resp = asgi_call(
            app, "POST", "/api/session",
            headers={"Origin": self.ORIGIN},
            json_body={"username": username, "password": password},
        )
        return resp, {"stockroom_session": resp["cookies"].get("stockroom_session", "")}, (resp["json"] or {}).get("csrf_token", "")

    def test_route_dependencies_are_explicit(self):
        app, _, _, _ = self._build_app()

        def dep_names(dep):
            out = set()
            for sub in dep.dependencies:
                out.add(getattr(sub.call, "__name__", ""))
                out |= dep_names(sub)
            return out

        guards = {}
        for r in app.routes:
            if not getattr(r, "methods", None):
                continue
            names = dep_names(r.dependant)
            for m in r.methods - {"HEAD", "OPTIONS"}:
                guards[(m, r.path)] = names

        self.assertIn("require_viewer", guards[("POST", "/api/account/password")])
        self.assertIn("require_viewer", guards[("POST", "/api/account/email/verification-request")])
        for key in [
            ("GET", "/api/admin/accounts"),
            ("POST", "/api/admin/invites"),
            ("POST", "/api/admin/invites/{invite_id}/resend"),
            ("POST", "/api/admin/invites/{invite_id}/revoke"),
            ("PATCH", "/api/admin/accounts/{user_id}/role"),
            ("POST", "/api/admin/accounts/{user_id}/disable"),
            ("POST", "/api/admin/accounts/{user_id}/enable"),
            ("POST", "/api/admin/accounts/{user_id}/revoke-sessions"),
            ("POST", "/api/admin/accounts/{user_id}/unlock"),
        ]:
            self.assertIn("require_account_admin", guards[key], f"Missing require_account_admin on {key}")

    def test_auth_config_reflects_mail_state(self):
        app_off, _, _, _ = self._build_app(mail_enabled=False)
        r_off = asgi_call(app_off, "GET", "/api/auth/config")
        self.assertEqual(r_off["status"], 200)
        self.assertEqual(r_off["json"], {"mail_enabled": False, "password_reset_enabled": False})
        self.assertEqual(r_off["headers"].get("cache-control"), "no-store")

        app_on, _, _, _ = self._build_app(mail_enabled=True)
        r_on = asgi_call(app_on, "GET", "/api/auth/config")
        self.assertEqual(r_on["status"], 200)
        self.assertEqual(r_on["json"], {"mail_enabled": True, "password_reset_enabled": True})

    def test_change_password_rotates_session_and_revokes_others(self):
        app, _, _, _ = self._build_app()
        r1, cookies1, csrf1 = self._sign_in(app, "alice", "Alice-Pass-1234!")
        r2, cookies2, _ = self._sign_in(app, "alice", "Alice-Pass-1234!")
        self.assertEqual(r1["status"], 200)
        self.assertEqual(r2["status"], 200)

        # Policy failure does not touch sessions
        bad_pol = asgi_call(
            app, "POST", "/api/account/password",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": csrf1},
            cookies=cookies1,
            json_body={"current_password": "Alice-Pass-1234!", "new_password": "short"},
        )
        self.assertEqual(bad_pol["status"], 422)

        # Wrong current password -> 400
        wrong = asgi_call(
            app, "POST", "/api/account/password",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": csrf1},
            cookies=cookies1,
            json_body={"current_password": "Wrong-Password-999!", "new_password": "Alice-New-Pass-5678!"},
        )
        self.assertEqual(wrong["status"], 400)

        # Valid change rotates current session and revokes both old sessions
        ok = asgi_call(
            app, "POST", "/api/account/password",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": csrf1},
            cookies=cookies1,
            json_body={"current_password": "Alice-Pass-1234!", "new_password": "Alice-New-Pass-5678!"},
        )
        self.assertEqual(ok["status"], 200)
        new_cookie = ok["cookies"]["stockroom_session"]
        self.assertNotEqual(new_cookie, cookies1["stockroom_session"])
        self.assertNotEqual(ok["json"]["csrf_token"], csrf1)

        # Old sessions are dead; rotated session works
        self.assertEqual(asgi_call(app, "GET", "/api/session", cookies=cookies1)["status"], 401)
        self.assertEqual(asgi_call(app, "GET", "/api/session", cookies=cookies2)["status"], 401)
        self.assertEqual(asgi_call(app, "GET", "/api/session", cookies={"stockroom_session": new_cookie})["status"], 200)

        # Old password fails, new password works
        self.assertEqual(self._sign_in(app, "alice", "Alice-Pass-1234!")[0]["status"], 401)
        self.assertEqual(self._sign_in(app, "alice", "Alice-New-Pass-5678!")[0]["status"], 200)

    def test_email_verification_and_verified_email_login_with_shared_throttle(self):
        app, _, mailer, _ = self._build_app()
        _, bob_cookies, bob_csrf = self._sign_in(app, "bob", "Bob-Pass-1234!")

        # Requesting an email already owned by alice returns generic 202 and sends nothing
        conflict_req = asgi_call(
            app, "POST", "/api/account/email/verification-request",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": bob_csrf},
            cookies=bob_cookies,
            json_body={"email": "ALICE@example.test"},
        )
        self.assertEqual(conflict_req["status"], 202)
        self.assertEqual(len(mailer.sent), 0)

        # Delivery failure rolls back token and returns 503
        mailer.fail_next = True
        fail_req = asgi_call(
            app, "POST", "/api/account/email/verification-request",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": bob_csrf},
            cookies=bob_cookies,
            json_body={"email": "bob@example.test"},
        )
        self.assertEqual(fail_req["status"], 503)
        self.assertEqual(len(self.db.action_tokens), 0)

        # Legitimate verification request
        ok_req = asgi_call(
            app, "POST", "/api/account/email/verification-request",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": bob_csrf},
            cookies=bob_cookies,
            json_body={"email": "Bob@Example.Test"},
        )
        self.assertEqual(ok_req["status"], 202)
        self.assertEqual(len(mailer.sent), 1)
        token = extract_fragment_token(mailer.sent[0]["body"], "verify-email")

        # Cannot log in by email before verification completes
        self.assertEqual(self._sign_in(app, "bob@example.test", "Bob-Pass-1234!")[0]["status"], 401)

        # Confirm email via POST (Origin required, no session required)
        no_origin = asgi_call(app, "POST", "/api/auth/email/verify", json_body={"token": token})
        self.assertEqual(no_origin["status"], 403)
        verified = asgi_call(
            app, "POST", "/api/auth/email/verify",
            headers={"Origin": self.ORIGIN},
            json_body={"token": token},
        )
        self.assertEqual(verified["status"], 200)
        self.assertEqual(verified["json"]["email"], "bob@example.test")

        # Replay fails
        replay = asgi_call(
            app, "POST", "/api/auth/email/verify",
            headers={"Origin": self.ORIGIN},
            json_body={"token": token},
        )
        self.assertEqual(replay["status"], 400)

        # Now bob can log in with verified email (case-insensitive)
        email_login, _, _ = self._sign_in(app, "BOB@example.test", "Bob-Pass-1234!")
        self.assertEqual(email_login["status"], 200)
        self.assertEqual(email_login["json"]["user"]["username"], "bob")
        self.assertEqual(email_login["json"]["user"]["email"], "bob@example.test")
        self.assertTrue(email_login["json"]["user"]["email_verified"])

        # Shared per-account throttle: 3 failures via username + 2 via verified email -> locked on BOTH
        for _ in range(3):
            self.assertEqual(self._sign_in(app, "bob", "Wrong-Pass-1234!")[0]["status"], 401)
        for _ in range(2):
            self.assertEqual(self._sign_in(app, "bob@example.test", "Wrong-Pass-1234!")[0]["status"], 401)
        locked_user = self._sign_in(app, "bob", "Bob-Pass-1234!")[0]
        locked_email = self._sign_in(app, "bob@example.test", "Bob-Pass-1234!")[0]
        self.assertEqual(locked_user["status"], 429)
        self.assertEqual(locked_email["status"], 429)
        self.assertIn("retry-after", locked_user["headers"])

    def test_password_reset_generic_responses_and_full_revocation(self):
        app_off, _, _, _ = self._build_app(mail_enabled=False)
        r_disabled = asgi_call(
            app_off, "POST", "/api/auth/password-reset/request",
            headers={"Origin": self.ORIGIN},
            json_body={"email": "alice@example.test"},
        )
        self.assertEqual(r_disabled["status"], 404)

        app, _, mailer, _ = self._build_app(mail_enabled=True)
        _, alice_cookies, _ = self._sign_in(app, "alice", "Alice-Pass-1234!")

        # Unknown, disabled, and SMTP failure all return identical 202
        r_unknown = asgi_call(
            app, "POST", "/api/auth/password-reset/request",
            headers={"Origin": self.ORIGIN},
            json_body={"email": "nobody@example.test"},
        )
        r_disabled_acct = asgi_call(
            app, "POST", "/api/auth/password-reset/request",
            headers={"Origin": self.ORIGIN},
            json_body={"email": "carol@example.test"},
        )
        self.assertEqual(r_unknown["status"], 202)
        self.assertEqual(r_disabled_acct["status"], 202)
        self.assertEqual(r_unknown["json"], r_disabled_acct["json"])
        self.assertEqual(len(mailer.sent), 0)

        mailer.fail_next = True
        r_smtp_err = asgi_call(
            app, "POST", "/api/auth/password-reset/request",
            headers={"Origin": self.ORIGIN},
            json_body={"email": "alice@example.test"},
        )
        self.assertEqual(r_smtp_err["status"], 202)
        self.assertEqual(r_smtp_err["json"], r_unknown["json"])
        self.assertEqual(len(self.db.action_tokens), 0)

        # Real reset request
        r_ok = asgi_call(
            app, "POST", "/api/auth/password-reset/request",
            headers={"Origin": self.ORIGIN},
            json_body={"email": "alice@example.test"},
        )
        self.assertEqual(r_ok["status"], 202)
        self.assertEqual(len(mailer.sent), 1)
        token = extract_fragment_token(mailer.sent[0]["body"], "reset-password")

        # Policy failure (422) does NOT consume the token
        weak = asgi_call(
            app, "POST", "/api/auth/password-reset/confirm",
            headers={"Origin": self.ORIGIN},
            json_body={"token": token, "new_password": "alice"},
        )
        self.assertEqual(weak["status"], 422)
        self.assertEqual(len(self.db.action_tokens), 1)

        # Confirm reset: revokes all Stockroom sessions, clears cookie, does not auto-login
        done = asgi_call(
            app, "POST", "/api/auth/password-reset/confirm",
            headers={"Origin": self.ORIGIN},
            cookies=alice_cookies,
            json_body={"token": token, "new_password": "Alice-Reset-Pass-9876!"},
        )
        self.assertEqual(done["status"], 200)
        self.assertTrue(any("max-age=0" in sc.lower() for sc in done["set_cookies"]))
        self.assertEqual(asgi_call(app, "GET", "/api/session", cookies=alice_cookies)["status"], 401)

        # Replay fails
        replay = asgi_call(
            app, "POST", "/api/auth/password-reset/confirm",
            headers={"Origin": self.ORIGIN},
            json_body={"token": token, "new_password": "Alice-Another-Pass-9999!"},
        )
        self.assertEqual(replay["status"], 400)

        # New password works, old does not
        self.assertEqual(self._sign_in(app, "alice", "Alice-Pass-1234!")[0]["status"], 401)
        self.assertEqual(self._sign_in(app, "alice", "Alice-Reset-Pass-9876!")[0]["status"], 200)

    def test_invite_onboarding_resend_revoke_and_admin_boundaries(self):
        app, _, mailer, _ = self._build_app(mail_enabled=True)
        _, admin_cookies, admin_csrf = self._sign_in(app, "rootadmin", "Admin-Pass-1234!")
        _, op_cookies, op_csrf = self._sign_in(app, "alice", "Alice-Pass-1234!")

        # Non-account-admin operator is forbidden from admin routes
        self.assertEqual(
            asgi_call(app, "GET", "/api/admin/accounts", cookies=op_cookies)["status"],
            403,
        )
        self.assertEqual(
            asgi_call(
                app, "POST", "/api/admin/invites",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": op_csrf},
                cookies=op_cookies,
                json_body={"username": "newbie", "display_name": "Newbie", "email": "new@example.test", "role": "viewer"},
            )["status"],
            403,
        )

        # Admin cannot edit self or peer account admin
        for target_id in (self.admin["id"], self.peer_admin["id"]):
            self.assertEqual(
                asgi_call(
                    app, "PATCH", f"/api/admin/accounts/{target_id}/role",
                    headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                    cookies=admin_cookies,
                    json_body={"role": "viewer"},
                )["status"],
                403,
            )
            self.assertEqual(
                asgi_call(
                    app, "POST", f"/api/admin/accounts/{target_id}/disable",
                    headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                    cookies=admin_cookies,
                )["status"],
                403,
            )

        # Admin invites new user; no app_users row yet
        inv_resp = asgi_call(
            app, "POST", "/api/admin/invites",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
            json_body={"username": "dave", "display_name": "Dave New", "email": "dave@example.test", "role": "operator"},
        )
        self.assertEqual(inv_resp["status"], 201)
        invite_id = inv_resp["json"]["id"]
        self.assertFalse(any(u["username"] == "dave" for u in self.db.users.values()))
        token1 = extract_fragment_token(mailer.sent[-1]["body"], "accept-invite")

        # Resend rotates token (and rolls back on SMTP failure)
        mailer.fail_next = True
        resend_fail = asgi_call(
            app, "POST", f"/api/admin/invites/{invite_id}/resend",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
        )
        self.assertEqual(resend_fail["status"], 503)
        # token1 still valid after failed resend
        self.assertEqual(
            asgi_call(app, "POST", "/api/auth/invites/inspect", headers={"Origin": self.ORIGIN}, json_body={"token": token1})["status"],
            200,
        )

        # Real resend invalidates token1 and issues token2
        resend_ok = asgi_call(
            app, "POST", f"/api/admin/invites/{invite_id}/resend",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
        )
        self.assertEqual(resend_ok["status"], 200)
        token2 = extract_fragment_token(mailer.sent[-1]["body"], "accept-invite")
        self.assertNotEqual(token1, token2)
        self.assertEqual(
            asgi_call(app, "POST", "/api/auth/invites/inspect", headers={"Origin": self.ORIGIN}, json_body={"token": token1})["status"],
            400,
        )
        insp = asgi_call(app, "POST", "/api/auth/invites/inspect", headers={"Origin": self.ORIGIN}, json_body={"token": token2})
        self.assertEqual(insp["status"], 200)
        self.assertEqual(insp["json"]["username"], "dave")
        self.assertEqual(insp["json"]["role"], "operator")

        # Weak password returns 422 without consuming invite
        weak_acc = asgi_call(
            app, "POST", "/api/auth/invites/accept",
            headers={"Origin": self.ORIGIN},
            json_body={"token": token2, "password": "dave"},
        )
        self.assertEqual(weak_acc["status"], 422)

        # Accept invite creates durable user with can_manage_accounts=False, verified email, and signs them in
        acc = asgi_call(
            app, "POST", "/api/auth/invites/accept",
            headers={"Origin": self.ORIGIN},
            json_body={"token": token2, "password": "Dave-Secure-Pass-1234!"},
        )
        self.assertEqual(acc["status"], 201)
        self.assertEqual(acc["json"]["user"]["username"], "dave")
        self.assertEqual(acc["json"]["user"]["role"], "operator")
        self.assertFalse(acc["json"]["user"]["can_manage_accounts"])
        self.assertTrue(acc["json"]["user"]["email_verified"])
        dave_cookies = {"stockroom_session": acc["cookies"]["stockroom_session"]}
        self.assertEqual(asgi_call(app, "GET", "/api/session", cookies=dave_cookies)["status"], 200)

        # Replay fails
        self.assertEqual(
            asgi_call(
                app, "POST", "/api/auth/invites/accept",
                headers={"Origin": self.ORIGIN},
                json_body={"token": token2, "password": "Dave-Another-Pass-1234!"},
            )["status"],
            400,
        )

        # Admin role change revokes dave's active session
        dave_id = acc["json"]["user"]["id"]
        role_ch = asgi_call(
            app, "PATCH", f"/api/admin/accounts/{dave_id}/role",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
            json_body={"role": "viewer"},
        )
        self.assertEqual(role_ch["status"], 200)
        self.assertEqual(role_ch["json"]["sessions_revoked"], 1)
        self.assertEqual(asgi_call(app, "GET", "/api/session", cookies=dave_cookies)["status"], 401)

        # Revoke invite frees username/email
        inv2 = asgi_call(
            app, "POST", "/api/admin/invites",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
            json_body={"username": "erin", "display_name": "Erin", "email": "erin@example.test", "role": "viewer"},
        )
        self.assertEqual(inv2["status"], 201)
        rev = asgi_call(
            app, "POST", f"/api/admin/invites/{inv2['json']['id']}/revoke",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
        )
        self.assertEqual(rev["status"], 200)
        inv2_re = asgi_call(
            app, "POST", "/api/admin/invites",
            headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
            cookies=admin_cookies,
            json_body={"username": "erin", "display_name": "Erin", "email": "erin@example.test", "role": "viewer"},
        )
        self.assertEqual(inv2_re["status"], 201)

        # Admin disable, enable, unlock
        self.assertEqual(
            asgi_call(
                app, "POST", f"/api/admin/accounts/{dave_id}/disable",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
            )["status"],
            200,
        )
        self.assertEqual(self._sign_in(app, "dave", "Dave-Secure-Pass-1234!")[0]["status"], 401)
        self.assertEqual(
            asgi_call(
                app, "POST", f"/api/admin/accounts/{dave_id}/enable",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
            )["status"],
            200,
        )
        self.assertEqual(
            asgi_call(
                app, "POST", f"/api/admin/accounts/{dave_id}/unlock",
                headers={"Origin": self.ORIGIN, "X-CSRF-Token": admin_csrf},
                cookies=admin_cookies,
            )["status"],
            200,
        )


if __name__ == "__main__":
    unittest.main()
