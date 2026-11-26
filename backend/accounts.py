"""Account lifecycle, self-service password/email flows, and browser account-admin routes.

Security boundaries:
  - Browser account management requires the CLI-bootstrapped capability `can_manage_accounts=true`
    (`require_account_admin`), strictly separate from inventory `viewer`/`operator` roles.
  - Account admins cannot grant/revoke `can_manage_accounts`, cannot modify themselves, and cannot
    modify peer `can_manage_accounts=true` accounts (enforced both in SQL grants and API guards).
  - Invites are stored in `public.auth_account_invites` as SHA-256 token digests; no `app_users`
    row exists until the recipient sets their own password and accepts the invite atomically.
  - Email verification and password reset use single-use SHA-256 tokens in `public.auth_action_tokens`
    bound to `user_password_changed_at`, consumed via `DELETE ... RETURNING` over Origin-gated POST
    (never GET).
  - Password changes and resets advance `password_changed_at` strictly monotonically via
    `GREATEST(clock_timestamp(), password_changed_at + interval '1 microsecond')`, revoke all other
    (or all, on reset) Stockroom sessions, and delete pending action tokens in one transaction.
  - Password hashing runs outside database row locks.
"""
import hashlib
import re
import secrets
from typing import Literal

import psycopg
from access_sync import AccessSyncError, AccessSyncWorker
from auth import (
    AuthService,
    AuthUser,
    EMAIL_MAX_LENGTH,
    HashBusy,
    MAX_PASSWORD_LENGTH,
    SessionInfo,
    USERNAME_RE,
    hash_password,
    normalize_email,
    password_problem,
    throttle_key,
    token_digest,
    verify_password,
)
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from mailer import MailDeliveryError, MailService
from pydantic import BaseModel, ConfigDict, Field
from session_revocation import SessionRevocationService, fetch_user_oidc_identities

INVITE_ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")

ACTION_WINDOW_SECONDS = 15 * 60
ACTION_LOCK_SECONDS = 15 * 60

GENERIC_VERIFY_REQUEST_MSG = "If this email address is eligible, a verification link has been sent."
GENERIC_RESET_REQUEST_MSG = "If an active account with that verified email exists, a password reset link has been sent."
INVALID_TOKEN_MSG = "This link is invalid or has expired."


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _clean_display_name(raw: str) -> str:
    cleaned = raw.strip()
    if not (1 <= len(cleaned) <= 100) or _has_control_chars(cleaned):
        raise HTTPException(status_code=422, detail="Display name must be 1 to 100 characters without control characters")
    return cleaned


class ChangePasswordBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    new_password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class EmailVerificationRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=EMAIL_MAX_LENGTH)


class TokenBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=16, max_length=256)


class PasswordResetRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=EMAIL_MAX_LENGTH)


class PasswordResetConfirmBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class AcceptInviteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=16, max_length=256)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class CreateInviteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=64)
    display_name: str = Field(min_length=1, max_length=100)
    email: str = Field(min_length=3, max_length=EMAIL_MAX_LENGTH)
    role: Literal["viewer", "operator"]


class UpdateRoleBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["viewer", "operator"]


class AccountService:
    """Owns account self-service, invite onboarding, password reset, and browser account-admin routes."""

    def __init__(
        self,
        connect,
        auth_service: AuthService,
        mail_service: MailService,
        revocation_service: SessionRevocationService | None = None,
        access_sync_worker: AccessSyncWorker | None = None,
    ):
        self._connect = connect
        self._auth = auth_service
        self._mailer = mail_service
        self._revoker = revocation_service
        self._access_sync = access_sync_worker
        self.router = APIRouter()

        viewer_dep = Depends(auth_service.require_viewer)
        admin_dep = Depends(auth_service.require_account_admin)

        def _change_password(body: ChangePasswordBody, user: AuthUser = viewer_dep):
            return self.change_password(body, user)

        def _request_email_verification(body: EmailVerificationRequestBody, user: AuthUser = viewer_dep):
            return self.request_email_verification(body, user)

        def _list_accounts(admin: AuthUser = admin_dep):
            return self.list_accounts(admin)

        def _create_invite(body: CreateInviteBody, admin: AuthUser = admin_dep):
            return self.create_invite(body, admin)

        def _resend_invite(invite_id: str, admin: AuthUser = admin_dep):
            return self.resend_invite(invite_id, admin)

        def _revoke_invite(invite_id: str, admin: AuthUser = admin_dep):
            return self.revoke_invite(invite_id, admin)

        def _update_account_role(user_id: int, body: UpdateRoleBody, admin: AuthUser = admin_dep):
            return self.update_account_role(user_id, body, admin)

        def _disable_account(user_id: int, admin: AuthUser = admin_dep):
            return self.disable_account(user_id, admin)

        def _enable_account(user_id: int, admin: AuthUser = admin_dep):
            return self.enable_account(user_id, admin)

        def _revoke_account_sessions(user_id: int, admin: AuthUser = admin_dep):
            return self.revoke_account_sessions(user_id, admin)

        def _unlock_account(user_id: int, admin: AuthUser = admin_dep):
            return self.unlock_account(user_id, admin)

        def _trigger_access_sync(admin: AuthUser = admin_dep):
            return self.trigger_access_sync(admin)

        self.router.add_api_route("/api/auth/config", self.auth_config, methods=["GET"])
        self.router.add_api_route(
            "/api/account/password",
            _change_password,
            methods=["POST"],
            response_model=SessionInfo,
        )
        self.router.add_api_route(
            "/api/account/email/verification-request",
            _request_email_verification,
            methods=["POST"],
            status_code=202,
        )
        self.router.add_api_route("/api/auth/email/verify", self.verify_email, methods=["POST"])
        self.router.add_api_route(
            "/api/auth/password-reset/request",
            self.request_password_reset,
            methods=["POST"],
            status_code=202,
        )
        self.router.add_api_route("/api/auth/password-reset/confirm", self.confirm_password_reset, methods=["POST"])
        self.router.add_api_route("/api/auth/invites/inspect", self.inspect_invite, methods=["POST"])
        self.router.add_api_route(
            "/api/auth/invites/accept",
            self.accept_invite,
            methods=["POST"],
            status_code=201,
            response_model=SessionInfo,
        )

        self.router.add_api_route("/api/admin/accounts", _list_accounts, methods=["GET"])
        self.router.add_api_route("/api/admin/invites", _create_invite, methods=["POST"], status_code=201)
        self.router.add_api_route("/api/admin/invites/{invite_id}/resend", _resend_invite, methods=["POST"])
        self.router.add_api_route("/api/admin/invites/{invite_id}/revoke", _revoke_invite, methods=["POST"])
        self.router.add_api_route("/api/admin/accounts/{user_id}/role", _update_account_role, methods=["PATCH"])
        self.router.add_api_route("/api/admin/accounts/{user_id}/disable", _disable_account, methods=["POST"])
        self.router.add_api_route("/api/admin/accounts/{user_id}/enable", _enable_account, methods=["POST"])
        self.router.add_api_route("/api/admin/accounts/{user_id}/revoke-sessions", _revoke_account_sessions, methods=["POST"])
        self.router.add_api_route("/api/admin/accounts/{user_id}/unlock", _unlock_account, methods=["POST"])
        self.router.add_api_route("/api/admin/access-sync", _trigger_access_sync, methods=["POST"])

    # ---- throttling helpers --------------------------------------------------------------

    def _consume_quota(self, buckets: list[tuple[str, str, int]]) -> int | None:
        """Atomically check and increment quota buckets in sorted order.

        Each bucket is (scope, key, max_attempts). Returns retry_after seconds if any bucket
        is locked or exceeds max_attempts, otherwise None. Commits before returning.
        """
        ordered = sorted(set(buckets), key=lambda item: (item[0], item[1]))
        retry_after = None
        with self._connect() as connection:
            with connection.cursor() as cursor:
                states = []
                for scope, key, limit in ordered:
                    cursor.execute(
                        """INSERT INTO public.auth_action_throttle AS t (scope, throttle_key, attempt_count, window_started_at)
                        VALUES (%s, %s, 0, now())
                        ON CONFLICT (scope, throttle_key) DO UPDATE SET attempt_count = t.attempt_count
                        RETURNING t.attempt_count,
                                  (t.window_started_at <= now() - make_interval(secs => %s::double precision)) AS window_expired,
                                  (t.locked_until IS NOT NULL AND t.locked_until > now()) AS locked,
                                  GREATEST(1, CEIL(EXTRACT(EPOCH FROM (t.locked_until - now()))))::int AS retry_after""",
                        (scope, key, ACTION_WINDOW_SECONDS),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        raise HTTPException(status_code=503, detail="Service is busy. Try again shortly.")
                    states.append((scope, key, limit, row))

                locked = [row["retry_after"] for _, _, _, row in states if row["locked"]]
                if locked:
                    retry_after = max(locked)
                else:
                    exceeded = False
                    for scope, key, limit, row in states:
                        next_count = 1 if row["window_expired"] else row["attempt_count"] + 1
                        if next_count > limit:
                            exceeded = True
                            cursor.execute(
                                """UPDATE public.auth_action_throttle
                                SET attempt_count = 0, window_started_at = now(),
                                    locked_until = now() + make_interval(secs => %s::double precision)
                                WHERE scope = %s AND throttle_key = %s""",
                                (ACTION_LOCK_SECONDS, scope, key),
                            )
                    if exceeded:
                        retry_after = ACTION_LOCK_SECONDS
                    else:
                        for scope, key, _, row in states:
                            next_count = 1 if row["window_expired"] else row["attempt_count"] + 1
                            cursor.execute(
                                """UPDATE public.auth_action_throttle
                                SET attempt_count = %s, locked_until = NULL,
                                    window_started_at = CASE WHEN %s THEN now() ELSE window_started_at END
                                WHERE scope = %s AND throttle_key = %s""",
                                (next_count, bool(row["window_expired"] or row["attempt_count"] == 0), scope, key),
                            )
        return retry_after

    def _check_locked(self, scope: str, key: str) -> int | None:
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT GREATEST(1, CEIL(EXTRACT(EPOCH FROM (locked_until - now()))))::int AS retry_after
                    FROM public.auth_action_throttle
                    WHERE scope = %s AND throttle_key = %s AND locked_until IS NOT NULL AND locked_until > now()""",
                    (scope, key),
                )
                row = cursor.fetchone()
                return row["retry_after"] if row is not None else None

    def _record_failure(self, scope: str, key: str, max_failures: int) -> None:
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """INSERT INTO public.auth_action_throttle AS t (scope, throttle_key, attempt_count, window_started_at)
                    VALUES (%s, %s, 0, now())
                    ON CONFLICT (scope, throttle_key) DO UPDATE SET attempt_count = t.attempt_count
                    RETURNING t.attempt_count,
                              (t.window_started_at <= now() - make_interval(secs => %s::double precision)) AS window_expired""",
                    (scope, key, ACTION_WINDOW_SECONDS),
                )
                row = cursor.fetchone()
                if row is None:
                    return
                count = 1 if row["window_expired"] else row["attempt_count"] + 1
                if count >= max_failures:
                    cursor.execute(
                        """UPDATE public.auth_action_throttle
                        SET attempt_count = 0, window_started_at = now(),
                            locked_until = now() + make_interval(secs => %s::double precision)
                        WHERE scope = %s AND throttle_key = %s""",
                        (ACTION_LOCK_SECONDS, scope, key),
                    )
                else:
                    cursor.execute(
                        """UPDATE public.auth_action_throttle
                        SET attempt_count = %s, locked_until = NULL,
                            window_started_at = CASE WHEN %s THEN now() ELSE window_started_at END
                        WHERE scope = %s AND throttle_key = %s""",
                        (count, bool(row["window_expired"] or row["attempt_count"] == 0), scope, key),
                    )

    @staticmethod
    def _raise_throttled(retry_after: int) -> None:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    @staticmethod
    def _lock_manageable_target(cursor, admin: AuthUser, user_id: int) -> dict:
        cursor.execute(
            """SELECT id, username, display_name, role, disabled, can_manage_accounts, email, email_verified_at
            FROM public.app_users
            WHERE id = %s FOR UPDATE""",
            (user_id,),
        )
        target = cursor.fetchone()
        if target is None:
            raise HTTPException(status_code=404, detail="Account not found")
        if target["id"] == admin.id:
            raise HTTPException(status_code=403, detail="You cannot modify your own account here")
        if target["can_manage_accounts"]:
            raise HTTPException(status_code=403, detail="Account administrators must be managed via the CLI")
        return target

    def _fetch_revocation_identities(self, cursor, user_id: int) -> list[tuple[str, str]]:
        if self._revoker is None or not self._revoker.enabled:
            return []
        return fetch_user_oidc_identities(cursor, user_id)

    def _notify_revocation(self, event: str, identities: list[tuple[str, str]]) -> None:
        if identities and self._revoker is not None:
            self._revoker.revoke_identities(event=event, identities=identities)

    def _notify_access_sync(self) -> None:
        if self._access_sync is not None:
            try:
                self._access_sync.notify()
            except Exception:
                pass

    # ---- public / anonymous config -------------------------------------------------------

    def auth_config(self):
        enabled = self._mailer.enabled
        return {"mail_enabled": enabled, "password_reset_enabled": enabled}

    # ---- signed-in self-service ----------------------------------------------------------

    def change_password(self, body: ChangePasswordBody, user: AuthUser):
        problem = password_problem(body.new_password, username=user.username, email=user.email)
        if problem is not None:
            raise HTTPException(status_code=422, detail=problem)

        throttle_id = f"u:{user.id}"
        retry_after = self._check_locked("password_change", throttle_id)
        if retry_after is not None:
            self._raise_throttled(retry_after)

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, username, display_name, role, password_hash, disabled, password_changed_at,
                              can_manage_accounts, email, email_verified_at
                    FROM public.app_users WHERE id = %s""",
                    (user.id,),
                )
                account = cursor.fetchone()

        if account is None or account["disabled"]:
            raise HTTPException(status_code=401, detail="Sign in required")

        try:
            current_ok = verify_password(account["password_hash"], body.current_password)
        except HashBusy:
            raise HTTPException(status_code=503, detail="Password check is busy. Try again shortly.") from None

        if not current_ok:
            self._record_failure("password_change", throttle_id, max_failures=5)
            raise HTTPException(status_code=400, detail="Current password is incorrect")

        if body.new_password == body.current_password:
            raise HTTPException(status_code=422, detail="New password must be different from your current password")

        try:
            new_hash = hash_password(body.new_password)
        except HashBusy:
            raise HTTPException(status_code=503, detail="Password update is busy. Try again shortly.") from None

        identities: list[tuple[str, str]] = []
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, disabled, password_changed_at
                    FROM public.app_users WHERE id = %s FOR UPDATE""",
                    (user.id,),
                )
                locked_account = cursor.fetchone()
                if (
                    locked_account is None
                    or locked_account["disabled"]
                    or locked_account["password_changed_at"] != account["password_changed_at"]
                ):
                    raise HTTPException(status_code=401, detail="Sign in required")

                cursor.execute(
                    """UPDATE public.app_users
                    SET password_hash = %s,
                        password_changed_at = GREATEST(clock_timestamp(), password_changed_at + interval '1 microsecond')
                    WHERE id = %s
                    RETURNING id, username, display_name, role, can_manage_accounts,
                              email, email_verified_at, password_changed_at""",
                    (new_hash, user.id),
                )
                updated = cursor.fetchone()
                cursor.execute("DELETE FROM public.auth_sessions WHERE user_id = %s", (user.id,))
                cursor.execute("DELETE FROM public.auth_action_tokens WHERE user_id = %s", (user.id,))
                cursor.execute(
                    """DELETE FROM public.auth_action_throttle
                    WHERE scope = 'password_change' AND throttle_key = %s""",
                    (throttle_id,),
                )
                issued = self._auth.issue_session_for_account(cursor, updated, old_digest=None)
                if issued is None:
                    raise HTTPException(status_code=503, detail="Could not rotate session")
                identities = self._fetch_revocation_identities(cursor, user.id)

        self._notify_revocation("password_changed", identities)
        token, rotated_user = issued
        self._auth.trigger_cleanup()
        response = JSONResponse(rotated_user.public())
        response.headers.append("Set-Cookie", self._auth.session_cookie_header(token))
        return response

    def request_email_verification(self, body: EmailVerificationRequestBody, user: AuthUser):
        if not self._mailer.enabled:
            raise HTTPException(status_code=503, detail="Email delivery is not configured")

        target_email = normalize_email(body.email)
        if target_email is None:
            raise HTTPException(status_code=422, detail="Enter a valid email address")

        retry_after = self._consume_quota([
            ("email_verify_req", f"u:{user.id}", 3),
            ("email_verify_req", _sha256_hex(target_email), 3),
        ])
        if retry_after is not None:
            self._raise_throttled(retry_after)

        raw_token = secrets.token_urlsafe(32)
        digest = token_digest(raw_token)
        ttl_minutes = self._mailer.settings.email_verify_ttl_minutes
        should_send = False
        display_name = user.display_name
        username = user.username

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, username, display_name, email, email_verified_at, disabled, password_changed_at
                    FROM public.app_users WHERE id = %s FOR UPDATE""",
                    (user.id,),
                )
                account = cursor.fetchone()
                if account is None or account["disabled"]:
                    raise HTTPException(status_code=401, detail="Sign in required")
                if account["email"] == target_email and account["email_verified_at"] is not None:
                    return JSONResponse(status_code=202, content={"detail": GENERIC_VERIFY_REQUEST_MSG})

                # Do not disclose whether another user already owns this verified email address.
                cursor.execute(
                    """SELECT id FROM public.app_users
                    WHERE email = %s AND email_verified_at IS NOT NULL AND id <> %s""",
                    (target_email, user.id),
                )
                if cursor.fetchone() is not None:
                    return JSONResponse(status_code=202, content={"detail": GENERIC_VERIFY_REQUEST_MSG})

                cursor.execute(
                    "DELETE FROM public.auth_action_tokens WHERE user_id = %s AND purpose = 'email_verify'",
                    (user.id,),
                )
                cursor.execute(
                    """INSERT INTO public.auth_action_tokens
                           (token_hash, purpose, user_id, target_email, user_password_changed_at, expires_at)
                    VALUES (%s, 'email_verify', %s, %s, %s, now() + make_interval(mins => %s))""",
                    (digest, user.id, target_email, account["password_changed_at"], ttl_minutes),
                )
                display_name = account["display_name"]
                username = account["username"]
                should_send = True

        if should_send:
            try:
                self._mailer.send_email_verification(
                    to_email=target_email,
                    display_name=display_name,
                    username=username,
                    token=raw_token,
                )
            except MailDeliveryError:
                with self._connect() as connection:
                    with connection.cursor() as cursor:
                        cursor.execute("DELETE FROM public.auth_action_tokens WHERE token_hash = %s", (digest,))
                raise HTTPException(status_code=503, detail="Unable to send verification email right now") from None

        return JSONResponse(status_code=202, content={"detail": GENERIC_VERIFY_REQUEST_MSG})

    def verify_email(self, body: TokenBody):
        retry_after = self._check_locked("email_verify_confirm", "global")
        if retry_after is not None:
            self._raise_throttled(retry_after)

        digest = token_digest(body.token.strip())
        invalid = False
        conflict = False
        verified_email = None

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """DELETE FROM public.auth_action_tokens
                    WHERE token_hash = %s AND purpose = 'email_verify' AND expires_at > now()
                    RETURNING user_id, target_email, user_password_changed_at""",
                    (digest,),
                )
                consumed = cursor.fetchone()
                if consumed is None:
                    invalid = True
                else:
                    cursor.execute(
                        """SELECT id, disabled, password_changed_at
                        FROM public.app_users WHERE id = %s FOR UPDATE""",
                        (consumed["user_id"],),
                    )
                    account = cursor.fetchone()
                    if (
                        account is None
                        or account["disabled"]
                        or account["password_changed_at"] != consumed["user_password_changed_at"]
                    ):
                        invalid = True
                    else:
                        try:
                            with connection.transaction():
                                cursor.execute(
                                    """UPDATE public.app_users
                                    SET email = %s, email_verified_at = now()
                                    WHERE id = %s""",
                                    (consumed["target_email"], account["id"]),
                                )
                        except psycopg.errors.UniqueViolation:
                            conflict = True
                        else:
                            cursor.execute(
                                "DELETE FROM public.auth_action_tokens WHERE user_id = %s AND purpose = 'email_verify'",
                                (account["id"],),
                            )
                            verified_email = consumed["target_email"]

        if invalid:
            self._record_failure("email_verify_confirm", "global", max_failures=10)
            raise HTTPException(status_code=400, detail=INVALID_TOKEN_MSG)
        if conflict:
            raise HTTPException(status_code=409, detail="This email address is already linked to another account")

        self._notify_access_sync()
        return {"detail": "Email address verified", "email": verified_email}

    # ---- anonymous password reset --------------------------------------------------------

    def request_password_reset(self, body: PasswordResetRequestBody):
        if not self._mailer.enabled:
            raise HTTPException(status_code=404, detail="Password reset is not enabled")

        email = normalize_email(body.email)
        if email is None:
            raise HTTPException(status_code=422, detail="Enter a valid email address")

        global_retry = self._consume_quota([("password_reset_req", "global", 60)])
        if global_retry is not None:
            self._raise_throttled(global_retry)

        per_email_retry = self._consume_quota([("password_reset_req", _sha256_hex(email), 3)])
        if per_email_retry is not None:
            return JSONResponse(status_code=202, content={"detail": GENERIC_RESET_REQUEST_MSG})

        raw_token = secrets.token_urlsafe(32)
        digest = token_digest(raw_token)
        ttl_minutes = self._mailer.settings.password_reset_ttl_minutes
        account_to_mail = None

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, username, display_name, email, disabled, password_changed_at
                    FROM public.app_users
                    WHERE email = %s AND email_verified_at IS NOT NULL
                    FOR UPDATE""",
                    (email,),
                )
                account = cursor.fetchone()
                if account is not None and not account["disabled"]:
                    cursor.execute(
                        "DELETE FROM public.auth_action_tokens WHERE user_id = %s AND purpose = 'password_reset'",
                        (account["id"],),
                    )
                    cursor.execute(
                        """INSERT INTO public.auth_action_tokens
                               (token_hash, purpose, user_id, target_email, user_password_changed_at, expires_at)
                        VALUES (%s, 'password_reset', %s, NULL, %s, now() + make_interval(mins => %s))""",
                        (digest, account["id"], account["password_changed_at"], ttl_minutes),
                    )
                    account_to_mail = account

        if account_to_mail is not None:
            try:
                self._mailer.send_password_reset(
                    to_email=account_to_mail["email"],
                    display_name=account_to_mail["display_name"],
                    username=account_to_mail["username"],
                    token=raw_token,
                )
            except MailDeliveryError:
                with self._connect() as connection:
                    with connection.cursor() as cursor:
                        cursor.execute("DELETE FROM public.auth_action_tokens WHERE token_hash = %s", (digest,))
                # Still return uniform 202 so delivery errors cannot reveal account existence.

        return JSONResponse(status_code=202, content={"detail": GENERIC_RESET_REQUEST_MSG})

    def confirm_password_reset(self, body: PasswordResetConfirmBody):
        retry_after = self._check_locked("password_reset_confirm", "global")
        if retry_after is not None:
            self._raise_throttled(retry_after)

        digest = token_digest(body.token.strip())
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT t.user_id, t.user_password_changed_at,
                              u.username, u.email, u.disabled, u.password_changed_at
                    FROM public.auth_action_tokens t
                    JOIN public.app_users u ON u.id = t.user_id
                    WHERE t.token_hash = %s AND t.purpose = 'password_reset' AND t.expires_at > now()""",
                    (digest,),
                )
                preview = cursor.fetchone()

        if (
            preview is None
            or preview["disabled"]
            or preview["password_changed_at"] != preview["user_password_changed_at"]
        ):
            self._record_failure("password_reset_confirm", "global", max_failures=10)
            raise HTTPException(status_code=400, detail=INVALID_TOKEN_MSG)

        # Validate password policy before consuming the single-use token so a typo does not burn it.
        problem = password_problem(body.new_password, username=preview["username"], email=preview["email"])
        if problem is not None:
            raise HTTPException(status_code=422, detail=problem)

        try:
            new_hash = hash_password(body.new_password)
        except HashBusy:
            raise HTTPException(status_code=503, detail="Password reset is busy. Try again shortly.") from None

        invalid = False
        identities: list[tuple[str, str]] = []
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """DELETE FROM public.auth_action_tokens
                    WHERE token_hash = %s AND purpose = 'password_reset' AND expires_at > now()
                    RETURNING user_id, user_password_changed_at""",
                    (digest,),
                )
                consumed = cursor.fetchone()
                if consumed is None:
                    invalid = True
                else:
                    cursor.execute(
                        """SELECT id, username, email, email_verified_at, disabled, password_changed_at
                        FROM public.app_users WHERE id = %s FOR UPDATE""",
                        (consumed["user_id"],),
                    )
                    account = cursor.fetchone()
                    if (
                        account is None
                        or account["disabled"]
                        or account["password_changed_at"] != consumed["user_password_changed_at"]
                    ):
                        invalid = True
                    else:
                        cursor.execute(
                            """UPDATE public.app_users
                            SET password_hash = %s,
                                password_changed_at = GREATEST(clock_timestamp(), password_changed_at + interval '1 microsecond')
                            WHERE id = %s""",
                            (new_hash, account["id"]),
                        )
                        cursor.execute("DELETE FROM public.auth_sessions WHERE user_id = %s", (account["id"],))
                        cursor.execute("DELETE FROM public.auth_action_tokens WHERE user_id = %s", (account["id"],))
                        throttle_keys = [throttle_key(account["username"])]
                        if account["email"] and account["email_verified_at"] is not None:
                            throttle_keys.append(throttle_key(account["email"]))
                        cursor.execute(
                            "DELETE FROM public.auth_login_throttle WHERE username_key = ANY(%s)",
                            (throttle_keys,),
                        )
                        identities = self._fetch_revocation_identities(cursor, account["id"])

        if invalid:
            self._record_failure("password_reset_confirm", "global", max_failures=10)
            raise HTTPException(status_code=400, detail=INVALID_TOKEN_MSG)

        self._notify_revocation("password_reset", identities)
        self._auth.trigger_cleanup()
        response = JSONResponse(
            {"detail": "Password has been reset. Please sign in with your new password."}
        )
        response.headers.append("Set-Cookie", self._auth.clear_session_cookie_header())
        return response

    # ---- anonymous invite onboarding -----------------------------------------------------

    def inspect_invite(self, body: TokenBody):
        retry_after = self._check_locked("invite_accept", "global")
        if retry_after is not None:
            self._raise_throttled(retry_after)

        digest = token_digest(body.token.strip())
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT username, display_name, email, role, expires_at
                    FROM public.auth_account_invites
                    WHERE token_hash = %s AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()""",
                    (digest,),
                )
                invite = cursor.fetchone()

        if invite is None:
            self._record_failure("invite_accept", "global", max_failures=10)
            raise HTTPException(status_code=400, detail=INVALID_TOKEN_MSG)

        return {
            "username": invite["username"],
            "display_name": invite["display_name"],
            "email": invite["email"],
            "role": invite["role"],
            "expires_at": invite["expires_at"].isoformat(),
        }

    def accept_invite(self, body: AcceptInviteBody, request: Request):
        retry_after = self._check_locked("invite_accept", "global")
        if retry_after is not None:
            self._raise_throttled(retry_after)

        digest = token_digest(body.token.strip())
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, username, display_name, email, role
                    FROM public.auth_account_invites
                    WHERE token_hash = %s AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()""",
                    (digest,),
                )
                preview = cursor.fetchone()

        if preview is None:
            self._record_failure("invite_accept", "global", max_failures=10)
            raise HTTPException(status_code=400, detail=INVALID_TOKEN_MSG)

        problem = password_problem(body.password, username=preview["username"], email=preview["email"])
        if problem is not None:
            raise HTTPException(status_code=422, detail=problem)

        try:
            pw_hash = hash_password(body.password)
        except HashBusy:
            raise HTTPException(status_code=503, detail="Account activation is busy. Try again shortly.") from None

        old_token = self._auth.session_token(request)
        old_digest = token_digest(old_token) if old_token else None
        invalid = False
        conflict = False
        issued = None

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, username, display_name, email, role, invited_by_user_id
                    FROM public.auth_account_invites
                    WHERE token_hash = %s AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()
                    FOR UPDATE""",
                    (digest,),
                )
                invite = cursor.fetchone()
                if invite is None:
                    invalid = True
                else:
                    try:
                        with connection.transaction():
                            cursor.execute(
                                """INSERT INTO public.app_users
                                       (username, display_name, role, password_hash, email, email_verified_at, invited_by_user_id)
                                VALUES (%s, %s, %s, %s, %s, now(), %s)
                                RETURNING id, username, display_name, role, can_manage_accounts,
                                          email, email_verified_at, password_changed_at""",
                                (
                                    invite["username"],
                                    invite["display_name"],
                                    invite["role"],
                                    pw_hash,
                                    invite["email"],
                                    invite["invited_by_user_id"],
                                ),
                            )
                            created = cursor.fetchone()
                    except psycopg.errors.UniqueViolation:
                        conflict = True
                    else:
                        cursor.execute(
                            """UPDATE public.auth_account_invites
                            SET accepted_at = now(), accepted_user_id = %s
                            WHERE id = %s""",
                            (created["id"], invite["id"]),
                        )
                        issued = self._auth.issue_session_for_account(cursor, created, old_digest)

        if invalid:
            self._record_failure("invite_accept", "global", max_failures=10)
            raise HTTPException(status_code=400, detail=INVALID_TOKEN_MSG)
        if conflict:
            raise HTTPException(status_code=409, detail="An account with this username or email already exists")
        if issued is None:
            raise HTTPException(status_code=503, detail="Could not create session")

        token, new_user = issued
        self._notify_access_sync()
        self._auth.trigger_cleanup()
        response = JSONResponse(new_user.public(), status_code=201)
        response.headers.append("Set-Cookie", self._auth.session_cookie_header(token))
        return response

    # ---- account-admin endpoints ---------------------------------------------------------

    def list_accounts(self, admin: AuthUser):
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT u.id, u.username, u.display_name, u.role, u.can_manage_accounts,
                              u.email, (u.email_verified_at IS NOT NULL) AS email_verified,
                              u.disabled, u.created_at, u.password_changed_at,
                              inv.username AS invited_by_username,
                              (SELECT count(*)::int FROM public.auth_sessions s
                               WHERE s.user_id = u.id AND s.expires_at > now()) AS active_sessions,
                              (SELECT count(*)::int FROM public.app_user_oidc_identities o
                               WHERE o.user_id = u.id) AS oidc_linked_count,
                              (
                                  EXISTS (
                                      SELECT 1 FROM public.auth_login_throttle t
                                      WHERE t.username_key = u.username AND t.locked_until > now()
                                  )
                                  OR (
                                      u.email IS NOT NULL AND u.email_verified_at IS NOT NULL AND EXISTS (
                                          SELECT 1 FROM public.auth_login_throttle te
                                          WHERE te.username_key = encode(sha256(convert_to(u.email, 'UTF8')), 'hex')
                                            AND te.locked_until > now()
                                      )
                                  )
                              ) AS locked
                    FROM public.app_users u
                    LEFT JOIN public.app_users inv ON inv.id = u.invited_by_user_id
                    ORDER BY u.username"""
                )
                account_rows = cursor.fetchall()

                cursor.execute(
                    """SELECT i.id, i.username, i.display_name, i.email, i.role,
                              inv.username AS invited_by_username,
                              i.created_at, i.expires_at,
                              (i.expires_at <= now()) AS expired
                    FROM public.auth_account_invites i
                    JOIN public.app_users inv ON inv.id = i.invited_by_user_id
                    WHERE i.accepted_at IS NULL AND i.revoked_at IS NULL
                    ORDER BY i.created_at DESC"""
                )
                invite_rows = cursor.fetchall()

        accounts = [
            {
                "id": row["id"],
                "username": row["username"],
                "display_name": row["display_name"],
                "role": row["role"],
                "can_manage_accounts": bool(row["can_manage_accounts"]),
                "email": row["email"],
                "email_verified": bool(row["email_verified"]),
                "disabled": bool(row["disabled"]),
                "active_sessions": row["active_sessions"],
                "oidc_linked_count": row["oidc_linked_count"],
                "locked": bool(row["locked"]),
                "invited_by_username": row["invited_by_username"],
                "created_at": row["created_at"].isoformat(),
                "password_changed_at": row["password_changed_at"].isoformat(),
                "manageable": (not row["can_manage_accounts"]) and (row["id"] != admin.id),
            }
            for row in account_rows
        ]
        invites = [
            {
                "id": row["id"],
                "username": row["username"],
                "display_name": row["display_name"],
                "email": row["email"],
                "role": row["role"],
                "invited_by_username": row["invited_by_username"],
                "created_at": row["created_at"].isoformat(),
                "expires_at": row["expires_at"].isoformat(),
                "expired": bool(row["expired"]),
            }
            for row in invite_rows
        ]
        return {"accounts": accounts, "invites": invites, "mail_enabled": self._mailer.enabled}

    def create_invite(self, body: CreateInviteBody, admin: AuthUser):
        if not self._mailer.enabled:
            raise HTTPException(status_code=503, detail="Email delivery is not configured")

        username = body.username.strip().lower()
        if not USERNAME_RE.match(username):
            raise HTTPException(
                status_code=422,
                detail="Username must be 3-64 characters of lowercase letters, digits, '.', '_', or '-'",
            )
        display_name = _clean_display_name(body.display_name)
        email = normalize_email(body.email)
        if email is None:
            raise HTTPException(status_code=422, detail="Enter a valid email address")

        retry_after = self._consume_quota([
            ("invite_create", f"u:{admin.id}", 20),
            ("invite_create", _sha256_hex(email), 3),
        ])
        if retry_after is not None:
            self._raise_throttled(retry_after)

        invite_id = secrets.token_hex(16)
        raw_token = secrets.token_urlsafe(32)
        digest = token_digest(raw_token)
        ttl_hours = self._mailer.settings.invite_ttl_hours

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT 1 FROM public.app_users
                    WHERE username = %s OR (email = %s AND email_verified_at IS NOT NULL)""",
                    (username, email),
                )
                if cursor.fetchone() is not None:
                    raise HTTPException(status_code=409, detail="An account with that username or email already exists")

                # Automatically revoke already-expired pending invites for the same username/email so they do not squat.
                cursor.execute(
                    """UPDATE public.auth_account_invites
                    SET revoked_at = now()
                    WHERE accepted_at IS NULL AND revoked_at IS NULL AND expires_at <= now()
                      AND (username = %s OR email = %s)""",
                    (username, email),
                )
                try:
                    with connection.transaction():
                        cursor.execute(
                            """INSERT INTO public.auth_account_invites
                                   (id, token_hash, username, display_name, email, role, invited_by_user_id, expires_at)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, now() + make_interval(hours => %s))
                            RETURNING id, username, display_name, email, role, created_at, expires_at""",
                            (invite_id, digest, username, display_name, email, body.role, admin.id, ttl_hours),
                        )
                        created = cursor.fetchone()
                except psycopg.errors.UniqueViolation:
                    raise HTTPException(
                        status_code=409,
                        detail="An active invitation already exists for that username or email",
                    ) from None

        try:
            self._mailer.send_invite(
                to_email=email,
                display_name=display_name,
                username=username,
                role=body.role,
                token=raw_token,
            )
        except MailDeliveryError:
            with self._connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute("DELETE FROM public.auth_account_invites WHERE id = %s", (invite_id,))
            raise HTTPException(status_code=503, detail="Unable to send invitation email right now") from None

        return {
            "id": created["id"],
            "username": created["username"],
            "display_name": created["display_name"],
            "email": created["email"],
            "role": created["role"],
            "created_at": created["created_at"].isoformat(),
            "expires_at": created["expires_at"].isoformat(),
        }

    def resend_invite(self, invite_id: str, admin: AuthUser):
        if not INVITE_ID_RE.match(invite_id):
            raise HTTPException(status_code=404, detail="Invitation not found")
        if not self._mailer.enabled:
            raise HTTPException(status_code=503, detail="Email delivery is not configured")

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, email FROM public.auth_account_invites
                    WHERE id = %s AND accepted_at IS NULL AND revoked_at IS NULL""",
                    (invite_id,),
                )
                peek = cursor.fetchone()
        if peek is None:
            raise HTTPException(status_code=404, detail="Pending invitation not found")

        retry_after = self._consume_quota([
            ("invite_create", f"u:{admin.id}", 20),
            ("invite_create", _sha256_hex(peek["email"]), 3),
        ])
        if retry_after is not None:
            self._raise_throttled(retry_after)

        raw_token = secrets.token_urlsafe(32)
        new_digest = token_digest(raw_token)
        ttl_hours = self._mailer.settings.invite_ttl_hours

        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, token_hash, username, display_name, email, role, expires_at
                    FROM public.auth_account_invites
                    WHERE id = %s AND accepted_at IS NULL AND revoked_at IS NULL
                    FOR UPDATE""",
                    (invite_id,),
                )
                invite = cursor.fetchone()
                if invite is None:
                    raise HTTPException(status_code=404, detail="Pending invitation not found")
                prev_hash = bytes(invite["token_hash"])
                prev_expires = invite["expires_at"]
                cursor.execute(
                    """UPDATE public.auth_account_invites
                    SET token_hash = %s, expires_at = now() + make_interval(hours => %s)
                    WHERE id = %s
                    RETURNING id, username, display_name, email, role, created_at, expires_at""",
                    (new_digest, ttl_hours, invite_id),
                )
                updated = cursor.fetchone()

        try:
            self._mailer.send_invite(
                to_email=updated["email"],
                display_name=updated["display_name"],
                username=updated["username"],
                role=updated["role"],
                token=raw_token,
            )
        except MailDeliveryError:
            with self._connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """UPDATE public.auth_account_invites
                        SET token_hash = %s, expires_at = %s
                        WHERE id = %s AND accepted_at IS NULL AND revoked_at IS NULL""",
                        (prev_hash, prev_expires, invite_id),
                    )
            raise HTTPException(status_code=503, detail="Unable to send invitation email right now") from None

        return {
            "id": updated["id"],
            "username": updated["username"],
            "display_name": updated["display_name"],
            "email": updated["email"],
            "role": updated["role"],
            "created_at": updated["created_at"].isoformat(),
            "expires_at": updated["expires_at"].isoformat(),
        }

    def revoke_invite(self, invite_id: str, admin: AuthUser):
        del admin
        if not INVITE_ID_RE.match(invite_id):
            raise HTTPException(status_code=404, detail="Invitation not found")
        with self._connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """UPDATE public.auth_account_invites
                    SET revoked_at = now()
                    WHERE id = %s AND accepted_at IS NULL AND revoked_at IS NULL
                    RETURNING id""",
                    (invite_id,),
                )
                if cursor.fetchone() is None:
                    raise HTTPException(status_code=404, detail="Pending invitation not found")
        return {"detail": "Invitation revoked", "id": invite_id}

    def update_account_role(self, user_id: int, body: UpdateRoleBody, admin: AuthUser):
        identities: list[tuple[str, str]] = []
        changed = False
        with self._connect() as connection:
            with connection.cursor() as cursor:
                target = self._lock_manageable_target(cursor, admin, user_id)
                revoked = 0
                if target["role"] != body.role:
                    changed = True
                    cursor.execute("UPDATE public.app_users SET role = %s WHERE id = %s", (body.role, user_id))
                    cursor.execute("DELETE FROM public.auth_sessions WHERE user_id = %s", (user_id,))
                    revoked = cursor.rowcount
                    identities = self._fetch_revocation_identities(cursor, user_id)
        if changed:
            self._notify_access_sync()
        self._notify_revocation("role_changed", identities)
        return {"id": target["id"], "username": target["username"], "role": body.role, "sessions_revoked": revoked}

    def disable_account(self, user_id: int, admin: AuthUser):
        identities: list[tuple[str, str]] = []
        with self._connect() as connection:
            with connection.cursor() as cursor:
                target = self._lock_manageable_target(cursor, admin, user_id)
                cursor.execute("UPDATE public.app_users SET disabled = true WHERE id = %s", (user_id,))
                cursor.execute("DELETE FROM public.auth_sessions WHERE user_id = %s", (user_id,))
                revoked = cursor.rowcount
                cursor.execute("DELETE FROM public.auth_action_tokens WHERE user_id = %s", (user_id,))
                identities = self._fetch_revocation_identities(cursor, user_id)
        self._notify_access_sync()
        self._notify_revocation("account_disabled", identities)
        return {"id": target["id"], "username": target["username"], "disabled": True, "sessions_revoked": revoked}

    def enable_account(self, user_id: int, admin: AuthUser):
        with self._connect() as connection:
            with connection.cursor() as cursor:
                target = self._lock_manageable_target(cursor, admin, user_id)
                cursor.execute("UPDATE public.app_users SET disabled = false WHERE id = %s", (user_id,))
        self._notify_access_sync()
        return {"id": target["id"], "username": target["username"], "disabled": False}

    def revoke_account_sessions(self, user_id: int, admin: AuthUser):
        identities: list[tuple[str, str]] = []
        with self._connect() as connection:
            with connection.cursor() as cursor:
                target = self._lock_manageable_target(cursor, admin, user_id)
                cursor.execute("DELETE FROM public.auth_sessions WHERE user_id = %s", (user_id,))
                revoked = cursor.rowcount
                identities = self._fetch_revocation_identities(cursor, user_id)
        self._notify_revocation("sessions_revoked", identities)
        return {"id": target["id"], "username": target["username"], "sessions_revoked": revoked}

    def unlock_account(self, user_id: int, admin: AuthUser):
        with self._connect() as connection:
            with connection.cursor() as cursor:
                target = self._lock_manageable_target(cursor, admin, user_id)
                keys = [throttle_key(target["username"])]
                if target["email"] and target["email_verified_at"] is not None:
                    keys.append(throttle_key(target["email"]))
                cursor.execute("DELETE FROM public.auth_login_throttle WHERE username_key = ANY(%s)", (keys,))
                cleared = cursor.rowcount
        return {"id": target["id"], "username": target["username"], "cleared_rows": cleared}

    def trigger_access_sync(self, admin: AuthUser):
        del admin
        if self._access_sync is None or not self._access_sync.enabled:
            return {"enabled": False, "synced": False}
        try:
            return self._access_sync.sync_now(force=True)
        except AccessSyncError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Access sync failed ({exc.category})",
            ) from None
