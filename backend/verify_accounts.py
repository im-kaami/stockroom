"""End-to-end verification of the authorized Stockroom account lifecycle on the disposable stack.

Exercises real HTTP (both backend and nginx proxy), real PostgreSQL with the inventory_app role,
and real STARTTLS SMTP delivery against the disposable synthetic mail server (mail:587 / mail:8025).

Covers:
  1  /api/auth/config and non-admin / self / peer-admin authorization boundaries + CSRF/Origin
  2  Invite creation over STARTTLS SMTP, hashed-only storage, resend token rotation, revoke,
     inspect, password-policy rejection, single-use accept with provenance
  3  Verified-email sign-in and shared per-account throttle across username + verified email + admin unlock
  4  Existing-account email verification (explicit POST, single-use, anti-enumeration, zero OIDC auto-link)
  5  Signed-in change password (current password check, rotates current session/CSRF, revokes sibling sessions)
  6  Forgot password (generic 202) and password reset (single-use, revokes all sessions, no auto-login)
  7  Browser admin operations (role change, revoke sessions, disable/enable) through the nginx proxy
"""
import hashlib
import json
import re
import secrets
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

import test_support
from main import connect

ctx = test_support.begin(
    "verify_accounts",
    urls=["TEST_API_BASE_URL", "TEST_PROXY_BASE_URL", "TEST_MAIL_API_URL"],
    roles=["admin", "admin2", "operator", "viewer"],
)
ORIGIN = ctx.origin
checks = 0


def check(condition, label):
    global checks
    checks += 1
    if not condition:
        raise AssertionError("FAILED: " + label)


def section(title):
    print(f"[verify_accounts] {title}")


def rows(sql, params=()):
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(sql, params)
            return cursor.fetchall() if cursor.description else []


def mail_clear():
    req = Request(ctx.mail + "/messages", method="DELETE")
    with urlopen(req, timeout=10) as resp:
        assert resp.status == 200
        return json.load(resp)


def mail_messages():
    with urlopen(ctx.mail + "/messages", timeout=10) as resp:
        assert resp.status == 200
        return json.load(resp)["messages"]


def extract_fragment_token(body_text: str, action: str) -> str:
    pattern = re.compile(
        re.escape(ORIGIN) + r"/#" + re.escape(action) + r"\?token=([A-Za-z0-9._~-]+)"
    )
    match = pattern.search(body_text)
    check(match is not None, f"email contains fragment link for #{action} under {ORIGIN}")
    # Ensure the token is strictly in the URL fragment, never in the query string.
    url_str = match.group(0)
    parts = urlsplit(url_str)
    check(parts.query == "", f"#{action} link puts nothing in URL query string")
    frag_action, _, frag_query = parts.fragment.partition("?")
    check(frag_action == action, f"fragment action matches {action}")
    token = parse_qs(frag_query).get("token", [""])[0]
    check(len(token) >= 32, f"#{action} token has sufficient entropy")
    return token


run_tag = ctx.run_id.lower()
anonymous = ctx.anonymous()
admin = ctx.login("admin")
admin2 = ctx.login("admin2")
operator = ctx.login("operator")
viewer = ctx.login("viewer")
ADMIN = ctx.auth_user("admin")
ADMIN2 = ctx.auth_user("admin2")
VIEWER = ctx.auth_user("viewer")

check(ADMIN.can_manage_accounts is True and ADMIN2.can_manage_accounts is True, "provisioned admin accounts carry can_manage_accounts=true")
check(operator.user["can_manage_accounts"] is False and viewer.user["can_manage_accounts"] is False, "regular operator and viewer are not account admins")

# ---- 1. auth config & authorization boundaries -----------------------------------------------------------
section("1 auth config and admin authorization boundaries")
cfg = anonymous.request("GET", "/api/auth/config", origin=None, cookies=None)
check(cfg.status == 200 and cfg.body == {"mail_enabled": True, "password_reset_enabled": True},
      f"/api/auth/config reflects enabled test mailer: {cfg.status} {cfg.body}")
check(cfg.headers.get("Cache-Control") == "no-store", "/api/auth/config sets Cache-Control: no-store")

for label, client in (("operator", operator), ("viewer", viewer)):
    check(client.request("GET", "/api/admin/accounts").status == 403, f"{label} cannot list accounts")
    check(client.request("POST", "/api/admin/invites", {
        "username": f"denied-{run_tag}",
        "display_name": "Denied",
        "email": f"denied-{run_tag}@stockroom.test",
        "role": "viewer",
    }).status == 403, f"{label} cannot create invite")
    check(client.request("PATCH", f"/api/admin/accounts/{VIEWER.id}/role", {"role": "operator"}).status == 403, f"{label} cannot change roles")
    check(client.request("POST", f"/api/admin/accounts/{VIEWER.id}/disable").status == 403, f"{label} cannot disable accounts")
    check(client.request("POST", f"/api/admin/accounts/{VIEWER.id}/enable").status == 403, f"{label} cannot enable accounts")
    check(client.request("POST", f"/api/admin/accounts/{VIEWER.id}/revoke-sessions").status == 403, f"{label} cannot revoke sessions")
    check(client.request("POST", f"/api/admin/accounts/{VIEWER.id}/unlock").status == 403, f"{label} cannot unlock accounts")

listing = admin.request("GET", "/api/admin/accounts")
check(listing.status == 200 and listing.body["mail_enabled"] is True, f"admin lists accounts: HTTP {listing.status}")
by_id = {acct["id"]: acct for acct in listing.body["accounts"]}
check(by_id[ADMIN.id]["manageable"] is False, "self account is marked non-manageable")
check(by_id[ADMIN2.id]["manageable"] is False, "peer admin account is marked non-manageable")
check(by_id[VIEWER.id]["manageable"] is True, "ordinary viewer account is manageable")

for target_label, target_id in (("self", ADMIN.id), ("peer admin", ADMIN2.id)):
    check(admin.request("PATCH", f"/api/admin/accounts/{target_id}/role", {"role": "viewer"}).status == 403,
          f"admin cannot change {target_label} role")
    check(admin.request("POST", f"/api/admin/accounts/{target_id}/disable").status == 403,
          f"admin cannot disable {target_label}")
    check(admin.request("POST", f"/api/admin/accounts/{target_id}/enable").status == 403,
          f"admin cannot enable {target_label}")
    check(admin.request("POST", f"/api/admin/accounts/{target_id}/revoke-sessions").status == 403,
          f"admin cannot revoke {target_label} sessions")
    check(admin.request("POST", f"/api/admin/accounts/{target_id}/unlock").status == 403,
          f"admin cannot unlock {target_label}")

# CSRF & Origin enforced on /api/admin/* and /api/account/*
check(admin.request("POST", "/api/admin/invites", {"username": "x", "display_name": "X", "email": "x@stockroom.test", "role": "viewer"}, csrf=None).status == 403,
      "admin invite POST without CSRF is 403")
check(admin.request("POST", "/api/admin/invites", {"username": "x", "display_name": "X", "email": "x@stockroom.test", "role": "viewer"}, origin="http://evil.example").status == 403,
      "admin invite POST from foreign Origin is 403")
check(viewer.request("POST", "/api/account/password", {"current_password": "x", "new_password": "y"}, csrf=None).status == 403,
      "account password POST without CSRF is 403")

# ---- 2. invite creation, STARTTLS delivery, resend rotation, revoke, accept ------------------------------
section("2 invite onboarding over STARTTLS SMTP")
mail_clear()
invited_username = f"inv.{run_tag}"
invited_email = f"inv-{run_tag}@stockroom.test"
create_inv = admin.request("POST", "/api/admin/invites", {
    "username": invited_username,
    "display_name": "Invited Tester",
    "email": invited_email.upper(),  # mixed case normalized to lowercase
    "role": "viewer",
})
check(create_inv.status == 201 and create_inv.body["email"] == invited_email,
      f"admin creates invite: HTTP {create_inv.status} {create_inv.body}")
invite_id = create_inv.body["id"]

msgs = mail_messages()
check(len(msgs) == 1 and msgs[0]["rcpt_to"] == [invited_email], f"one invite email captured: {len(msgs)}")
check(msgs[0]["tls_version"].startswith("TLS"), f"invite delivered over TLS ({msgs[0]['tls_version']})")
token1 = extract_fragment_token(msgs[0]["body_text"], "accept-invite")

stored_inv = rows("SELECT token_hash, octet_length(token_hash) AS len, email, role, invited_by_user_id FROM public.auth_account_invites WHERE id = %s", (invite_id,))
check(len(stored_inv) == 1 and stored_inv[0]["len"] == 32, "invite stores 32-byte SHA-256 digest only")
check(bytes(stored_inv[0]["token_hash"]) == hashlib.sha256(token1.encode("utf-8")).digest(), "stored digest matches delivered token")
check(rows("SELECT count(*) AS n FROM public.auth_account_invites WHERE token_hash = convert_to(%s, 'UTF8')", (token1,))[0]["n"] == 0,
      "raw invite token is never stored")

# Duplicate active username or email is rejected (409)
check(admin.request("POST", "/api/admin/invites", {
    "username": invited_username,
    "display_name": "Dup",
    "email": f"other-{run_tag}@stockroom.test",
    "role": "viewer",
}).status == 409, "duplicate pending invite username is 409")

# Resend rotates token_hash and invalidates token1
mail_clear()
resend = admin.request("POST", f"/api/admin/invites/{invite_id}/resend")
check(resend.status == 200, f"admin resends invite: HTTP {resend.status}")
msgs = mail_messages()
check(len(msgs) == 1 and msgs[0]["tls_version"].startswith("TLS"), "resent invite delivered over TLS")
token2 = extract_fragment_token(msgs[0]["body_text"], "accept-invite")
check(token2 != token1, "resent invite issues a fresh token")
check(anonymous.request("POST", "/api/auth/invites/inspect", {"token": token1}, cookies=None).status == 400,
      "rotated-away invite token1 is rejected on inspect")
check(anonymous.request("POST", "/api/auth/invites/accept", {"token": token1, "password": "ValidPassword123!"}, cookies=None).status == 400,
      "rotated-away invite token1 is rejected on accept")

# Second invite revoked before acceptance
mail_clear()
rev_inv = admin.request("POST", "/api/admin/invites", {
    "username": f"rev.{run_tag}",
    "display_name": "Revoked User",
    "email": f"rev-{run_tag}@stockroom.test",
    "role": "operator",
})
check(rev_inv.status == 201, "create revocable invite")
rev_token = extract_fragment_token(mail_messages()[0]["body_text"], "accept-invite")
check(admin.request("POST", f"/api/admin/invites/{rev_inv.body['id']}/revoke").status == 200, "revoke pending invite")
check(anonymous.request("POST", "/api/auth/invites/inspect", {"token": rev_token}, cookies=None).status == 400,
      "revoked invite token fails inspect")

# Inspect valid invite (does not activate account)
insp = anonymous.request("POST", "/api/auth/invites/inspect", {"token": token2}, cookies=None)
check(insp.status == 200 and insp.body["username"] == invited_username and insp.body["role"] == "viewer",
      f"inspect valid invite succeeds: {insp.status} {insp.body}")
check(rows("SELECT count(*) AS n FROM public.app_users WHERE username = %s", (invited_username,))[0]["n"] == 0,
      "inspect does not create the account")

# Weak / username-or-email-equal password is rejected (422) without consuming invite
check(anonymous.request("POST", "/api/auth/invites/accept", {"token": token2, "password": "short"}, cookies=None).status == 422,
      "short password rejected on invite accept")
check(anonymous.request("POST", "/api/auth/invites/accept", {"token": token2, "password": invited_username}, cookies=None).status == 422,
      "password equal to username rejected on invite accept")
check(anonymous.request("POST", "/api/auth/invites/accept", {"token": token2, "password": invited_email}, cookies=None).status == 422,
      "password equal to email rejected on invite accept")

# Accept invite with strong password -> creates user + returns session
invited_password_1 = "InvPass1-" + secrets.token_hex(8)
invited_client = ctx.anonymous()
acc = invited_client.request("POST", "/api/auth/invites/accept", {"token": token2, "password": invited_password_1})
check(acc.status == 201 and isinstance(acc.body, dict) and acc.body.get("csrf_token"), f"accept invite creates account and session: HTTP {acc.status}")
invited_client.csrf = acc.body["csrf_token"]
invited_client.user = acc.body["user"]
invited_id = invited_client.user["id"]
check(invited_client.user["username"] == invited_username and invited_client.user["role"] == "viewer", "accepted user identity matches invite")
check(invited_client.user["can_manage_accounts"] is False, "invited user never receives can_manage_accounts")
check(invited_client.user["email"] == invited_email and invited_client.user["email_verified"] is True, "invited user has verified email")
check(invited_client.call("GET", "/api/session")[0] == 200, "accepted invite session is live")

db_invited = rows("SELECT invited_by_user_id, can_manage_accounts, email, email_verified_at FROM public.app_users WHERE id = %s", (invited_id,))[0]
check(db_invited["invited_by_user_id"] == ADMIN.id and db_invited["can_manage_accounts"] is False and db_invited["email_verified_at"] is not None,
      "DB records invite provenance, verified email, and can_manage_accounts=false")

# Single-use: replaying accepted invite token fails
check(anonymous.request("POST", "/api/auth/invites/accept", {"token": token2, "password": "AnotherStrongPassword123!"}, cookies=None).status == 400,
      "accepted invite token cannot be replayed")

# ---- 3. verified-email sign-in & shared per-account throttle ---------------------------------------------
section("3 verified-email login and shared throttle")
by_email = ctx.anonymous()
email_login = by_email.sign_in(invited_email.upper(), invited_password_1)
check(email_login.status == 200 and by_email.user["id"] == invited_id, f"sign-in with verified email succeeds: HTTP {email_login.status}")
check(by_email.sign_out().status == 204, "email-login session signs out")

# 3 failures by username + 2 failures by verified email -> 6th attempt by email is 429 (shared per-account key)
for _ in range(3):
    check(anonymous.sign_in(invited_username, "wrong-password-1111", cookies=None).status == 401, "username wrong password 401")
for _ in range(2):
    check(anonymous.sign_in(invited_email, "wrong-password-2222", cookies=None).status == 401, "email wrong password 401")
locked_reply = anonymous.sign_in(invited_email, invited_password_1, cookies=None)
check(locked_reply.status == 429 and locked_reply.headers.get("Retry-After"),
      f"shared username+email throttle locks correct password on 6th attempt: HTTP {locked_reply.status}")
check(anonymous.sign_in(invited_username, invited_password_1, cookies=None).status == 429,
      "shared throttle also blocks username sign-in while locked")

# Admin unlocks invited account
unlock = admin.request("POST", f"/api/admin/accounts/{invited_id}/unlock")
check(unlock.status == 200, f"admin unlocks throttled account: HTTP {unlock.status}")
check(ctx.anonymous().sign_in(invited_email, invited_password_1).status == 200, "unlocked account can sign in by email again")

# ---- 4. existing-account email verification --------------------------------------------------------------
section("4 legacy account email verification")
mail_clear()
viewer_email = f"viewer-{run_tag}@stockroom.test"
ver_req = viewer.request("POST", "/api/account/email/verification-request", {"email": viewer_email})
check(ver_req.status == 202, f"viewer requests email verification: HTTP {ver_req.status}")
msgs = mail_messages()
check(len(msgs) == 1 and msgs[0]["rcpt_to"] == [viewer_email] and msgs[0]["tls_version"].startswith("TLS"),
      "verification email delivered over TLS")
ver_token = extract_fragment_token(msgs[0]["body_text"], "verify-email")

# Raw token never stored in auth_action_tokens
check(rows("SELECT count(*) AS n FROM public.auth_action_tokens WHERE token_hash = %s",
           (hashlib.sha256(ver_token.encode("utf-8")).digest(),))[0]["n"] == 1,
      "verification token stored as SHA-256 digest")

ver_confirm = anonymous.request("POST", "/api/auth/email/verify", {"token": ver_token}, cookies=None)
check(ver_confirm.status == 200 and ver_confirm.body["email"] == viewer_email and ver_confirm.body.get("detail") == "Email address verified",
      f"explicit POST confirms email verification: {ver_confirm.status} {ver_confirm.body}")
check(anonymous.request("POST", "/api/auth/email/verify", {"token": ver_token}, cookies=None).status == 400,
      "verification token is single-use")

viewer_session = viewer.call("GET", "/api/session")[1]["user"]
check(viewer_session["email"] == viewer_email and viewer_session["email_verified"] is True,
      "session now reports verified email")
_, viewer_pw = ctx.credentials("viewer")
viewer_by_email = ctx.anonymous()
check(viewer_by_email.sign_in(viewer_email, viewer_pw).status == 200, "legacy account can now sign in with verified email")
check(viewer_by_email.sign_out().status == 204, "viewer email session signs out")

# Anti-enumeration: requesting an email already verified on another account returns generic 202 and sends 0 emails
mail_clear()
dup_req = operator.request("POST", "/api/account/email/verification-request", {"email": viewer_email})
check(dup_req.status == 202 and mail_messages() == [],
      "requesting another user's verified email returns generic 202 and sends no mail")
check(rows("SELECT count(*) AS n FROM public.app_user_oidc_identities")[0]["n"] == 0,
      "email verification never auto-links OIDC identities")

# ---- 5. signed-in change password (rotate current, revoke others) ----------------------------------------
section("5 signed-in change password")
s1 = ctx.anonymous()
s2 = ctx.anonymous()
check(s1.sign_in(invited_username, invited_password_1).status == 200, "s1 signs in")
check(s2.sign_in(invited_username, invited_password_1).status == 200, "s2 signs in")
old_s1_cookies = dict(s1.cookies)
old_s1_token = s1.token
old_s1_csrf = s1.csrf

# Wrong current password rejected (400, not 401, so the SPA does not treat a typo as session expiry); both sessions survive
invited_password_2 = "InvPass2-" + secrets.token_hex(8)
wrong_cur = s1.request("POST", "/api/account/password", {
    "current_password": "wrong-current-password",
    "new_password": invited_password_2,
})
check(wrong_cur.status == 400 and wrong_cur.detail == "Current password is incorrect",
      f"wrong current password is 400: HTTP {wrong_cur.status} {wrong_cur.body}")
check(s1.call("GET", "/api/session")[0] == 200 and s2.call("GET", "/api/session")[0] == 200,
      "failed password change keeps sessions alive")

chg = s1.request("POST", "/api/account/password", {
    "current_password": invited_password_1,
    "new_password": invited_password_2,
})
check(chg.status == 200 and isinstance(chg.body, dict) and chg.body.get("csrf_token"), f"change password succeeds: HTTP {chg.status}")
s1.csrf = chg.body["csrf_token"]
check(s1.token != old_s1_token and s1.csrf != old_s1_csrf, "change password rotates both session cookie and CSRF token")
check(s1.call("GET", "/api/session")[0] == 200, "rotated current session stays signed in")
check(anonymous.call("GET", "/api/session", cookies=old_s1_cookies)[0] == 401, "previous s1 cookie is revoked")
check(s2.call("GET", "/api/session")[0] == 401, "sibling session s2 is revoked")
check(anonymous.sign_in(invited_username, invited_password_1, cookies=None).status == 401, "old password rejected")
check(ctx.anonymous().sign_in(invited_username, invited_password_2).status == 200, "new password accepted")

# ---- 6. forgot password & reset (generic 202, revokes all sessions, no auto-login) -----------------------
section("6 forgot password and reset")
mail_clear()
unknown_reset = anonymous.request("POST", "/api/auth/password-reset/request", {"email": f"nobody-{run_tag}@stockroom.test"}, cookies=None)
check(unknown_reset.status == 202 and mail_messages() == [], "unknown email reset returns generic 202 and sends 0 emails")

s3 = ctx.anonymous()
s4 = ctx.anonymous()
check(s3.sign_in(invited_username, invited_password_2).status == 200, "s3 signs in before reset")
check(s4.sign_in(invited_email, invited_password_2).status == 200, "s4 signs in before reset")

known_reset = anonymous.request("POST", "/api/auth/password-reset/request", {"email": invited_email}, cookies=None)
check(known_reset.status == 202 and known_reset.body == unknown_reset.body,
      "known and unknown password reset requests return identical 202 bodies")
msgs = mail_messages()
check(len(msgs) == 1 and msgs[0]["rcpt_to"] == [invited_email] and msgs[0]["tls_version"].startswith("TLS"),
      "password reset email delivered over TLS")
reset_token = extract_fragment_token(msgs[0]["body_text"], "reset-password")

invited_password_3 = "InvPass3-" + secrets.token_hex(8)
reset_confirm = anonymous.request("POST", "/api/auth/password-reset/confirm", {
    "token": reset_token,
    "new_password": invited_password_3,
}, cookies=None)
check(reset_confirm.status == 200 and all("max-age=0" in c.lower() for c in reset_confirm.set_cookies),
      f"password reset succeeds and only clears cookies (no auto-login): HTTP {reset_confirm.status} cookies={reset_confirm.set_cookies}")
check(s1.call("GET", "/api/session")[0] == 401 and s3.call("GET", "/api/session")[0] == 401 and s4.call("GET", "/api/session")[0] == 401,
      "password reset revokes all active Stockroom sessions")
check(anonymous.request("POST", "/api/auth/password-reset/confirm", {
    "token": reset_token,
    "new_password": "ReplayPassword123!",
}, cookies=None).status == 400, "password reset token is single-use")
check(anonymous.sign_in(invited_username, invited_password_2, cookies=None).status == 401, "pre-reset password rejected")

# ---- 7. browser admin lifecycle operations through nginx proxy -------------------------------------------
section("7 browser admin operations through nginx proxy")
admin_proxy = ctx.login("admin", ctx.proxy)
user_proxy = ctx.anonymous(ctx.proxy)
check(user_proxy.sign_in(invited_username, invited_password_3).status == 200, "user signs in through proxy after reset")

# Promote viewer -> operator (revokes existing session)
promote = admin_proxy.request("PATCH", f"/api/admin/accounts/{invited_id}/role", {"role": "operator"})
check(promote.status == 200 and promote.body["role"] == "operator", f"admin promotes user via proxy: HTTP {promote.status}")
check(user_proxy.call("GET", "/api/session")[0] == 401, "role change revokes active session")
check(user_proxy.sign_in(invited_username, invited_password_3).status == 200 and user_proxy.user["role"] == "operator",
      "re-authenticated session reflects operator role")

# Revoke sessions
rev_sess = admin_proxy.request("POST", f"/api/admin/accounts/{invited_id}/revoke-sessions")
check(rev_sess.status == 200 and rev_sess.body["sessions_revoked"] >= 1, f"admin revokes sessions via proxy: {rev_sess.status} {rev_sess.body}")
check(user_proxy.call("GET", "/api/session")[0] == 401, "revoked session rejected through proxy")

# Disable & re-enable
check(user_proxy.sign_in(invited_username, invited_password_3).status == 200, "user signs in before disable")
dis = admin_proxy.request("POST", f"/api/admin/accounts/{invited_id}/disable")
check(dis.status == 200 and dis.body["disabled"] is True, "admin disables user via proxy")
check(user_proxy.call("GET", "/api/session")[0] == 401, "disable revokes active session")
blocked = anonymous.sign_in(invited_username, invited_password_3, cookies=None)
check(blocked.status == 401 and blocked.body == {"detail": "Invalid username or password"},
      "disabled account gets generic 401 on sign-in")
en = admin_proxy.request("POST", f"/api/admin/accounts/{invited_id}/enable")
check(en.status == 200 and en.body["disabled"] is False, "admin re-enables user via proxy")
check(user_proxy.sign_in(invited_username, invited_password_3).status == 200, "re-enabled user can sign in again")
check(user_proxy.sign_out().status == 204 and admin_proxy.sign_out().status == 204, "proxy sessions sign out cleanly")

test_support.finish(
    "verify_accounts",
    f"PASS: {checks} checks: auth config, admin/self/peer-admin boundaries, CSRF/Origin, STARTTLS invite onboarding,",
    "      resend rotation/revoke, verified-email login + shared throttle + unlock, legacy email verification,",
    "      signed-in password change rotation/revocation, generic forgot/reset full revocation, and proxy admin ops.",
)
