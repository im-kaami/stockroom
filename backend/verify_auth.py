"""Authentication, authorization, session, CSRF/Origin, throttle and actor checks for the disposable stack.

Everything goes through real HTTP with cookie sessions, the fixed Origin (TEST_AUTH_ORIGIN) and the CSRF
token, using the accounts scripts/Test-Application.ps1 provisions with scripts/Manage-Users.ps1:
operator, a second operator, a viewer and a dedicated lock-out account. Writes happen only in this
disposable database (begin() proves it) and only rows this run owns: its own items, movements, sessions
and throttle rows.

Sections:
  1  route table: every route of the FastAPI app is classified and must carry the expected guard
  2  anonymous requests and bad cookies are refused on every protected route; docs are not served
  3  sign-in response, cookie attributes, stored token digest, no-store, no CORS
  4  fixation, logout, server-side revocation, absolute / idle / password-change expiry
  5  viewer: read allowed, every write 403 and nothing changes
  6  operator: success on every write route; session actor for opening stock and ordinary movements;
     actor forging (body, headers, query) is refused or ignored; database actor constraints
  7  Origin and CSRF denial on unsafe requests, including sign-in
  8  sign-in throttle: unknown and known usernames are indistinguishable; 429 and Retry-After; no bypass
  9  the same through the nginx proxy
 10  privileges of the application role on the authentication tables
No password, session token or CSRF token is ever printed.
"""
import hashlib
import secrets
import time

import psycopg
import test_support
from auth import AuthService, AuthSettings
from main import app, connect

ctx = test_support.begin("verify_auth", urls=["TEST_API_BASE_URL", "TEST_PROXY_BASE_URL"],
                         roles=["operator", "operator2", "viewer", "lockout"])
ORIGIN = ctx.origin
checks = 0


def check(condition, label):
    global checks
    checks += 1
    if not condition:
        raise AssertionError("FAILED: " + label)


def section(title):
    print(f"[verify_auth] {title}")


def rows(sql, params=()):
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(sql, params)
            return cursor.fetchall() if cursor.description else []


def run(sql, params=()):
    """Execute and commit a statement as the application role (the same privileges the API has)."""
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(sql, params)


def error_of(sql, params=()):
    """(SQLSTATE, constraint name) of the error the statement raises as the application role, else (None, None)."""
    try:
        with connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(sql, params)
    except psycopg.Error as error:
        return error.sqlstate, error.diag.constraint_name
    return None, None


def inventory_state(item_id):
    return rows("""SELECT (SELECT count(*) FROM public.items) AS items,
                          (SELECT count(*) FROM public.stock_movements) AS movements,
                          (SELECT quantity FROM public.items WHERE id = %s) AS quantity""", (item_id,))[0]


def cleared(response):
    return any("max-age=0" in line.lower() for line in response.set_cookies)


# ---- accounts -----------------------------------------------------------------------------------------------
anonymous = ctx.anonymous()
operator = ctx.login("operator")
operator2 = ctx.login("operator2")
viewer = ctx.login("viewer")
OP, OP2, VIEWER = ctx.auth_user("operator"), ctx.auth_user("operator2"), ctx.auth_user("viewer")
check(OP.role == "operator" and OP2.role == "operator" and VIEWER.role == "viewer", "provisioned roles are operator, operator, viewer")
check(len({OP.id, OP2.id, VIEWER.id}) == 3, "three distinct accounts")
COOKIE = operator.cookie_name
check(COOKIE == "stockroom_session", "plain-http test stack uses the non-__Host- cookie name")

# ---- 1. route table -------------------------------------------------------------------------------------------
section("1 route table")
EXPECTED_GUARDS = {
    ("GET", "/health/live"): "public", ("GET", "/health/ready"): "public",
    ("POST", "/api/session"): "session", ("GET", "/api/session"): "session", ("DELETE", "/api/session"): "session",
    ("GET", "/api/auth/oidc/config"): "oidc", ("GET", "/api/auth/oidc/start"): "oidc", ("GET", "/api/auth/oidc/callback"): "oidc",
    ("GET", "/api/auth/config"): "auth_public",
    ("POST", "/api/auth/email/verify"): "auth_public",
    ("POST", "/api/auth/password-reset/request"): "auth_public",
    ("POST", "/api/auth/password-reset/confirm"): "auth_public",
    ("POST", "/api/auth/invites/inspect"): "auth_public",
    ("POST", "/api/auth/invites/accept"): "auth_public",
    ("POST", "/api/account/password"): "viewer",
    ("POST", "/api/account/email/verification-request"): "viewer",
    ("GET", "/api/admin/accounts"): "account_admin",
    ("POST", "/api/admin/invites"): "account_admin",
    ("POST", "/api/admin/invites/{invite_id}/resend"): "account_admin",
    ("POST", "/api/admin/invites/{invite_id}/revoke"): "account_admin",
    ("PATCH", "/api/admin/accounts/{user_id}/role"): "account_admin",
    ("POST", "/api/admin/accounts/{user_id}/disable"): "account_admin",
    ("POST", "/api/admin/accounts/{user_id}/enable"): "account_admin",
    ("POST", "/api/admin/accounts/{user_id}/revoke-sessions"): "account_admin",
    ("POST", "/api/admin/accounts/{user_id}/unlock"): "account_admin",
    ("POST", "/api/admin/access-sync"): "account_admin",
    ("GET", "/api/exchange-rates"): "viewer", ("GET", "/api/items"): "viewer",
    ("GET", "/api/items/{item_id}"): "viewer", ("GET", "/api/items/{item_id}/movements"): "viewer",
    ("GET", "/api/reports/daily-history"): "viewer", ("GET", "/api/reports/saved/{report_id}"): "viewer",
    ("GET", "/api/reports/status"): "viewer",
    ("POST", "/api/items"): "operator", ("PATCH", "/api/items/{item_id}"): "operator",
    ("POST", "/api/items/{item_id}/archive"): "operator", ("POST", "/api/items/{item_id}/restore"): "operator",
    ("POST", "/api/items/{item_id}/movements"): "operator",
    # backend/analytics.py: signed-in viewers and operators only; the POST also needs Origin and CSRF (require_viewer).
    ("GET", "/api/analytics/status"): "viewer", ("POST", "/api/analytics/runs"): "viewer",
    ("GET", "/api/analytics/runs/{run_id}"): "viewer", ("GET", "/api/analytics/runs/{run_id}/plots/{name}.png"): "viewer",
}

AUTH_PUBLIC_PATHS = {
    "/api/auth/config",
    "/api/auth/email/verify",
    "/api/auth/password-reset/request",
    "/api/auth/password-reset/confirm",
    "/api/auth/invites/inspect",
    "/api/auth/invites/accept",
}


def dependency_names(dependant):
    names = set()
    for sub in dependant.dependencies:
        names.add(getattr(sub.call, "__name__", ""))
        names |= dependency_names(sub)
    return names


actual_guards = {}
for route in app.routes:
    methods = getattr(route, "methods", None)
    if not methods:
        continue
    names = dependency_names(route.dependant)
    if route.path == "/api/session":
        guard = "session" if not names else "unexpected-dependency"
    elif route.path in ("/api/auth/oidc/config", "/api/auth/oidc/start", "/api/auth/oidc/callback"):
        guard = "oidc" if not names else "unexpected-dependency"
    elif route.path in AUTH_PUBLIC_PATHS:
        guard = "auth_public" if not names else "unexpected-dependency"
    elif "require_account_admin" in names:
        guard = "account_admin"
    elif "require_operator" in names:
        guard = "operator"
    elif "require_viewer" in names:
        guard = "viewer"
    else:
        guard = "public"
    for method in methods - {"HEAD", "OPTIONS"}:
        actual_guards[(method, route.path)] = guard
check(actual_guards == EXPECTED_GUARDS,
      "route table differs from the expected guard table: " + repr(sorted(set(actual_guards.items()) ^ set(EXPECTED_GUARDS.items()))))
check(all(path.startswith("/api") == (guard != "public") for (method, path), guard in actual_guards.items()),
      "every /api route is guarded and nothing else is")

# ---- fixture data (operator) ----------------------------------------------------------------------------------
sku = "TEST-AUTH-" + ctx.run_id
payload = {"sku": sku, "name": "Auth verification item", "initial_quantity": 5, "minimum_stock": 1, "unit_cost": "4.00"}
response = operator.request("POST", "/api/items", payload)
check(response.status == 201, f"operator creates the fixture item: HTTP {response.status}")
item_id = response.body["id"]
item_path = f"/api/items/{item_id}"
movements_path = item_path + "/movements"

# ---- 2. anonymous and bad cookies ------------------------------------------------------------------------------
section("2 anonymous denial")
for (method, route), guard in sorted(EXPECTED_GUARDS.items()):
    if guard not in ("viewer", "operator", "account_admin"):
        continue
    concrete = (
        route.replace("{item_id}", str(item_id))
        .replace("{report_id}", "low_stock_value_now")
        .replace("{run_id}", "0" * 32)
        .replace("{name}", "chart")
        .replace("{user_id}", str(VIEWER.id))
        .replace("{invite_id}", "0" * 32)
    )
    if route == "/api/reports/daily-history":
        concrete += f"?sku={sku}&start_date=2026-01-01&end_date=2026-01-01"
    body = {} if method in ("POST", "PATCH") else None
    unsafe = method in test_support.UNSAFE_METHODS
    reply = anonymous.request(method, concrete, body, origin=ORIGIN, cookies=None)
    check(reply.status == 401 and reply.detail == "Sign in required", f"anonymous {method} {route}: HTTP {reply.status}")
    forged = anonymous.request(method, concrete, body, origin=ORIGIN, cookies={COOKIE: "x" * 43})
    check(forged.status == 401, f"unknown session cookie {method} {route}: HTTP {forged.status}")
    check(cleared(forged), f"a rejected cookie is cleared by {method} {route}")
    if unsafe:
        reply = anonymous.request(method, concrete, body, origin=None, cookies=None)
        check(reply.status == 403, f"anonymous unsafe {method} {route} without Origin is refused before anything else: HTTP {reply.status}")
for method, concrete in (("GET", "/api/items"), ("OPTIONS", "/api/items"), ("GET", "/api/anything-else"), ("GET", "/api/session/extra")):
    reply = anonymous.request(method, concrete, origin=None, cookies=None)
    check(reply.status in (401, 404), f"anonymous {method} {concrete} is not served: HTTP {reply.status}")
check(anonymous.call("GET", "/api/session", cookies=None)[0] == 401, "GET /api/session without a cookie is 401")
oidc_cfg = anonymous.request("GET", "/api/auth/oidc/config", origin=None, cookies=None)
check(oidc_cfg.status == 200 and oidc_cfg.body == {"enabled": False}, f"OIDC is disabled by default: {oidc_cfg.status} {oidc_cfg.body}")
check(oidc_cfg.headers.get("Cache-Control") == "no-store", "OIDC config response is Cache-Control: no-store")
for path in ("/api/auth/oidc/start", "/api/auth/oidc/callback"):
    reply = anonymous.request("GET", path, origin=None, cookies=None)
    check(reply.status == 404, f"disabled OIDC endpoint GET {path} returns 404: HTTP {reply.status}")
for path in ("/api/auth/oidc/config", "/api/auth/oidc/start", "/api/auth/oidc/callback"):
    check(anonymous.request("POST", path, {}, origin=None, cookies=None).status == 403, f"unsafe POST {path} without Origin is 403")
    check(anonymous.request("POST", path, {}, origin=ORIGIN, cookies=None).status == 401, f"unsafe anonymous POST {path} is 401")
for junk in ("", "a" * 129, "a" * 5000, "' OR '1'='1", "../../etc/passwd", secrets.token_urlsafe(32)):
    reply = anonymous.request("GET", "/api/items", cookies={COOKIE: junk} if junk else None)
    check(reply.status == 401, f"junk session token of {len(junk)} characters is rejected: HTTP {reply.status}")
for documentation in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
    check(anonymous.call("GET", documentation, cookies=None)[0] == 404, f"{documentation} is not served")
check(anonymous.call("GET", "/health/live", cookies=None)[0] == 200 and anonymous.call("GET", "/health/ready", cookies=None)[0] == 200,
      "health checks stay anonymous")

# ---- 3. sign-in response -----------------------------------------------------------------------------------
section("3 sign-in response and session storage")
username, password = ctx.credentials("operator2")
fresh = ctx.anonymous()
reply = fresh.sign_in(username, password)
check(reply.status == 200, f"sign-in as operator2: HTTP {reply.status}")
check(set(reply.body) == {"user", "csrf_token"}, "sign-in body has exactly user and csrf_token")
check(
    set(reply.body["user"]) == {"id", "username", "display_name", "role", "can_manage_accounts", "email", "email_verified"},
    "user object has exactly id, username, display_name, role, can_manage_accounts, email, email_verified",
)
check(reply.body["user"]["id"] == OP2.id and reply.body["user"]["role"] == "operator", "sign-in names the right account")
check(fresh.token not in reply.text and password not in reply.text and "argon2" not in reply.text, "no token, password or hash in the body")
check(len(fresh.token) >= 40 and len(reply.body["csrf_token"]) >= 40 and fresh.token != reply.body["csrf_token"], "token and CSRF token are long and distinct")
check(len(reply.set_cookies) == 1, "exactly one Set-Cookie")
attributes = [part.strip().lower() for part in reply.set_cookies[0].split(";")]
check(attributes[0].startswith(COOKIE + "="), "cookie name")
check("httponly" in attributes and "samesite=strict" in attributes and "path=/" in attributes, "HttpOnly, SameSite=Strict, Path=/")
check(not any(a.startswith("domain=") for a in attributes), "no Domain attribute (host-only cookie)")
check("secure" not in attributes, "test stack runs on plain http, so the cookie is explicitly not Secure")
max_age = [int(a.split("=")[1]) for a in attributes if a.startswith("max-age=")]
check(len(max_age) == 1 and 0 < max_age[0] <= 14 * 24 * 3600, "Max-Age is present and bounded")
check(reply.headers.get("Cache-Control") == "no-store", "sign-in response is Cache-Control: no-store")
stored = rows("""SELECT s.user_id, s.csrf_token, length(s.token_hash) AS size,
                        s.user_password_changed_at = u.password_changed_at AS revision_matches
                 FROM public.auth_sessions s JOIN public.app_users u ON u.id = s.user_id WHERE s.token_hash = %s""",
              (hashlib.sha256(fresh.token.encode()).digest(),))
check(len(stored) == 1 and stored[0]["user_id"] == OP2.id and stored[0]["size"] == 32 and stored[0]["csrf_token"] == fresh.csrf,
      "only the SHA-256 digest of the token is stored, next to the CSRF token")
check(stored[0]["revision_matches"] is True, "sign-in stored the account's current password_changed_at as the session revision")
check(rows("SELECT count(*) AS n FROM public.auth_sessions WHERE token_hash = convert_to(%s, 'UTF8')", (fresh.token,))[0]["n"] == 0,
      "the raw token is not stored")
current = fresh.request("GET", "/api/session")
check(current.status == 200 and current.body == {"user": reply.body["user"], "csrf_token": fresh.csrf}, "GET /api/session returns the same identity")
check(current.headers.get("Cache-Control") == "no-store", "session reads are no-store")
for method, path in (("GET", "/api/items?limit=1"), ("GET", "/api/session")):
    cors = fresh.request(method, path, headers={"Origin": "http://evil.example"})
    check(not any(name.lower().startswith("access-control-") for name in cors.headers.keys()), "no CORS headers are ever sent")

# ---- 4. fixation, logout, revocation, expiry -------------------------------------------------------------------
section("4 session lifecycle")
first_token = fresh.token
again = ctx.anonymous()
again.cookies = dict(fresh.cookies)
again.cookie_name = fresh.cookie_name
check(again.sign_in(username, password).status == 200, "second sign-in while presenting the first cookie")
check(again.token != first_token, "sign-in issues a new token (no fixation)")
check(anonymous.call("GET", "/api/session", cookies={COOKIE: first_token})[0] == 401, "the token presented at sign-in is revoked")
check(again.call("GET", "/api/session")[0] == 200, "the new session works")

# logout: CSRF and Origin are enforced, success clears everything
check(again.request("DELETE", "/api/session", csrf=None).status == 403, "logout without CSRF is refused")
check(again.request("DELETE", "/api/session", origin=None).status == 403, "logout without Origin is refused")
check(again.request("DELETE", "/api/session", origin="http://evil.example").status == 403, "logout from a foreign Origin is refused")
check(again.call("GET", "/api/session")[0] == 200, "refused logouts leave the session alive")
old_cookies = dict(again.cookies)
second_digest = hashlib.sha256(again.token.encode()).digest()
check(rows("SELECT count(*) AS n FROM public.auth_sessions WHERE token_hash = %s", (second_digest,))[0]["n"] == 1, "the session row exists before logout")
reply = again.sign_out()
check(reply.status == 204 and cleared(reply), "logout is 204 and clears the cookie")
check(anonymous.call("GET", "/api/session", cookies=old_cookies)[0] == 401, "a logged-out token cannot be reused")
check(rows("SELECT count(*) AS n FROM public.auth_sessions WHERE token_hash = %s", (second_digest,))[0]["n"] == 0,
      "logout removed the row")
reply = anonymous.request("DELETE", "/api/session", cookies=old_cookies, origin=ORIGIN)
check(reply.status == 204 and cleared(reply), "logging out an already dead token is idempotent")
check(anonymous.request("DELETE", "/api/session", cookies=None, origin=ORIGIN).status == 204, "anonymous logout is harmless")

# server-side revocation, as scripts/Manage-Users.ps1 -Operation RevokeSessions does it
victim = ctx.login("operator2")
check(victim.call("GET", "/api/items?limit=1")[0] == 200, "session before revocation")
run("DELETE FROM public.auth_sessions WHERE user_id = %s", (OP2.id,))
reply = victim.request("GET", "/api/items?limit=1")
check(reply.status == 401 and cleared(reply), "a revoked session is refused and its cookie cleared")
check(victim.request("POST", movements_path, {"change": 1, "reason": "revoked"}).status == 401, "a revoked session cannot write")
check(operator2.call("GET", "/api/items?limit=1")[0] == 401, "revocation ends every session of the account")
operator2 = ctx.login("operator2")  # the revocation also ended this run's earlier operator2 session
check(operator.call("GET", "/api/items?limit=1")[0] == 200, "revoking one account leaves other accounts signed in")

# expiry with rows crafted through the application role's own INSERT privilege
CURRENT = "u.password_changed_at"  # the revision snapshot (migration 0004) a valid session carries
CRAFT = {  # name -> (created_at, last_seen_at, expires_at, user_password_changed_at) as SQL over u.password_changed_at and now()
    "control": ("u.password_changed_at + interval '1 second'", "u.password_changed_at + interval '2 seconds'", "now() + interval '1 hour'", CURRENT),
    "absolute_expired": ("u.password_changed_at + interval '1 second'", "u.password_changed_at + interval '2 seconds'", "u.password_changed_at + interval '3 seconds'", CURRENT),
    # Only the snapshot is stale: created_at lies after the last password change, so this row would have passed the
    # pre-0004 created_at rule. The session is valid only while the snapshot EXACTLY equals the current value.
    "stale_password_revision": ("u.password_changed_at + interval '1 second'", "now() - interval '30 seconds'", "now() + interval '1 hour'", "u.password_changed_at - interval '1 hour'"),
    "fresh": ("now()", "now()", "now() + interval '1 hour'", CURRENT),
}
age = rows("SELECT extract(epoch FROM now() - password_changed_at)::float AS age FROM public.app_users WHERE id = %s", (OP2.id,))[0]["age"]
if age < 6:
    time.sleep(6 - age)  # the 'absolute_expired' row must lie in the past


def crafted(kind):
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    created, seen, expires, revision = CRAFT[kind]
    run(f"""INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at, user_password_changed_at)
            SELECT %s, u.id, %s, {created}, {seen}, {expires}, {revision} FROM public.app_users u WHERE u.id = %s""",
        (hashlib.sha256(token.encode()).digest(), csrf, OP2.id))
    return token, csrf


crafted_tokens = []
for kind, expected in (("control", 200), ("fresh", 200), ("absolute_expired", 401), ("stale_password_revision", 401)):
    token, csrf = crafted(kind)
    crafted_tokens.append(token)
    reply = anonymous.request("GET", "/api/session", cookies={COOKIE: token})
    check(reply.status == expected, f"crafted '{kind}' session: expected {expected}, got {reply.status}")
    if expected == 200:
        check(reply.body["csrf_token"] == csrf and reply.body["user"]["id"] == OP2.id, f"crafted '{kind}' session resolves to its own row")
    else:
        check(cleared(reply), f"expired '{kind}' session cookie is cleared")
        write = anonymous.request("POST", movements_path, {"change": 1, "reason": "expired"}, cookies={COOKIE: token}, csrf=csrf)
        check(write.status == 401, f"expired '{kind}' session cannot write: HTTP {write.status}")

# idle timeout: the real session query, in this process, with a 2 s limit versus the default
token, _ = crafted("fresh")
crafted_tokens.append(token)
short = AuthService(connect)
short._settings = AuthSettings(False, COOKIE, frozenset({ORIGIN}), 2, 12 * 3600)
default = AuthService(connect)
default._settings = AuthSettings(False, COOKIE, frozenset({ORIGIN}), 120 * 60, 12 * 3600)
check(short._find_session(token) is not None and default._find_session(token) is not None, "a fresh session is inside any idle limit")
time.sleep(3.2)
check(short._find_session(token) is None, "a session idle longer than the idle limit is refused")
check(default._find_session(token) is not None, "the same session is still inside the default idle limit")
for token in crafted_tokens:
    run("DELETE FROM public.auth_sessions WHERE token_hash = %s", (hashlib.sha256(token.encode()).digest(),))

# ---- 5. viewer ------------------------------------------------------------------------------------------------
section("5 viewer")
for path in ("/api/items?search=" + sku.lower(), item_path, movements_path, f"/api/reports/daily-history?sku={sku}&start_date=2026-01-01&end_date=2026-01-01",
             "/api/reports/saved/low_stock_value_now", "/api/reports/saved/weekly_movements_prev_utc_week", "/api/reports/saved/control_most_withdrawn_yesterday"):
    check(viewer.call("GET", path)[0] == 200, f"viewer reads {path.split('?')[0]}")
check(viewer.call("GET", "/api/exchange-rates")[0] in (200, 503), "viewer passes authorization on exchange rates (503 only because the stack is offline)")
check(viewer.call("GET", "/api/analytics/status")[0] == 200, "viewer passes authorization on the analytics status")
check(viewer.request("POST", "/api/analytics/runs", {"question_id": "low_stock"}, csrf=None).status == 403, "viewer analytics POST without CSRF: 403")
check(viewer.request("POST", "/api/analytics/runs", {"question_id": "low_stock"}, origin=None).status == 403, "viewer analytics POST without Origin: 403")
check(viewer.call("GET", "/api/session")[1]["user"]["role"] == "viewer", "viewer session reports role viewer")
before = inventory_state(item_id)
viewer_sku = sku + "-V"
viewer_writes = (
    ("POST", "/api/items", {**payload, "sku": viewer_sku}),
    ("POST", "/api/items", {"unexpected": True}),
    ("PATCH", item_path, {"name": "Viewer rename"}),
    ("POST", item_path + "/archive", {}),
    ("POST", item_path + "/restore", {}),
    ("POST", movements_path, {"change": 1, "reason": "viewer write"}),
    ("POST", movements_path, {"change": 0, "reason": "viewer invalid"}),
    ("POST", "/api/items/9223372036854775807/movements", {"change": 1, "reason": "viewer missing item"}),
    ("PATCH", "/api/items/9223372036854775807", {"name": "viewer missing item"}),
)
for method, path, body in viewer_writes:
    reply = viewer.request(method, path, body)
    check(reply.status == 403 and reply.detail == "This action needs the operator role", f"viewer {method} {path}: HTTP {reply.status}")
check(viewer.request("POST", movements_path, {"change": 1, "reason": "viewer no csrf"}, csrf=None).status == 403, "viewer without CSRF: 403")
check(inventory_state(item_id) == before, "viewer writes changed nothing")
check(rows("SELECT count(*) AS n FROM public.items WHERE sku = %s", (viewer_sku,))[0]["n"] == 0, "no item was created by the viewer")
check(rows("SELECT name FROM public.items WHERE id = %s", (item_id,))[0]["name"] == payload["name"], "the viewer did not rename the item")

# ---- 6. operator and actor ------------------------------------------------------------------------------------
section("6 operator, session actor, forging")
opening = rows("SELECT actor_user_id, actor_username FROM public.stock_movements WHERE item_id = %s", (item_id,))
check(opening == [{"actor_user_id": OP.id, "actor_username": OP.username}], "opening stock names the signed-in operator")
check(operator.call("GET", item_path)[1]["quantity"] == 5, "operator reads the item")
check(operator.call("PATCH", item_path, {"name": "Auth item renamed"})[0] == 200, "operator edits")
check(operator.call("POST", item_path + "/archive", {})[0] == 409, "archiving stock is a business error (409), not an authorization error")
spare = operator.request("POST", "/api/items", {**payload, "sku": sku + "-S", "initial_quantity": 0})
check(spare.status == 201, "operator creates a zero-stock item")
spare_path = f"/api/items/{spare.body['id']}"
check(operator.call("POST", spare_path + "/archive", {})[1]["archived"] is True, "operator archives")
check(operator.call("POST", spare_path + "/restore", {})[1]["archived"] is False, "operator restores")
check(rows("SELECT count(*) AS n FROM public.stock_movements WHERE item_id = %s", (spare.body["id"],))[0]["n"] == 0, "zero opening stock records no movement")

reply = operator.request("POST", movements_path, {"change": 2, "reason": "Delivery by operator"})
check(reply.status == 201 and reply.body["movement"]["actor"] == {"id": OP.id, "username": OP.username}, "ordinary movement by the first operator names them")
reply = operator2.request("POST", movements_path, {"change": 3, "reason": "Delivery by operator two"})
check(reply.status == 201 and reply.body["movement"]["actor"] == {"id": OP2.id, "username": OP2.username}, "ordinary movement by the second operator names them")
history = operator.call("GET", movements_path)[1]
check([(row["change"], row["actor"]["username"]) for row in history] == [(3, OP2.username), (2, OP.username), (5, OP.username)],
      "history lists each movement with the actor of its own session")
check(rows("""SELECT count(*) AS n FROM public.stock_movements m JOIN public.app_users u ON u.id = m.actor_user_id AND u.username = m.actor_username
              WHERE m.item_id = %s""", (item_id,))[0]["n"] == 3, "every stored actor pair matches a real account")
check(viewer.call("GET", movements_path)[1][0]["actor"]["username"] == OP2.username, "viewers can read who made a movement")

forged_fields = ({"actor_user_id": VIEWER.id}, {"actor_username": VIEWER.username},
                 {"actor_user_id": VIEWER.id, "actor_username": VIEWER.username},
                 {"actor": {"id": VIEWER.id, "username": VIEWER.username}}, {"user": VIEWER.username},
                 {"created_by": VIEWER.username}, {"role": "operator"})
before = inventory_state(item_id)
for extra in forged_fields:
    reply = operator.request("POST", movements_path, {"change": 1, "reason": "forged actor", **extra})
    check(reply.status == 422, f"movement body with {sorted(extra)} is refused: HTTP {reply.status}")
    reply = operator.request("POST", "/api/items", {**payload, "sku": sku + "-F", **extra})
    check(reply.status == 422, f"item body with {sorted(extra)} is refused: HTTP {reply.status}")
check(inventory_state(item_id) == before, "forged-actor bodies changed nothing")
check(rows("SELECT count(*) AS n FROM public.items WHERE sku = %s", (sku + "-F",))[0]["n"] == 0, "no item came from a forged body")
forged_headers = {"X-Actor": VIEWER.username, "X-Actor-Id": str(VIEWER.id), "X-User": VIEWER.username,
                  "X-Forwarded-User": VIEWER.username, "Remote-User": VIEWER.username, "X-Auth-Request-User": VIEWER.username}
reply = operator.request("POST", movements_path + f"?actor_user_id={VIEWER.id}&actor_username={VIEWER.username}&user={VIEWER.username}",
                         {"change": 1, "reason": "headers do not decide"}, headers=forged_headers)
check(reply.status == 201 and reply.body["movement"]["actor"] == {"id": OP.id, "username": OP.username}, "identity headers and query values are ignored; the session decides")
reply = operator.request("POST", "/api/items", {**payload, "sku": sku + "-H", "initial_quantity": 1}, headers=forged_headers)
check(reply.status == 201, "item create with forged identity headers")
check(rows("SELECT actor_user_id AS id FROM public.stock_movements WHERE item_id = %s", (reply.body["id"],)) == [{"id": OP.id}],
      "the opening movement of that item still names the session user")

# database-level actor rules, as the application role
other = (item_id, 1, "direct insert")
cases = (
    ("no actor", "INSERT INTO public.stock_movements (item_id, change, reason) VALUES (%s, %s, %s)", other, "23514", "stock_movements_actor_required"),
    ("user id only", "INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id) VALUES (%s, %s, %s, %s)", other + (OP.id,), "23514", None),
    ("username only", "INSERT INTO public.stock_movements (item_id, change, reason, actor_username) VALUES (%s, %s, %s, %s)", other + (OP.username,), "23514", None),
    ("mismatched pair", "INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id, actor_username) VALUES (%s, %s, %s, %s, %s)",
     other + (OP.id, VIEWER.username), "23503", "stock_movements_actor_pair_fkey"),
    ("unknown actor", "INSERT INTO public.stock_movements (item_id, change, reason, actor_user_id, actor_username) VALUES (%s, %s, %s, %s, %s)",
     other + (9223372036854775807, "ghost"), "23503", None),
)
for label, sql, params, state, constraint in cases:
    code, name = error_of(sql, params)
    check(code == state and (constraint is None or name == constraint), f"database refuses a movement with {label}: {code} {name}")
check(error_of("UPDATE public.stock_movements SET actor_username = 'x' WHERE false")[0] == "42501", "history rows cannot be re-attributed (no UPDATE privilege)")

# ---- 7. Origin and CSRF ------------------------------------------------------------------------------------------
section("7 Origin and CSRF")
before = inventory_state(item_id)
ok_body = {"change": 1, "reason": "origin and csrf probe"}
bad_origins = (None, "http://evil.example", "null", ORIGIN + "/", "http://127.0.0.1:3191", "https://127.0.0.1:3190",
               "http://localhost:3190", "http://127.0.0.1", "")
for bad in bad_origins:
    reply = operator.request("POST", movements_path, ok_body, origin=bad)
    check(reply.status == 403 and reply.detail == "Request origin not allowed", f"Origin {bad!r} is refused: HTTP {reply.status}")
for site in ("cross-site", "same-site", "none", ""):
    reply = operator.request("POST", movements_path, ok_body, origin=None, headers={"Sec-Fetch-Site": site})
    check(reply.status == 403, f"Sec-Fetch-Site {site!r} without Origin is refused: HTTP {reply.status}")
reply = operator.request("POST", movements_path, ok_body, origin="http://evil.example", headers={"Sec-Fetch-Site": "same-origin"})
check(reply.status == 403, "a foreign Origin is not rescued by Sec-Fetch-Site: same-origin")
for label, token in (("missing", None), ("empty", ""), ("wrong", "x" * 43), ("another session's", operator2.csrf),
                     ("truncated", operator.csrf[:-1]), ("extended", operator.csrf + "x"), ("lowercase of a mixed token", operator.csrf.swapcase())):
    reply = operator.request("POST", movements_path, ok_body, csrf=token)
    check(reply.status == 403 and reply.detail == "Missing or invalid CSRF token", f"{label} CSRF token is refused: HTTP {reply.status}")
for method, path, body in (("PATCH", item_path, {"name": "csrf probe"}), ("POST", item_path + "/archive", {}),
                           ("POST", item_path + "/restore", {}), ("POST", "/api/items", {**payload, "sku": sku + "-C"})):
    check(operator.request(method, path, body, csrf=None).status == 403, f"{method} {path} without CSRF is refused")
    check(operator.request(method, path, body, origin="http://evil.example").status == 403, f"{method} {path} from a foreign Origin is refused")
check(inventory_state(item_id) == before, "refused Origin/CSRF requests changed nothing")
check(operator.call("GET", item_path, origin="http://evil.example", csrf=None)[0] == 200, "safe reads need neither Origin nor CSRF")
reply = operator.request("POST", movements_path, ok_body, origin=None, headers={"Sec-Fetch-Site": "same-origin"})
check(reply.status == 201, "no Origin is accepted only with Sec-Fetch-Site: same-origin (browser same-origin request)")
check(operator.request("POST", movements_path, ok_body).status == 201, "Origin plus CSRF succeeds")
check(inventory_state(item_id)["movements"] == before["movements"] + 2, "exactly the two permitted requests were recorded")

# sign-in is origin-gated too, and a refused attempt must not touch sessions or the throttle
sessions_before = rows("SELECT count(*) AS n FROM public.auth_sessions")[0]["n"]
lock_name, lock_password = ctx.credentials("lockout")
for bad in (None, "http://evil.example", ORIGIN + "/"):
    reply = anonymous.sign_in(username, password, origin=bad, cookies=None)
    check(reply.status == 403 and not reply.set_cookies, f"sign-in with Origin {bad!r} is refused without a cookie: HTTP {reply.status}")
for _ in range(7):
    check(anonymous.sign_in(lock_name, "wrong-password-0000", origin="http://evil.example", cookies=None).status == 403, "wrong password from a foreign Origin is 403, never counted")
check(rows("SELECT count(*) AS n FROM public.auth_sessions")[0]["n"] == sessions_before, "refused sign-ins created no session")
check(rows("SELECT count(*) AS n FROM public.auth_login_throttle WHERE username_key = %s", (lock_name,))[0]["n"] == 0,
      "foreign-origin attempts never reached the throttle")

# ---- 8. throttle -----------------------------------------------------------------------------------------------
section("8 sign-in throttle")
unknown = "nobody-" + ctx.run_id.lower()
WRONG = "not-the-password-0000"


def attempt(name, secret=WRONG):
    return anonymous.sign_in(name, secret, cookies=None)


outcomes = {}
for label, name in (("unknown", unknown), ("known", lock_name)):
    first = [attempt(name) for _ in range(5)]
    check([r.status for r in first] == [401] * 5, f"{label} user: five wrong passwords are 401: {[r.status for r in first]}")
    check(all(r.body == {"detail": "Invalid username or password"} and not r.set_cookies for r in first), f"{label} user: generic message, no cookie")
    sixth = attempt(name)
    check(sixth.status == 429, f"{label} user: the sixth attempt is throttled: HTTP {sixth.status}")
    retry = sixth.headers.get("Retry-After")
    check(retry is not None and retry.isdigit() and 1 <= int(retry) <= 900, f"{label} user: Retry-After is a bounded number of seconds")
    check(sixth.body == {"detail": "Too many sign-in attempts. Try again later."} and not sixth.set_cookies, f"{label} user: generic 429 body")
    outcomes[label] = ([(r.status, r.body) for r in first], (sixth.status, sixth.body))
check(outcomes["unknown"] == outcomes["known"], "unknown and known usernames get identical statuses and bodies")
locked = rows("""SELECT username_key, failure_count, locked_until > now() AS locked FROM public.auth_login_throttle
                 WHERE username_key IN (%s, %s) ORDER BY username_key""", (unknown, lock_name))
check(len(locked) == 2 and all(r["locked"] and r["failure_count"] == 0 for r in locked), "unknown and known names are tracked the same way")

sessions_before = rows("SELECT count(*) AS n FROM public.auth_sessions WHERE user_id = (SELECT id FROM public.app_users WHERE username = %s)", (lock_name,))[0]["n"]
reply = anonymous.sign_in(lock_name, lock_password, cookies=None)
check(reply.status == 429 and not reply.set_cookies, "the correct password does not bypass the lock")
check(rows("SELECT count(*) AS n FROM public.auth_sessions WHERE user_id = (SELECT id FROM public.app_users WHERE username = %s)", (lock_name,))[0]["n"] == sessions_before,
      "a locked account gets no session")
check(ctx.login("operator").call("GET", "/api/session")[0] == 200, "another account can still sign in")
check(ctx.login("viewer").call("GET", "/api/session")[0] == 200, "the lock is per username")

# lock expiry (the application role may update locked_until, as the API itself does)
run("UPDATE public.auth_login_throttle SET locked_until = now() - interval '1 second' WHERE username_key = %s", (lock_name,))
run("UPDATE public.auth_login_throttle SET locked_until = now() - interval '1 second' WHERE username_key = %s", (unknown,))
check(attempt(unknown).status == 401, "an expired lock on an unknown name gives the generic 401 again")
lockout = ctx.anonymous()
reply = lockout.sign_in(lock_name, lock_password)
check(reply.status == 200 and lockout.token, "after the lock expires the correct password signs in")
state_row = rows("SELECT failure_count, locked_until FROM public.auth_login_throttle WHERE username_key = %s", (lock_name,))[0]
check(state_row == {"failure_count": 0, "locked_until": None}, "a successful sign-in resets the counter")
for _ in range(3):
    attempt(lock_name)
check(ctx.anonymous().sign_in(lock_name, lock_password).status == 200, "a few failures below the limit do not block the account")
check(attempt(lock_name).status == 401 and rows("SELECT failure_count FROM public.auth_login_throttle WHERE username_key = %s", (lock_name,))[0]["failure_count"] == 1,
      "the counter restarted after the success")
# input validation on the sign-in endpoint
for bad_body in ({}, {"username": "a"}, {"username": "a", "password": "b", "extra": 1}, {"username": 1, "password": "x"},
                 {"username": "a" * 255, "password": "x"}, {"username": "x", "password": "p" * 257}, {"username": "", "password": "x"}):
    check(anonymous.call("POST", "/api/session", bad_body, cookies=None)[0] == 422, f"malformed sign-in body {sorted(bad_body)} is 422")
run("DELETE FROM public.auth_login_throttle WHERE username_key IN (%s, %s)", (unknown, lock_name))

# ---- 9. proxy ------------------------------------------------------------------------------------------------------
section("9 through the nginx proxy")
via_proxy = ctx.anonymous(ctx.proxy)
check(via_proxy.call("GET", "/api/items", cookies=None)[0] == 401, "anonymous read through the proxy is 401")
check(via_proxy.call("GET", "/api/session", cookies=None)[0] == 401, "no session through the proxy is 401")
viewer_proxy = ctx.login("viewer", ctx.proxy)
check(viewer_proxy.call("GET", "/api/items?limit=1")[0] == 200, "viewer reads through the proxy")
check(viewer_proxy.request("POST", movements_path, ok_body).status == 403, "viewer write through the proxy is 403")
check(viewer_proxy.request("POST", movements_path, ok_body, origin=None).status == 403, "no Origin through the proxy is 403")
proxy_cookies = dict(viewer_proxy.cookies)
check(viewer_proxy.sign_out().status == 204 and not viewer_proxy.cookies, "logout through the proxy clears the cookie")
check(via_proxy.call("GET", "/api/items?limit=1", cookies=proxy_cookies)[0] == 401, "the proxied session is dead after logout")

# ---- 10. privileges of the application role -----------------------------------------------------------------------
section("10 application role privileges")
MATRIX = (
    ("public.app_users", "SELECT", True), ("public.app_users", "INSERT", False), ("public.app_users", "UPDATE", False),
    ("public.app_users", "DELETE", False), ("public.app_users", "TRUNCATE", False),
    ("public.app_user_oidc_identities", "SELECT", True), ("public.app_user_oidc_identities", "INSERT", False),
    ("public.app_user_oidc_identities", "UPDATE", False), ("public.app_user_oidc_identities", "DELETE", False),
    ("public.app_user_oidc_identities", "TRUNCATE", False),
    ("public.auth_sessions", "SELECT", True), ("public.auth_sessions", "INSERT", True), ("public.auth_sessions", "DELETE", True),
    ("public.auth_sessions", "UPDATE", False), ("public.auth_sessions", "TRUNCATE", False),
    ("public.auth_login_throttle", "SELECT", True), ("public.auth_login_throttle", "INSERT", True),
    ("public.auth_login_throttle", "DELETE", True), ("public.auth_login_throttle", "UPDATE", False),
    ("public.auth_login_throttle", "TRUNCATE", False),
    ("public.auth_oidc_states", "SELECT", True), ("public.auth_oidc_states", "INSERT", True),
    ("public.auth_oidc_states", "DELETE", True), ("public.auth_oidc_states", "UPDATE", False),
    ("public.auth_oidc_states", "TRUNCATE", False),
    ("public.auth_account_invites", "SELECT", True), ("public.auth_account_invites", "INSERT", True),
    ("public.auth_account_invites", "DELETE", True), ("public.auth_account_invites", "UPDATE", False),
    ("public.auth_account_invites", "TRUNCATE", False),
    ("public.auth_action_tokens", "SELECT", True), ("public.auth_action_tokens", "INSERT", True),
    ("public.auth_action_tokens", "DELETE", True), ("public.auth_action_tokens", "UPDATE", False),
    ("public.auth_action_tokens", "TRUNCATE", False),
    ("public.auth_action_throttle", "SELECT", True), ("public.auth_action_throttle", "INSERT", True),
    ("public.auth_action_throttle", "DELETE", True), ("public.auth_action_throttle", "UPDATE", False),
    ("public.auth_action_throttle", "TRUNCATE", False),
)
for table, privilege, wanted in MATRIX:
    allowed = rows("SELECT has_table_privilege(current_user, %s, %s) AS allowed", (table, privilege))[0]["allowed"]
    check(allowed is wanted, f"{table} {privilege} should be {wanted}")
COLUMNS = (
    ("auth_sessions", "last_seen_at", True), ("auth_sessions", "expires_at", False), ("auth_sessions", "user_id", False),
    ("auth_sessions", "token_hash", False), ("auth_sessions", "csrf_token", False), ("auth_sessions", "created_at", False),
    ("auth_sessions", "user_password_changed_at", False),
    ("auth_login_throttle", "failure_count", True), ("auth_login_throttle", "window_started_at", True),
    ("auth_login_throttle", "locked_until", True), ("auth_login_throttle", "username_key", False),
    ("app_users", "password_hash", True), ("app_users", "role", True), ("app_users", "disabled", True),
    ("app_users", "password_changed_at", True), ("app_users", "email", True), ("app_users", "email_verified_at", True),
    ("app_users", "can_manage_accounts", False), ("app_users", "username", False), ("app_users", "display_name", False),
    ("app_users", "id", False), ("app_users", "created_at", False), ("app_users", "invited_by_user_id", False),
    ("app_user_oidc_identities", "issuer", False), ("app_user_oidc_identities", "subject", False), ("app_user_oidc_identities", "user_id", False),
    ("auth_account_invites", "token_hash", True), ("auth_account_invites", "expires_at", True),
    ("auth_account_invites", "accepted_at", True), ("auth_account_invites", "accepted_user_id", True), ("auth_account_invites", "revoked_at", True),
    ("auth_account_invites", "id", False), ("auth_account_invites", "username", False), ("auth_account_invites", "email", False),
    ("auth_account_invites", "role", False), ("auth_account_invites", "invited_by_user_id", False),
    ("auth_action_throttle", "attempt_count", True), ("auth_action_throttle", "window_started_at", True),
    ("auth_action_throttle", "locked_until", True), ("auth_action_throttle", "scope", False), ("auth_action_throttle", "throttle_key", False),
)
for table, column, wanted in COLUMNS:
    allowed = rows("SELECT has_column_privilege(current_user, %s, %s, 'UPDATE') AS allowed", (f"public.{table}", column))[0]["allowed"]
    check(allowed is wanted, f"UPDATE on {table}.{column} should be {wanted}")
# Migration 0006: app_users INSERT is column-scoped and never includes can_manage_accounts or disabled.
for column, wanted in (("username", True), ("display_name", True), ("role", True), ("password_hash", True),
                       ("email", True), ("email_verified_at", True), ("invited_by_user_id", True),
                       ("can_manage_accounts", False), ("disabled", False), ("id", False), ("created_at", False), ("password_changed_at", False)):
    allowed = rows("SELECT has_column_privilege(current_user, 'public.app_users', %s, 'INSERT') AS allowed", (column,))[0]["allowed"]
    check(allowed is wanted, f"INSERT on app_users.{column} should be {wanted}")
# Migration 0004: the revision snapshot is written at INSERT only. SELECT and INSERT yes, UPDATE and REFERENCES no.
for privilege, wanted in (("SELECT", True), ("INSERT", True), ("UPDATE", False), ("REFERENCES", False)):
    allowed = rows("SELECT has_column_privilege(current_user, 'public.auth_sessions', 'user_password_changed_at', %s) AS allowed", (privilege,))[0]["allowed"]
    check(allowed is wanted, f"{privilege} on auth_sessions.user_password_changed_at should be {wanted}")
column_shape = rows("""SELECT a.attnotnull AS not_null, format_type(a.atttypid, a.atttypmod) AS type_name, a.atthasdef AS has_default
                       FROM pg_attribute a WHERE a.attrelid = 'public.auth_sessions'::regclass AND a.attname = 'user_password_changed_at'
                         AND NOT a.attisdropped""")
check(column_shape == [{"not_null": True, "type_name": "timestamp with time zone", "has_default": False}],
      "user_password_changed_at is NOT NULL timestamptz without a default")
check(error_of("INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at) "
               "SELECT %s, u.id, %s, now(), now(), now() + interval '1 hour' FROM public.app_users u WHERE u.id = %s",
               (hashlib.sha256(secrets.token_bytes(16)).digest(), secrets.token_urlsafe(32), OP2.id))[0] == "23502",
      "a session row without the revision snapshot is refused (NOT NULL, no default)")
check(rows("SELECT has_sequence_privilege(current_user, 'public.app_users_id_seq', 'USAGE') AS a")[0]["a"] is True, "USAGE on the account id sequence for invite acceptance")
check(rows("SELECT has_sequence_privilege(current_user, 'public.app_users_id_seq', 'UPDATE') AS a")[0]["a"] is False, "no UPDATE on the account id sequence")
for label, sql in (("insert an account with can_manage_accounts", "INSERT INTO public.app_users (username, display_name, role, password_hash, can_manage_accounts) VALUES ('intruder-x', 'Intruder', 'operator', '$argon2id$x', true)"),
                   ("grant can_manage_accounts via UPDATE", "UPDATE public.app_users SET can_manage_accounts = true WHERE false"),
                   ("rename an account username", "UPDATE public.app_users SET username = 'renamed' WHERE false"),
                   ("rewrite invited_by_user_id", "UPDATE public.app_users SET invited_by_user_id = 1 WHERE false"),
                   ("delete an account", "DELETE FROM public.app_users WHERE false"),
                   ("insert an OIDC identity mapping", "INSERT INTO public.app_user_oidc_identities (issuer, subject, user_id) VALUES ('https://issuer.example', 'sub-intruder', 1)"),
                   ("update an OIDC identity mapping", "UPDATE public.app_user_oidc_identities SET subject = 'x' WHERE false"),
                   ("delete an OIDC identity mapping", "DELETE FROM public.app_user_oidc_identities WHERE false"),
                   ("extend a session", "UPDATE public.auth_sessions SET expires_at = now() WHERE false"),
                   ("move a session to another user", "UPDATE public.auth_sessions SET user_id = 1 WHERE false"),
                   ("edit a CSRF token", "UPDATE public.auth_sessions SET csrf_token = 'x' WHERE false"),
                   ("rewrite a session's password revision", "UPDATE public.auth_sessions SET user_password_changed_at = now() WHERE false"),
                   ("rename a throttle key", "UPDATE public.auth_login_throttle SET username_key = 'x' WHERE false"),
                   ("update an OIDC state row", "UPDATE public.auth_oidc_states SET nonce = 'x' WHERE false"),
                   ("rewrite invite recipient email", "UPDATE public.auth_account_invites SET email = 'x@example.com' WHERE false"),
                   ("update an action token row", "UPDATE public.auth_action_tokens SET target_email = 'x@example.com' WHERE false"),
                   ("rename an action throttle key", "UPDATE public.auth_action_throttle SET throttle_key = 'x' WHERE false"),
                   ("truncate sessions", "TRUNCATE public.auth_sessions"),
                   ("truncate OIDC states", "TRUNCATE public.auth_oidc_states"),
                   ("truncate invites", "TRUNCATE public.auth_account_invites"),
                   ("truncate action tokens", "TRUNCATE public.auth_action_tokens")):
    check(error_of(sql)[0] == "42501", f"the application role cannot {label}")
check(rows("SELECT count(*) AS n FROM public.app_users WHERE username = 'intruder-x'")[0]["n"] == 0, "no intruder account exists")
check(rows("SELECT count(*) AS n FROM public.auth_sessions s WHERE s.expires_at <= s.created_at OR length(s.csrf_token) < 16")[0]["n"] == 0, "stored sessions satisfy their constraints")

test_support.finish(
    "verify_auth",
    f"PASS: {checks} checks: route guard table, anonymous/bad-cookie denial on every protected route, cookie attributes and digest storage,",
    "      fixation, logout, revocation, absolute/idle/password-change expiry, viewer 403 on every write, operator success,",
    "      session actor for opening stock and movements, actor forging 422/ignored, database actor constraints,",
    "      Origin and CSRF denial, generic sign-in failure and 429 for unknown and known names, proxy, role privileges.")
