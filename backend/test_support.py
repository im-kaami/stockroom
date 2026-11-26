"""Guards and helpers shared by every verify_*.py.

A verifier writes real rows, so it must run only against the disposable test stack that
scripts/Test-Application.ps1 creates. begin() refuses (exit code 3, "REFUSED:" on stderr)
BEFORE the verifier writes anything unless all of these hold:

  - assertions are enabled (python -O would turn every check into a no-op);
  - TEST_PROJECT_NAME looks like inventory-test-<10 hex> and TEST_DB_MARKER equals
    disposable-test:<that project>;
  - the database connection settings are the test stack's (host db, database inventory,
    role inventory_app);
  - each requested base URL (TEST_API_BASE_URL / TEST_PROXY_BASE_URL) is an explicit
    http URL whose host is a test-network name or loopback and whose port is not a live port
    (3100, 8100); there is no default, so a missing variable is a refusal;
  - when a verifier talks HTTP, TEST_AUTH_ORIGIN is exactly http://127.0.0.1:3190, the one
    browser origin the test backend allows (compose.test.yaml AUTH_ALLOWED_ORIGINS);
  - the sign-in accounts the verifier asked for are present in the environment
    (TEST_<ROLE>_USERNAME / TEST_<ROLE>_PASSWORD, see ACCOUNT_ROLES);
  - the connected database carries the COMMENT written by the runner:
    disposable-test:<project>. The live database never has this comment.

Credentials. The runner creates disposable accounts in the test database after the
migrations (scripts/Manage-Users.ps1) and hands the generated passwords to the verifier
container only as environment variables (docker compose run -e NAME, so the value never
appears on a command line). Nothing here prints a password, a session token or a CSRF token;
failure messages carry status codes and labels only.

Each verifier ends with finish(), which prints VERIFIER-PASS <name>; the runner treats a
zero exit status without that line as a failure (so a skipped or empty run cannot pass).
"""
import json
import os
import re
import sys
import uuid
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

REFUSED_EXIT_CODE = 3
FORBIDDEN_PORTS = {3100, 8100}
ALLOWED_HOSTS = {"backend", "frontend", "mail", "127.0.0.1", "localhost"}
PROJECT_PATTERN = re.compile(r"\Ainventory-test-[0-9a-f]{10}\Z")

# The one Origin the test backend accepts. Every unsafe request of a verifier carries it.
AUTH_ORIGIN = "http://127.0.0.1:3190"
# Environment prefix of each disposable account: TEST_OPERATOR_USERNAME, TEST_OPERATOR_PASSWORD, ...
ACCOUNT_ROLES = {
    "operator": "TEST_OPERATOR",
    "operator2": "TEST_OPERATOR2",
    "viewer": "TEST_VIEWER",
    "lockout": "TEST_LOCKOUT",
    "admin": "TEST_ADMIN",
    "admin2": "TEST_ADMIN2",
}
USERNAME_PATTERN = re.compile(r"\A[a-z0-9._-]{3,64}\Z")
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
DEFAULT = object()  # "use the client's normal value" for Client.request(origin=..., csrf=...)


def refuse(reason):
    print("REFUSED: " + reason, file=sys.stderr)
    raise SystemExit(REFUSED_EXIT_CODE)


def require_assertions():
    try:
        assert False
    except AssertionError:
        return
    refuse("assertions are disabled (python -O); the checks would not run")


def explicit_url(variable):
    value = os.environ.get(variable, "")
    if not value:
        refuse(f"{variable} is not set; there is no default target")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        refuse(f"{variable} is not a valid URL")
    if parts.scheme != "http" or not parts.hostname or parts.username or parts.password:
        refuse(f"{variable} must be a plain http://host[:port] URL")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        refuse(f"{variable} must not contain a path, query or fragment")
    if parts.hostname not in ALLOWED_HOSTS:
        refuse(f"{variable} host '{parts.hostname}' is not a disposable-stack host {sorted(ALLOWED_HOSTS)}")
    if port in FORBIDDEN_PORTS:
        refuse(f"{variable} uses port {port}, which belongs to the live stack")
    return f"{parts.scheme}://{parts.hostname}" + (f":{port}" if port else "")


def account_credentials(role):
    """(username, password) of a disposable account from the environment; refuses when absent."""
    prefix = ACCOUNT_ROLES[role]
    username = os.environ.get(prefix + "_USERNAME", "")
    password = os.environ.get(prefix + "_PASSWORD", "")
    if not username:
        refuse(f"{prefix}_USERNAME is not set; the runner provisions the disposable accounts")
    if not USERNAME_PATTERN.match(username):
        refuse(f"{prefix}_USERNAME is not a valid account name")
    if not password:
        refuse(f"{prefix}_PASSWORD is not set; the runner provisions the disposable accounts")
    if len(password) < 12:
        refuse(f"{prefix}_PASSWORD is shorter than the 12 character minimum")
    return username, password


def begin(name, urls=(), roles=()):
    """Run every guard, then return a namespace with the validated URLs. Writes nothing."""
    require_assertions()
    project = os.environ.get("TEST_PROJECT_NAME", "")
    if not PROJECT_PATTERN.match(project):
        refuse("TEST_PROJECT_NAME must look like inventory-test-<10 hex characters>")
    expected_marker = "disposable-test:" + project
    if os.environ.get("TEST_DB_MARKER") != expected_marker:
        refuse("TEST_DB_MARKER does not match the project name")
    for variable, wanted in (("DB_HOST", "db"), ("DB_NAME", "inventory"), ("DB_USER", "inventory_app")):
        if os.environ.get(variable) != wanted:
            refuse(f"{variable} must be '{wanted}' for the test stack")
    resolved = {variable: explicit_url(variable) for variable in urls}
    if urls and os.environ.get("TEST_AUTH_ORIGIN") != AUTH_ORIGIN:
        refuse(f"TEST_AUTH_ORIGIN must be exactly {AUTH_ORIGIN} (the only origin the test backend allows)")
    for role in roles:
        account_credentials(role)

    try:
        from main import connect
        with connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT current_database() AS db, current_user AS role,
                       shobj_description(d.oid, 'pg_database') AS marker
                       FROM pg_database d WHERE d.datname = current_database()""")
                row = cursor.fetchone()
    except Exception as error:  # Any failure means the target cannot be proven disposable.
        refuse(f"cannot read the database marker ({type(error).__name__})")
    if row["db"] != "inventory" or row["role"] != "inventory_app":
        refuse(f"unexpected database/role {row['db']}/{row['role']}")
    if row["marker"] != expected_marker:
        refuse(f"the database is not marked '{expected_marker}' (found {row['marker']!r})")
    print(f"[{name}] guard ok: project {project}, database marker verified")
    context = SimpleNamespace(
        project=project,
        api=resolved.get("TEST_API_BASE_URL"),
        proxy=resolved.get("TEST_PROXY_BASE_URL"),
        mail=resolved.get("TEST_MAIL_API_URL"),
        origin=AUTH_ORIGIN,
        run_id=uuid.uuid4().hex[:10].upper(),
    )
    context.anonymous = lambda base=None: Client(base or context.api or context.proxy, AUTH_ORIGIN)
    context.login = lambda role, base=None: sign_in(base or context.api or context.proxy, role)
    context.credentials = account_credentials
    context.auth_user = auth_user
    return context


# ---- plain HTTP --------------------------------------------------------------------------------


def http_json(base, method, path, body=None, timeout=15):
    """Anonymous JSON request (health checks). Signed-in traffic uses Client."""
    data = None if body is None else json.dumps(body).encode()
    request = Request(base + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


class Response:
    """Status, parsed JSON body (None when empty or not JSON) and the raw headers."""

    def __init__(self, status, raw, headers):
        self.status = status
        self.headers = headers
        try:
            self.body = json.loads(raw) if raw else None
        except ValueError:
            self.body = None
        self.text = raw.decode("utf-8", "replace") if raw else ""

    @property
    def detail(self):
        return self.body.get("detail") if isinstance(self.body, dict) else None

    @property
    def set_cookies(self):
        return self.headers.get_all("Set-Cookie") or []

    def __iter__(self):  # lets legacy code unpack: status, body = client.request(...)
        yield self.status
        yield self.body


class Client:
    """A cookie-session HTTP client for the test stack.

    Keeps the session cookie the server sets, sends the CSRF token the sign-in returned and
    the fixed Origin on unsafe requests. Every default can be overridden per call so a
    verifier can also send the wrong thing: origin=None omits the header, origin="..."
    replaces it, csrf=None omits the CSRF header, cookies=None sends no cookie at all.
    """

    def __init__(self, base, origin=AUTH_ORIGIN):
        self.base = base
        self.origin = origin
        self.cookies = {}
        self.csrf = None
        self.user = None
        self.cookie_name = None

    @property
    def token(self):
        """The session token (cookie value); never print it."""
        return self.cookies.get(self.cookie_name) if self.cookie_name else None

    def request(self, method, path, body=None, *, origin=DEFAULT, csrf=DEFAULT, cookies=DEFAULT,
                headers=None, timeout=20):
        data = None if body is None else json.dumps(body).encode()
        sent = {"Content-Type": "application/json"}
        unsafe = method.upper() in UNSAFE_METHODS
        if origin is DEFAULT:
            origin = self.origin if unsafe else None
        if origin is not None:
            sent["Origin"] = origin
        if csrf is DEFAULT:
            csrf = self.csrf if unsafe else None
        if csrf is not None:
            sent["X-CSRF-Token"] = csrf
        jar = self.cookies if cookies is DEFAULT else (cookies or {})
        if jar:
            sent["Cookie"] = "; ".join(f"{name}={value}" for name, value in jar.items())
        sent.update(headers or {})
        request = Request(self.base + path, data=data, method=method, headers=sent)
        try:
            with urlopen(request, timeout=timeout) as reply:
                response = Response(reply.status, reply.read(), reply.headers)
        except HTTPError as error:
            response = Response(error.code, error.read(), error.headers)
        if cookies is DEFAULT:
            self._remember(response)
        return response

    def call(self, method, path, body=None, **options):
        """(status, parsed body): the shape the older verifiers use."""
        response = self.request(method, path, body, **options)
        return response.status, response.body

    def _remember(self, response):
        for line in response.set_cookies:
            pair, _, attributes = line.partition(";")
            name, _, value = pair.strip().partition("=")
            if not name:
                continue
            if not value or re.search(r"(?i)max-age=0\b", attributes):
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
                self.cookie_name = name

    def sign_in(self, username, password, **options):
        """POST /api/session. On success remembers the cookie and the CSRF token."""
        response = self.request("POST", "/api/session", {"username": username, "password": password}, **options)
        if response.status == 200 and isinstance(response.body, dict):
            self.csrf = response.body.get("csrf_token")
            self.user = response.body.get("user")
        return response

    def sign_out(self, **options):
        response = self.request("DELETE", "/api/session", **options)
        if response.status == 204:
            self.csrf = None
            self.user = None
        return response


def sign_in(base, role):
    username, password = account_credentials(role)
    client = Client(base)
    response = client.sign_in(username, password)
    if response.status != 200 or not client.csrf or not client.token:
        raise AssertionError(f"sign-in of the {role} account failed: HTTP {response.status}")
    return client


def auth_user(role):
    """The real account row as an auth.AuthUser, for verifiers that call route functions in-process."""
    from auth import AuthUser
    from main import connect
    username, _ = account_credentials(role)
    with connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """SELECT id, username, display_name, role, can_manage_accounts, email, email_verified_at
                   FROM public.app_users WHERE username = %s""",
                (username,),
            )
            row = cursor.fetchone()
    if row is None:
        raise AssertionError(f"the {role} account does not exist in the test database")
    return AuthUser(
        row["id"],
        row["username"],
        row["display_name"],
        row["role"],
        "in-process-verifier-no-csrf",
        can_manage_accounts=bool(row["can_manage_accounts"]),
        email=row["email"],
        email_verified=bool(row["email"] and row["email_verified_at"] is not None),
    )


def finish(name, *lines):
    for line in lines:
        print(line)
    print(f"VERIFIER-PASS {name}")
