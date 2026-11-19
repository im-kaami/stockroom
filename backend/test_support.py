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
  - the connected database carries the COMMENT written by the runner:
    disposable-test:<project>. The live database never has this comment.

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
ALLOWED_HOSTS = {"backend", "frontend", "127.0.0.1", "localhost"}
PROJECT_PATTERN = re.compile(r"\Ainventory-test-[0-9a-f]{10}\Z")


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


def begin(name, urls=()):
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
    return SimpleNamespace(
        project=project,
        api=resolved.get("TEST_API_BASE_URL"),
        proxy=resolved.get("TEST_PROXY_BASE_URL"),
        run_id=uuid.uuid4().hex[:10].upper(),
    )


def http_json(base, method, path, body=None, timeout=15):
    data = None if body is None else json.dumps(body).encode()
    request = Request(base + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


def finish(name, *lines):
    for line in lines:
        print(line)
    print(f"VERIFIER-PASS {name}")
