"""Checks for sign-in throttle atomicity and session password revisions (migrations 0002-0004).

NOT part of the application test runner. scripts/Test-SessionRevision.ps1 runs it inside a
disposable database of its own (never the live stack) with these environment variables:
  DB_HOST DB_NAME DB_USER DB_PASSWORD                  application role inventory_app
  ADMIN_DB_USER ADMIN_DB_PASSWORD                      bootstrap admin of that disposable database
  AUTH_COOKIE_SECURE=false AUTH_ALLOWED_ORIGINS=http://localhost:8080
Every row it creates uses the prefix 'sessrev-' and is removed at the end. Nothing secret is printed.

Sections:
  1  throttle: the old INSERT-then-SELECT pattern can find no row, the single-statement upsert cannot
     (deterministic), then a concurrent stress run against a cleaner that deletes throttle rows
  2  revision: stored value, exact equality in both directions, no UPDATE for the application role
  3  reset/login interleavings: the reset commits between hash verification and session insert;
     the reset is still uncommitted when the old-password session is inserted (the original race:
     the old created_at rule accepts that session, the revision rule does not)
"""
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row
from starlette.requests import Request

import auth
from auth import AuthService, Credentials

checks = 0
PREFIX = "sessrev-"
OLD_PASSWORD = "old password for sessrev 1"
NEW_PASSWORD = "new password for sessrev 2"


def check(condition, label):
    global checks
    checks += 1
    if not condition:
        raise AssertionError("FAILED: " + label)


def section(title):
    print(f"[check_session_revision] {title}", flush=True)


def connect(admin=False, autocommit=False):
    return psycopg.connect(
        host=os.environ["DB_HOST"], port=5432, dbname=os.environ["DB_NAME"],
        user=os.environ["ADMIN_DB_USER" if admin else "DB_USER"],
        password=os.environ["ADMIN_DB_PASSWORD" if admin else "DB_PASSWORD"],
        connect_timeout=5, row_factory=dict_row, autocommit=autocommit)


def admin_rows(sql, params=()):
    with connect(admin=True, autocommit=True) as connection:
        cursor = connection.execute(sql, params)
        return cursor.fetchall() if cursor.description else []


def sqlstate_of(connection_factory, sql, params=()):
    try:
        with connection_factory() as connection:
            connection.execute(sql, params)
    except psycopg.Error as error:
        return error.sqlstate
    return None


service = AuthService(lambda: connect())
service.start()
COOKIE = service.settings.cookie_name


def request_with(token=None):
    headers = [(b"cookie", f"{COOKIE}={token}".encode())] if token else []
    return Request({"type": "http", "method": "POST", "path": "/api/session", "headers": headers,
                    "query_string": b"", "client": ("127.0.0.1", 1), "scheme": "http", "server": ("test", 80)})


def sign_in(username, password, token=None):
    """(status, token or None): drives AuthService.login exactly as the route would."""
    try:
        response = service.login(Credentials(username=username, password=password), request_with(token))
    except HTTPException as error:
        return error.status_code, None
    cookie = response.headers["set-cookie"]
    return 200, re.match(rf"{COOKIE}=([^;]+);", cookie).group(1)


def create_user(name, password):
    admin_rows("""INSERT INTO public.app_users (username, display_name, role, password_hash)
                  VALUES (%s, %s, 'viewer', %s)""", (name, name, auth.hash_password(password)))
    return admin_rows("SELECT id, password_changed_at FROM public.app_users WHERE username = %s", (name,))[0]


def user_row(name):
    return admin_rows("SELECT id, password_changed_at FROM public.app_users WHERE username = %s", (name,))[0]


def session_snapshot(token):
    rows = admin_rows("SELECT user_password_changed_at FROM public.auth_sessions WHERE token_hash = %s", (auth.token_digest(token),))
    return rows[0]["user_password_changed_at"] if rows else None


def begin_reset(name, new_password):
    """Opens the transaction scripts/Manage-Users.ps1 ResetPassword runs, and returns it UNCOMMITTED."""
    connection = connect(admin=True)
    cursor = connection.cursor()
    cursor.execute("SELECT id FROM public.app_users WHERE username = %s FOR UPDATE", (name,))
    user_id = cursor.fetchone()["id"]
    cursor.execute("UPDATE public.app_users SET password_hash = %s, password_changed_at = CURRENT_TIMESTAMP WHERE id = %s",
                   (auth.hash_password(new_password), user_id))
    cursor.execute("DELETE FROM public.auth_sessions WHERE user_id = %s", (user_id,))
    return connection


def cleanup():
    admin_rows("DELETE FROM public.auth_sessions WHERE user_id IN (SELECT id FROM public.app_users WHERE username LIKE %s)", (PREFIX + "%",))
    admin_rows("DELETE FROM public.auth_login_throttle WHERE username_key LIKE %s", (PREFIX + "%",))
    # app_users rows are never deleted by design (trigger); they are removed with the disposable database.


try:
    # ---- 1. throttle atomicity -----------------------------------------------------------------------------
    section("1 throttle row: old pattern versus single-statement upsert")
    admin_rows("DELETE FROM public.auth_login_throttle WHERE username_key LIKE %s", (PREFIX + "%",))
    admin_rows("""INSERT INTO public.auth_login_throttle (username_key, failure_count, window_started_at)
                  VALUES (%s, 0, now() - interval '1 hour')""", (PREFIX + "stale",))
    # Old pattern: INSERT .. DO NOTHING takes no lock on the existing row, so the housekeeping DELETE can
    # remove it before SELECT .. FOR UPDATE, which then returns no row (auth.py used to crash on that).
    with connect() as old_connection:
        old_connection.execute("INSERT INTO public.auth_login_throttle (username_key, failure_count, window_started_at) VALUES (%s, 0, now()) ON CONFLICT (username_key) DO NOTHING", (PREFIX + "stale",))
        admin_rows("DELETE FROM public.auth_login_throttle WHERE username_key = %s", (PREFIX + "stale",))
        lost = old_connection.execute("SELECT failure_count FROM public.auth_login_throttle WHERE username_key = %s FOR UPDATE", (PREFIX + "stale",)).fetchone()
    check(lost is None, "the old INSERT DO NOTHING + SELECT FOR UPDATE pattern can find no row")

    admin_rows("""INSERT INTO public.auth_login_throttle (username_key, failure_count, window_started_at)
                  VALUES (%s, 0, now() - interval '1 hour')""", (PREFIX + "stale",))
    upsert = """INSERT INTO public.auth_login_throttle AS t (username_key, failure_count, window_started_at)
                VALUES (%s, 0, now())
                ON CONFLICT (username_key) DO UPDATE SET failure_count = t.failure_count
                RETURNING t.failure_count"""
    with connect() as new_connection:
        locked = new_connection.execute(upsert, (PREFIX + "stale",)).fetchone()
        check(locked is not None and locked["failure_count"] == 0, "the upsert returns the existing row")
        with connect(admin=True) as cleaner:
            cleaner.execute("SET lock_timeout = '300ms'")
            try:
                cleaner.execute("DELETE FROM public.auth_login_throttle WHERE username_key = %s", (PREFIX + "stale",))
                blocked = False
            except psycopg.errors.LockNotAvailable:
                blocked = True
        check(blocked, "while the sign-in transaction runs, the cleanup DELETE of that row waits (the row is locked)")
    with connect() as fresh:
        check(fresh.execute(upsert, (PREFIX + "absent",)).fetchone()["failure_count"] == 0, "the upsert creates a missing row and returns it")

    section("1b concurrent sign-ins while the throttle rows are deleted underneath them")
    stop = threading.Event()
    deletions = [0]

    def cleaner_loop():
        with connect(admin=True, autocommit=True) as connection:
            while not stop.is_set():
                deletions[0] += connection.execute("DELETE FROM public.auth_login_throttle WHERE username_key LIKE %s", (PREFIX + "stress-%",)).rowcount

    def attempt(index):
        return sign_in(f"{PREFIX}stress-{index % 6}", "not the password 123")[0]

    cleaner_thread = threading.Thread(target=cleaner_loop)
    cleaner_thread.start()
    try:
        with ThreadPoolExecutor(max_workers=16) as pool:
            statuses = list(pool.map(attempt, range(96)))
    finally:
        stop.set()
        cleaner_thread.join()
    check(set(statuses) <= {401, 429}, f"every concurrent attempt ends as 401 or 429, never an error (got {sorted(set(statuses))})")
    check(statuses.count(401) >= 6, "wrong passwords are answered 401")
    check(deletions[0] > 0, f"the cleaner really deleted throttle rows during the run ({deletions[0]})")

    # ---- 2. revision stored and compared exactly ---------------------------------------------------------------
    section("2 revision stored and compared exactly")
    alice = PREFIX + "alice"
    created = create_user(alice, OLD_PASSWORD)
    status, token = sign_in(alice, OLD_PASSWORD)
    check(status == 200 and token, "sign-in with the right password succeeds")
    check(session_snapshot(token) == created["password_changed_at"], "the session stores the account's password_changed_at exactly")
    found = service._find_session(token)
    check(found is not None and found.username == alice, "a session with the current revision is found")
    check(sign_in(alice, "wrong wrong wrong 1")[0] == 401, "a wrong password is refused")

    micro = "interval '1 microsecond'"
    for label, expression in (("one microsecond later", f"user_password_changed_at + {micro}"),
                              ("one microsecond earlier", f"user_password_changed_at - {micro}")):
        admin_rows(f"UPDATE public.auth_sessions SET user_password_changed_at = {expression} WHERE token_hash = %s", (auth.token_digest(token),))
        check(service._find_session(token) is None, f"a session whose stored revision is {label} is not found")
        admin_rows("UPDATE public.auth_sessions SET user_password_changed_at = %s WHERE token_hash = %s", (created["password_changed_at"], auth.token_digest(token)))
        check(service._find_session(token) is not None, f"restoring the exact revision makes the session valid again ({label})")

    check(sqlstate_of(lambda: connect(), "UPDATE public.auth_sessions SET user_password_changed_at = now() WHERE false") == "42501",
          "the application role cannot UPDATE auth_sessions.user_password_changed_at (42501)")
    check(sqlstate_of(lambda: connect(), """INSERT INTO public.auth_sessions (token_hash, user_id, csrf_token, expires_at)
                                             VALUES (decode(repeat('cd', 32), 'hex'), %s, repeat('x', 32), now() + interval '1 hour')""",
                      (created["id"],)) == "23502", "a session cannot be inserted without a revision (23502)")
    cleanup()

    # ---- 3. reset/login interleavings -------------------------------------------------------------------------------
    section("3a reset commits between hash verification and session insert")
    bob = PREFIX + "bob"
    create_user(bob, OLD_PASSWORD)
    verified, proceed = threading.Event(), threading.Event()
    real_verify = auth.verify_password

    def paused_verify(stored_hash, password):
        result = real_verify(stored_hash, password)
        verified.set()
        check(proceed.wait(30), "test hook released")
        return result

    auth.verify_password = paused_verify
    outcome = {}
    worker = threading.Thread(target=lambda: outcome.update(result=sign_in(bob, OLD_PASSWORD)))
    try:
        worker.start()
        check(verified.wait(30), "sign-in verified the old password")
        reset = begin_reset(bob, NEW_PASSWORD)
        reset.commit()
        reset.close()
        proceed.set()
        worker.join(30)
    finally:
        auth.verify_password = real_verify
        proceed.set()
    check(outcome["result"] == (401, None), f"sign-in with the old password is refused after the reset committed (got {outcome['result'][0]})")
    check(admin_rows("SELECT count(*) AS n FROM public.auth_sessions s JOIN public.app_users u ON u.id = s.user_id WHERE u.username = %s", (bob,))[0]["n"] == 0,
          "no session exists for the account")
    check(sign_in(bob, OLD_PASSWORD)[0] == 401, "the old password no longer works")
    status, token = sign_in(bob, NEW_PASSWORD)
    check(status == 200 and service._find_session(token) is not None, "the new password works and its session is valid")
    cleanup()

    section("3b old-password sign-in starts after the reset transaction began and finishes before it commits")
    carol = PREFIX + "carol"
    create_user(carol, OLD_PASSWORD)
    reset = begin_reset(carol, NEW_PASSWORD)  # uncommitted: password_changed_at = its start time T1
    time.sleep(0.2)  # the sign-in transaction starts clearly after T1
    result = {}
    worker = threading.Thread(target=lambda: result.update(login=sign_in(carol, OLD_PASSWORD)))
    worker.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and worker.is_alive():
        waiting = admin_rows("SELECT count(*) AS n FROM pg_stat_activity WHERE usename = %s AND wait_event_type = 'Lock'", (os.environ["DB_USER"],))[0]["n"]
        if waiting:
            break  # the session INSERT waits for the reset's row lock (foreign key check)
        time.sleep(0.05)
    reset.commit()
    reset.close()
    worker.join(30)
    status, token = result["login"]
    check(status == 200 and token, "the old-password sign-in, which read the OLD hash, still created a session row")
    verdict = admin_rows("""SELECT s.created_at >= u.password_changed_at AS old_rule_accepts,
                                   s.user_password_changed_at = u.password_changed_at AS revision_rule_accepts
                            FROM public.auth_sessions s JOIN public.app_users u ON u.id = s.user_id
                            WHERE s.token_hash = %s""", (auth.token_digest(token),))[0]
    check(verdict["old_rule_accepts"] is True, "the former created_at rule would have ACCEPTED that session (the race)")
    check(verdict["revision_rule_accepts"] is False, "the revision rule does not accept it")
    check(service._find_session(token) is None, "lookup refuses the old-password session")
    check(sign_in(carol, OLD_PASSWORD)[0] == 401, "the old password is refused afterwards")
    status, token = sign_in(carol, NEW_PASSWORD)
    check(status == 200 and service._find_session(token) is not None, "the new password works")

    section("3c reset while a session of the new revision exists, then another reset")
    reset = begin_reset(carol, OLD_PASSWORD)
    reset.commit()
    reset.close()
    check(service._find_session(token) is None, "a further reset invalidates the earlier session")
finally:
    try:
        cleanup()
    except Exception as error:  # report, but keep the original failure visible
        print(f"[check_session_revision] cleanup problem: {type(error).__name__}", flush=True)

print(f"[check_session_revision] PASS {checks} checks")
