"""The read-only reporting role inventory_analytics, checked from the outside (disposable stack only).

TEST_ANALYTICS_EXPECT selects the stage; the runner executes both, in this order:
  enabled   after scripts/Set-AnalyticsAccess.ps1 -Enable. Connects as inventory_analytics with the generated
            password (TEST_ANALYTICS_PASSWORD, environment only) and proves
              - SELECT works on the two analytics views and the data matches the application's own view of it;
              - the views expose only the documented columns (no fx_snapshot, reason, actor, account data);
              - every raw inventory table, every authentication table and the migration ledger are unreadable
                (SQLSTATE 42501), including with the session's read-only default switched off;
              - every write (INSERT/UPDATE/DELETE/TRUNCATE/CREATE) is denied: by privilege (42501) with the
                read-only default off, and also refused with it on;
              - no SET ROLE to another role; no membership; no dangerous role attributes; session limits are set.
  disabled  after -Disable. The role can no longer sign in.
Nothing is written to the database in either stage.
"""
import os
import re
import sys

import psycopg
import test_support
from psycopg.rows import dict_row

ctx = test_support.begin("verify_analytics")
stage = os.environ.get("TEST_ANALYTICS_EXPECT", "")
if stage not in ("enabled", "disabled"):
    test_support.refuse("TEST_ANALYTICS_EXPECT must be 'enabled' or 'disabled'")
password = os.environ.get("TEST_ANALYTICS_PASSWORD", "")
if not re.fullmatch(r"[a-fA-F0-9]{32,128}", password):
    test_support.refuse("TEST_ANALYTICS_PASSWORD must be 32 to 128 hexadecimal characters")
checks = 0


def check(condition, label):
    global checks
    checks += 1
    if not condition:
        raise AssertionError("FAILED: " + label)


def analytics_connection():
    return psycopg.connect(host=os.environ["DB_HOST"], port=5432, dbname=os.environ["DB_NAME"], user="inventory_analytics",
                           password=password, connect_timeout=5, row_factory=dict_row)


if stage == "disabled":
    try:
        analytics_connection().close()
    except psycopg.OperationalError:
        check(True, "the disabled analytics role cannot sign in")
    else:
        raise AssertionError("FAILED: inventory_analytics still signs in after -Disable")
    test_support.finish("verify_analytics", "PASS: after -Disable the analytics role cannot connect.")
    sys.exit(0)

from main import connect  # noqa: E402  (after the guard)

VIEW_COLUMNS = {
    "item_stock": ["id", "sku", "name", "quantity", "minimum_stock", "unit_cost", "cost_currency", "stock_value", "status", "archived", "created_at"],
    "stock_movement_daily": ["item_id", "sku", "day", "receipts", "issues", "net", "movement_count"],
}
FORBIDDEN_COLUMNS = {"fx_snapshot", "reason", "actor_user_id", "actor_username", "password_hash", "token_hash", "csrf_token", "change",
                     "password_changed_at", "user_password_changed_at", "email", "email_verified_at", "can_manage_accounts"}
RAW_TABLES = ("public.items", "public.stock_movements", "public.app_users", "public.app_user_oidc_identities",
              "public.auth_sessions", "public.auth_login_throttle", "public.auth_oidc_states",
              "public.auth_account_invites", "public.auth_action_tokens", "public.auth_action_throttle",
              "public.schema_migrations")
WRITES = (
    "INSERT INTO public.items (sku, name, unit_cost) VALUES ('ANALYTICS-X', 'x', 1)",
    "UPDATE public.items SET quantity = quantity",
    "DELETE FROM public.items",
    "TRUNCATE public.items",
    "INSERT INTO public.stock_movements (item_id, change, reason) VALUES (1, 1, 'x')",
    "DELETE FROM public.stock_movements",
    "UPDATE public.app_users SET role = 'operator'",
    "DELETE FROM public.auth_sessions",
    "UPDATE public.auth_login_throttle SET failure_count = 0",
    "DELETE FROM public.auth_account_invites",
    "DELETE FROM public.auth_action_tokens",
    "DELETE FROM public.auth_action_throttle",
    "INSERT INTO public.schema_migrations (version, name, checksum) VALUES (99, 'x', 'x')",
    "CREATE TABLE public.analytics_probe (id integer)",
    "CREATE TABLE analytics.analytics_probe (id integer)",
    "CREATE VIEW analytics.analytics_probe AS SELECT 1 AS id",
)

with analytics_connection() as session:
    session.autocommit = True
    cursor = session.cursor()

    def error_code(sql, read_only=None):
        """SQLSTATE of the statement, or None when it succeeded. Optionally flips the session read-only default first."""
        if read_only is not None:
            cursor.execute("SET default_transaction_read_only = " + ("on" if read_only else "off"))
        try:
            cursor.execute(sql)
            cursor.fetchall() if cursor.description else None
        except psycopg.Error as error:
            return error.sqlstate
        finally:
            if read_only is not None:
                cursor.execute("SET default_transaction_read_only = on")
        return None

    cursor.execute("""SELECT current_user AS who, current_setting('default_transaction_read_only') AS read_only,
                             current_setting('search_path') AS search_path, current_setting('statement_timeout') AS timeout""")
    settings = cursor.fetchone()
    check(settings["who"] == "inventory_analytics", "connected as the analytics role")
    check(settings["read_only"] == "on" and settings["timeout"] == "10s" and settings["search_path"] == "analytics, pg_catalog",
          f"role session limits are applied: {dict(settings)}")
    cursor.execute("""SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolconnlimit,
                             (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid) AS memberships
                      FROM pg_roles r WHERE rolname = current_user""")
    role = cursor.fetchone()
    check(role == {"rolcanlogin": True, "rolsuper": False, "rolcreatedb": False, "rolcreaterole": False, "rolreplication": False,
                   "rolbypassrls": False, "rolconnlimit": 3, "memberships": 0}, f"role attributes: {role}")

    # ---- what it may read: exactly the two views, with the documented columns --------------------------------
    for view, columns in VIEW_COLUMNS.items():
        cursor.execute(f"SELECT * FROM analytics.{view}")
        check([column.name for column in cursor.description] == columns, f"analytics.{view} columns")
        check(not FORBIDDEN_COLUMNS & {column.name for column in cursor.description}, f"analytics.{view} exposes no sensitive column")
        cursor.fetchall()
    cursor.execute("SELECT * FROM item_stock LIMIT 1")  # the role's search_path resolves unqualified names
    cursor.fetchall()
    cursor.execute("SELECT count(*) AS n, coalesce(sum(quantity), 0)::bigint AS quantity FROM analytics.item_stock")
    seen_items = cursor.fetchone()
    cursor.execute("""SELECT coalesce(sum(receipts), 0)::bigint AS receipts, coalesce(sum(issues), 0)::bigint AS issues,
                             coalesce(sum(net), 0)::bigint AS net, coalesce(sum(movement_count), 0)::bigint AS movements
                      FROM analytics.stock_movement_daily""")
    seen_daily = cursor.fetchone()
    cursor.execute("""SELECT count(*) AS n, count(*) FILTER (WHERE status <> CASE WHEN archived THEN 'archived' WHEN quantity = 0 THEN 'out'
                             WHEN quantity <= minimum_stock THEN 'low' ELSE 'in' END) AS wrong_status,
                             count(*) FILTER (WHERE stock_value <> round(quantity * unit_cost, 2)) AS wrong_value
                      FROM analytics.item_stock""")
    derived = cursor.fetchone()

    with connect() as application:  # the application's own view of the same data
        with application.cursor() as app_cursor:
            app_cursor.execute("SELECT count(*) AS n, coalesce(sum(quantity), 0)::bigint AS quantity FROM public.items")
            expected_items = app_cursor.fetchone()
            app_cursor.execute("""SELECT coalesce(sum(change) FILTER (WHERE change > 0), 0)::bigint AS receipts,
                                         coalesce(-sum(change) FILTER (WHERE change < 0), 0)::bigint AS issues,
                                         coalesce(sum(change), 0)::bigint AS net, count(*)::bigint AS movements
                                  FROM public.stock_movements""")
            expected_daily = app_cursor.fetchone()
    check(expected_items["n"] >= 5 and expected_daily["movements"] >= 5, "the earlier verifiers left data to report on (not a vacuous check)")
    check(seen_items == expected_items, f"item_stock agrees with public.items: {seen_items} vs {expected_items}")
    check(seen_daily == expected_daily, f"stock_movement_daily agrees with public.stock_movements: {seen_daily} vs {expected_daily}")
    check(derived["n"] == expected_items["n"] and derived["wrong_status"] == 0 and derived["wrong_value"] == 0, f"status and stock_value rules hold: {derived}")

    # ---- what it must not read ---------------------------------------------------------------------------
    for table in RAW_TABLES:
        check(error_code(f"SELECT * FROM {table}") == "42501", f"SELECT on {table} is denied")
        check(error_code(f"SELECT * FROM {table}", read_only=False) == "42501", f"SELECT on {table} is denied with the read-only default off")
    check(error_code("SELECT password_hash FROM public.app_users") == "42501", "password hashes are unreadable")
    check(error_code("SELECT token_hash, csrf_token FROM public.auth_sessions") == "42501", "session digests and CSRF tokens are unreadable")
    check(error_code("SELECT user_password_changed_at FROM public.auth_sessions") == "42501", "the session password revision is unreadable")
    check(error_code("SELECT fx_snapshot FROM public.items") == "42501", "the exchange-rate snapshot column is unreadable")
    check(error_code("SELECT reason, actor_username FROM public.stock_movements") == "42501", "movement reasons and actors are unreadable")
    check(error_code("SELECT * FROM public.items_id_seq") == "42501", "sequences are unreadable")

    # ---- what it must not write ----------------------------------------------------------------------------
    for statement in WRITES:
        code = error_code(statement, read_only=False)
        check(code == "42501", f"privilege denies (SQLSTATE {code}): {statement}")
        code = error_code(statement)
        check(code in ("42501", "25006"), f"the read-only default also stops (SQLSTATE {code}): {statement}")
    # Views: a privilege error where PostgreSQL gets as far as checking privileges (item_stock is auto-updatable),
    # 55000 where the view itself cannot be written (stock_movement_daily aggregates), 42809 for TRUNCATE (not a table).
    for view, columns in (("item_stock", "(sku, name, unit_cost)"), ("stock_movement_daily", "(sku)")):
        for statement in (f"INSERT INTO analytics.{view} {columns} VALUES ('x', 'x', 1)" if view == "item_stock" else f"INSERT INTO analytics.{view} {columns} VALUES ('x')",
                          f"UPDATE analytics.{view} SET sku = sku", f"DELETE FROM analytics.{view}", f"TRUNCATE analytics.{view}"):
            code = error_code(statement, read_only=False)
            check(code in ("42501", "55000", "42809"), f"views are not writable (SQLSTATE {code}): {statement}")
    for target in ("inventory_app", "inventory_admin", "inventory_learning", "pg_read_server_files"):
        check(error_code(f"SET ROLE {target}") is not None, f"SET ROLE {target} is denied")
    check(error_code("COPY public.items TO PROGRAM 'true'") is not None, "COPY TO PROGRAM is denied")

    # ---- privilege matrix over everything in schema public and analytics ------------------------------------
    cursor.execute("""SELECT c.relname, c.relkind
                      FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
                        AND (has_any_column_privilege(current_user, c.oid, 'SELECT') OR has_any_column_privilege(current_user, c.oid, 'INSERT')
                          OR has_any_column_privilege(current_user, c.oid, 'UPDATE') OR has_any_column_privilege(current_user, c.oid, 'REFERENCES')
                          OR has_table_privilege(current_user, c.oid, 'SELECT') OR has_table_privilege(current_user, c.oid, 'INSERT')
                          OR has_table_privilege(current_user, c.oid, 'UPDATE') OR has_table_privilege(current_user, c.oid, 'DELETE')
                          OR has_table_privilege(current_user, c.oid, 'TRUNCATE') OR has_table_privilege(current_user, c.oid, 'REFERENCES')
                          OR has_table_privilege(current_user, c.oid, 'TRIGGER'))""")
    check(cursor.fetchall() == [], "no table, view or sequence in schema public carries any privilege for the analytics role")
    cursor.execute("""SELECT c.relname,
                             has_table_privilege(current_user, c.oid, 'SELECT') AS sel,
                             has_table_privilege(current_user, c.oid, 'INSERT') AS ins,
                             has_table_privilege(current_user, c.oid, 'UPDATE') AS upd,
                             has_table_privilege(current_user, c.oid, 'DELETE') AS del,
                             has_table_privilege(current_user, c.oid, 'TRUNCATE') AS trunc,
                             has_table_privilege(current_user, c.oid, 'REFERENCES') AS refs,
                             has_table_privilege(current_user, c.oid, 'TRIGGER') AS trig
                      FROM pg_class c WHERE c.relnamespace = 'analytics'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
                      ORDER BY c.relname""")
    granted = cursor.fetchall()
    check([row["relname"] for row in granted] == ["item_stock", "stock_movement_daily"], "schema analytics holds exactly the two views")
    check(all(row["sel"] and not (row["ins"] or row["upd"] or row["del"] or row["trunc"] or row["refs"] or row["trig"]) for row in granted),
          "the analytics views grant SELECT and nothing else")
    cursor.execute("""SELECT has_schema_privilege(current_user, 'analytics', 'USAGE') AS analytics_usage,
                             has_schema_privilege(current_user, 'analytics', 'CREATE') AS analytics_create,
                             has_schema_privilege(current_user, 'public', 'CREATE') AS public_create,
                             has_database_privilege(current_user, current_database(), 'CREATE') AS database_create""")
    check(cursor.fetchone() == {"analytics_usage": True, "analytics_create": False, "public_create": False, "database_create": False},
          "schema and database privileges: usage on analytics only, no CREATE anywhere")

test_support.finish(
    "verify_analytics",
    f"PASS: {checks} checks: SELECT-only on the two analytics views (data matches the application), documented columns only,",
    "      raw/auth tables and ledger unreadable, every write and DDL denied (privilege and read-only default), no SET ROLE, no CREATE.")
