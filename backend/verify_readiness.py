"""Readiness and migrated-schema checks for the disposable stack (schema version 4 and later).

With TEST_EXPECT_FRESH_DATABASE=1 (the runner sets it for the first run only) it also proves
the database was built from nothing: no rows, no legacy practice table, no inventory_learning role.
The sign-in accounts exist by then (the runner provisions them after the migrations), but no
inventory data does.
"""
import os
import re

import test_support
from main import connect

MINIMUM_SCHEMA_VERSION = 7  # 1 baseline, 2 auth + actors, 3 analytics views, 4 session password revision, 5 OIDC identities/state, 6 account lifecycle + mail tokens, 7 org access sync state

ctx = test_support.begin("verify_readiness", urls=["TEST_API_BASE_URL"], roles=["viewer"])
expected_version = int(os.environ["TEST_EXPECTED_SCHEMA_VERSION"])
assert expected_version >= MINIMUM_SCHEMA_VERSION, f"the test stack must run schema {MINIMUM_SCHEMA_VERSION} or later"

status, body = test_support.http_json(ctx.api, "GET", "/health/live")
assert (status, body) == (200, {"status": "alive"}), (status, body)
status, body = test_support.http_json(ctx.api, "GET", "/health/ready")
assert status == 200, (status, body)
assert body == {"status": "ready", "database": "connected", "schema_version": expected_version}, body

with connect() as connection:
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_user AS who")
        assert cursor.fetchone()["who"] == "inventory_app"
        cursor.execute("SELECT version, name, checksum FROM public.schema_migrations ORDER BY version")
        ledger = cursor.fetchall()
        assert [row["version"] for row in ledger] == list(range(1, expected_version + 1)), ledger
        assert all(re.fullmatch(r"[0-9a-f]{64}", row["checksum"]) for row in ledger)
        assert [row["name"] for row in ledger[:7]] == [
            "0001_inventory_baseline",
            "0002_authentication_and_actor",
            "0003_analytics_views",
            "0004_session_password_revision",
            "0005_oidc_identities",
            "0006_account_management_and_mail_tokens",
            "0007_org_access_sync",
        ], ledger
        for table, privilege, wanted in (("schema_migrations", "SELECT", True), ("schema_migrations", "INSERT", False),
                                         ("schema_migrations", "UPDATE", False), ("schema_migrations", "DELETE", False),
                                         ("items", "SELECT", True), ("items", "DELETE", False),
                                         ("stock_movements", "INSERT", True), ("stock_movements", "UPDATE", False),
                                         ("app_users", "SELECT", True), ("app_users", "INSERT", False),
                                         ("app_users", "UPDATE", False), ("app_users", "DELETE", False),
                                         ("app_user_oidc_identities", "SELECT", True), ("app_user_oidc_identities", "INSERT", False),
                                         ("app_user_oidc_identities", "UPDATE", False), ("app_user_oidc_identities", "DELETE", False),
                                         ("auth_sessions", "INSERT", True), ("auth_sessions", "DELETE", True),
                                         ("auth_login_throttle", "INSERT", True), ("auth_login_throttle", "DELETE", True),
                                         ("auth_oidc_states", "SELECT", True), ("auth_oidc_states", "INSERT", True),
                                         ("auth_oidc_states", "DELETE", True), ("auth_oidc_states", "UPDATE", False),
                                         ("auth_account_invites", "SELECT", True), ("auth_account_invites", "INSERT", True),
                                         ("auth_account_invites", "DELETE", True), ("auth_account_invites", "UPDATE", False),
                                         ("auth_action_tokens", "SELECT", True), ("auth_action_tokens", "INSERT", True),
                                         ("auth_action_tokens", "DELETE", True), ("auth_action_tokens", "UPDATE", False),
                                         ("auth_action_throttle", "SELECT", True), ("auth_action_throttle", "INSERT", True),
                                         ("auth_action_throttle", "DELETE", True), ("auth_action_throttle", "UPDATE", False),
                                         ("org_access_sync_state", "SELECT", True), ("org_access_sync_state", "UPDATE", True),
                                         ("org_access_sync_state", "INSERT", False), ("org_access_sync_state", "DELETE", False)):
            cursor.execute("SELECT has_table_privilege(current_user, %s, %s) AS allowed", (f"public.{table}", privilege))
            assert cursor.fetchone()["allowed"] is wanted, (table, privilege, wanted)
        for privilege, wanted in (("SELECT", True), ("INSERT", False), ("UPDATE", False)):
            cursor.execute("SELECT has_column_privilege(current_user, 'public.app_users', 'can_manage_accounts', %s) AS allowed", (privilege,))
            assert cursor.fetchone()["allowed"] is wanted, ("app_users.can_manage_accounts", privilege, wanted)
        for privilege, wanted in (("SELECT", True), ("INSERT", True), ("UPDATE", False)):
            cursor.execute("SELECT has_column_privilege(current_user, 'public.auth_sessions', 'user_password_changed_at', %s) AS allowed", (privilege,))
            assert cursor.fetchone()["allowed"] is wanted, ("auth_sessions.user_password_changed_at", privilege, wanted)
        cursor.execute("SELECT has_sequence_privilege(current_user, 'public.app_users_id_seq', 'USAGE') AS allowed")
        assert cursor.fetchone()["allowed"] is True, "application role needs USAGE on app_users_id_seq for invite acceptance"
        cursor.execute("SELECT has_schema_privilege(current_user, 'public', 'CREATE') AS allowed")
        assert cursor.fetchone()["allowed"] is False, "application role must not create objects"
        cursor.execute("SELECT to_regclass('public.learning_notes') IS NULL AS absent")
        notes_absent = cursor.fetchone()["absent"]
        cursor.execute("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_learning') AS present")
        learning_role = cursor.fetchone()["present"]
        cursor.execute("SELECT (SELECT count(*) FROM public.items) AS items, (SELECT count(*) FROM public.stock_movements) AS movements")
        counts = cursor.fetchone()
        username, _ = ctx.credentials("viewer")
        cursor.execute("SELECT role, disabled FROM public.app_users WHERE username = %s", (username,))
        assert cursor.fetchone() == {"role": "viewer", "disabled": False}, "the provisioned viewer account is missing"

fresh = os.environ.get("TEST_EXPECT_FRESH_DATABASE") == "1"
if fresh:
    assert notes_absent, "fresh database must not contain learning_notes"
    assert not learning_role, "fresh database must not contain the inventory_learning role"
    assert counts == {"items": 0, "movements": 0}, counts

# The inventory API now needs a signed-in user: anonymous is refused, a viewer session reads.
anonymous = ctx.anonymous()
assert anonymous.call("GET", "/api/items?limit=1")[0] == 401, "anonymous inventory read must be refused"
viewer = ctx.login("viewer")
status, items = viewer.call("GET", "/api/items?limit=1")
assert status == 200 and isinstance(items, list), status
assert viewer.call("DELETE", "/api/session")[0] == 204
test_support.finish(
    "verify_readiness",
    f"PASS: live/ready (schema {expected_version}), ledger contiguous with SHA-256 checksums, least-privilege grants incl. auth tables,"
    + (" fresh empty database without practice table or learning role," if fresh else " (re-check after migration rerun),")
    + " anonymous read refused, viewer session reads.")
