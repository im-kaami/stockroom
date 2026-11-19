"""Readiness and migrated-schema checks for the disposable stack.

With TEST_EXPECT_FRESH_DATABASE=1 (the runner sets it for the first run only) it also proves
the database was built from nothing: no rows, no legacy practice table, no inventory_learning role.
"""
import os
import re

import test_support
from main import connect

ctx = test_support.begin("verify_readiness", urls=["TEST_API_BASE_URL"])
expected_version = int(os.environ["TEST_EXPECTED_SCHEMA_VERSION"])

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
        for table, privilege, wanted in (("schema_migrations", "SELECT", True), ("schema_migrations", "INSERT", False),
                                         ("schema_migrations", "UPDATE", False), ("schema_migrations", "DELETE", False),
                                         ("items", "SELECT", True), ("items", "DELETE", False),
                                         ("stock_movements", "INSERT", True), ("stock_movements", "UPDATE", False)):
            cursor.execute("SELECT has_table_privilege(current_user, %s, %s) AS allowed", (f"public.{table}", privilege))
            assert cursor.fetchone()["allowed"] is wanted, (table, privilege, wanted)
        cursor.execute("SELECT has_schema_privilege(current_user, 'public', 'CREATE') AS allowed")
        assert cursor.fetchone()["allowed"] is False, "application role must not create objects"
        cursor.execute("SELECT to_regclass('public.learning_notes') IS NULL AS absent")
        notes_absent = cursor.fetchone()["absent"]
        cursor.execute("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'inventory_learning') AS present")
        learning_role = cursor.fetchone()["present"]
        cursor.execute("SELECT (SELECT count(*) FROM public.items) AS items, (SELECT count(*) FROM public.stock_movements) AS movements")
        counts = cursor.fetchone()

fresh = os.environ.get("TEST_EXPECT_FRESH_DATABASE") == "1"
if fresh:
    assert notes_absent, "fresh database must not contain learning_notes"
    assert not learning_role, "fresh database must not contain the inventory_learning role"
    assert counts == {"items": 0, "movements": 0}, counts
status, items = test_support.http_json(ctx.api, "GET", "/api/items?limit=1")
assert status == 200 and isinstance(items, list), (status, items)
test_support.finish(
    "verify_readiness",
    f"PASS: live/ready (schema {expected_version}), ledger contiguous with SHA-256 checksums, least-privilege grants,"
    + (" fresh empty database without practice table or learning role." if fresh else " (re-check after migration rerun)."))
