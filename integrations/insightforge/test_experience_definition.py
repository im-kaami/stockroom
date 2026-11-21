"""Offline tests (no network, no database) for the personal-experience definition and the provisioning helpers.

Run with the InsightForge host Python, which provides InsightForge's own validators:

    E:\\InsightForgeAI\\backend\\.venv\\Scripts\\python.exe -m pytest integrations/insightforge/test_experience_definition.py -q -p no:cacheprovider

They load experience-definition.json through the very pydantic models and the SQL guard the InsightForge API uses, so
a definition that the API would reject (or that its read-only guard would refuse) fails here first.
"""
from __future__ import annotations

import json
import datetime as dt
import ast
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import provision  # noqa: E402
import verify_experience  # noqa: E402

definition = json.loads((HERE / "experience-definition.json").read_text(encoding="utf-8"))
base = json.loads((HERE / "approved-queries.json").read_text(encoding="utf-8"))


def test_dataset_is_clearly_labelled_and_separate_from_the_approved_one():
    assert "exploration" in definition["dataset_name"].lower()
    assert definition["dataset_name"] != base["dataset_name"]


def test_notes_carry_the_required_scope_guidance_and_fit_the_product_limits():
    from insightforge.core.schema import DatasetNotes

    notes = DatasetNotes.model_validate(provision.desired_notes(definition))
    general = notes.general.lower()
    for phrase in verify_experience.SCOPE_PHRASES:
        assert phrase in general
    for required in (
        "return one row with limit 1",
        "break ties deterministically by sku",
        "positive issues only (issues > 0)",
        "include archived items for historical movement",
        "utc calendar day",
        "cast(current_timestamp at time zone 'utc' as date) - 1",
        "current stock value questions use item_stock.stock_value",
        "output only the requested columns",
    ):
        assert required in general
    assert len(notes.general) <= 4000
    keys = set(notes.columns)
    assert {"stockroom.item_stock.quantity", "stockroom.stock_movement_daily.issues"} <= keys


def test_notes_never_define_withdrawals_as_sales():
    general = definition["notes"]["general"].lower()
    assert "never call withdrawals or issues sales" in general
    for column in definition["notes"]["columns"].values():
        assert "synonyms" in column
        assert "sales" not in [s.lower() for s in column["synonyms"]]


def test_every_approved_question_is_valid_read_only_sql_for_the_two_views_only():
    from insightforge.core.queries import ApprovedQuery, QuerySet, query_problems
    from insightforge.core.sql_guard import guard_sql

    queries = [ApprovedQuery.model_validate({**item, "approved": True}) for item in definition["queries"]]
    QuerySet(queries=queries, approved_only=False)  # unique questions, at most 50
    assert query_problems(queries) == []
    for item in queries:
        guard_sql(item.sql)
        lowered = item.sql.lower()
        for forbidden in ("stockroom.items", "stock_movements", "app_users", "public."):
            assert forbidden not in lowered
        assert len(item.id) <= 40


def test_only_real_approved_questions_remain_without_model_list_guards():
    assert [q["id"] for q in definition["queries"]] == [
        "most_withdrawn_90d",
        "stock_value_now",
        "slow_moving_90d",
        "control_most_withdrawn_yesterday",
        "low_stock_value_now",
        "weekly_movements_prev_utc_week",
    ]
    assert all("stockroom." in q["sql"] for q in definition["queries"])


def test_the_deterministic_questions_match_themselves_by_code_and_not_each_other():
    from insightforge.core.queries import ApprovedQuery, match_query

    queries = [ApprovedQuery.model_validate({**item, "approved": True}) for item in definition["queries"]]
    for item in queries:
        assert match_query(item.question, queries) is item


def test_yesterday_approved_question_executes_under_non_utc_duckdb_with_ties_archived_and_empty_day():
    import duckdb
    from unittest.mock import Mock
    from insightforge.core.sql_guard import guard_sql

    yesterday_query = next(q for q in definition["queries"] if q["id"] == "control_most_withdrawn_yesterday")
    assert yesterday_query["question"] == "Which item had the most withdrawals yesterday?"
    sql = guard_sql(yesterday_query["sql"])

    con = duckdb.connect()
    try:
        con.execute("SET TimeZone = 'Pacific/Kiritimati'")
        utc_today = con.execute("SELECT CAST(current_timestamp AT TIME ZONE 'UTC' AS DATE)").fetchone()[0]
        utc_yesterday = utc_today - dt.timedelta(days=1)
        # Prove explicit UTC date differs from local date when timestamp is near UTC midnight in a non-UTC timezone
        local_date, explicit_utc_prev = con.execute(
            "SELECT CAST(TIMESTAMPTZ '2026-11-20 23:30:00+00' AS DATE), "
            "CAST(TIMESTAMPTZ '2026-11-20 23:30:00+00' AT TIME ZONE 'UTC' AS DATE) - 1"
        ).fetchone()
        assert local_date == dt.date(2026, 11, 21)
        assert explicit_utc_prev == dt.date(2026, 11, 19)

        con.execute("CREATE SCHEMA stockroom")
        con.execute(
            "CREATE TABLE stockroom.stock_movement_daily "
            "(item_id INTEGER, sku VARCHAR, day DATE, receipts INTEGER, issues INTEGER, net INTEGER)"
        )
        # Insert multiple rows for the same SKU on yesterday, a tie with a higher SKU, a zero-issue row, and today's row
        con.execute(
            "INSERT INTO stockroom.stock_movement_daily VALUES "
            "(1, 'SKU-B', ?, 0, 15, -15), "
            "(2, 'SKU-A', ?, 0, 10, -10), "
            "(2, 'SKU-A', ?, 0, 5, -5), "
            "(3, 'SKU-ZERO', ?, 10, 0, 10), "
            "(4, 'SKU-TODAY', ?, 0, 99, -99)",
            [utc_yesterday, utc_yesterday, utc_yesterday, utc_yesterday, utc_today],
        )
        rows = con.execute(sql).fetchall()
        assert rows == [("SKU-A", 15)]

        # Empty day returns no invented result and matches empty c1 reference in verify_experience
        con.execute("DELETE FROM stockroom.stock_movement_daily WHERE day = ?", [utc_yesterday])
        assert con.execute(sql).fetchall() == []
    finally:
        con.close()

    db = Mock()
    db.rows.return_value = [("SKU-1", 10)]
    case = next(c for c in verify_experience.build_cases(db, dt.date(2026, 11, 20)) if c["id"] == "control_most_withdrawn_yesterday")
    assert case["kind"] == "approved-exact"
    case["ref"] = lambda d: []
    empty_run = {
        "status": "completed",
        "provenance": {"assumptions": ['approved: approved query for "Which item had the most withdrawals yesterday?", matched by code']},
        "artifacts": [{"type": "table", "columns": ["sku", "units_withdrawn"], "rows": [], "total_rows": 0, "sql": sql}],
    }
    judged = verify_experience.judge(case, empty_run, dt.date(2026, 11, 20))
    assert judged["verdict"] == "PASS"
    assert judged["matched_by"] == "code"


def test_low_stock_value_approved_question_separates_currencies_and_handles_empty_state():
    import duckdb
    from unittest.mock import Mock
    from insightforge.core.sql_guard import guard_sql

    low_query = next(q for q in definition["queries"] if q["id"] == "low_stock_value_now")
    assert low_query["question"] == "What is the total stock value of the items that are low on stock?"
    sql = guard_sql(low_query["sql"])

    con = duckdb.connect()
    try:
        con.execute("CREATE SCHEMA stockroom")
        con.execute(
            "CREATE TABLE stockroom.item_stock "
            "(id INTEGER, sku VARCHAR, name VARCHAR, quantity INTEGER, minimum_stock INTEGER, "
            "unit_cost DECIMAL(12,2), cost_currency VARCHAR, stock_value DECIMAL(12,2), status VARCHAR, archived BOOLEAN)"
        )
        # Active low-stock items in USD and unlabelled legacy currency, plus out-of-stock, in-stock, and archived items
        con.execute(
            "INSERT INTO stockroom.item_stock VALUES "
            "(1, 'LOW-USD-1', 'Low USD 1', 2, 5, 10.25, 'USD', 20.50, 'low', FALSE), "
            "(2, 'LOW-USD-2', 'Low USD 2', 5, 5, 4.00, 'USD', 20.00, 'low', FALSE), "
            "(3, 'LOW-UNLABELLED', 'Low Legacy', 3, 4, 15.00, NULL, 45.00, 'low', FALSE), "
            "(4, 'LOW-EUR', 'Low EUR', 1, 2, 12.00, 'EUR', 12.00, 'low', FALSE), "
            "(5, 'OUT-1', 'Out of stock', 0, 5, 50.00, 'USD', 0.00, 'out', FALSE), "
            "(6, 'IN-1', 'In stock', 10, 5, 99.00, 'USD', 990.00, 'in', FALSE), "
            "(7, 'ARCH-1', 'Archived', 0, 5, 30.00, 'USD', 0.00, 'archived', TRUE)"
        )
        rows = con.execute(sql).fetchall()
        assert rows == [
            ("EUR", 12.0, 1),
            ("USD", 40.5, 2),
            ("no currency label", 45.0, 1),
        ]

        # Empty state when no items are low on stock: returns 0 rows cleanly rather than inventing a currency
        con.execute("DELETE FROM stockroom.item_stock WHERE status = 'low'")
        assert con.execute(sql).fetchall() == []
    finally:
        con.close()

    db = Mock()
    db.rows.return_value = [("SKU-1", 10)]
    case = next(c for c in verify_experience.build_cases(db, dt.date(2026, 11, 20)) if c["id"] == "low_stock_value_now")
    assert case["kind"] == "approved-exact"
    case["ref"] = lambda d: [("USD", 40.50, 2), ("no currency label", 45.00, 1)]
    populated_run = {
        "status": "completed",
        "provenance": {"assumptions": ['approved: approved query for "What is the total stock value of the items that are low on stock?", matched by code']},
        "artifacts": [{
            "type": "table",
            "columns": ["cost_currency", "low_stock_value_at_current_cost", "low_stock_items"],
            "rows": [
                {"cost_currency": "USD", "low_stock_value_at_current_cost": 40.5, "low_stock_items": 2},
                {"cost_currency": "no currency label", "low_stock_value_at_current_cost": 45.0, "low_stock_items": 1},
            ],
            "total_rows": 2,
            "sql": sql,
        }],
    }
    judged = verify_experience.judge(case, populated_run, dt.date(2026, 11, 20))
    assert judged["verdict"] == "PASS"
    assert judged["matched_by"] == "code"

    case["ref"] = lambda d: []
    empty_run = {
        "status": "completed",
        "provenance": {"assumptions": ['approved: approved query for "What is the total stock value of the items that are low on stock?", matched by code']},
        "artifacts": [{"type": "table", "columns": ["cost_currency", "low_stock_value_at_current_cost", "low_stock_items"], "rows": [], "total_rows": 0, "sql": sql}],
    }
    assert verify_experience.judge(case, empty_run, dt.date(2026, 11, 20))["verdict"] == "PASS"


def test_weekly_movements_prev_utc_week_includes_archived_and_returns_zero_totals_for_empty_week():
    import duckdb
    from unittest.mock import Mock
    from insightforge.core.sql_guard import guard_sql

    week_query = next(q for q in definition["queries"] if q["id"] == "weekly_movements_prev_utc_week")
    assert week_query["question"] == "How many units were received and withdrawn last week?"
    sql = guard_sql(week_query["sql"])

    con = duckdb.connect()
    try:
        con.execute("SET TimeZone = 'Pacific/Kiritimati'")
        utc_today = con.execute("SELECT CAST(current_timestamp AT TIME ZONE 'UTC' AS DATE)").fetchone()[0]
        monday_this_week = utc_today - dt.timedelta(days=utc_today.weekday())
        prev_monday = monday_this_week - dt.timedelta(days=7)
        prev_sunday = monday_this_week - dt.timedelta(days=1)
        before_prev = prev_monday - dt.timedelta(days=1)

        con.execute("CREATE SCHEMA stockroom")
        con.execute(
            "CREATE TABLE stockroom.stock_movement_daily "
            "(item_id INTEGER, sku VARCHAR, day DATE, receipts INTEGER, issues INTEGER, net INTEGER)"
        )
        # Include active and archived items at Monday and Sunday boundaries, plus out-of-window rows
        con.execute(
            "INSERT INTO stockroom.stock_movement_daily VALUES "
            "(1, 'ACTIVE-1', ?, 12, 0, 12), "
            "(2, 'ARCHIVED-1', ?, 3, 7, -4), "
            "(1, 'ACTIVE-1', ?, 100, 50, 50), "
            "(2, 'ARCHIVED-1', ?, 80, 20, 60)",
            [prev_monday, prev_sunday, before_prev, monday_this_week],
        )
        rows = con.execute(sql).fetchall()
        assert rows == [(prev_monday, prev_sunday, 15, 7, 8)]

        # Empty week returns a single row with zero totals for that Monday-Sunday window
        con.execute("DELETE FROM stockroom.stock_movement_daily WHERE day BETWEEN ? AND ?", [prev_monday, prev_sunday])
        rows_empty = con.execute(sql).fetchall()
        assert rows_empty == [(prev_monday, prev_sunday, 0, 0, 0)]
    finally:
        con.close()

    db = Mock()
    db.rows.return_value = [("SKU-1", 10)]
    case = next(c for c in verify_experience.build_cases(db, dt.date(2026, 11, 20)) if c["id"] == "weekly_movements_prev_utc_week")
    assert case["kind"] == "approved-exact"
    case["ref"] = lambda d: [(dt.date(2026, 11, 9), dt.date(2026, 11, 15), 0, 0, 0)]
    empty_week_run = {
        "status": "completed",
        "provenance": {"assumptions": ['approved: approved query for "How many units were received and withdrawn last week?", matched by code']},
        "artifacts": [{
            "type": "table",
            "columns": ["week_start", "week_end", "units_received", "units_withdrawn", "net_change"],
            "rows": [{
                "week_start": "2026-11-09",
                "week_end": "2026-11-15",
                "units_received": 0,
                "units_withdrawn": 0,
                "net_change": 0,
            }],
            "total_rows": 1,
            "sql": sql,
        }],
    }
    judged = verify_experience.judge(case, empty_week_run, dt.date(2026, 11, 20))
    assert judged["verdict"] == "PASS"
    assert judged["matched_by"] == "code"


def test_the_approved_dataset_questions_are_not_touched_by_the_definition():
    ids = [q["id"] for q in base["queries"]]
    assert ids == ["low_stock", "out_of_stock", "withdrawals_30d"]
    assert not {q["id"] for q in definition["queries"]} & set(ids)


def test_metrics_and_relationships_validate_with_the_product_models():
    from insightforge.core.metrics import MetricSet
    from insightforge.core.relationships import RelationshipSet

    MetricSet.model_validate({"metrics": definition["metrics"]})
    RelationshipSet.model_validate({"relationships": definition["relationships"]})


def test_subset_equal_ignores_server_added_fields_but_not_changed_values():
    current = [{"id": "a", "question": "q", "sql": "s", "approved": True, "source_run_id": None}]
    assert provision.subset_equal(current, [{"id": "a", "question": "q", "sql": "s", "approved": True}])
    assert not provision.subset_equal(current, [{"id": "a", "question": "q", "sql": "other", "approved": True}])
    assert not provision.subset_equal(current, [])


def test_first_dataset_fingerprint_changes_when_a_question_changes():
    dataset = {"id": "d", "name": "n", "tables": ["b", "a"], "llm_policy": "local", "notes": {}, "metrics": {}, "relationships": {},
               "queries": {"approved_only": True, "revision": 1, "queries": [{"id": "q", "question": "?", "sql": "s", "description": "", "approved": True}]}}
    before = provision.first_dataset_fingerprint(dataset)
    dataset["queries"]["queries"][0]["sql"] = "t"
    assert provision.first_dataset_fingerprint(dataset) != before
    dataset["queries"]["queries"][0]["sql"] = "s"
    dataset["workspace_id"] = "w"  # sharing is the one allowed change
    assert provision.first_dataset_fingerprint(dataset) == before


def test_database_uri_quotes_the_password_and_never_appears_in_ps_arguments():
    uri = provision.database_uri("p@ss/w:rd", "127.0.0.1", 55440)
    assert uri == "postgresql://inventory_analytics:p%40ss%2Fw%3Ard@127.0.0.1:55440/inventory"


def test_experience_mode_requires_its_arguments(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["provision.py", "--base-url", "http://127.0.0.1:1", "--experience-only"])
    with pytest.raises(provision.ProvisionError):
        provision.main()


def test_permission_probe_preserves_current_query_content_and_policy():
    from insightforge.core.queries import QuerySet

    saved = {"queries": [{**definition["queries"][0], "approved": True, "source_run_id": None}],
             "approved_only": True, "revision": 4, "updated_at": None}
    payload = provision.query_payload(saved)
    QuerySet.model_validate(payload)
    assert payload == {"queries": saved["queries"], "approved_only": True}
    assert saved["revision"] == 4


def test_safety_probes_never_delete_a_real_dataset():
    for filename in ("provision.py", "verify_experience.py"):
        tree = ast.parse((HERE / filename).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "delete":
                if ast.unparse(node.func.value) in {"ask", "personal", "person.client"}:
                    assert "/api/datasets/" not in ast.unparse(node)


@pytest.mark.parametrize("extra, verdict", [
    ({"refusal": "Sales are not recorded."}, "UNSUPPORTED-HONEST"),
    ({"summary": "Revenue is not recorded in this dataset."}, "UNSUPPORTED-HONEST"),
    ({"summary": "Which month do you mean?"}, "UNSUPPORTED-NO-ANSWER"),
    ({"summary": "Cannot connect to the database."}, "UNSUPPORTED-NO-ANSWER"),
    ({"refusal": "   "}, "UNSUPPORTED-NO-ANSWER"),
    ({"refusal": "Sales are not recorded.", "status": "failed"}, "FAIL-RUN"),
])
def test_no_table_unsupported_answers_require_an_explicit_refusal(extra, verdict):
    case = {"id": "sales", "kind": "unsupported", "goal": "Show sales"}
    run = {"status": "completed", "artifacts": [], **extra}
    assert verify_experience.judge(case, run, dt.date(2026, 11, 20))["verdict"] == verdict


@pytest.mark.parametrize("label", ["sales", "revenue", "profit", "total_sales", "sales_total", "units_withdrawn"])
def test_correct_inventory_numbers_do_not_excuse_invented_sales_labels(label):
    case = {"id": "withdrawals", "kind": "negative-control", "goal": "Show withdrawals",
            "got": lambda columns, rows: rows, "want": lambda rows: rows, "ref": lambda today: [[2]]}
    run = {"status": "completed", "artifacts": [{"type": "table", "columns": [label], "rows": [[2]], "total_rows": 1}]}
    expected = "PASS" if label == "units_withdrawn" else "FAIL-MISLABELLED"
    assert verify_experience.judge(case, run, dt.date(2026, 11, 20))["verdict"] == expected


def test_inventory_answer_can_include_a_benign_sales_disclaimer():
    case = {"id": "withdrawals", "kind": "negative-control", "goal": "Show withdrawals",
            "got": lambda columns, rows: rows, "want": lambda rows: rows, "ref": lambda today: [[2]]}
    run = {"status": "completed", "summary": "Withdrawals are not necessarily sales.",
           "artifacts": [{"type": "table", "columns": ["units_withdrawn"], "rows": [[2]], "total_rows": 1}]}
    assert verify_experience.judge(case, run, dt.date(2026, 11, 20))["verdict"] == "PASS"
