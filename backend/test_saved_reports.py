"""Database-free checks for GET /api/reports/saved/{report_id}.

Run from backend/:  python -m unittest test_saved_reports -v
No database, network or writes: main.connect is replaced with a fake that records every
statement, insists on a READ ONLY transaction and only accepts the fixed SELECT statements.
The SQL itself is exercised against real PostgreSQL by verify_saved_reports.py.
"""
import asyncio
import json
import unittest
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import psycopg
from fastapi import HTTPException
from starlette.requests import Request

import auth as auth_service
import main

IDS = ("low_stock_value_now", "weekly_movements_prev_utc_week", "control_most_withdrawn_yesterday")


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        connection = self.connection
        if connection.read_only is not True:
            raise AssertionError("the report ran outside a READ ONLY transaction")
        if not sql.lstrip().upper().startswith("SELECT"):
            raise AssertionError("unexpected non-SELECT statement: " + sql)
        connection.log.append((sql, params))
        if sql == main.SAVED_REPORT_CLOCK_SQL:
            self.rows = [connection.clock]
        elif sql == main.SAVED_REPORT_LOW_STOCK_SQL:
            assert params is None
            self.rows = connection.low_rows
        elif sql == main.SAVED_REPORT_WEEK_SQL:
            self.rows = [connection.week_row]
        elif sql == main.SAVED_REPORT_TOP_WITHDRAWAL_SQL:
            self.rows = [connection.top_row] if connection.top_row else []
        else:
            raise AssertionError("unexpected statement: " + sql)

    def fetchone(self):
        return dict(self.rows[0]) if self.rows else None

    def fetchall(self):
        return [dict(row) for row in self.rows]


class FakeConnection:
    def __init__(self, log, **data):
        self.log = log
        self.read_only = None
        self.clock = data.get("clock")
        self.low_rows = data.get("low_rows", [])
        self.week_row = data.get("week_row", {"units_received": 0, "units_withdrawn": 0, "net_change": 0})
        self.top_row = data.get("top_row")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def cursor(self):
        return FakeCursor(self)


def clock_for(day, hour=12):
    return {"utc_date": day, "generated_at": datetime(day.year, day.month, day.day, hour, tzinfo=timezone.utc)}


class SavedReportChecks(unittest.TestCase):
    def call(self, report_id, today=date(2026, 11, 21), **data):
        log = []
        data.setdefault("clock", clock_for(today))
        with patch.object(main, "connect", lambda: FakeConnection(log, **data)):
            result = main.get_saved_report(report_id)
            body = main.SavedReportResult.model_validate(result).model_dump(mode="json", exclude_none=True)
        return body, log

    # ---- the one report id table -------------------------------------------------------------------
    def test_exactly_three_known_ids(self):
        self.assertEqual(tuple(main.SAVED_REPORT_TITLES), IDS)

    def test_unknown_ids_are_404_and_never_reach_the_database(self):
        def forbidden():
            raise AssertionError("an unknown report id opened a database connection")
        for bad in ("nope", "LOW_STOCK_VALUE_NOW", "low_stock_value_now ", "daily_history_endpoint", "", "..", "low_stock_value_now/../x", "1; DROP TABLE items"):
            with patch.object(main, "connect", forbidden), self.assertRaises(HTTPException, msg=repr(bad)) as ctx:
                main.get_saved_report(bad)
            self.assertEqual(ctx.exception.status_code, 404)
            self.assertEqual(ctx.exception.detail, "Report not found")

    # ---- fixed read-only SQL -----------------------------------------------------------------------
    def test_every_report_runs_only_fixed_selects_in_a_read_only_transaction(self):
        fixed = {main.SAVED_REPORT_CLOCK_SQL, main.SAVED_REPORT_LOW_STOCK_SQL, main.SAVED_REPORT_WEEK_SQL, main.SAVED_REPORT_TOP_WITHDRAWAL_SQL}
        for report_id in IDS:
            _, log = self.call(report_id)
            self.assertTrue(log and all(sql in fixed for sql, _ in log), report_id)
            self.assertEqual(log[0][0], main.SAVED_REPORT_CLOCK_SQL)
            self.assertEqual(len(log), 2, report_id)

    def test_sql_text_matches_the_documented_semantics(self):
        low = " ".join(main.SAVED_REPORT_LOW_STOCK_SQL.split())
        self.assertIn("NOT archived AND quantity <> 0 AND quantity <= minimum_stock", low)  # status = 'low' in the analytics view
        self.assertIn("sum(round(quantity * unit_cost, 2))", low)                           # exact numeric, rounded per item like stock_value
        self.assertIn("GROUP BY 1, 2", low)                                                  # one group per currency label, never summed across
        self.assertNotIn("%s", low)
        top = " ".join(main.SAVED_REPORT_TOP_WITHDRAWAL_SQL.split())
        self.assertIn("m.change < 0", top)
        self.assertIn('ORDER BY units_withdrawn DESC, i.sku COLLATE "C" ASC LIMIT 1', top)
        self.assertNotIn("archived", top)                                                    # archived items stay in
        week = " ".join(main.SAVED_REPORT_WEEK_SQL.split())
        self.assertNotIn("archived", week)
        for sql in (low, top, week):
            self.assertNotRegex(sql, r"(?i)\b(insert|update|delete|truncate|drop|alter|create|grant)\b")
            self.assertNotIn("analytics.", sql)                                              # public tables, no analytics credentials or views

    # ---- low-stock value -------------------------------------------------------------------------
    def test_low_stock_rows_keep_exact_decimals_and_currency_labels_separate(self):
        rows = [
            {"currency": "USD", "labelled": True, "value": Decimal("1234567890.10"), "item_count": 3},
            {"currency": "no currency label", "labelled": False, "value": Decimal("0.05"), "item_count": 1},
        ]
        body, log = self.call("low_stock_value_now", low_rows=rows)
        self.assertEqual(log[1][1], None)
        self.assertEqual(body["report_id"], "low_stock_value_now")
        self.assertEqual(body["title"], "Low-stock value")
        self.assertEqual(body["utc_date"], "2026-11-21")
        self.assertEqual(body["generated_at"], "2026-11-21T12:00:00Z")
        self.assertNotIn("period", body)
        self.assertEqual(body["rows"], [
            {"currency": "USD", "labelled": True, "value": "1234567890.10", "item_count": 3},
            {"currency": "no currency label", "labelled": False, "value": "0.05", "item_count": 1},
        ])
        self.assertNotIn("totals", body)
        self.assertNotIn("top_withdrawal", body)

    def test_low_stock_with_nothing_low_is_an_empty_list_not_a_missing_field(self):
        body, _ = self.call("low_stock_value_now", low_rows=[])
        self.assertEqual(body["rows"], [])

    # ---- previous complete UTC week ----------------------------------------------------------------
    def test_previous_week_is_monday_to_sunday_for_every_weekday(self):
        monday = date(2026, 11, 16)
        for offset in range(7):
            today = monday + timedelta(days=offset)
            start, end = main.previous_utc_week(today)
            self.assertEqual((start, end), (date(2026, 11, 9), date(2026, 11, 15)), str(today))
            self.assertEqual(start.weekday(), 0)
            self.assertEqual(end.weekday(), 6)
        # The following Monday moves the window on by exactly one week.
        self.assertEqual(main.previous_utc_week(date(2026, 11, 23)), (date(2026, 11, 16), date(2026, 11, 22)))

    def test_previous_week_across_year_end_and_leap_day(self):
        self.assertEqual(main.previous_utc_week(date(2027, 1, 1)), (date(2026, 12, 21), date(2026, 12, 27)))   # Friday
        self.assertEqual(main.previous_utc_week(date(2024, 3, 4)), (date(2024, 2, 26), date(2024, 3, 3)))      # Monday after a leap day
        self.assertEqual(main.previous_utc_week(date(2024, 1, 1)), (date(2023, 12, 25), date(2023, 12, 31)))

    def test_weekly_report_binds_a_half_open_utc_window_and_returns_totals(self):
        body, log = self.call("weekly_movements_prev_utc_week", today=date(2026, 11, 21),
                              week_row={"units_received": 17, "units_withdrawn": 4, "net_change": 13})
        self.assertEqual(log[1][1], (datetime(2026, 11, 9, tzinfo=timezone.utc), datetime(2026, 11, 16, tzinfo=timezone.utc)))
        self.assertEqual(body["period"], {"start_date": "2026-11-09", "end_date": "2026-11-15"})
        self.assertEqual(body["totals"], {"units_received": 17, "units_withdrawn": 4, "net_change": 13})
        self.assertNotIn("rows", body)

    def test_weekly_report_with_an_empty_week_is_zero_totals(self):
        body, _ = self.call("weekly_movements_prev_utc_week")
        self.assertEqual(body["totals"], {"units_received": 0, "units_withdrawn": 0, "net_change": 0})

    def test_weekly_window_follows_the_database_clock_not_the_server_clock(self):
        # 23:59:59 UTC on a Sunday is still that week; the app server clock plays no part.
        late_sunday = {"utc_date": date(2026, 11, 22), "generated_at": datetime(2026, 11, 22, 23, 59, 59, tzinfo=timezone.utc)}
        body, log = self.call("weekly_movements_prev_utc_week", clock=late_sunday)
        self.assertEqual(body["period"]["start_date"], "2026-11-09")
        self.assertEqual(log[1][1][1], datetime(2026, 11, 16, tzinfo=timezone.utc))

    def test_generated_at_is_reported_in_utc_even_when_the_session_zone_differs(self):
        local = datetime(2026, 11, 21, 1, 30, tzinfo=timezone(timedelta(hours=2)))
        body, _ = self.call("low_stock_value_now", clock={"utc_date": date(2026, 11, 20), "generated_at": local})
        self.assertEqual(body["generated_at"], "2026-11-20T23:30:00Z")
        self.assertEqual(body["utc_date"], "2026-11-20")

    # ---- yesterday's top withdrawal ----------------------------------------------------------------
    def test_yesterday_report_binds_the_previous_utc_day_and_names_the_item(self):
        body, log = self.call("control_most_withdrawn_yesterday", today=date(2026, 3, 1),
                              top_row={"sku": "AB-1", "name": "Archived cable", "units_withdrawn": 12})
        self.assertEqual(log[1][1], (datetime(2026, 2, 28, tzinfo=timezone.utc), datetime(2026, 3, 1, tzinfo=timezone.utc)))
        self.assertEqual(body["period"], {"start_date": "2026-02-28", "end_date": "2026-02-28"})
        self.assertEqual(body["top_withdrawal"], {"sku": "AB-1", "name": "Archived cable", "units_withdrawn": 12})
        self.assertIs(body["has_withdrawals"], True)

    def test_yesterday_with_no_withdrawals_is_explicit(self):
        body, _ = self.call("control_most_withdrawn_yesterday")
        self.assertNotIn("top_withdrawal", body)
        self.assertIs(body["has_withdrawals"], False)
        self.assertEqual(body["period"], {"start_date": "2026-11-20", "end_date": "2026-11-20"})

    # ---- errors and permissions --------------------------------------------------------------------
    def test_database_failures_become_a_generic_503_without_details(self):
        secret = "connection to server at 10.0.0.9 failed: password authentication failed for user inventory_app"

        def broken():
            raise psycopg.OperationalError(secret)
        with patch.object(main, "connect", broken), self.assertRaises(psycopg.Error) as ctx:
            main.get_saved_report("low_stock_value_now")
        request = Request({"type": "http", "method": "GET", "path": "/api/reports/saved/low_stock_value_now", "headers": []})
        response = asyncio.run(main.database_error(request, ctx.exception))
        self.assertEqual(response.status_code, 503)
        self.assertEqual(json.loads(response.body), {"detail": "Database operation unavailable"})
        self.assertNotIn("10.0.0.9", response.body.decode())
        self.assertNotIn("SELECT", response.body.decode())

    def test_route_is_a_viewer_get_only_and_not_operator_gated(self):
        matching = [r for r in main.app.routes if getattr(r, "path", None) == "/api/reports/saved/{report_id}"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].methods, {"GET"})
        calls = [dep.call for dep in matching[0].dependant.dependencies]
        self.assertIn(main.auth_service.require_viewer, calls)
        self.assertNotIn(main.auth_service.require_operator, calls)
        # No query parameter can reach a statement: the only input is the validated path id.
        self.assertEqual([p.name for p in matching[0].dependant.query_params], [])
        self.assertEqual([p.name for p in matching[0].dependant.path_params], ["report_id"])

    def test_anonymous_is_refused_and_viewer_and_operator_are_accepted(self):
        request = Request({"type": "http", "method": "GET", "path": "/api/reports/saved/low_stock_value_now", "headers": []})
        with patch.object(main.auth_service, "session_token", return_value=None):
            with self.assertRaises(HTTPException) as ctx:
                main.auth_service.require_viewer(request)
            self.assertEqual(ctx.exception.status_code, 401)
        for user in (auth_service.AuthUser(2, "stub.viewer", "Victor Viewer", "viewer", "csrf-viewer"),
                     auth_service.AuthUser(1, "stub.operator", "Olive Operator", "operator", "csrf-operator")):
            with patch.object(main.auth_service, "authenticate", return_value=user):
                self.assertEqual(main.auth_service.require_viewer(request), user)

    def test_api_responses_are_never_cached(self):
        # The middleware that adds Cache-Control: no-store covers every /api path, including this one.
        source = Path(main.__file__).read_text(encoding="utf-8")
        self.assertIn('request.url.path.startswith("/api")', source)
        self.assertIn('response.headers["Cache-Control"] = "no-store"', source)


if __name__ == "__main__":
    unittest.main()
