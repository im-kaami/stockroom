"""Database-free checks for GET /api/reports/daily-history.

Run from backend/:  python -m unittest test_daily_history -v
No database, network or writes: main.connect is replaced with a read-only fake cursor
that verifies bound parameters and rejects any non-SELECT query.
"""
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

import auth as auth_service
import main


def make_item(item_id=7, sku="SMP-NET-01663", name="Network Patch Cable", quantity=12, minimum_stock=5, archived=False):
    return {
        "id": item_id,
        "sku": sku,
        "name": name,
        "quantity": quantity,
        "minimum_stock": minimum_stock,
        "archived": archived,
    }


class FakeReportCursor:
    def __init__(self, items_by_upper_sku, daily_rows_by_item, log):
        self.items_by_upper_sku = items_by_upper_sku
        self.daily_rows_by_item = daily_rows_by_item
        self.log = log
        self._one = None
        self._all = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        normalized = " ".join(sql.split())
        if not normalized.upper().startswith("SELECT "):
            raise AssertionError("unexpected write query: " + sql)
        self.log.append((normalized, params))
        if "FROM public.items WHERE upper(sku) = %s" in normalized:
            if not isinstance(params, tuple) or len(params) != 1:
                raise AssertionError(f"expected single bound SKU parameter, got {params!r}")
            self._one = self.items_by_upper_sku.get(params[0])
            self._all = []
        elif "FROM public.stock_movements m" in normalized:
            if not isinstance(params, tuple) or len(params) != 3:
                raise AssertionError(f"expected 3 bound parameters (item_id, start_ts, end_ts), got {params!r}")
            item_id, start_ts, end_ts = params
            rows = []
            for row in self.daily_rows_by_item.get(item_id, []):
                day_val = row["day"]
                day_ts = datetime(day_val.year, day_val.month, day_val.day, tzinfo=timezone.utc)
                if start_ts <= day_ts < end_ts:
                    rows.append(dict(row))
            self._all = sorted(rows, key=lambda r: r["day"])
            self._one = None
        else:
            raise AssertionError("unexpected query: " + normalized)

    def fetchone(self):
        return dict(self._one) if self._one is not None else None

    def fetchall(self):
        return [dict(r) for r in self._all]


class FakeReportConnection:
    def __init__(self, items_by_upper_sku, daily_rows_by_item, log):
        self.items_by_upper_sku = items_by_upper_sku
        self.daily_rows_by_item = daily_rows_by_item
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def cursor(self):
        return FakeReportCursor(self.items_by_upper_sku, self.daily_rows_by_item, self.log)


class DailyHistoryReportChecks(unittest.TestCase):
    def setUp(self):
        self.fixed_today = date(2026, 11, 20)
        self.items = {
            "SMP-NET-01663": make_item(7, "SMP-NET-01663", "Network Patch Cable", quantity=14, minimum_stock=5, archived=False),
            "ARCH-01": make_item(8, "ARCH-01", "Retired Switch", quantity=0, minimum_stock=2, archived=True),
            "SKU/WITH SPACE &SYMBOLS.1": make_item(9, "SKU/WITH SPACE &SYMBOLS.1", "Special SKU Item", quantity=3, minimum_stock=1, archived=False),
            "A": make_item(10, "A", "Single Char SKU", quantity=1, minimum_stock=0, archived=False),
            "X" * 64: make_item(11, "X" * 64, "Max Length SKU", quantity=2, minimum_stock=1, archived=False),
        }
        self.daily_rows = {
            7: [
                {"day": date(2026, 11, 1), "receipts": 10, "issues": 3, "net": 7, "movement_count": 2},
                {"day": date(2026, 11, 3), "receipts": 0, "issues": 4, "net": -4, "movement_count": 1},
                {"day": date(2026, 11, 20), "receipts": 6, "issues": 1, "net": 5, "movement_count": 3},
            ],
            8: [
                {"day": date(2026, 10, 15), "receipts": 5, "issues": 5, "net": 0, "movement_count": 2},
            ],
        }

    def call_report(self, sku="SMP-NET-01663", start_date="2026-11-01", end_date="2026-11-20"):
        log = []
        conn_factory = lambda: FakeReportConnection(self.items, self.daily_rows, log)
        with patch.object(main, "connect", conn_factory), patch.object(main, "utc_today", lambda: self.fixed_today):
            result = main.get_daily_history_report(sku=sku, start_date=start_date, end_date=end_date)
            validated = main.DailyHistoryReport.model_validate(result)
        return validated.model_dump(mode="json"), log

    def test_aggregates_daily_rows_and_period_totals_with_bound_parameters(self):
        report, log = self.call_report(sku="  smp-net-01663 ", start_date="2026-11-01", end_date="2026-11-20")
        self.assertEqual(len(log), 2)
        self.assertEqual(log[0][1], ("SMP-NET-01663",))
        self.assertEqual(
            log[1][1],
            (
                7,
                datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc),
                datetime(2026, 11, 21, 0, 0, tzinfo=timezone.utc),
            ),
        )
        self.assertEqual(report["item"]["sku"], "SMP-NET-01663")
        self.assertEqual(report["item"]["archived"], False)
        self.assertEqual(
            report["period"],
            {
                "start_date": "2026-11-01",
                "end_date": "2026-11-20",
                "calendar_days": 20,
                "active_days": 3,
            },
        )
        self.assertEqual(
            report["totals"],
            {
                "receipts": 16,
                "issues": 8,
                "net": 8,
                "movement_count": 6,
            },
        )
        self.assertEqual(
            report["days"],
            [
                {"day": "2026-11-01", "receipts": 10, "issues": 3, "net": 7, "movement_count": 2},
                {"day": "2026-11-03", "receipts": 0, "issues": 4, "net": -4, "movement_count": 1},
                {"day": "2026-11-20", "receipts": 6, "issues": 1, "net": 5, "movement_count": 3},
            ],
        )

    def test_archived_item_history_is_included(self):
        report, _ = self.call_report(sku="arch-01", start_date="2026-10-01", end_date="2026-10-31")
        self.assertTrue(report["item"]["archived"])
        self.assertEqual(report["period"]["active_days"], 1)
        self.assertEqual(report["totals"], {"receipts": 5, "issues": 5, "net": 0, "movement_count": 2})
        self.assertEqual(len(report["days"]), 1)
        self.assertEqual(report["days"][0]["day"], "2026-10-15")

    def test_empty_period_returns_zero_totals_and_empty_days_list(self):
        report, _ = self.call_report(sku="SMP-NET-01663", start_date="2026-09-01", end_date="2026-09-30")
        self.assertEqual(report["period"]["calendar_days"], 30)
        self.assertEqual(report["period"]["active_days"], 0)
        self.assertEqual(report["totals"], {"receipts": 0, "issues": 0, "net": 0, "movement_count": 0})
        self.assertEqual(report["days"], [])

    def test_accepts_existing_sku_contract_variants_and_rejects_blank(self):
        for valid_sku in ["SKU/WITH SPACE &SYMBOLS.1", "A", "X" * 64]:
            report, log = self.call_report(sku=valid_sku, start_date="2026-11-20", end_date="2026-11-20")
            self.assertEqual(report["item"]["sku"], valid_sku)
            self.assertEqual(log[0][1], (valid_sku,))

        with self.assertRaises(HTTPException) as ctx:
            self.call_report(sku="   ", start_date="2026-11-01", end_date="2026-11-20")
        self.assertEqual(ctx.exception.status_code, 422)

    def test_unknown_sku_returns_404(self):
        with self.assertRaises(HTTPException) as ctx:
            self.call_report(sku="DOES-NOT-EXIST-999", start_date="2026-11-01", end_date="2026-11-20")
        self.assertEqual(ctx.exception.status_code, 404)
        self.assertEqual(ctx.exception.detail, "Item not found")

    def test_date_boundaries_single_day_and_max_366_days(self):
        single, _ = self.call_report(sku="SMP-NET-01663", start_date="2026-11-20", end_date="2026-11-20")
        self.assertEqual(single["period"]["calendar_days"], 1)
        self.assertEqual(len(single["days"]), 1)

        # 2025-11-20 to 2026-11-20 inclusive is 366 calendar days.
        max_span, _ = self.call_report(sku="SMP-NET-01663", start_date="2025-11-20", end_date="2026-11-20")
        self.assertEqual(max_span["period"]["calendar_days"], 366)

        # 2025-11-19 to 2026-11-20 inclusive is 367 calendar days -> rejected with 422.
        with self.assertRaises(HTTPException) as ctx:
            self.call_report(sku="SMP-NET-01663", start_date="2025-11-19", end_date="2026-11-20")
        self.assertEqual(ctx.exception.status_code, 422)
        self.assertIn("366", ctx.exception.detail)

    def test_rejects_inverted_range_future_end_and_invalid_iso_dates(self):
        # start_date > end_date
        with self.assertRaises(HTTPException) as ctx:
            self.call_report(sku="SMP-NET-01663", start_date="2026-11-10", end_date="2026-11-09")
        self.assertEqual(ctx.exception.status_code, 422)
        self.assertIn("on or before", ctx.exception.detail)

        # future end_date (after 2026-11-20 UTC)
        with self.assertRaises(HTTPException) as ctx:
            self.call_report(sku="SMP-NET-01663", start_date="2026-11-01", end_date="2026-11-21")
        self.assertEqual(ctx.exception.status_code, 422)
        self.assertIn("future", ctx.exception.detail)

        # invalid ISO date strings
        for bad_date in ["2026-02-29", "2026-13-01", "2026-11-31", "2026/11/01", "2026-11-1", "2026-11-01T00:00:00Z", "not-a-date"]:
            with self.assertRaises(HTTPException) as ctx:
                self.call_report(sku="SMP-NET-01663", start_date=bad_date, end_date="2026-11-20")
            self.assertEqual(ctx.exception.status_code, 422, f"expected 422 for {bad_date!r}")

    def test_route_permissions_allow_viewer_and_operator_and_deny_anonymous(self):
        matching = [
            route
            for route in main.app.routes
            if getattr(route, "path", None) == "/api/reports/daily-history" and "GET" in getattr(route, "methods", set())
        ]
        self.assertEqual(len(matching), 1)
        dep_calls = [dep.call for dep in matching[0].dependant.dependencies]
        self.assertIn(main.auth_service.require_viewer, dep_calls)
        self.assertNotIn(main.auth_service.require_operator, dep_calls)

        req = Request({"type": "http", "method": "GET", "path": "/api/reports/daily-history", "headers": []})
        # Anonymous request without a valid session is denied with 401.
        with patch.object(main.auth_service, "session_token", return_value=None):
            with self.assertRaises(HTTPException) as ctx:
                main.auth_service.require_viewer(req)
            self.assertEqual(ctx.exception.status_code, 401)

        # Signed-in viewer and signed-in operator are both accepted by require_viewer.
        viewer_user = auth_service.AuthUser(2, "stub.viewer", "Victor Viewer", "viewer", "csrf-viewer")
        operator_user = auth_service.AuthUser(1, "stub.operator", "Olive Operator", "operator", "csrf-operator")
        for user in (viewer_user, operator_user):
            with patch.object(main.auth_service, "authenticate", return_value=user):
                self.assertEqual(main.auth_service.require_viewer(req), user)


if __name__ == "__main__":
    unittest.main()
