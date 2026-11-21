"""Database-free checks for Item.fx_estimate (the indicative rate set for USD costs without a saved snapshot).

Run from backend/:  python -m unittest test_fx_estimate -v
No database, network or writes: main.connect and main.get_rates are replaced, and the fake
connection fails the test if anything other than a read is executed.
"""
import copy
import unittest
from datetime import datetime, timezone
from decimal import Decimal
from unittest.mock import patch

import main

SAVED = {"base": "USD", "date": "2026-11-01", "rates": {"EUR": "0.5", "HUF": "100"}, "source": "Saved", "stale": False}
LIVE = {"base": "USD", "date": "2026-11-19", "rates": {"EUR": "0.9", "HUF": "350"}, "source": "Frankfurter / ECB", "stale": False}


def row(item_id, currency="USD", snapshot=None):
    return {"id": item_id, "sku": f"SKU-{item_id}", "name": f"Item {item_id}", "quantity": 1, "minimum_stock": 0,
            "unit_cost": Decimal("1.00"), "cost_currency": currency, "fx_snapshot": snapshot, "archived": False,
            "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc)}


class FakeCursor:
    def __init__(self, rows, log):
        self.rows, self.log = rows, log

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        self.log.append(sql)
        if not sql.lstrip().upper().startswith("SELECT"):
            raise AssertionError("unexpected write: " + sql)

    def fetchall(self):
        return list(self.rows)

    def fetchone(self):
        return self.rows[0] if self.rows else None


class FakeConnection:
    def __init__(self, rows, log, state):
        self.rows, self.log, self.state = rows, log, state

    def __enter__(self):
        self.state["open"] = True
        return self

    def __exit__(self, *args):
        self.state["open"] = False
        return False

    def cursor(self):
        return FakeCursor(self.rows, self.log)


class FxEstimateChecks(unittest.TestCase):
    def serve(self, rows, rates, call):
        """Run call() with a fake read-only database; returns (result, get_rates call count, executed SQL)."""
        log, state, calls = [], {"open": False}, []

        def lookup():
            # The currency lookup must not happen while the database transaction is open.
            self.assertFalse(state["open"], "get_rates() was called inside the database transaction")
            calls.append(1)
            return copy.deepcopy(rates)

        with patch.object(main, "connect", lambda: FakeConnection(rows, log, state)), patch.object(main, "get_rates", lookup):
            result = call()
        return result, len(calls), log

    def test_hundred_rows_use_one_lookup_and_carry_metadata(self):
        rows = [row(i) for i in range(1, 101)]
        before = copy.deepcopy(rows)
        result, calls, log = self.serve(rows, LIVE, lambda: main.list_items(low_stock=False, out_of_stock=False, archived=False,
                                                                             include_archived=False, search="", limit=100, offset=0))
        self.assertEqual(calls, 1)
        self.assertEqual(len(result), 100)
        expected = {"kind": "indicative", **LIVE}
        self.assertTrue(all(r["fx_estimate"] == expected for r in result))
        self.assertEqual(set(expected), {"kind", "base", "date", "source", "rates", "stale"})
        self.assertEqual(expected["base"], "USD")
        self.assertEqual(rows, before, "input rows must not be mutated")
        self.assertTrue(all(r["fx_snapshot"] is None for r in result), "the persisted snapshot field stays null")
        self.assertEqual(len(log), 1, "one read query, no writes")
        # The response model keeps the field and the stored snapshot separate.
        item = main.Item.model_validate(result[0])
        self.assertEqual(item.fx_estimate, expected)
        self.assertIsNone(item.fx_snapshot)

    def test_saved_snapshot_is_never_replaced_or_looked_up(self):
        rows = [row(1, snapshot=SAVED), row(2, snapshot=SAVED)]
        result, calls, _ = self.serve(rows, LIVE, lambda: main.list_items(False, False, False, False, "", 100, 0))
        self.assertEqual(calls, 0)
        self.assertTrue(all(r["fx_snapshot"] == SAVED and r.get("fx_estimate") is None for r in result))
        self.assertIsNone(main.Item.model_validate(result[0]).fx_estimate)

    def test_mixed_rows_estimate_only_the_unsnapshotted_usd_rows(self):
        rows = [row(1, snapshot=SAVED), row(2), row(3, currency=None), row(4, currency="EUR")]
        result, calls, _ = self.serve(rows, LIVE, lambda: main.list_items(False, False, False, False, "", 100, 0))
        self.assertEqual(calls, 1)
        self.assertEqual([r.get("fx_estimate") is not None for r in result], [False, True, False, False])
        self.assertEqual(result[0]["fx_snapshot"], SAVED)

    def test_unknown_legacy_currency_gets_no_estimate_and_no_lookup(self):
        result, calls, _ = self.serve([row(1, currency=None)], LIVE, lambda: main.get_item(1))
        self.assertEqual(calls, 0)
        self.assertIsNone(result.get("fx_estimate"))
        self.assertIsNone(result["cost_currency"])
        self.assertIsNone(result["fx_snapshot"])

    def test_provider_failure_gives_no_estimate_not_zeros(self):
        result, calls, _ = self.serve([row(1), row(2)], None, lambda: main.list_items(False, False, False, False, "", 100, 0))
        self.assertEqual(calls, 1)
        self.assertTrue(all(r.get("fx_estimate") is None for r in result))
        self.assertIsNone(main.Item.model_validate(result[0]).fx_estimate)

    def test_stale_cached_rates_are_marked_stale(self):
        stale = {**LIVE, "stale": True}
        result, _, _ = self.serve([row(1)], stale, lambda: main.get_item(1))
        self.assertEqual(result["fx_estimate"]["kind"], "indicative")
        self.assertTrue(result["fx_estimate"]["stale"])
        self.assertEqual(result["fx_estimate"]["rates"], LIVE["rates"])

    def test_get_item_attaches_estimate_after_the_transaction(self):
        result, calls, _ = self.serve([row(7)], LIVE, lambda: main.get_item(7))
        self.assertEqual(calls, 1)
        self.assertEqual(result["fx_estimate"]["rates"], LIVE["rates"])


if __name__ == "__main__":
    unittest.main()
