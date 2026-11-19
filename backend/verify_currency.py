"""Verify caching, provider failure, recorded rates, stock filtering and unlabelled legacy costs.

Runs in-process against the disposable database (no network: the provider is patched).
The legacy-cost case builds its own fixture row instead of assuming any pre-existing record.
"""
import io
import json
import sys
import time
import unittest
from datetime import date
from decimal import Decimal
from unittest.mock import patch

import test_support

ctx = test_support.begin("verify_currency", roles=["operator"])

import exchange  # noqa: E402  (after the guard, which also imports main)
import main  # noqa: E402

# The route functions are called in-process, so they get the real operator account the way the
# session dependency would hand it over.
OPERATOR = ctx.auth_user("operator")


def provider(eur="0.9", huf="350"):
    return io.BytesIO(json.dumps({"base": "USD", "date": str(date.today()), "rates": {"EUR": eur, "HUF": huf}}).encode())


def snapshots():
    first = {"base": "USD", "date": str(date.today()), "rates": {"EUR": "0.9", "HUF": "350"}, "source": "Verification fixture", "stale": False}
    second = {**first, "rates": {"EUR": "0.8", "HUF": "320"}}
    return first, second


class CurrencyChecks(unittest.TestCase):
    def setUp(self):
        exchange._cached = None
        exchange._next_attempt = 0
        exchange._failed = False

    def test_cache_failure_and_recovery(self):
        with patch.object(exchange, "urlopen", return_value=provider()) as request:
            original = exchange.get_rates()
            self.assertFalse(original["stale"])
            self.assertEqual(original, exchange.get_rates())
            self.assertEqual(request.call_count, 1)
        exchange._next_attempt = 0
        with patch.object(exchange, "urlopen", side_effect=TimeoutError):
            stale = exchange.get_rates()
            self.assertTrue(stale["stale"])
            self.assertTrue(exchange.get_rates()["stale"])
            self.assertEqual(stale["rates"], original["rates"])
        exchange._next_attempt = 0
        with patch.object(exchange, "urlopen", return_value=provider("0.8")):
            self.assertFalse(exchange.get_rates()["stale"])
            self.assertEqual(exchange.get_rates()["rates"]["EUR"], "0.8")

    def test_unavailable_and_invalid_rates(self):
        with patch.object(exchange, "urlopen", side_effect=TimeoutError) as request:
            self.assertIsNone(exchange.get_rates())
            self.assertIsNone(exchange.get_rates())
            self.assertEqual(request.call_count, 1)
        exchange._next_attempt = 0
        with patch.object(exchange, "urlopen", return_value=provider("NaN")):
            self.assertIsNone(exchange.get_rates())

    def test_saved_price_snapshot_and_out_of_stock(self):
        first, second = snapshots()
        sku = f"TEST-FX-{ctx.run_id}-{time.time_ns()}"
        with patch.object(main, "get_rates", return_value=first):
            item = main.create_item(main.ItemCreate(sku=sku, name="Currency verification", unit_cost="10.00", initial_quantity=0, minimum_stock=2), user=OPERATOR)
        item_id = item["id"]
        try:
            self.assertEqual(item["cost_currency"], "USD")
            self.assertEqual(item["fx_snapshot"], first)
            with patch.object(main, "get_rates", return_value=second):
                same = main.edit_item(item_id, main.ItemUpdate(unit_cost="10.00", name="Renamed verification"))
                self.assertEqual(same["fx_snapshot"], first)
                changed = main.edit_item(item_id, main.ItemUpdate(unit_cost="20.00"))
                self.assertEqual(changed["fx_snapshot"], second)
            with patch.object(main, "get_rates", return_value=None):
                offline = main.edit_item(item_id, main.ItemUpdate(unit_cost="30.00"))
                self.assertEqual(offline["unit_cost"], Decimal("30.00"))
                self.assertIsNone(offline["fx_snapshot"])
            with patch.object(main, "get_rates", return_value=first):
                recovered = main.edit_item(item_id, main.ItemUpdate(unit_cost="30.00"))
                self.assertEqual(recovered["fx_snapshot"], first)
            rows = main.list_items(out_of_stock=True, search=sku, limit=100, offset=0)
            self.assertEqual([r["id"] for r in rows], [item_id])
            delivered = main.record_movement(item_id, main.MovementCreate(change=1, reason="Availability check"), user=OPERATOR)
            self.assertEqual(delivered["movement"]["actor"], {"id": OPERATOR.id, "username": OPERATOR.username})
            self.assertEqual(main.list_items(out_of_stock=True, search=sku, limit=100, offset=0), [])
            main.record_movement(item_id, main.MovementCreate(change=-1, reason="Finish availability check"), user=OPERATOR)
        finally:
            main.set_archived(item_id, True)
        # A second item verifies creation succeeds without an internet rate.
        with patch.object(main, "get_rates", return_value=None):
            offline = main.create_item(main.ItemCreate(sku=sku + "-OFF", name="Offline price verification", unit_cost="5.00"), user=OPERATOR)
        self.assertIsNone(offline["fx_snapshot"])
        self.assertEqual(offline["cost_currency"], "USD")
        main.set_archived(offline["id"], True)

    def test_legacy_cost_keeps_unknown_currency_until_confirmed(self):
        _, second = snapshots()
        sku = f"TEST-LEGACY-{ctx.run_id}"
        # Controlled fixture: a row shaped like pre-currency data (no currency, no snapshot),
        # inserted through the application account's own INSERT privilege.
        with main.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """INSERT INTO public.items (sku, name, quantity, minimum_stock, unit_cost)
                    VALUES (%s, 'Legacy cost fixture', 0, 0, 7.00) RETURNING id""", (sku,))
                legacy_id = cursor.fetchone()["id"]
        try:
            legacy = main.get_item(legacy_id)
            self.assertIsNone(legacy["cost_currency"], "Existing cost must retain its unknown currency")
            self.assertIsNone(legacy["fx_snapshot"])
            with patch.object(main, "get_rates", return_value=second):
                renamed = main.edit_item(legacy_id, main.ItemUpdate(name="Renamed legacy fixture"))
                self.assertIsNone(renamed["cost_currency"], "Editing the name must not guess a currency")
                self.assertIsNone(renamed["fx_snapshot"])
                self.assertEqual(renamed["unit_cost"], Decimal("7.00"))
                confirmed = main.edit_item(legacy_id, main.ItemUpdate(unit_cost="7.00"))
                self.assertEqual(confirmed["cost_currency"], "USD", "Saving the cost confirms it is USD")
                self.assertEqual(confirmed["fx_snapshot"], second)
        finally:
            main.set_archived(legacy_id, True)


program = unittest.main(argv=["verify_currency", "-v"], exit=False)
result = program.result
if not result.wasSuccessful() or result.testsRun != 4 or result.skipped or result.expectedFailures:
    print(f"verify_currency: run={result.testsRun} skipped={len(result.skipped)} failures={len(result.failures)} errors={len(result.errors)}", file=sys.stderr)
    raise SystemExit(1)
test_support.finish(
    "verify_currency",
    "PASS: rate cache/failure/recovery, invalid rates, saved snapshots, offline save, out-of-stock filter,",
    "      unlabelled legacy cost (controlled fixture) stays unlabelled until the cost is confirmed.")
