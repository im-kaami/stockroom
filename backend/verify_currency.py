"""Verify caching, provider failure, recorded rates, and stock filtering."""
import io
import json
import time
import unittest
from datetime import date
from decimal import Decimal
from unittest.mock import patch
import exchange
import main


def provider(eur="0.9", huf="350"):
    return io.BytesIO(json.dumps({"base": "USD", "date": str(date.today()), "rates": {"EUR": eur, "HUF": huf}}).encode())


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
        first = {"base": "USD", "date": str(date.today()), "rates": {"EUR": "0.9", "HUF": "350"}, "source": "Verification fixture", "stale": False}
        second = {**first, "rates": {"EUR": "0.8", "HUF": "320"}}
        sku = "TEST-FX-" + str(time.time_ns())
        with patch.object(main, "get_rates", return_value=first):
            item = main.create_item(main.ItemCreate(sku=sku, name="Currency verification", unit_cost="10.00", initial_quantity=0, minimum_stock=2))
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
            main.record_movement(item_id, main.MovementCreate(change=1, reason="Availability check"))
            self.assertEqual(main.list_items(out_of_stock=True, search=sku, limit=100, offset=0), [])
            main.record_movement(item_id, main.MovementCreate(change=-1, reason="Finish availability check"))
            legacy = main.get_item(4)
            self.assertIsNone(legacy["cost_currency"], "Existing user cost must retain its unknown currency")
        finally:
            main.set_archived(item_id, True)
        # A second item verifies creation succeeds without an internet rate.
        with patch.object(main, "get_rates", return_value=None):
            offline = main.create_item(main.ItemCreate(sku=sku + "-OFF", name="Offline price verification", unit_cost="5.00"))
        self.assertIsNone(offline["fx_snapshot"])
        self.assertEqual(offline["cost_currency"], "USD")
        main.set_archived(offline["id"], True)


unittest.main()
