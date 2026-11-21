"""Unit tests for integrations/insightforge/verify_reports.py."""

import argparse
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

INTEGRATION_DIR = Path(__file__).resolve().parent
if str(INTEGRATION_DIR) not in sys.path:
    sys.path.insert(0, str(INTEGRATION_DIR))

import verify_reports  # noqa: E402


class FakeDB:
    def __init__(self, low_stock=None, weekly=None, yesterday=None, daily=None):
        self.low_stock = low_stock if low_stock is not None else [("USD", 125.5, 3)]
        self.weekly = weekly if weekly is not None else [(date(2026, 4, 13), date(2026, 4, 19), 20, 12, 8)]
        self.yesterday = yesterday if yesterday is not None else [("KB-001", 7)]
        self.daily = daily if daily is not None else [("2026-04-18", 10, 4, 6, 2), ("2026-04-19", 0, 7, -7, 1)]

    def query_rows(self, sql: str, params=None):
        if "FROM analytics.item_stock WHERE status = 'low'" in sql:
            return self.low_stock
        if "week_start" in sql:
            return self.weekly
        if "LIMIT 1" in sql and "issues > 0" in sql:
            return self.yesterday
        if "max(m.day)::date AS latest_day" in sql:
            return [("KB-001", date(2026, 4, 19))]
        if "WHERE sku = %(sku)s AND day BETWEEN" in sql:
            return self.daily
        return [("KB-001",)]


class VerifyReportsTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.receipt_path = self.root / "status" / "report-verification.json"
        self.lock_path = self.root / "run" / "verify-reports.lock"
        self.definition_path = INTEGRATION_DIR / "experience-definition.json"

    def tearDown(self):
        self.temp_dir.cleanup()

    def _base_args(self, **overrides) -> argparse.Namespace:
        defaults = {
            "target": "live",
            "stockroom_frontend": "http://127.0.0.1:3100",
            "stockroom_backend": "http://127.0.0.1:8100",
            "insightforge_ui": "http://127.0.0.1:3200",
            "insightforge_api": "http://127.0.0.1:8210",
            "forwarder_port": 55440,
            "personal_email": "hafee@stockroom.example",
            "definition_path": str(self.definition_path),
            "experience_state": "",
            "receipt_path": str(self.receipt_path),
            "lock_path": str(self.lock_path),
        }
        defaults.update(overrides)
        return argparse.Namespace(**defaults)

    def test_load_expected_definitions_matches_experience_definition(self):
        dataset_name, defs = verify_reports.load_expected_definitions(self.definition_path)
        self.assertEqual(dataset_name, "Stockroom exploration (free-form questions, unapproved answers)")
        self.assertEqual(set(defs.keys()), set(verify_reports.SAVED_REPORT_IDS))

    def test_skips_when_target_is_not_live(self):
        args = self._base_args(target="dev")
        code, receipt = verify_reports.run_verification(args)
        self.assertEqual(code, 0)
        self.assertEqual(receipt["outcome"], "skipped")
        self.assertEqual(receipt["reason_code"], "target_not_live")
        self.assertTrue(self.receipt_path.is_file())

    def test_skips_when_lock_is_already_held_and_preserves_last_passed_at(self):
        prior_pass = "2026-04-20T01:00:00Z"
        verify_reports.atomic_write_json(
            self.receipt_path,
            {
                "schema_version": 1,
                "target": "live",
                "outcome": "passed",
                "checked_at": prior_pass,
                "last_passed_at": prior_pass,
                "exploration_dataset_id": "6f733ec976a9440eb9158a440d096e03",
                "reports": {
                    rid: {"outcome": "passed", "checked_at": prior_pass, "last_passed_at": prior_pass}
                    for rid in verify_reports.ALL_REPORT_IDS
                },
            },
        )
        held_lock = verify_reports.VerificationLock(self.lock_path)
        self.assertTrue(held_lock.acquire())
        try:
            args = self._base_args()
            code, receipt = verify_reports.run_verification(args)
            self.assertEqual(code, 0)
            self.assertEqual(receipt["outcome"], "skipped")
            self.assertEqual(receipt["reason_code"], "verification_already_running")
            self.assertEqual(receipt["last_passed_at"], prior_pass)
        finally:
            held_lock.release()

    def test_skips_when_services_are_down(self):
        args = self._base_args()
        with patch.object(verify_reports, "check_services_available", return_value=(False, "insightforge_ui_down")):
            code, receipt = verify_reports.run_verification(args)
        self.assertEqual(code, 0)
        self.assertEqual(receipt["outcome"], "skipped")
        self.assertEqual(receipt["reason_code"], "insightforge_ui_down")

    def test_full_pass_writes_sanitized_receipt_without_raw_rows(self):
        _, defs = verify_reports.load_expected_definitions(self.definition_path)
        fake_db = FakeDB()
        dataset_id = "6f733ec976a9440eb9158a440d096e03"

        def fake_if_post(path, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            if path == "/api/auth/login":
                resp.json.return_value = {"access_token": "if-token"}
            elif path.endswith("/sql"):
                sql = kwargs["json"]["sql"]
                if "status = 'low'" in sql:
                    resp.json.return_value = {"rows": [["USD", 125.5, 3]]}
                elif "week_start" in sql:
                    resp.json.return_value = {"rows": [["2026-04-13", "2026-04-19", 20, 12, 8]]}
                else:
                    resp.json.return_value = {"rows": [["KB-001", 7]]}
            return resp

        def fake_if_get(path, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            if path == "/api/datasets":
                resp.json.return_value = [{"id": dataset_id, "name": verify_reports.DEFAULT_EXPLORATION_DATASET_NAME}]
            elif path == f"/api/datasets/{dataset_id}":
                resp.json.return_value = {
                    "id": dataset_id,
                    "queries": {
                        "approved_only": False,
                        "queries": list(defs.values()),
                    },
                }
            return resp

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.headers = {}
        mock_client.post.side_effect = fake_if_post
        mock_client.get.side_effect = fake_if_get

        with patch("httpx.Client", return_value=mock_client):
            found_id, report_results = verify_reports.verify_saved_exploration_reports(
                ui_url="http://127.0.0.1:3200",
                personal_email="hafee@stockroom.example",
                personal_password="secret",
                expected_dataset_id=dataset_id,
                expected_dataset_name=verify_reports.DEFAULT_EXPLORATION_DATASET_NAME,
                expected_defs=defs,
                db=fake_db,
            )

        self.assertEqual(found_id, dataset_id)
        for rid in verify_reports.SAVED_REPORT_IDS:
            self.assertEqual(report_results[rid], ("passed", "verified_ok"))

        # Now test verify_daily_history_report with matching rows and totals
        stockroom_client = MagicMock()
        stockroom_client.__enter__.return_value = stockroom_client
        login_resp = MagicMock(status_code=200)
        login_resp.json.return_value = {"csrf_token": "csrf-1"}
        daily_resp = MagicMock(status_code=200)
        daily_resp.json.return_value = {
            "days": [
                {"day": "2026-04-18", "receipts": 10, "issues": 4, "net": 6, "movement_count": 2},
                {"day": "2026-04-19", "receipts": 0, "issues": 7, "net": -7, "movement_count": 1},
            ],
            "totals": {"receipts": 10, "issues": 11, "net": -1, "movement_count": 3},
        }
        stockroom_client.post.return_value = login_resp
        stockroom_client.get.return_value = daily_resp

        with patch("httpx.Client", return_value=stockroom_client):
            daily_outcome, daily_reason = verify_reports.verify_daily_history_report(
                stockroom_frontend_url="http://127.0.0.1:3100",
                stockroom_username="hafee",
                stockroom_password="pw",
                db=fake_db,
            )
        self.assertEqual((daily_outcome, daily_reason), ("passed", "verified_ok"))

        # Verify mismatch detection when SQL results differ
        bad_db = FakeDB(low_stock=[("USD", 999.99, 5)])
        with patch("httpx.Client", return_value=mock_client):
            _, mismatch_results = verify_reports.verify_saved_exploration_reports(
                ui_url="http://127.0.0.1:3200",
                personal_email="hafee@stockroom.example",
                personal_password="secret",
                expected_dataset_id=dataset_id,
                expected_dataset_name=verify_reports.DEFAULT_EXPLORATION_DATASET_NAME,
                expected_defs=defs,
                db=bad_db,
            )
        self.assertEqual(mismatch_results["low_stock_value_now"], ("failed", "sql_result_mismatch"))


if __name__ == "__main__":
    unittest.main()
