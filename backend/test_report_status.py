"""Unit tests for GET /api/reports/status and load_report_status() sanitization."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("DB_PASSWORD", "unit-test-placeholder")
import main  # noqa: E402


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _build_receipt(now: datetime, *, outcome: str = "passed", age_hours: float = 1.0, extra: dict | None = None) -> dict:
    checked = now - timedelta(hours=age_hours)
    passed = checked if outcome == "passed" else (now - timedelta(hours=age_hours + 2.0))
    reports = {}
    for report_id in main.RECEIPT_REPORT_IDS:
        reports[report_id] = {
            "outcome": outcome,
            "checked_at": _iso(checked),
            "last_passed_at": _iso(passed) if outcome in ("passed", "skipped") else None,
            "reason_code": "verified_ok" if outcome == "passed" else "check_failed",
        }
    payload = {
        "schema_version": 1,
        "target": "live",
        "outcome": outcome,
        "checked_at": _iso(checked),
        "last_passed_at": _iso(passed) if outcome in ("passed", "skipped") else None,
        "last_failed_at": _iso(checked) if outcome == "failed" else None,
        "exploration_dataset_id": "6f733ec976a9440eb9158a440d096e03",
        "exploration_dataset_name": "Stockroom exploration (free-form questions, unapproved answers)",
        "reason_code": "all_checks_passed" if outcome == "passed" else "verification_failed",
        "checks_passed": 4 if outcome == "passed" else 2,
        "checks_total": 4,
        "reports": reports,
    }
    if extra:
        payload.update(extra)
    return payload


class ReportStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.now = datetime(2026, 4, 20, 12, 0, 0, tzinfo=timezone.utc)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _write_receipt(self, data: dict | str, filename: str = "report-verification.json") -> Path:
        path = Path(self.temp_dir.name) / filename
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_missing_when_dir_not_configured(self):
        with patch.dict(os.environ, {"REPORT_STATUS_DIR": ""}, clear=False):
            result = main.load_report_status()
        self.assertEqual(result["status"], "missing")
        self.assertEqual(result["reason_code"], "receipt_not_configured")
        self.assertEqual(set(result["reports"].keys()), set(main.RECEIPT_REPORT_IDS))

    def test_missing_when_file_absent(self):
        with patch.dict(os.environ, {"REPORT_STATUS_DIR": self.temp_dir.name}, clear=False):
            result = main.load_report_status()
        self.assertEqual(result["status"], "missing")
        self.assertEqual(result["reason_code"], "receipt_missing")

    def test_rejects_path_traversal_filename(self):
        with patch.dict(
            os.environ,
            {"REPORT_STATUS_DIR": self.temp_dir.name, "REPORT_STATUS_FILE": "../secrets.env"},
            clear=False,
        ):
            result = main.load_report_status()
        self.assertEqual(result["status"], "missing")
        self.assertEqual(result["reason_code"], "invalid_receipt_filename")

    def test_verified_when_fresh_and_all_reports_passed(self):
        receipt = _build_receipt(self.now, outcome="passed", age_hours=2.5)
        self._write_receipt(receipt)
        with (
            patch.dict(os.environ, {"REPORT_STATUS_DIR": self.temp_dir.name}, clear=False),
            patch.object(main, "utc_now", return_value=self.now),
        ):
            result = main.load_report_status()
        self.assertEqual(result["status"], "verified")
        self.assertFalse(result["stale"])
        self.assertEqual(result["age_hours"], 2.5)
        self.assertEqual(result["exploration_dataset_id"], "6f733ec976a9440eb9158a440d096e03")
        for report_id in main.RECEIPT_REPORT_IDS:
            self.assertEqual(result["reports"][report_id]["outcome"], "passed")
            self.assertFalse(result["reports"][report_id]["stale"])

    def test_stale_when_older_than_36_hours(self):
        receipt = _build_receipt(self.now, outcome="passed", age_hours=36.5)
        self._write_receipt(receipt)
        with (
            patch.dict(os.environ, {"REPORT_STATUS_DIR": self.temp_dir.name}, clear=False),
            patch.object(main, "utc_now", return_value=self.now),
        ):
            result = main.load_report_status()
        self.assertEqual(result["status"], "stale")
        self.assertTrue(result["stale"])
        self.assertGreater(result["age_hours"], 36.0)

    def test_failed_when_single_report_failed_or_missing(self):
        receipt = _build_receipt(self.now, outcome="passed", age_hours=1.0)
        receipt["reports"]["daily_history_endpoint"]["outcome"] = "failed"
        receipt["reports"]["daily_history_endpoint"]["reason_code"] = "daily_history_mismatch"
        self._write_receipt(receipt)
        with (
            patch.dict(os.environ, {"REPORT_STATUS_DIR": self.temp_dir.name}, clear=False),
            patch.object(main, "utc_now", return_value=self.now),
        ):
            result = main.load_report_status()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reports"]["daily_history_endpoint"]["outcome"], "failed")

    def test_skipped_preserves_verified_when_prior_pass_is_fresh(self):
        receipt = _build_receipt(self.now, outcome="skipped", age_hours=1.0)
        self._write_receipt(receipt)
        with (
            patch.dict(os.environ, {"REPORT_STATUS_DIR": self.temp_dir.name}, clear=False),
            patch.object(main, "utc_now", return_value=self.now),
        ):
            result = main.load_report_status()
        self.assertEqual(result["status"], "verified")
        self.assertFalse(result["stale"])

    def test_never_serves_raw_evidence_or_unsanitized_fields(self):
        receipt = _build_receipt(
            self.now,
            outcome="passed",
            age_hours=1.0,
            extra={
                "raw_sql_output": "SELECT secret FROM users",
                "evidence": {"rows": [{"sku": "SKU-1", "stock_value": 99999}]},
                "exploration_dataset_id": "../../etc/passwd",
                "reason_code": "bad\nmultiline\x00reason",
            },
        )
        self._write_receipt(receipt)
        with (
            patch.dict(os.environ, {"REPORT_STATUS_DIR": self.temp_dir.name}, clear=False),
            patch.object(main, "utc_now", return_value=self.now),
        ):
            result = main.load_report_status()
            validated = main.ReportStatusResponse(**result).model_dump()
        self.assertNotIn("raw_sql_output", validated)
        self.assertNotIn("evidence", validated)
        self.assertIsNone(validated["exploration_dataset_id"])
        self.assertIsNone(validated["reason_code"])

    def test_invalid_json_or_oversized_file_reports_failed(self):
        self._write_receipt("{not-valid-json")
        with patch.dict(os.environ, {"REPORT_STATUS_DIR": self.temp_dir.name}, clear=False):
            result = main.load_report_status()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason_code"], "receipt_invalid")

        self._write_receipt("x" * (main.MAX_RECEIPT_BYTES + 100))
        with patch.dict(os.environ, {"REPORT_STATUS_DIR": self.temp_dir.name}, clear=False):
            oversized = main.load_report_status()
        self.assertEqual(oversized["status"], "failed")
        self.assertEqual(oversized["reason_code"], "receipt_invalid")

    def test_route_requires_viewer_dependency(self):
        matching = [r for r in main.app.routes if getattr(r, "path", None) == "/api/reports/status"]
        self.assertEqual(len(matching), 1)
        route = matching[0]
        dep_names = {getattr(sub.call, "__name__", "") for sub in route.dependant.dependencies}
        self.assertIn("require_viewer", dep_names)


if __name__ == "__main__":
    unittest.main()
