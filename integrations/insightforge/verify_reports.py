"""Repeatable lightweight verification of Stockroom reports on the LIVE loopback stack.

Checks saved Exploration report definitions and their SQL execution via InsightForge's read-only
SQL endpoint (zero LLM calls, zero InsightForge sessions created, zero inventory writes), and
verifies Stockroom's /api/reports/daily-history endpoint against independent read-only PostgreSQL
queries as inventory_analytics over the loopback forwarder.

Writes an atomic, sanitized JSON receipt (schema_version=1, no raw row data or secrets) to
--receipt-path (default .insightforge/status/report-verification.json).
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import socket
import sys
from typing import Any
from urllib.parse import urlparse

import httpx
import psycopg

SAVED_REPORT_IDS = (
    "low_stock_value_now",
    "weekly_movements_prev_utc_week",
    "control_most_withdrawn_yesterday",
)
ALL_REPORT_IDS = (*SAVED_REPORT_IDS, "daily_history_endpoint")
DEFAULT_EXPLORATION_DATASET_NAME = "Stockroom exploration (free-form questions, unapproved answers)"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def is_loopback_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in LOOPBACK_HOSTS


def norm_sql(sql: str) -> str:
    return " ".join((sql or "").strip().rstrip(";").split())


def norm_value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return round(float(value), 2)
    if hasattr(value, "isoformat"):
        return value.isoformat()[:10]
    text = str(value).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}", text) and len(text) >= 10:
        return text[:10]
    try:
        return round(float(text), 2)
    except ValueError:
        return text


def norm_rows(rows: list[Any]) -> list[tuple[Any, ...]]:
    normalized: list[tuple[Any, ...]] = []
    for row in rows:
        if isinstance(row, dict):
            normalized.append(tuple(norm_value(v) for v in row.values()))
        else:
            normalized.append(tuple(norm_value(v) for v in row))
    return normalized


def read_existing_receipt(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    text = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    temp_path.write_text(text, encoding="utf-8")
    os.replace(temp_path, path)


class VerificationLock:
    """Non-overlapping process lock using atomic O_CREAT|O_EXCL file creation and PID liveness check."""

    def __init__(self, lock_path: Path, stale_seconds: int = 900):
        self.lock_path = lock_path
        self.stale_seconds = stale_seconds
        self.acquired = False

    def _is_holder_alive(self) -> bool:
        try:
            raw = self.lock_path.read_text(encoding="utf-8")
            info = json.loads(raw)
            pid = int(info.get("pid", 0))
            started = parse_iso_utc(info.get("started_at"))
        except (OSError, ValueError, TypeError):
            return False
        if started is not None and (utc_now() - started).total_seconds() > self.stale_seconds:
            return False
        if pid <= 0:
            return False
        try:
            os.kill(pid, 0)
            return True
        except PermissionError:
            return True
        except OSError:
            return False

    def acquire(self) -> bool:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(2):
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump({"pid": os.getpid(), "started_at": iso_utc(utc_now())}, handle)
                self.acquired = True
                return True
            except FileExistsError:
                if self._is_holder_alive():
                    return False
                try:
                    self.lock_path.unlink()
                except OSError:
                    return False
        return False

    def release(self) -> None:
        if self.acquired:
            try:
                self.lock_path.unlink()
            except OSError:
                pass
            self.acquired = False


class AnalyticsReadOnlyDB:
    """Direct read-only connection as inventory_analytics over the loopback forwarder."""

    def __init__(self, port: int, password: str):
        self.dsn = {
            "host": "127.0.0.1",
            "port": port,
            "dbname": "inventory",
            "user": "inventory_analytics",
            "password": password,
            "connect_timeout": 8,
        }

    def query_rows(self, sql: str, params: dict[str, Any] | None = None) -> list[tuple[Any, ...]]:
        with psycopg.connect(**self.dsn) as conn:
            conn.read_only = True
            with conn.cursor() as cur:
                cur.execute(sql, params or {})
                return list(cur.fetchall())


def load_expected_definitions(definition_path: Path) -> tuple[str, dict[str, dict[str, str]]]:
    raw = json.loads(definition_path.read_text(encoding="utf-8"))
    dataset_name = raw.get("dataset_name") or DEFAULT_EXPLORATION_DATASET_NAME
    by_id: dict[str, dict[str, str]] = {}
    for q in raw.get("queries", []):
        qid = q.get("id")
        if qid in SAVED_REPORT_IDS:
            by_id[qid] = {
                "id": qid,
                "question": str(q.get("question", "")).strip(),
                "description": str(q.get("description", "")).strip(),
                "sql": str(q.get("sql", "")).strip(),
            }
    missing = [rid for rid in SAVED_REPORT_IDS if rid not in by_id]
    if missing:
        raise RuntimeError(f"Missing required report definitions in {definition_path}: {missing}")
    return dataset_name, by_id


def check_tcp_port(port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def check_services_available(
    *,
    stockroom_frontend_url: str,
    stockroom_backend_url: str,
    insightforge_ui_url: str,
    insightforge_api_url: str,
    forwarder_port: int,
) -> tuple[bool, str]:
    for label, url in (
        ("stockroom_frontend", stockroom_frontend_url),
        ("stockroom_backend", stockroom_backend_url),
        ("insightforge_ui", insightforge_ui_url),
        ("insightforge_api", insightforge_api_url),
    ):
        if not is_loopback_url(url):
            return False, f"non_loopback_{label}"

    if not check_tcp_port(forwarder_port):
        return False, "forwarder_down"

    probes = (
        ("stockroom_backend_down", f"{stockroom_backend_url.rstrip('/')}/health/ready"),
        ("stockroom_frontend_down", f"{stockroom_frontend_url.rstrip('/')}/"),
        ("insightforge_api_down", f"{insightforge_api_url.rstrip('/')}/api/health"),
        ("insightforge_ui_down", f"{insightforge_ui_url.rstrip('/')}/login"),
    )
    with httpx.Client(timeout=5.0, trust_env=False) as client:
        for reason, url in probes:
            try:
                resp = client.get(url)
                if resp.status_code != 200:
                    return False, reason
            except httpx.HTTPError:
                return False, reason
    return True, "services_up"


def build_receipt(
    *,
    now: datetime,
    target: str,
    outcome: str,
    reason_code: str,
    exploration_dataset_id: str | None,
    exploration_dataset_name: str,
    report_results: dict[str, tuple[str, str]],
    previous_receipt: dict[str, Any],
) -> dict[str, Any]:
    now_iso = iso_utc(now)
    prev_last_passed = parse_iso_utc(previous_receipt.get("last_passed_at"))
    prev_last_failed = parse_iso_utc(previous_receipt.get("last_failed_at"))
    prev_reports = previous_receipt.get("reports") if isinstance(previous_receipt.get("reports"), dict) else {}

    reports_payload: dict[str, dict[str, Any]] = {}
    passed_count = 0
    for report_id in ALL_REPORT_IDS:
        rep_outcome, rep_reason = report_results.get(report_id, (outcome, reason_code))
        prev_entry = prev_reports.get(report_id) if isinstance(prev_reports.get(report_id), dict) else {}
        prev_rep_passed = parse_iso_utc(prev_entry.get("last_passed_at"))
        if rep_outcome == "passed":
            passed_count += 1
            rep_last_passed = now_iso
        else:
            rep_last_passed = iso_utc(prev_rep_passed)
        reports_payload[report_id] = {
            "outcome": rep_outcome,
            "checked_at": now_iso,
            "last_passed_at": rep_last_passed,
            "reason_code": rep_reason,
        }

    all_passed = outcome == "passed" and passed_count == len(ALL_REPORT_IDS)
    if all_passed:
        last_passed_at = now_iso
        last_failed_at = iso_utc(prev_last_failed)
    elif outcome == "failed":
        last_passed_at = iso_utc(prev_last_passed)
        last_failed_at = now_iso
    else:
        last_passed_at = iso_utc(prev_last_passed)
        last_failed_at = iso_utc(prev_last_failed)

    dataset_id = exploration_dataset_id
    if not dataset_id and isinstance(previous_receipt.get("exploration_dataset_id"), str):
        dataset_id = previous_receipt.get("exploration_dataset_id")

    return {
        "schema_version": 1,
        "target": target,
        "outcome": outcome,
        "checked_at": now_iso,
        "last_passed_at": last_passed_at,
        "last_failed_at": last_failed_at,
        "exploration_dataset_id": dataset_id,
        "exploration_dataset_name": exploration_dataset_name,
        "reason_code": reason_code,
        "checks_passed": passed_count,
        "checks_total": len(ALL_REPORT_IDS),
        "reports": reports_payload,
    }


def independent_report_queries(db: AnalyticsReadOnlyDB) -> dict[str, list[tuple[Any, ...]]]:
    low_stock_rows = db.query_rows(
        "SELECT coalesce(cost_currency, 'no currency label') AS cost_currency, "
        "round(sum(stock_value), 2)::double precision AS low_stock_value_at_current_cost, "
        "count(*)::bigint AS low_stock_items "
        "FROM analytics.item_stock "
        "WHERE status = 'low' "
        "GROUP BY 1 "
        "ORDER BY 1"
    )
    weekly_rows = db.query_rows(
        "SELECT (date_trunc('week', (current_timestamp AT TIME ZONE 'UTC')::date)::date - 7) AS week_start, "
        "(date_trunc('week', (current_timestamp AT TIME ZONE 'UTC')::date)::date - 1) AS week_end, "
        "coalesce(sum(receipts), 0)::bigint AS units_received, "
        "coalesce(sum(issues), 0)::bigint AS units_withdrawn, "
        "coalesce(sum(net), 0)::bigint AS net_change "
        "FROM analytics.stock_movement_daily "
        "WHERE day BETWEEN (date_trunc('week', (current_timestamp AT TIME ZONE 'UTC')::date)::date - 7) "
        "AND (date_trunc('week', (current_timestamp AT TIME ZONE 'UTC')::date)::date - 1)"
    )
    yesterday_rows = db.query_rows(
        "SELECT sku, sum(issues)::bigint AS units_withdrawn "
        "FROM analytics.stock_movement_daily "
        "WHERE day = (current_timestamp AT TIME ZONE 'UTC')::date - 1 AND issues > 0 "
        "GROUP BY sku "
        "ORDER BY 2 DESC, sku "
        "LIMIT 1"
    )
    return {
        "low_stock_value_now": norm_rows(low_stock_rows),
        "weekly_movements_prev_utc_week": norm_rows(weekly_rows),
        "control_most_withdrawn_yesterday": norm_rows(yesterday_rows),
    }


def verify_saved_exploration_reports(
    *,
    ui_url: str,
    personal_email: str,
    personal_password: str,
    expected_dataset_id: str | None,
    expected_dataset_name: str,
    expected_defs: dict[str, dict[str, str]],
    db: AnalyticsReadOnlyDB,
) -> tuple[str | None, dict[str, tuple[str, str]]]:
    report_results: dict[str, tuple[str, str]] = {}
    with httpx.Client(base_url=ui_url.rstrip("/"), timeout=30.0, trust_env=False) as client:
        try:
            login = client.post("/api/auth/login", json={"email": personal_email, "password": personal_password})
        except httpx.HTTPError:
            for rid in SAVED_REPORT_IDS:
                report_results[rid] = ("failed", "insightforge_login_unreachable")
            return expected_dataset_id, report_results

        if login.status_code != 200 or not login.json().get("access_token"):
            for rid in SAVED_REPORT_IDS:
                report_results[rid] = ("failed", "insightforge_auth_failed")
            return expected_dataset_id, report_results

        client.headers["Authorization"] = "Bearer " + login.json()["access_token"]
        ds_resp = client.get("/api/datasets")
        if ds_resp.status_code != 200:
            for rid in SAVED_REPORT_IDS:
                report_results[rid] = ("failed", "insightforge_datasets_list_failed")
            return expected_dataset_id, report_results

        datasets = ds_resp.json() if isinstance(ds_resp.json(), list) else []
        exploration = None
        if expected_dataset_id:
            exploration = next((d for d in datasets if d.get("id") == expected_dataset_id), None)
        if exploration is None:
            exploration = next((d for d in datasets if d.get("name") == expected_dataset_name), None)
        if exploration is None:
            for rid in SAVED_REPORT_IDS:
                report_results[rid] = ("failed", "exploration_dataset_not_found")
            return expected_dataset_id, report_results

        dataset_id = str(exploration.get("id", ""))
        detail_resp = client.get(f"/api/datasets/{dataset_id}")
        if detail_resp.status_code != 200:
            for rid in SAVED_REPORT_IDS:
                report_results[rid] = ("failed", "exploration_dataset_unreadable")
            return dataset_id, report_results

        detail = detail_resp.json()
        query_config = detail.get("queries") or {}
        if query_config.get("approved_only") is not False:
            for rid in SAVED_REPORT_IDS:
                report_results[rid] = ("failed", "exploration_dataset_restricted")
            return dataset_id, report_results

        live_queries = query_config.get("queries") or []
        by_id = {q.get("id"): q for q in live_queries if isinstance(q, dict) and q.get("id")}
        by_question = {str(q.get("question", "")).strip(): q for q in live_queries if isinstance(q, dict)}

        try:
            independent = independent_report_queries(db)
        except Exception:
            for rid in SAVED_REPORT_IDS:
                report_results[rid] = ("failed", "analytics_db_query_failed")
            return dataset_id, report_results

        for rid in SAVED_REPORT_IDS:
            exp = expected_defs[rid]
            live_q = by_id.get(rid) or by_question.get(exp["question"])
            if not live_q:
                report_results[rid] = ("failed", "saved_question_missing")
                continue
            if str(live_q.get("question", "")).strip() != exp["question"]:
                report_results[rid] = ("failed", "saved_question_label_mismatch")
                continue
            live_sql = str(live_q.get("sql", "")).strip()
            if norm_sql(live_sql) != norm_sql(exp["sql"]):
                report_results[rid] = ("failed", "saved_sql_definition_mismatch")
                continue

            sql_resp = client.post(f"/api/datasets/{dataset_id}/sql", json={"sql": live_sql})
            if sql_resp.status_code != 200:
                report_results[rid] = ("failed", f"insightforge_sql_http_{sql_resp.status_code}")
                continue
            sql_body = sql_resp.json()
            if_rows = norm_rows(sql_body.get("rows") or [])
            pg_rows = independent[rid]
            if if_rows != pg_rows:
                report_results[rid] = ("failed", "sql_result_mismatch")
                continue
            report_results[rid] = ("passed", "verified_ok")

        return dataset_id, report_results


def verify_daily_history_report(
    *,
    stockroom_frontend_url: str,
    stockroom_username: str,
    stockroom_password: str,
    db: AnalyticsReadOnlyDB,
) -> tuple[str, str]:
    try:
        sample = db.query_rows(
            "SELECT m.sku, max(m.day)::date AS latest_day "
            "FROM analytics.stock_movement_daily m "
            "GROUP BY m.sku "
            "ORDER BY latest_day DESC, m.sku ASC "
            "LIMIT 1"
        )
        if sample:
            sku = str(sample[0][0])
            end_dt = sample[0][1] if isinstance(sample[0][1], date) else date.fromisoformat(str(sample[0][1])[:10])
            start_dt = end_dt - timedelta(days=29)
        else:
            fallback = db.query_rows("SELECT sku FROM analytics.item_stock ORDER BY sku ASC LIMIT 1")
            if not fallback:
                return "failed", "no_inventory_items_for_daily_check"
            sku = str(fallback[0][0])
            end_dt = utc_now().date()
            start_dt = end_dt - timedelta(days=29)

        pg_days = db.query_rows(
            "SELECT day::text, receipts::bigint, issues::bigint, net::bigint, movement_count::bigint "
            "FROM analytics.stock_movement_daily "
            "WHERE sku = %(sku)s AND day BETWEEN %(start)s AND %(end)s "
            "ORDER BY day ASC",
            {"sku": sku, "start": start_dt, "end": end_dt},
        )
    except Exception:
        return "failed", "daily_history_db_query_failed"

    if not stockroom_username or not stockroom_password:
        return "failed", "stockroom_credentials_missing"

    base = stockroom_frontend_url.rstrip("/")
    with httpx.Client(base_url=base, timeout=15.0, trust_env=False) as client:
        try:
            login = client.post(
                "/api/session",
                json={"username": stockroom_username, "password": stockroom_password},
                headers={"Origin": base},
            )
            if login.status_code != 200:
                return "failed", f"stockroom_login_http_{login.status_code}"
            csrf_token = login.json().get("csrf_token") or ""
            try:
                resp = client.get(
                    "/api/reports/daily-history",
                    params={
                        "sku": sku,
                        "start_date": start_dt.isoformat(),
                        "end_date": end_dt.isoformat(),
                    },
                )
            finally:
                if csrf_token:
                    client.delete("/api/session", headers={"Origin": base, "X-CSRF-Token": csrf_token})
        except httpx.HTTPError:
            return "failed", "stockroom_daily_history_unreachable"

    if resp.status_code != 200:
        return "failed", f"daily_history_http_{resp.status_code}"

    payload = resp.json()
    api_days = [
        (
            str(d.get("day")),
            int(d.get("receipts", 0)),
            int(d.get("issues", 0)),
            int(d.get("net", 0)),
            int(d.get("movement_count", 0)),
        )
        for d in (payload.get("days") or [])
    ]
    expected_days = [(str(r[0])[:10], int(r[1]), int(r[2]), int(r[3]), int(r[4])) for r in pg_days]
    if api_days != expected_days:
        return "failed", "daily_history_rows_mismatch"

    totals = payload.get("totals") or {}
    exp_receipts = sum(r[1] for r in expected_days)
    exp_issues = sum(r[2] for r in expected_days)
    exp_net = sum(r[3] for r in expected_days)
    exp_count = sum(r[4] for r in expected_days)
    if (
        int(totals.get("receipts", -1)) != exp_receipts
        or int(totals.get("issues", -1)) != exp_issues
        or int(totals.get("net", -1)) != exp_net
        or int(totals.get("movement_count", -1)) != exp_count
    ):
        return "failed", "daily_history_totals_mismatch"

    return "passed", "verified_ok"


def run_verification(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    now = utc_now()
    receipt_path = Path(args.receipt_path)
    lock_path = Path(args.lock_path)
    definition_path = Path(args.definition_path)
    previous_receipt = read_existing_receipt(receipt_path)
    dataset_name, expected_defs = load_expected_definitions(definition_path)

    expected_dataset_id = None
    if args.experience_state and Path(args.experience_state).is_file():
        try:
            exp_state = json.loads(Path(args.experience_state).read_text(encoding="utf-8"))
            raw_id = exp_state.get("exploration_dataset_id")
            if isinstance(raw_id, str) and re.match(r"\A[0-9a-f]{32}\Z", raw_id):
                expected_dataset_id = raw_id
        except (OSError, ValueError):
            pass

    lock = VerificationLock(lock_path)
    if not lock.acquire():
        skipped_results = {rid: ("skipped", "verification_already_running") for rid in ALL_REPORT_IDS}
        receipt = build_receipt(
            now=now,
            target=args.target,
            outcome="skipped",
            reason_code="verification_already_running",
            exploration_dataset_id=expected_dataset_id,
            exploration_dataset_name=dataset_name,
            report_results=skipped_results,
            previous_receipt=previous_receipt,
        )
        return 0, receipt

    try:
        if args.target != "live":
            skipped_results = {rid: ("skipped", "target_not_live") for rid in ALL_REPORT_IDS}
            receipt = build_receipt(
                now=now,
                target=args.target,
                outcome="skipped",
                reason_code="target_not_live",
                exploration_dataset_id=expected_dataset_id,
                exploration_dataset_name=dataset_name,
                report_results=skipped_results,
                previous_receipt=previous_receipt,
            )
            atomic_write_json(receipt_path, receipt)
            return 0, receipt

        available, avail_reason = check_services_available(
            stockroom_frontend_url=args.stockroom_frontend,
            stockroom_backend_url=args.stockroom_backend,
            insightforge_ui_url=args.insightforge_ui,
            insightforge_api_url=args.insightforge_api,
            forwarder_port=args.forwarder_port,
        )
        if not available:
            skipped_results = {rid: ("skipped", avail_reason) for rid in ALL_REPORT_IDS}
            receipt = build_receipt(
                now=now,
                target=args.target,
                outcome="skipped",
                reason_code=avail_reason,
                exploration_dataset_id=expected_dataset_id,
                exploration_dataset_name=dataset_name,
                report_results=skipped_results,
                previous_receipt=previous_receipt,
            )
            atomic_write_json(receipt_path, receipt)
            return 0, receipt

        analytics_password = os.environ.get("ANALYTICS_DB_PASSWORD", "")
        personal_password = os.environ.get("IF_PERSONAL_PASSWORD", "")
        stockroom_username = os.environ.get("STOCKROOM_VERIFY_USERNAME", "")
        stockroom_password = os.environ.get("STOCKROOM_VERIFY_PASSWORD", "")

        if not analytics_password or not personal_password:
            failed_results = {rid: ("failed", "required_credentials_missing") for rid in ALL_REPORT_IDS}
            receipt = build_receipt(
                now=now,
                target=args.target,
                outcome="failed",
                reason_code="required_credentials_missing",
                exploration_dataset_id=expected_dataset_id,
                exploration_dataset_name=dataset_name,
                report_results=failed_results,
                previous_receipt=previous_receipt,
            )
            atomic_write_json(receipt_path, receipt)
            return 1, receipt

        db = AnalyticsReadOnlyDB(args.forwarder_port, analytics_password)
        dataset_id, report_results = verify_saved_exploration_reports(
            ui_url=args.insightforge_ui,
            personal_email=args.personal_email,
            personal_password=personal_password,
            expected_dataset_id=expected_dataset_id,
            expected_dataset_name=dataset_name,
            expected_defs=expected_defs,
            db=db,
        )
        daily_outcome, daily_reason = verify_daily_history_report(
            stockroom_frontend_url=args.stockroom_frontend,
            stockroom_username=stockroom_username,
            stockroom_password=stockroom_password,
            db=db,
        )
        report_results["daily_history_endpoint"] = (daily_outcome, daily_reason)

        failed_reports = [rid for rid, (out, _) in report_results.items() if out != "passed"]
        if failed_reports:
            first_reason = report_results[failed_reports[0]][1]
            overall_outcome = "failed"
            overall_reason = f"{failed_reports[0]}:{first_reason}"[:160]
            exit_code = 1
        else:
            overall_outcome = "passed"
            overall_reason = "all_checks_passed"
            exit_code = 0

        receipt = build_receipt(
            now=now,
            target=args.target,
            outcome=overall_outcome,
            reason_code=overall_reason,
            exploration_dataset_id=dataset_id,
            exploration_dataset_name=dataset_name,
            report_results=report_results,
            previous_receipt=previous_receipt,
        )
        atomic_write_json(receipt_path, receipt)
        return exit_code, receipt
    finally:
        lock.release()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify Stockroom saved reports and daily movement history on live loopback.")
    parser.add_argument("--target", default="live")
    parser.add_argument("--stockroom-frontend", default="http://127.0.0.1:3100")
    parser.add_argument("--stockroom-backend", default="http://127.0.0.1:8100")
    parser.add_argument("--insightforge-ui", default="http://127.0.0.1:3200")
    parser.add_argument("--insightforge-api", default="http://127.0.0.1:8210")
    parser.add_argument("--forwarder-port", type=int, default=55440)
    parser.add_argument("--personal-email", default="hafee@stockroom.example")
    parser.add_argument("--definition-path", required=True)
    parser.add_argument("--experience-state", default="")
    parser.add_argument("--receipt-path", required=True)
    parser.add_argument("--lock-path", required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    exit_code, receipt = run_verification(args)
    summary = (
        f"OUTCOME={receipt['outcome']} REASON={receipt['reason_code']} "
        f"PASSED={receipt['checks_passed']}/{receipt['checks_total']} "
        f"CHECKED_AT={receipt['checked_at']}"
    )
    print(summary, flush=True)
    for rid in ALL_REPORT_IDS:
        entry = receipt["reports"].get(rid, {})
        print(f"  {rid}: {entry.get('outcome')} ({entry.get('reason_code')})", flush=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
