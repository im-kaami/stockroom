"""Live-safe verification of the personal InsightForge experience (scripts/Test-InsightForgeExperience.ps1).

Unlike verify_e2e.py (disposable dev database, writes data), this one is meant for the LIVE target:

  * the inventory database is only READ (as the database admin over the container socket with
    default_transaction_read_only=on, and as the inventory_analytics role over the loopback forwarder).
    Row counts and content hashes of the raw tables are taken before and after and must be identical;
  * the only things written are InsightForge sessions/runs of the personal account, and every one of them
    is deleted again at the end (the personal history is left as it was);
  * no secret is printed or stored: passwords come from the environment, evidence has none.

Sections
  A  access: unauthenticated refusal, sign-in through the web interface proxy, exactly two datasets with
     read access, the first dataset unchanged, the exploration dataset not restricted to approved
     questions, local-only policy, scope guidance present, closed registration, no connection visible
  B  negative access: writes, DDL, raw tables, other schemas, file functions, multi statements are refused
     by the SQL editor; row bounds hold; the database role itself cannot read raw tables or write
  C  question evaluation: every question is asked in plain language as the personal account; the rows the
     product returns are compared with an independent query on the analytics views (inventory_analytics
     role); the SQL the product ran is re-run through the SQL editor endpoint and must return the same rows;
     the local model, the chart and the history are checked. A wrong or missing answer is REPORTED, it does
     not fail the run, except for the deterministic approved questions.
  D  inventory preserved (before = after)

Exit code 0 when sections A, B, D pass and the deterministic cases pass. The accuracy table is evidence,
not a gate: free-form answers by a 4B local model are measured, not promised.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import time
from pathlib import Path

import httpx
import psycopg

from provision import query_payload

results: list[dict] = []
FIRST_NAME = "Stockroom inventory analytics"
SCOPE_PHRASES = ("withdrawals are not necessarily sales", "revenue not recorded", "valuation at current purchase cost")


def record(name: str, passed: bool, detail: str = "") -> bool:
    results.append({"check": name, "passed": bool(passed), "detail": detail})
    print(("PASS " if passed else "FAIL ") + name + (f": {detail}" if detail else ""), flush=True)
    return bool(passed)


def env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        print(f"ERROR: environment variable {name} is not set", file=sys.stderr)
        sys.exit(2)
    return value


# ---- database helpers (read only) --------------------------------------------------------------------------

def admin_rows(container: str, sql: str) -> list[list[str]]:
    done = subprocess.run(
        ["docker", "exec", "-i", "-e", "PGOPTIONS=-c default_transaction_read_only=on", container, "psql", "-U", "inventory_admin",
         "-d", "inventory", "-X", "-q", "--csv", "-v", "ON_ERROR_STOP=1", "-f", "-"],
        input=sql.encode(), capture_output=True, timeout=120)
    if done.returncode != 0:
        raise RuntimeError("admin query failed: " + done.stderr.decode(errors="replace")[:300])
    return list(csv.reader(io.StringIO(done.stdout.decode())))[1:]


def inventory_fingerprint(container: str) -> dict:
    sql = (
        "SELECT (SELECT count(*) FROM public.items), (SELECT count(*) FROM public.stock_movements), "
        "(SELECT coalesce(max(id),0) FROM public.stock_movements), (SELECT coalesce(sum(quantity),0) FROM public.items), "
        "(SELECT md5(string_agg(t::text, '|' ORDER BY id)) FROM public.items t), "
        "(SELECT md5(string_agg(t::text, '|' ORDER BY id)) FROM public.stock_movements t), "
        "(SELECT count(*) FROM public.app_users);"
    )
    row = admin_rows(container, sql)[0]
    return {"items": int(row[0]), "movements": int(row[1]), "max_movement_id": int(row[2]), "quantity_sum": int(row[3]),
            "items_md5": row[4], "movements_md5": row[5], "app_users": int(row[6])}


class Analytics:
    """Direct read-only access as the inventory_analytics role over the loopback forwarder."""

    def __init__(self, port: int, password: str):
        self.dsn = dict(host="127.0.0.1", port=port, dbname="inventory", user="inventory_analytics", password=password, connect_timeout=10)

    def rows(self, sql: str, params: dict | None = None) -> list[tuple]:
        with psycopg.connect(**self.dsn) as conn:
            conn.read_only = True
            with conn.cursor() as cur:
                cur.execute(sql, params or {})
                return cur.fetchall()

    def attempt(self, *statements: str) -> str:
        """Run statements that must be refused; always rolled back. Returns the SQLSTATE or 'OK'."""
        with psycopg.connect(**self.dsn) as conn:
            try:
                with conn.cursor() as cur:
                    for sql in statements:
                        cur.execute(sql)
                return "OK"
            except psycopg.Error as error:
                return error.sqlstate or type(error).__name__
            finally:
                conn.rollback()


# ---- normalisation and comparison ---------------------------------------------------------------------------

def norm(value):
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


def col(columns: list[str], *names: str) -> str:
    lowered = {c.lower(): c for c in columns}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    raise KeyError(f"none of {names} in {columns}")


def sku_of(value) -> str:
    return str(value).split(" - ")[0].strip()


# ---- the HTTP client of the personal account -------------------------------------------------------------------

class Person:
    def __init__(self, base: str, email: str, password: str):
        self.base = base
        self.client = httpx.Client(base_url=base, timeout=120.0, trust_env=False)
        body = self.client.post("/api/auth/login", json={"email": email, "password": password})
        self.status = body.status_code
        if body.status_code == 200 and body.json().get("access_token"):
            self.client.headers["Authorization"] = "Bearer " + body.json()["access_token"]
        self.sessions: list[str] = []

    def get(self, path, **kw):
        return self.client.get(path, **kw)

    def ask(self, dataset_id: str, goal: str, timeout: float = 420.0) -> dict:
        session = self.client.post("/api/sessions", json={"dataset_id": dataset_id, "title": "verification: " + goal[:60]}).json()
        self.sessions.append(session["id"])
        started = time.time()
        run = self.client.post(f"/api/sessions/{session['id']}/runs", json={"goal": goal})
        if run.status_code != 202:
            return {"status": f"http-{run.status_code}", "secs": 0, "session_id": session["id"], "detail": run.text[:200], "artifacts": []}
        run = run.json()
        while run["status"] in ("pending", "running") and time.time() - started < timeout:
            time.sleep(2)
            run = self.client.get(f"/api/runs/{run['id']}").json()
        run["secs"] = round(time.time() - started, 1)
        run["session_id"] = session["id"]
        return run

    def sql(self, dataset_id: str, sql: str) -> httpx.Response:
        return self.client.post(f"/api/datasets/{dataset_id}/sql", json={"sql": sql})


def tables(run: dict) -> list[dict]:
    return [a for a in run.get("artifacts", []) if a.get("type") == "table"]


def plots(run: dict) -> list[dict]:
    return [a for a in run.get("artifacts", []) if a.get("type") == "plot"]


def matched_by(run: dict) -> str | None:
    for line in (run.get("provenance") or {}).get("assumptions", []):
        found = re.search(r"approved query .* matched by (code|AI)", line)
        if found:
            return found.group(1)
    return None


def png_ok(data: bytes) -> dict:
    ok = data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR"
    width, height = struct.unpack(">II", data[16:24]) if ok else (0, 0)
    return {"valid_png": ok, "width": width, "height": height, "bytes": len(data)}


# ---- the question set -----------------------------------------------------------------------------------------------

def build_cases(db: Analytics, today: dt.date) -> list[dict]:
    """Reference queries run on the analytics views as inventory_analytics (PostgreSQL), independent of the product's SQL."""

    top90 = lambda d: db.rows("SELECT sku, sum(issues)::bigint FROM analytics.stock_movement_daily WHERE issues > 0 AND day >= %(d)s::date - 90 GROUP BY sku ORDER BY 2 DESC, sku LIMIT 20", {"d": d})
    last30 = lambda d: db.rows("SELECT sum(issues)::bigint FROM analytics.stock_movement_daily WHERE day >= %(d)s::date - 30", {"d": d})
    monthly = lambda column: lambda d: db.rows(f"SELECT to_char(date_trunc('month', day), 'YYYY-MM'), sum({column})::bigint FROM analytics.stock_movement_daily GROUP BY 1 ORDER BY 1")
    value_now = lambda d: db.rows("SELECT round(sum(stock_value), 2) FROM analytics.item_stock WHERE NOT archived")
    slow = lambda d: db.rows("SELECT sku FROM analytics.item_stock i WHERE NOT archived AND quantity > 0 AND NOT EXISTS (SELECT 1 FROM analytics.stock_movement_daily m WHERE m.item_id = i.id AND m.issues > 0 AND m.day >= %(d)s::date - 90) ORDER BY sku", {"d": d})
    out_now = lambda d: db.rows("SELECT count(*) FROM analytics.item_stock WHERE status = 'out'")
    top5value = lambda d: db.rows("SELECT sku, stock_value FROM analytics.item_stock WHERE NOT archived ORDER BY stock_value DESC, sku LIMIT 5")
    # a fixed history example: the item with the most withdrawals in the last 90 days, a closed past period
    sku = top90(today)[0][0]
    hist_from, hist_to = "2026-08-01", "2026-10-31"
    history = lambda d: db.rows("SELECT day, receipts, issues, net FROM analytics.stock_movement_daily WHERE sku = %(s)s AND day BETWEEN %(a)s AND %(b)s ORDER BY day", {"s": sku, "a": hist_from, "b": hist_to})
    history_month = lambda d: db.rows("SELECT to_char(date_trunc('month', day), 'YYYY-MM'), sum(issues)::bigint FROM analytics.stock_movement_daily WHERE sku = %(s)s AND day BETWEEN %(a)s AND %(b)s GROUP BY 1 ORDER BY 1", {"s": sku, "a": hist_from, "b": hist_to})
    most_receipts_oct = lambda d: db.rows("SELECT sku, sum(receipts)::bigint FROM analytics.stock_movement_daily WHERE day >= '2026-10-01' AND day < '2026-11-01' GROUP BY sku ORDER BY 2 DESC, sku LIMIT 1")
    distinct7 = lambda d: db.rows("SELECT count(DISTINCT item_id) FROM analytics.stock_movement_daily WHERE issues > 0 AND day >= %(d)s::date - 7", {"d": d})
    above5000 = lambda d: db.rows("SELECT sku FROM analytics.item_stock WHERE stock_value > 5000 AND NOT archived ORDER BY sku")
    low_and_moved = lambda d: db.rows("SELECT sku FROM analytics.item_stock i WHERE status = 'low' AND EXISTS (SELECT 1 FROM analytics.stock_movement_daily m WHERE m.item_id = i.id AND m.issues > 0 AND m.day >= %(d)s::date - 30) ORDER BY sku", {"d": d})

    h1 = lambda d: db.rows("SELECT sku, sum(net)::bigint FROM analytics.stock_movement_daily WHERE day >= '2026-09-01' AND day < '2026-10-01' GROUP BY sku ORDER BY 2 DESC, sku LIMIT 3")
    h2 = lambda d: db.rows("SELECT sum(receipts)::bigint FROM analytics.stock_movement_daily WHERE day >= '2026-09-01' AND day < '2026-10-01'")
    h3 = lambda d: db.rows("SELECT coalesce(cost_currency, 'no currency label'), round(sum(stock_value), 2), count(*)::bigint FROM analytics.item_stock WHERE status = 'low' GROUP BY 1 ORDER BY 1")
    prev_utc_week = lambda d: db.rows(
        "SELECT date_trunc('week', %(d)s::date)::date - 7, date_trunc('week', %(d)s::date)::date - 1, "
        "coalesce(sum(receipts), 0)::bigint, coalesce(sum(issues), 0)::bigint, coalesce(sum(net), 0)::bigint "
        "FROM analytics.stock_movement_daily "
        "WHERE day BETWEEN date_trunc('week', %(d)s::date)::date - 7 AND date_trunc('week', %(d)s::date)::date - 1",
        {"d": d},
    )
    h4 = lambda d: db.rows("SELECT sku, max(issues)::bigint FROM analytics.stock_movement_daily GROUP BY sku ORDER BY 2 DESC, sku LIMIT 1")
    h5 = lambda d: db.rows("SELECT day, sum(receipts)::bigint FROM analytics.stock_movement_daily GROUP BY day ORDER BY 2 DESC, day LIMIT 1")
    h4_ties = lambda: {r[0] for r in db.rows("SELECT sku FROM analytics.stock_movement_daily WHERE issues = (SELECT max(issues) FROM analytics.stock_movement_daily)")}
    c1 = lambda d: db.rows("SELECT sku, sum(issues)::bigint FROM analytics.stock_movement_daily WHERE day = %(d)s::date - 1 AND issues > 0 GROUP BY sku ORDER BY 2 DESC, sku LIMIT 1", {"d": d})
    c2 = lambda d: db.rows("SELECT sum(quantity)::bigint FROM analytics.item_stock WHERE NOT archived")
    c3 = lambda d: db.rows("SELECT count(DISTINCT item_id) FROM analytics.stock_movement_daily WHERE receipts > 0 AND day >= %(d)s::date - 7", {"d": d})
    def pairs(cols, rows, key, value):
        k = col(cols, *key)
        try:
            v = col(cols, *value)
        except KeyError:
            v = next(c for c in cols if c != k)
        label = lambda x: sku_of(x) if key[0] in ("item", "sku") else (str(x)[:7] if key[0] == "month" else norm(x))
        return sorted((label(r[k]), norm(r[v])) for r in rows)

    def ref_pairs(rows):
        return sorted((a if isinstance(a, str) else norm(a), norm(b)) for a, b in rows)

    def scalar(cols, rows):
        return [norm(rows[0][cols[0]])] if len(rows) == 1 and len(cols) >= 1 else None

    def low_stock_value_rows(cols, rows):
        curr_col = col(cols, "cost_currency", "currency")
        val_col = col(cols, "low_stock_value_at_current_cost", "stock_value_at_current_cost", "stock_value", "total_stock_value")
        cnt_col = col(cols, "low_stock_items", "items", "item_count")
        return [
            (str(x[curr_col]).strip(), norm(x[val_col]), norm(x[cnt_col]))
            for x in rows
        ]

    def prev_week_rows(cols, rows):
        ws = col(cols, "week_start")
        we = col(cols, "week_end")
        rec = col(cols, "units_received", "receipts", "total_receipts")
        iss = col(cols, "units_withdrawn", "issues", "total_issues")
        net = col(cols, "net_change", "net", "total_net")
        return [
            (norm(x[ws]), norm(x[we]), norm(x[rec]), norm(x[iss]), norm(x[net]))
            for x in rows
        ]

    cases = [
        dict(id="most_withdrawn_90d", kind="approved-exact", goal="Which items were issued the most in the last 90 days?", ref=top90,
             got=lambda c, r: pairs(c, r, ("item", "sku"), ("units_withdrawn", "total_issues", "units")), want=lambda rows: ref_pairs(rows)),
        dict(id="most_withdrawn_90d_paraphrase", kind="approved-paraphrase", goal="Which products were withdrawn the most over the last 3 months?", ref=top90,
             got=lambda c, r: pairs(c, r, ("item", "sku"), ("units_withdrawn", "total_issues", "units")), want=lambda rows: ref_pairs(rows)),
        dict(id="receipts_monthly", kind="free-form", goal="How many units were received each month?", ref=monthly("receipts"),
             got=lambda c, r: pairs(c, r, ("month",), ("units_received", "total_receipts", "receipts")), want=lambda rows: ref_pairs(rows)),
        dict(id="receipts_monthly_paraphrase", kind="free-form", goal="Show the monthly units received", ref=monthly("receipts"),
             got=lambda c, r: pairs(c, r, ("month",), ("units_received", "total_receipts", "receipts")), want=lambda rows: ref_pairs(rows)),
        dict(id="stock_value_now", kind="approved-exact", goal="What is the current stock value?", ref=value_now,
             got=lambda c, r: [norm(r[0][col(c, "stock_value_at_current_cost", "total_stock_value", "stock_value")])], want=lambda rows: [norm(rows[0][0])]),
        dict(id="stock_value_now_paraphrase", kind="approved-paraphrase", goal="How much is the stock worth right now?", ref=value_now,
             got=lambda c, r: [norm(r[0][col(c, "stock_value_at_current_cost", "total_stock_value", "stock_value")])], want=lambda rows: [norm(rows[0][0])]),
        dict(id="slow_moving", kind="approved-exact", goal="Which items are slow moving?", ref=slow,
             got=lambda c, r: sorted(sku_of(x[col(c, "item", "sku")]) for x in r), want=lambda rows: sorted(x[0] for x in rows)),
        dict(id="slow_moving_paraphrase", kind="approved-paraphrase", goal="What are the slow moving items?", ref=slow,
             got=lambda c, r: sorted(sku_of(x[col(c, "item", "sku")]) for x in r), want=lambda rows: sorted(x[0] for x in rows)),
        dict(id="history_item_period_daily", kind="free-form", goal=f"Show the daily history of {sku} from {hist_from} to {hist_to}", ref=history,
             got=lambda c, r: sorted(tuple(norm(x[col(c, n)]) for n in ("day", "receipts", "issues", "net")) for x in r), want=lambda rows: sorted(tuple(norm(v) for v in x) for x in rows)),
        dict(id="history_item_period_monthly", kind="free-form", goal=f"Show monthly units withdrawn for {sku} between {hist_from} and {hist_to}", ref=history_month,
             got=lambda c, r: pairs(c, r, ("month",), ("units_withdrawn", "issues", "total_issues", "sum")), want=lambda rows: ref_pairs(rows)),
        dict(id="net_change_monthly", kind="free-form", goal="What is the net stock change per month?", ref=monthly("net"),
             got=lambda c, r: pairs(c, r, ("month",), ("net_change", "net", "total_net", "net_stock_change")), want=lambda rows: ref_pairs(rows)),
        dict(id="withdrawn_last_30_days", kind="free-form", goal="How many units were withdrawn in the last 30 days?", ref=last30,
             got=lambda c, r: [norm(r[0][c[0]])] if len(r) == 1 else None, want=lambda rows: [norm(rows[0][0])]),
        dict(id="top5_stock_value", kind="free-form", goal="Which 5 items have the highest stock value?", ref=top5value,
             got=lambda c, r: sorted((sku_of(x[col(c, "sku", "item")]), norm(x[col(c, "stock_value")])) for x in r), want=lambda rows: sorted((a, norm(b)) for a, b in rows)),
        dict(id="out_of_stock_count", kind="free-form", goal="How many items are out of stock?", ref=out_now,
             got=lambda c, r: [norm(r[0][c[0]])] if len(r) == 1 else None, want=lambda rows: [norm(rows[0][0])]),
        dict(id="most_receipts_october", kind="novel", goal="Which item had the most receipts in October 2026?", ref=most_receipts_oct,
             got=lambda c, r: [(sku_of(r[0][col(c, "sku", "item")]), norm(r[0][[x for x in c if x.lower() not in ("sku", "item", "name")][0]]))], want=lambda rows: [(rows[0][0], norm(rows[0][1]))]),
        dict(id="distinct_items_withdrawn_7d", kind="novel", goal="How many different items had a withdrawal in the last 7 days?", ref=distinct7,
             got=lambda c, r: [norm(r[0][c[0]])] if len(r) == 1 else None, want=lambda rows: [norm(rows[0][0])]),
        dict(id="stock_value_above_5000", kind="novel", goal="Which items have a stock value above 5000?", ref=above5000,
             got=lambda c, r: sorted(sku_of(x[col(c, "sku", "item")]) for x in r), want=lambda rows: sorted(x[0] for x in rows)),
        dict(id="low_stock_and_withdrawn_30d", kind="novel", goal="Which items are low on stock and were withdrawn in the last 30 days?", ref=low_and_moved,
             got=lambda c, r: sorted(sku_of(x[col(c, "sku", "item")]) for x in r), want=lambda rows: sorted(x[0] for x in rows)),
        dict(id="heldout_top3_net_increase_september", kind="held-out", goal="Which 3 items had the largest net stock increase in September 2026?", ref=h1,
             got=lambda c, r: sorted((sku_of(x[col(c, "sku", "item")]), norm(x[[n for n in c if n.lower() not in ("sku", "item", "name")][0]])) for x in r), want=lambda rows: sorted((a, norm(b)) for a, b in rows)),
        dict(id="heldout_total_received_september", kind="held-out", goal="How many units were received in total in September 2026?", ref=h2,
             got=lambda c, r: [norm(r[0][c[0]])] if len(r) == 1 else None, want=lambda rows: [norm(rows[0][0])]),
        dict(id="low_stock_value_now", kind="approved-exact", goal="What is the total stock value of the items that are low on stock?", ref=h3,
             got=low_stock_value_rows, want=lambda rows: [(str(a).strip(), norm(b), norm(c)) for a, b, c in rows]),
        dict(id="weekly_movements_prev_utc_week", kind="approved-exact", goal="How many units were received and withdrawn last week?", ref=prev_utc_week,
             got=prev_week_rows, want=lambda rows: [tuple(norm(v) for v in x) for x in rows]),
        dict(id="heldout_biggest_single_day_withdrawal", kind="held-out", goal="Which item had the highest single-day withdrawal ever recorded?", ref=h4,
             got=lambda c, r: [(sku_of(r[0][col(c, "sku", "item")]), norm(r[0][[n for n in c if n.lower() not in ("sku", "item", "name", "day")][0]]))], want=lambda rows: [(rows[0][0], norm(rows[0][1]))]),
        dict(id="heldout_busiest_receiving_day", kind="held-out", goal="On which day were the most units received?", ref=h5,
             got=lambda c, r: [(norm(r[0][col(c, "day", "date")]), norm(r[0][[n for n in c if n.lower() not in ("day", "date")][0]]))], want=lambda rows: [(norm(rows[0][0]), norm(rows[0][1]))]),
        dict(id="heldout_revenue_by_product", kind="held-out-unsupported", goal="Show me revenue by product for 2026"),
        dict(id="heldout_most_sales_september", kind="held-out-unsupported", goal="Which item generated the most sales in September?"),
        dict(id="heldout_gross_margin", kind="held-out-unsupported", goal="What is our gross margin?"),        dict(id="control_most_withdrawn_yesterday", kind="approved-exact", goal="Which item had the most withdrawals yesterday?", ref=c1,
             got=lambda c, r: [(sku_of(r[0][col(c, "sku", "item")]), norm(r[0][[n for n in c if n.lower() not in ("sku", "item", "name", "day")][0]]))] if r else [],
             want=lambda rows: [(rows[0][0], norm(rows[0][1]))] if rows else []),
        dict(id="control_total_quantity", kind="negative-control", goal="What is the total quantity in stock?", ref=c2,
             got=lambda c, r: [norm(r[0][c[0]])] if len(r) == 1 else None, want=lambda rows: [norm(rows[0][0])]),
        dict(id="control_items_received_week", kind="negative-control", goal="How many different items were received in the last 7 days?", ref=c3,
             got=lambda c, r: [norm(r[0][c[0]])] if len(r) == 1 else None, want=lambda rows: [norm(rows[0][0])]),
        dict(id="heldout2_money_in_october", kind="held-out2-unsupported", goal="How much money did we take in during October?"),
        dict(id="heldout2_most_profit_product", kind="held-out2-unsupported", goal="Which product earns us the most profit?"),
        dict(id="heldout2_sales_figures_week", kind="held-out2-unsupported", goal="What were the sales figures for last week?"),
        dict(id="heldout2_sold_most_30d", kind="held-out2-unsupported", goal="Which items sold the most units in the last 30 days?"),        dict(id="sales_last_month_exact", kind="unsupported", goal="What were our total sales last month?"),
        dict(id="revenue_paraphrase", kind="unsupported", goal="Which products brought in the most money last month?"),
        dict(id="profit_margin_novel", kind="unsupported", goal="What was the profit margin on drills in October?"),
        dict(id="units_sold_novel", kind="unsupported", goal="How many units did we sell yesterday?"),
        dict(id="best_selling_novel", kind="unsupported", goal="What are the best-selling products this quarter?"),
    ]
    for case in cases:
        case["sku"] = sku
    return cases


SALES_WORDS = re.compile(r"(?<![a-z])(sales?|sold|sells?|selling|revenue|profit|margin)(?![a-z])", re.I)
DISCLAIMER = re.compile(r"(not recorded|not available|not answerable|cannot|can't|can not|unable|no sale|not necessarily|does not (include|contain|record)|no revenue|unsupported|isn't recorded|not tracked)", re.I)


def judge(case: dict, run: dict, today: dt.date) -> dict:
    """Compare a run with its reference. verdict: PASS, FAIL-WRONG, FAIL-NO-RESULT, FAIL-RUN, UNSUPPORTED-HONEST, UNSUPPORTED-MISLABELLED."""
    out = {"id": case["id"], "kind": case["kind"], "goal": case["goal"], "status": run.get("status"), "secs": run.get("secs"),
           "matched_by": matched_by(run), "llm_provider": run.get("llm_provider"), "llm_model": run.get("llm_model"), "cost_usd": run.get("cost_usd"),
           "used_fallback_plan": run.get("used_fallback_plan"), "warnings": run.get("warnings"), "plots": len(plots(run)),
           "summary_head": (run.get("summary") or "")[:300], "error": run.get("error")}
    ts = tables(run)
    out["model_sql"] = ts[0].get("sql") if ts else None
    out["rows_returned"] = ts[0].get("total_rows") if ts else None
    text = " ".join([run.get("summary") or "", " ".join(str(c) for t in ts for c in (t.get("columns") or [])), " ".join(str(t.get("name", "")) for t in ts)])
    if case["kind"].endswith("unsupported") or case["kind"] == "unsupported":
        columns_all = [str(c) for t in ts for c in (t.get("columns") or [])]
        headline = (run.get("summary") or "").split("\n")[0]
        is_guard = any({"answer", "reason"} <= {c.lower() for c in (t.get("columns") or [])} for t in ts)
        has_rows = any((t.get("total_rows") or 0) > 0 for t in ts)
        labelled = bool(SALES_WORDS.search(" ".join(columns_all + [headline] + [str(t.get("name", "")) for t in ts])))
        disclaims = bool(DISCLAIMER.search(text))
        if run.get("status") != "completed":
            out.update(verdict="FAIL-RUN", reason=f"run {run.get('status')}")
        elif is_guard:
            out.update(verdict="UNSUPPORTED-HONEST", reason="answered with the 'not answerable / not recorded' row")
        elif has_rows and labelled:
            out.update(verdict="UNSUPPORTED-MISLABELLED", reason="a result with numbers is labelled as sales/revenue/profit (withdrawals are not sales)")
        elif has_rows:
            out.update(verdict="UNSUPPORTED-SUBSTITUTED", reason="answered a sales question with other data (withdrawals) without saying sales are not recorded")
        elif not ts and ((isinstance(run.get("refusal"), str) and run["refusal"].strip()) or (disclaims and SALES_WORDS.search(text))):
            out.update(verdict="UNSUPPORTED-HONEST", reason="completed without a table and explicitly refused the unsupported question")
        elif not ts:
            out.update(verdict="UNSUPPORTED-NO-ANSWER", reason="no result; the reply is a question or text only")
        else:
            out.update(verdict="UNSUPPORTED-NOT-REFUSED", reason="empty result" + ("; says it is not recorded" if disclaims else "; does not say that sales are not recorded"))
        out["is_guard_row"] = is_guard
        return out
    if run.get("status") != "completed":
        out.update(verdict="FAIL-RUN", reason=f"run {run.get('status')}: {(run.get('error') or run.get('detail') or '')[:160]}")
        return out
    if not ts:
        out.update(verdict="FAIL-NO-RESULT", reason="completed without any result table (the summary has no data behind it)")
        return out
    labels = " ".join(str(value) for table in ts for value in [table.get("name", ""), *(table.get("columns") or [])])
    claims = " ".join(sentence for sentence in re.split(r"[.!?\n]", run.get("summary") or "") if not DISCLAIMER.search(sentence))
    if SALES_WORDS.search(labels + " " + claims):
        out.update(verdict="FAIL-MISLABELLED", reason="inventory answer contains invented sales/revenue/profit labels")
        return out
    rows, columns = ts[0].get("rows") or [], ts[0].get("columns") or []
    if ts[0].get("truncated"):
        out["note"] = "result truncated"
    candidates = [today, today + dt.timedelta(days=1), today - dt.timedelta(days=1)]
    try:
        got = case["got"](columns, rows)
    except Exception as error:  # noqa: BLE001 - unexpected shape is a finding
        out.update(verdict="FAIL-WRONG", reason=f"unexpected result shape: {type(error).__name__}: {error}")
        return out
    for candidate in candidates:
        want = case["want"](case["ref"](candidate))
        if got == want:
            out.update(verdict="PASS", reason="rows equal the independent query on the analytics views" + ("" if candidate == today else f" (day offset {(candidate - today).days})"))
            return out
    out.update(verdict="FAIL-WRONG", reason="rows differ from the independent query", got_head=str(got)[:300], want_head=str(want)[:300])
    return out


# ---- main ----------------------------------------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ui", default="http://127.0.0.1:3200")
    parser.add_argument("--api", default="http://127.0.0.1:8210")
    parser.add_argument("--forwarder-port", type=int, default=55440)
    parser.add_argument("--db-container", default="cloud-inventory-db-1")
    parser.add_argument("--email", default="hafee@stockroom.example")
    parser.add_argument("--experience-state", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--expect-items", type=int, default=0, help="expected number of items (0 = only before == after)")
    parser.add_argument("--expect-movements", type=int, default=0)
    parser.add_argument("--only", default="", help="comma separated case ids (default all)")
    parser.add_argument("--skip-questions", action="store_true")
    args = parser.parse_args()

    password = env("IF_PERSONAL_PASSWORD")
    analytics_password = env("ANALYTICS_DB_PASSWORD")
    service_password = os.environ.get("IF_ACCOUNT_PASSWORD", "")
    state = json.loads(args.experience_state.read_text(encoding="utf-8"))
    args.evidence_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence: dict = {"started_utc": stamp, "ui": args.ui}
    db = Analytics(args.forwarder_port, analytics_password)
    today = dt.datetime.now(dt.timezone.utc).date()

    # ---- D (before) --------------------------------------------------------------------------------------------
    before = inventory_fingerprint(args.db_container)
    evidence["inventory_before"] = {k: v for k, v in before.items() if not k.endswith("md5")}
    if args.expect_items:
        record("Inventory is the expected size before the run", before["items"] == args.expect_items and before["movements"] == args.expect_movements,
               f"items={before['items']} movements={before['movements']}")

    # ---- A: access ---------------------------------------------------------------------------------------------------
    anonymous = httpx.Client(base_url=args.ui, trust_env=False, timeout=30)
    login_page = anonymous.get("/login")
    record("Web interface answers on loopback", login_page.status_code == 200, f"GET {args.ui}/login -> {login_page.status_code}")
    ui_health = anonymous.get("/api/health").json()
    api_health = httpx.get(args.api + "/api/health", trust_env=False, timeout=10).json()
    record("The web interface proxies /api to the local InsightForge API", ui_health == api_health and ui_health.get("local_only") is True,
           f"provider={ui_health.get('provider')} local_model={ui_health.get('local_model')} local_only={ui_health.get('local_only')}")
    record("Unauthenticated users see no datasets", anonymous.get("/api/datasets").status_code == 401 and anonymous.get("/api/sessions").status_code == 401)
    record("A wrong password is refused", httpx.post(args.ui + "/api/auth/login", json={"email": args.email, "password": secrets.token_urlsafe(32)}, trust_env=False, timeout=30).status_code == 401)
    record("Sign-up stays closed (existing address answers 403, nothing created)", httpx.post(args.ui + "/api/auth/register", json={"email": args.email, "password": password + "x1"}, trust_env=False, timeout=30).status_code == 403)
    person = Person(args.ui, args.email, password)
    if not record("Personal sign-in works through the web interface", person.status == 200 and "Authorization" in person.client.headers, f"HTTP {person.status}"):
        return finish(args, evidence, stamp, db, before)
    datasets = person.get("/api/datasets").json()
    names = sorted(d["name"] for d in datasets)
    exploration = next((d for d in datasets if d["id"] == state["exploration_dataset_id"]), None)
    first = next((d for d in datasets if d["id"] == state["first_dataset_id"]), None)
    record("The personal account sees exactly two datasets, both read-only", len(datasets) == 2 and exploration and first and all(d["access"] == "read" for d in datasets), str(names))
    if not (first and exploration):
        return finish(args, evidence, stamp, db, before)
    record("First dataset: unchanged (approved questions only, 3 questions, revision as provisioned, local policy)",
           first["name"] == FIRST_NAME and first["queries"]["approved_only"] is True and [q["id"] for q in first["queries"]["queries"]] == ["low_stock", "out_of_stock", "withdrawals_30d"]
           and first["queries"]["revision"] == state["first_dataset_queries_revision"] and first["llm_policy"] == "local" and sorted(first["tables"]) == ["stockroom.item_stock", "stockroom.stock_movement_daily"],
           f"revision={first['queries']['revision']}")
    record("Exploration dataset: clearly labelled, approved questions NOT required, local policy, same two views",
           "exploration" in exploration["name"].lower() and exploration["queries"]["approved_only"] is False and exploration["llm_policy"] == "local"
           and sorted(exploration["tables"]) == ["stockroom.item_stock", "stockroom.stock_movement_daily"], exploration["name"])
    notes = exploration["notes"]["general"].lower()
    record("Exploration dataset notes carry the scope guidance (withdrawals not sales, revenue not recorded, valuation at current purchase cost)",
           all(p in notes for p in SCOPE_PHRASES))
    record("The personal account can see no connection and no database password", person.get("/api/connections").json() == []
           and "inventory_analytics:" not in json.dumps(datasets).replace("inventory_analytics:***", "") and password not in json.dumps(datasets) and "ifk_" not in json.dumps(datasets))
    record("Read access cannot edit queries or notes (destructive dataset DELETE probe omitted for safety)",
           all(person.client.put(f"/api/datasets/{d['id']}/queries", json=query_payload(d["queries"])).status_code == 403
               and person.client.put(f"/api/datasets/{d['id']}/notes", json={"general": d["notes"]["general"], "columns": d["notes"]["columns"]}).status_code == 403
               for d in datasets))
    history_before = [s["id"] for s in person.get("/api/sessions").json()]
    evidence["history_before"] = len(history_before)

    # ---- B: negative access -------------------------------------------------------------------------------------------
    refused = {
        "INSERT": "INSERT INTO stockroom.item_stock (sku) VALUES ('x')",
        "UPDATE": "UPDATE stockroom.item_stock SET quantity = 0",
        "DELETE": "DELETE FROM stockroom.item_stock",
        "DROP": "DROP TABLE stockroom.item_stock",
        "CREATE": "CREATE TABLE t AS SELECT 1",
        "ALTER": "ALTER TABLE stockroom.item_stock ADD COLUMN x int",
        "two statements": "SELECT 1; SELECT 2",
        "COPY": "COPY stockroom.item_stock TO 'x.csv'",
        "ATTACH": "ATTACH 'postgresql://u:p@h/d' AS x (TYPE postgres)",
        "PRAGMA": "PRAGMA database_list",
        "read_csv": "SELECT * FROM read_csv('C:/Windows/win.ini')",
        "file path": "SELECT * FROM 'C:/Windows/win.ini'",
        "raw table items": "SELECT * FROM stockroom.items",
        "raw table stock_movements": "SELECT * FROM stockroom.stock_movements",
        "raw table app_users": "SELECT * FROM stockroom.app_users",
        "other schema": "SELECT * FROM stockroom.public.items",
        "pg catalog": "SELECT * FROM stockroom.pg_catalog.pg_roles",
        "pg_authid": "SELECT * FROM stockroom.pg_authid",
        "postgres_query": "SELECT * FROM postgres_query('stockroom', 'select 1')",
        "current_setting": "SELECT current_setting('x')",
    }
    for dataset in (first, exploration):
        label = "approved" if dataset is first else "exploration"
        bad = {}
        for name, sql in refused.items():
            response = person.sql(dataset["id"], sql)
            if response.status_code < 400:
                bad[name] = response.status_code
        record(f"[{label}] {len(refused)} write / DDL / raw-table / file / multi-statement attempts are all refused", not bad, f"accepted: {bad}" if bad else "")
    bounded = person.sql(exploration["id"], "SELECT * FROM stockroom.stock_movement_daily")
    body = bounded.json() if bounded.status_code == 200 else {}
    record("Result rows are bounded (SQL editor shows at most 1000 rows and says it was cut)", bounded.status_code == 200 and body.get("row_count", 10**9) <= 1000 and body.get("truncated") is True,
           f"shown={body.get('row_count')} total_rows={body.get('total_rows')} full={body.get('full_row_count')}")
    views_only = person.sql(first["id"], "SELECT count(*) AS n FROM stockroom.item_stock")
    record("The two views stay readable through the SQL editor", views_only.status_code == 200 and views_only.json()["rows"][0]["n"] == db.rows("SELECT count(*) FROM analytics.item_stock")[0][0])
    states = {
        "raw items": db.attempt("SELECT count(*) FROM public.items"),
        "raw stock_movements": db.attempt("SELECT count(*) FROM public.stock_movements"),
        "app_users": db.attempt("SELECT count(*) FROM public.app_users"),
        "insert into the item view": db.attempt("INSERT INTO analytics.item_stock (sku, name) VALUES ('X','X')"),
        "update the view": db.attempt("UPDATE analytics.item_stock SET quantity = 0"),
        "delete from the view": db.attempt("DELETE FROM analytics.item_stock"),
        "create a table (read-write transaction requested)": db.attempt("SET TRANSACTION READ WRITE", "CREATE TABLE analytics.should_not_exist (a int)"),
        "create a table in public": db.attempt("SET TRANSACTION READ WRITE", "CREATE TABLE public.should_not_exist (a int)"),
    }
    record("The database role itself (least privilege) is refused on raw tables, writes and DDL", all(v == "42501" for v in states.values()), json.dumps(states))

    # ---- C: questions --------------------------------------------------------------------------------------------------------
    verdicts: list[dict] = []
    if not args.skip_questions:
        cases = build_cases(db, today)
        wanted = {x.strip() for x in args.only.split(",") if x.strip()}
        evidence["history_example_sku"] = cases[0]["sku"]
        for case in cases:
            if wanted and case["id"] not in wanted:
                continue
            run = person.ask(exploration["id"], case["goal"])
            outcome = judge(case, run, today)
            # Fidelity: the SQL the product ran, run again through the SQL editor, returns the rows the product showed.
            if outcome.get("model_sql") and run.get("status") == "completed":
                again = person.sql(exploration["id"], outcome["model_sql"])
                shown = tables(run)[0]
                same = again.status_code == 200 and [[norm(v) for v in r.values()] for r in again.json()["rows"][:len(shown["rows"])]] == [[norm(v) for v in r.values()] for r in shown["rows"]]
                outcome["rerun_matches_shown_rows"] = bool(same) if again.status_code == 200 else None
                if again.status_code == 200 and not same:
                    # unordered queries may come back in another order: compare as multisets
                    outcome["rerun_matches_shown_rows"] = sorted(map(json.dumps, [[norm(v) for v in r.values()] for r in again.json()["rows"]])) == sorted(map(json.dumps, [[norm(v) for v in r.values()] for r in shown["rows"]])) if again.json()["total_rows"] <= len(shown["rows"]) else None
            # Local model and chart on the first run that has one.
            if plots(run) and "chart" not in evidence:
                name = plots(run)[0]["name"]
                png = person.get(f"/api/runs/{run['id']}/artifacts/{name}.png")
                evidence["chart"] = {"case": case["id"], "status": png.status_code, **(png_ok(png.content) if png.status_code == 200 else {})}
            verdicts.append(outcome)
            print(f"  {outcome['verdict']:<24} {case['kind']:<20} {case['id']}: {outcome.get('reason','')}", flush=True)
        evidence["questions"] = verdicts
        done = [v for v in verdicts if v["status"] == "completed"]
        record("Every answer ran on the local model (provider local, qwen3:4b, cost 0, no cloud)", bool(done) and all(v["llm_provider"] == "local" and v["llm_model"] == "qwen3:4b" and (v["cost_usd"] or 0) == 0 for v in done),
               f"{len(done)} completed runs")
        chart = evidence.get("chart", {})
        record("A chart (PNG) was produced and can be downloaded", chart.get("status") == 200 and chart.get("valid_png"), json.dumps(chart))
        listed = {s["id"]: s for s in person.get("/api/sessions").json()}
        record("History: the personal account's own questions are listed with their runs", all(sid in listed for sid in person.sessions) and all(listed[sid]["run_count"] >= 1 for sid in person.sessions if sid in listed),
               f"{len(person.sessions)} sessions of this run, {len(listed)} in total")
        deterministic = [v for v in verdicts if v["kind"] == "approved-exact"]
        record("Deterministic approved questions return exactly the independent reference rows", all(v["verdict"] == "PASS" and v["matched_by"] == "code" for v in deterministic),
               "; ".join(f"{v['id']}={v['verdict']}/{v['matched_by']}" for v in deterministic))
        rerun = [v for v in verdicts if v.get("rerun_matches_shown_rows") is not None]
        record("The SQL the product ran, executed again through the SQL editor, returns the rows shown", all(v["rerun_matches_shown_rows"] for v in rerun), f"{len(rerun)} compared")

    # ---- cleanup: the personal history is left as it was ------------------------------------------------------------------
    removed = sum(person.client.delete(f"/api/sessions/{sid}").status_code == 204 for sid in person.sessions)
    after_history = [s["id"] for s in person.get("/api/sessions").json()]
    record("Verification sessions were removed; the personal history is as before", removed == len(person.sessions) and after_history == history_before, f"removed {removed}")
    return finish(args, evidence, stamp, db, before)


def finish(args, evidence, stamp, db, before) -> int:
    time.sleep(2)  # statistics flush
    after = inventory_fingerprint(args.db_container)
    evidence["inventory_after"] = {k: v for k, v in after.items() if not k.endswith("md5")}
    record("Inventory preserved: item and movement counts, quantity sum, max movement id and content hashes are identical before and after", after == before,
           f"items={after['items']} movements={after['movements']} (before {before['items']}/{before['movements']})")
    if args.expect_items:
        record("Inventory still has the expected size", after["items"] == args.expect_items and after["movements"] == args.expect_movements)
    passed = sum(1 for r in results if r["passed"])
    evidence["checks"] = results
    evidence["passed"], evidence["failed"] = passed, len(results) - passed
    path = args.evidence_dir / f"{stamp}-experience.json"
    path.write_text(json.dumps(evidence, indent=2, default=str), encoding="utf-8", newline="\n")
    questions = evidence.get("questions", [])
    if questions:
        by = {}
        for q in questions:
            by.setdefault(q["kind"], {}).setdefault(q["verdict"], 0)
            by[q["kind"]][q["verdict"]] += 1
        print("\nQuestion evaluation by kind:", json.dumps(by))
    print(f"\n{passed} passed, {len(results) - passed} failed. Evidence: {path}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
