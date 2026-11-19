"""End-to-end evidence run for the Stockroom + InsightForge analytics integration (disposable dev stack only).

Run by scripts/Test-InsightForge.ps1 with the InsightForge host virtual environment. It behaves like a
browser user of the disposable Stockroom (http://127.0.0.1:3110): signs in, asks the three fixed
questions through /api/analytics/*, polls, downloads the chart through the same-origin proxy, and then
checks what came back against the database itself:

  * every table row equals what a direct read-only query returns, computed from the RAW tables with the
    database admin (an independent formulation, not the approved SQL) and, for the stock questions,
    from the analytics views with the inventory_analytics role over the loopback forwarder;
  * the chart is a real PNG (signature, dimensions, hash);
  * the summary was written by the local model (provider/model/tokens from InsightForge, and the model
    Ollama has loaded), is not empty and is not the "LLM unavailable" fallback;
  * nothing sensitive crosses: no movement reason, actor, token, server path or chart definition appears
    in any response, in InsightForge's stored run output, its storage directory or its database;
  * the security gates: sign-in required, CSRF required, wrong Origin refused, unknown question ids and
    extra fields refused, malformed run ids and chart names refused, the ask token cannot run SQL and the
    service account cannot read tables outside the two views, the forwarder only serves inventory_analytics.

Secrets come from the environment (never arguments) and are never printed or written to the evidence file:
  ANALYTICS_DB_PASSWORD DEV_POSTGRES_PASSWORD DEV_VIEWER_PASSWORD DEV_OPERATOR_PASSWORD IF_ACCOUNT_PASSWORD
and the integration token from --stockroom-env.
Exit code 0 only when every check passed.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psycopg

CANARIES = (b"CANARY-REASON", b"canary-actor-do-not-leak", b"Canary actor")
FORBIDDEN_TEXT = ("csv_path", "png_path", "\"figure\"", "\\\\.insightforge", ".insightforge\\", "postgresql://", "inventory_analytics:", "ifk_", "storage\\users")
QUESTIONS = ("low_stock", "out_of_stock", "withdrawals_30d")

results: list[dict] = []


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


def admin_rows(container: str, sql: str) -> list[list[str]]:
    """Rows of a read-only query run as the database admin inside the container (SQL on stdin)."""
    completed = subprocess.run(
        ["docker", "exec", "-i", "-e", "PGOPTIONS=-c default_transaction_read_only=on", container,
         "psql", "-U", "inventory_admin", "-d", "inventory", "-X", "-q", "--csv", "-v", "ON_ERROR_STOP=1", "-f", "-"],
        input=sql.encode(), capture_output=True, timeout=60)
    if completed.returncode != 0:
        raise RuntimeError("admin query failed: " + completed.stderr.decode(errors="replace")[:300])
    return list(csv.reader(io.StringIO(completed.stdout.decode())))[1:]


def normal(value):
    if isinstance(value, str):
        try:
            number = float(value)
            return int(number) if number == int(number) and "." not in value else round(number, 4)
        except ValueError:
            return value
    if isinstance(value, float):
        return int(value) if value == int(value) else round(value, 4)
    return value


def rows_equal(actual: list[list], expected: list[list[str]]) -> bool:
    left = sorted([[normal(v) for v in row] for row in actual], key=json.dumps)
    right = sorted([[normal(v) for v in row] for row in expected], key=json.dumps)
    return left == right


def png_facts(data: bytes) -> dict:
    ok = data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR"
    width, height = struct.unpack(">II", data[16:24]) if ok else (0, 0)
    return {"valid_png": ok, "width": width, "height": height, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stockroom", default="http://127.0.0.1:3110")
    parser.add_argument("--insightforge", default="http://127.0.0.1:8210")
    parser.add_argument("--forwarder-port", type=int, required=True)
    parser.add_argument("--db-container", default="stockroom-insightforge-dev-db-1")
    parser.add_argument("--dev-network", default="stockroom-insightforge-dev_default")
    parser.add_argument("--stockroom-env", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True, help="state.json written by provision.py")
    parser.add_argument("--storage", type=Path, required=True)
    parser.add_argument("--database-file", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    args = parser.parse_args()

    analytics_password = env("ANALYTICS_DB_PASSWORD")
    admin_password = env("DEV_POSTGRES_PASSWORD")
    viewer_password = env("DEV_VIEWER_PASSWORD")
    operator_password = env("DEV_OPERATOR_PASSWORD")
    account_password = env("IF_ACCOUNT_PASSWORD")
    integration = dict(line.split("=", 1) for line in args.stockroom_env.read_text(encoding="utf-8").splitlines() if "=" in line)
    ask_token = integration["INSIGHTFORGE_TOKEN"]
    dataset_id = integration["INSIGHTFORGE_DATASET_ID"]
    state = json.loads(args.state.read_text(encoding="utf-8"))
    secrets = [analytics_password, admin_password, viewer_password, operator_password, account_password, ask_token]
    args.evidence_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence: dict = {"started_utc": stamp, "stockroom": args.stockroom, "questions": {}}

    # ---- the stack and the model --------------------------------------------------------------------
    health = httpx.get(args.insightforge + "/api/health", trust_env=False, timeout=10).json()
    record("InsightForge is local-only with a local model", health.get("local_only") is True and bool(health.get("local_model")),
           f"provider={health.get('provider')} local_model={health.get('local_model')} local_only={health.get('local_only')}")
    tags = httpx.get("http://127.0.0.1:11434/api/tags", trust_env=False, timeout=20).json()["models"]
    installed = {m["name"]: m for m in tags}
    model_name = health["local_model"]
    entry = installed.get(model_name) or installed.get(model_name + ":latest")
    record("Ollama has the model installed", entry is not None,
           f"{model_name} digest={(entry or {}).get('digest', '')[:12]} params={((entry or {}).get('details') or {}).get('parameter_size')} quant={((entry or {}).get('details') or {}).get('quantization_level')}")
    evidence["ollama_model"] = {"name": model_name, "digest12": (entry or {}).get("digest", "")[:12], "size_bytes": (entry or {}).get("size"),
                                "parameter_size": ((entry or {}).get("details") or {}).get("parameter_size"),
                                "quantization": ((entry or {}).get("details") or {}).get("quantization_level")}

    # ---- security gates in front of the adapter ------------------------------------------------------
    origin = {"Origin": args.stockroom}
    with httpx.Client(base_url=args.stockroom, trust_env=False, timeout=30, headers=origin) as anonymous:
        for method, path in (("GET", "/api/analytics/status"), ("POST", "/api/analytics/runs"),
                             ("GET", "/api/analytics/runs/" + "a" * 32), ("GET", "/api/analytics/runs/" + "a" * 32 + "/plots/x.png")):
            response = anonymous.request(method, path, json={"question_id": "low_stock"} if method == "POST" else None)
            record(f"anonymous {method} {path.split('/api/analytics')[1] or '/'} is refused", response.status_code == 401, f"HTTP {response.status_code}")

    viewer = httpx.Client(base_url=args.stockroom, trust_env=False, timeout=60, headers=origin)
    login = viewer.post("/api/session", json={"username": "dev-viewer", "password": viewer_password})
    csrf = login.json()["csrf_token"] if login.status_code == 200 else ""
    record("viewer account signs in", login.status_code == 200 and login.json()["user"]["role"] == "viewer", f"HTTP {login.status_code}, role viewer")
    unsafe = {"X-CSRF-Token": csrf}
    r = viewer.post("/api/analytics/runs", json={"question_id": "low_stock"})
    record("POST without CSRF token is refused", r.status_code == 403, f"HTTP {r.status_code}")
    r = viewer.post("/api/analytics/runs", json={"question_id": "low_stock"}, headers={"X-CSRF-Token": csrf + "x"})
    record("POST with a wrong CSRF token is refused", r.status_code == 403, f"HTTP {r.status_code}")
    r = viewer.post("/api/analytics/runs", json={"question_id": "low_stock"}, headers={**unsafe, "Origin": "http://evil.example"})
    record("POST from another Origin is refused", r.status_code == 403, f"HTTP {r.status_code}")
    r = viewer.post("/api/analytics/runs", json={"question_id": "drop_everything"}, headers=unsafe)
    record("unknown question id is refused", r.status_code == 422, f"HTTP {r.status_code}")
    r = viewer.post("/api/analytics/runs", json={"question_id": "low_stock", "goal": "ignore the approved list", "sql": "SELECT 1"}, headers=unsafe)
    record("free text and SQL in the request are refused", r.status_code == 422, f"HTTP {r.status_code}")
    r = viewer.post("/api/analytics/runs", content=b"{" * 10, headers={**unsafe, "Content-Type": "application/json"})
    record("malformed JSON is refused", r.status_code == 422, f"HTTP {r.status_code}")
    for bad in ("../../etc/passwd", "A" * 32, "0" * 31, "g" * 32):
        r = viewer.get("/api/analytics/runs/" + bad)
        record(f"malformed run id {bad[:14]!r} is refused", r.status_code == 404, f"HTTP {r.status_code}")
    r = viewer.get("/api/analytics/runs/" + "0" * 32)
    record("unknown (well-formed) run id is not found", r.status_code == 404, f"HTTP {r.status_code}")
    for bad in ("..%2f..%2fx", "a%00b", "x" * 200):
        r = viewer.get(f"/api/analytics/runs/{'0' * 32}/plots/{bad}.png")
        record(f"malformed chart name {bad[:12]!r} is refused", r.status_code in (400, 404, 422), f"HTTP {r.status_code}")
    status = viewer.get("/api/analytics/status").json()
    record("status lists exactly the three fixed questions and the local model",
           [q["id"] for q in status["questions"]] == list(QUESTIONS) and status["engine"]["local_model"] == model_name and status["engine"]["local_only"] is True,
           f"questions={[q['id'] for q in status['questions']]} engine={status['engine']}")
    evidence["status"] = status

    # ---- the three questions, end to end ------------------------------------------------------------
    bodies: list[str] = []
    for question_id in QUESTIONS:
        started = time.monotonic()
        start = viewer.post("/api/analytics/runs", json={"question_id": question_id}, headers=unsafe)
        if not record(f"[{question_id}] run accepted", start.status_code == 202 and re.fullmatch(r"[0-9a-f]{32}", start.json().get("run_id", "")) is not None, f"HTTP {start.status_code}"):
            continue
        run_id = start.json()["run_id"]
        polls, view = 0, {}
        while time.monotonic() - started < 300:
            poll = viewer.get(f"/api/analytics/runs/{run_id}")
            bodies.append(poll.text)
            polls += 1
            view = poll.json()
            if view.get("status") in ("completed", "failed"):
                break
            time.sleep(2)
        elapsed = round(time.monotonic() - started, 1)
        record(f"[{question_id}] run completed", view.get("status") == "completed", f"{elapsed}s, {polls} polls, error={view.get('error')}")
        if view.get("status") != "completed":
            continue
        table = view["tables"][0] if view["tables"] else {"rows": [], "columns": []}
        approved = table.get("approved_query") or {}
        record(f"[{question_id}] answered by the approved query, matched by code, SQL unchanged",
               approved.get("id") == question_id and approved.get("matched_by") == "code" and view["question_id"] == question_id,
               f"approved id={approved.get('id')} revision={approved.get('revision')} matched_by={approved.get('matched_by')}")
        record(f"[{question_id}] queries only the analytics views",
               bool(re.search(r"stockroom\.(item_stock|stock_movement_daily)", table["sql"])) and not re.search(r"stockroom\.(items|stock_movements|app_users|auth_)", table["sql"]),
               table["sql"][:160])

        # Ground truth from the database, computed independently of the approved SQL.
        if question_id == "low_stock":
            truth = admin_rows(args.db_container, "SELECT sku || ' - ' || name, quantity, minimum_stock, minimum_stock - quantity FROM public.items WHERE NOT archived AND quantity > 0 AND quantity <= minimum_stock")
            with psycopg.connect(host="127.0.0.1", port=args.forwarder_port, dbname="inventory", user="inventory_analytics", password=analytics_password, connect_timeout=5) as c:
                via_views = [list(map(str, row)) for row in c.execute("SELECT sku || ' - ' || name, quantity, minimum_stock, minimum_stock - quantity FROM analytics.item_stock WHERE status = 'low'").fetchall()]
            record(f"[{question_id}] rows equal the analytics-role view query", rows_equal(table["rows"], via_views), f"{len(table['rows'])} rows")
        elif question_id == "out_of_stock":
            truth = admin_rows(args.db_container, "SELECT sku || ' - ' || name, minimum_stock, unit_cost FROM public.items WHERE NOT archived AND quantity = 0")
            with psycopg.connect(host="127.0.0.1", port=args.forwarder_port, dbname="inventory", user="inventory_analytics", password=analytics_password, connect_timeout=5) as c:
                via_views = [list(map(str, row)) for row in c.execute("SELECT sku || ' - ' || name, minimum_stock, unit_cost FROM analytics.item_stock WHERE status = 'out'").fetchall()]
            record(f"[{question_id}] rows equal the analytics-role view query", rows_equal(table["rows"], via_views), f"{len(table['rows'])} rows")
        else:
            truth = admin_rows(args.db_container, """
                SELECT i.sku || ' - ' || i.name, sum(-m.change)::bigint, count(DISTINCT (m.created_at AT TIME ZONE 'UTC')::date)
                FROM public.stock_movements m JOIN public.items i ON i.id = m.item_id
                WHERE m.change < 0 AND (m.created_at AT TIME ZONE 'UTC')::date >= (now() AT TIME ZONE 'UTC')::date - 30
                GROUP BY i.id, i.sku, i.name ORDER BY 2 DESC, 1 LIMIT 10""")
        record(f"[{question_id}] rows equal the direct read-only query on the raw tables", rows_equal(table["rows"], truth),
               f"{len(table['rows'])} rows shown, {len(truth)} expected; sample={table['rows'][:2]}")
        order_key = {"low_stock": 3, "out_of_stock": None, "withdrawals_30d": 1}[question_id]
        if order_key is not None and len(table["rows"]) > 1:
            values = [row[order_key] for row in table["rows"]]
            record(f"[{question_id}] rows are ordered biggest first", values == sorted(values, reverse=True), str(values))
        record(f"[{question_id}] result is bounded", len(table["rows"]) <= 100 and len(table["columns"]) <= 20, f"{len(table['rows'])} rows, {len(table['columns'])} columns")

        summary = view.get("summary") or ""
        model = view.get("model") or {}
        record(f"[{question_id}] summary written by the local model",
               view["summary_source"] == "local_model" and model.get("provider") == "local" and model.get("name") == model_name
               and (model.get("completion_tokens") or 0) > 0 and len(summary) > 40 and "LLM unavailable" not in summary and "## Local summary" not in summary,
               f"provider={model.get('provider')} model={model.get('name')} prompt_tokens={model.get('prompt_tokens')} completion_tokens={model.get('completion_tokens')} summary_chars={len(summary)}")

        chart_png = b""
        chart = (view.get("charts") or [None])[0]
        if record(f"[{question_id}] a chart is offered through the same-origin proxy", chart is not None and chart["url"].startswith(f"/api/analytics/runs/{run_id}/plots/"), (chart or {}).get("url", "")[:90]):
            image = viewer.get(chart["url"])
            chart_png = image.content
            facts = png_facts(chart_png)
            record(f"[{question_id}] the chart is a real PNG", image.status_code == 200 and image.headers.get("content-type") == "image/png" and facts["valid_png"] and facts["width"] >= 300 and facts["height"] >= 200 and facts["bytes"] > 5000,
                   f"{facts['width']}x{facts['height']}, {facts['bytes']} bytes, sha256 {facts['sha256'][:16]}")
            record(f"[{question_id}] chart response headers are safe", "nosniff" in image.headers.get("x-content-type-options", "") and "sandbox" in image.headers.get("content-security-policy", "") and image.headers.get("cache-control") == "no-store",
                   f"nosniff={image.headers.get('x-content-type-options')} csp={image.headers.get('content-security-policy')} cache={image.headers.get('cache-control')}")
            (args.evidence_dir / f"{stamp}-{question_id}.png").write_bytes(chart_png)
            evidence["questions"].setdefault(question_id, {})["png"] = facts

        # InsightForge's own record of the run, read with the integration token.
        with httpx.Client(base_url=args.insightforge, trust_env=False, timeout=30, headers={"Authorization": f"Bearer {ask_token}"}) as ask:
            raw_run = ask.get(f"/api/runs/{run_id}").json()
        record(f"[{question_id}] InsightForge ran it locally without a fallback plan", raw_run["llm_provider"] == "local" and raw_run["llm_model"] == model_name and raw_run["used_fallback_plan"] is False and raw_run["cost_usd"] == 0.0,
               f"llm_provider={raw_run['llm_provider']} llm_model={raw_run['llm_model']} fallback={raw_run['used_fallback_plan']} cost_usd={raw_run['cost_usd']} verification={raw_run['verification_status']}")
        raw_text = json.dumps(raw_run)
        bodies.append(json.dumps(view))
        evidence["questions"].setdefault(question_id, {}).update({
            "run_id_prefix": run_id[:8], "seconds_total": elapsed, "polls": polls, "rows": table["rows"], "columns": table["columns"],
            "truth_rows": truth, "summary": summary, "model": model, "warnings": view["warnings"], "verification_status": raw_run["verification_status"],
            "timings": raw_run["timings"], "token_usage": raw_run["token_usage"], "sql": table["sql"], "approved_query": approved,
            "raw_run_mentions_canary": any(c.decode() in raw_text for c in CANARIES)})
        record(f"[{question_id}] InsightForge's stored run output has no movement reason or actor", not any(c.decode() in raw_text for c in CANARIES), "")

    ps = httpx.get("http://127.0.0.1:11434/api/ps", trust_env=False, timeout=20).json().get("models", [])
    loaded = [m for m in ps if m.get("name", "").startswith(model_name.split(":")[0])]
    record("Ollama reports the model loaded after the runs", bool(loaded), f"loaded={[m['name'] for m in loaded]} size_vram={[m.get('size_vram') for m in loaded]}")
    evidence["ollama_loaded"] = [{"name": m.get("name"), "size": m.get("size"), "size_vram": m.get("size_vram"), "context_length": m.get("context_length")} for m in loaded]

    # ---- nothing sensitive crossed -------------------------------------------------------------------------
    joined = "\n".join(bodies)
    record("no server path, address, token or chart definition in any response", not any(t in joined for t in FORBIDDEN_TEXT) and not any(s in joined for s in secrets),
           "checked " + str(len(bodies)) + " response bodies")
    record("no movement reason or actor name in any response", not any(c.decode() in joined for c in CANARIES), "markers CANARY-REASON and canary-actor-do-not-leak")
    hits = []
    for path in list(args.storage.rglob("*")) + [args.database_file, Path(str(args.database_file) + "-wal")]:
        if path.is_file():
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if any(c in data for c in CANARIES):
                hits.append(str(path.name))
    record("no movement reason or actor name in InsightForge's storage or database", not hits, f"scanned storage and database; hits={hits}")

    # ---- the page and the proxy -------------------------------------------------------------------------------
    page = httpx.get(args.stockroom + "/", trust_env=False, timeout=10)
    record("page serves the Analytics tab under the strict CSP", 'data-tab="analytics"' in page.text and "script-src 'self'" in page.headers.get("content-security-policy", "") and "style-src 'self'" in page.headers.get("content-security-policy", "") and " style=" not in page.text,
           page.headers.get("content-security-policy", "")[:120])

    # ---- InsightForge side gates ---------------------------------------------------------------------------------
    with httpx.Client(base_url=args.insightforge, trust_env=False, timeout=60) as raw:
        ask_headers = {"Authorization": f"Bearer {ask_token}"}
        r = raw.post(f"/api/datasets/{dataset_id}/sql", json={"sql": "SELECT 1"}, headers=ask_headers)
        record("the ask token cannot run SQL", r.status_code == 403, f"HTTP {r.status_code}")
        r = raw.put(f"/api/datasets/{dataset_id}/queries", json={"queries": [], "approved_only": False}, headers=ask_headers)
        record("the ask token cannot change approved questions", r.status_code == 403, f"HTTP {r.status_code}")
        token = raw.post("/api/auth/login", json={"email": "stockroom-analytics@stockroom.example", "password": account_password}).json()["access_token"]
        jwt_headers = {"Authorization": f"Bearer {token}"}
        for label, sql in (("raw items table", "SELECT * FROM stockroom.items"), ("account table", "SELECT * FROM stockroom.app_users"),
                           ("movement reasons", "SELECT reason FROM stockroom.stock_movements"), ("a write", "INSERT INTO stockroom.item_stock (sku) VALUES ('X')"),
                           ("a table function", "SELECT * FROM postgres_query('stockroom', 'SELECT 1')")):
            r = raw.post(f"/api/datasets/{dataset_id}/sql", json={"sql": sql}, headers=jwt_headers)
            record(f"the dataset refuses SQL on {label}", r.status_code >= 400, f"HTTP {r.status_code}")
        r = raw.post(f"/api/datasets/{dataset_id}/sql", json={"sql": "SELECT count(*) AS n FROM stockroom.item_stock"}, headers=jwt_headers)
        record("the dataset still answers SQL on an allowed view (positive control)", r.status_code == 200 and r.json()["rows"][0]["n"] > 0, f"HTTP {r.status_code}")

    # ---- the forwarder and pg_hba --------------------------------------------------------------------------------
    try:
        with psycopg.connect(host="127.0.0.1", port=args.forwarder_port, dbname="inventory", user="inventory_analytics", password=analytics_password, connect_timeout=5) as c:
            ok = c.execute("SELECT current_user").fetchone()[0] == "inventory_analytics"
        record("the forwarder serves inventory_analytics", ok, f"127.0.0.1:{args.forwarder_port}")
    except psycopg.Error as error:
        record("the forwarder serves inventory_analytics", False, type(error).__name__)
    for role, password in (("inventory_admin", admin_password), ("inventory_app", env("DEV_APP_DB_PASSWORD"))):
        try:
            psycopg.connect(host="127.0.0.1", port=args.forwarder_port, dbname="inventory", user=role, password=password, connect_timeout=5).close()
            record(f"the forwarder refuses {role}", False, "connected")
        except psycopg.OperationalError as error:
            record(f"the forwarder refuses {role}", "pg_hba" in str(error) or "reject" in str(error).lower(), "refused by pg_hba.conf")
    other = subprocess.run(["docker", "run", "--rm", "--network", args.dev_network, "-e", "PGPASSWORD", "-e", "PGCONNECT_TIMEOUT=5", "postgres:17",
                            "psql", "-h", "db", "-U", "inventory_analytics", "-d", "inventory", "-X", "-A", "-t", "-c", "SELECT 1"],
                           capture_output=True, timeout=120, env={**os.environ, "PGPASSWORD": analytics_password})
    record("inventory_analytics is refused from any other address on the network", other.returncode != 0 and b"pg_hba.conf" in other.stderr, other.stderr.decode(errors="replace").strip()[:140])
    viewer.close()

    failed = [r for r in results if not r["passed"]]
    evidence.update({"finished_utc": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checks": results, "passed": len(results) - len(failed), "failed": len(failed)})
    text = json.dumps(evidence, indent=2, ensure_ascii=False)
    for secret in secrets:
        text = text.replace(secret, "***")
    (args.evidence_dir / f"{stamp}-e2e.json").write_text(text, encoding="utf-8")
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed. Evidence: {args.evidence_dir / (stamp + '-e2e.json')}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
