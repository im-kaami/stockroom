"""Opt-in schema-only evaluation; no product settings or inventory writes.

audit/rescore are offline. discover/run require --confirm-cloud. A run needs an
unchanged successful audit receipt for prior human inspection. This bypasses
runs.py admission, cost reservation and model catalog, not its agent. Normal
evidence excludes prompts, summaries, row values, credentials and URIs.

A case that exhausts only its per-case cap is recorded as budget-limited and the run
continues; global request/token limits and privacy stops still end the run. `run
--resume-evidence` runs only cases without a record, after vetting a prior run file and
counting its spend against the original total limits (no repeated discovery).
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import re
import sys
import time
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from decimal import Decimal
from urllib.parse import quote


MODEL = "gemini-3.8-flash"
CASE_IDS = (
    "distinct_items_withdrawn_7d", "low_stock_and_withdrawn_30d",
    "heldout_top3_net_increase_september", "heldout_value_of_low_stock",
    "control_most_withdrawn_yesterday", "control_items_received_week",
    "withdrawn_last_30_days", "out_of_stock_count", "most_withdrawn_90d",
)
ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / ".insightforge" / "evidence"
DEFINITION = Path(__file__).with_name("experience-definition.json")
ALLOWED_TABLES = {"stockroom.item_stock", "stockroom.stock_movement_daily"}
STATUS_LITERALS = {"out", "low", "in", "archived"}
SCALAR_ALIASES = {
    "distinct_items_withdrawn_7d": ("distinct_items", "distinct_items_withdrawn", "items_withdrawn", "item_count", "count"),
    "control_items_received_week": ("distinct_items", "distinct_items_received", "items_received", "item_count", "count"),
    "heldout_value_of_low_stock": ("total_stock_value", "stock_value", "low_stock_value", "total_value"),
    "withdrawn_last_30_days": ("units_withdrawn", "total_issues", "total_withdrawn", "issues", "sum"),
    "out_of_stock_count": ("out_of_stock_count", "out_of_stock_items", "item_count", "count"),
}
PAIR_ALIASES = {
    "heldout_top3_net_increase_september": ("net_increase", "net_change", "total_net", "net_stock_change", "net"),
    "control_most_withdrawn_yesterday": ("units_withdrawn", "total_issues", "total_withdrawn", "issues", "units"),
    "most_withdrawn_90d": ("units_withdrawn", "total_issues", "total_withdrawn", "issues", "units"),
}

LIMITS = {"requests": 40, "tokens": 250000, "case_calls": 4, "case_tokens": 20000, "output_tokens": 2048}
# Prior (error, stop_reason) outcomes a resume may continue after; privacy/provider/inventory stops need a human.
RESUMABLE_STOPS = {(None, None), ("SafetyStop", "outbound_budget_blocked")}
# Exact IDs only; no alias, prefix, suffix or case substitution. MODEL stays the default; any other entry
# needs an explicit --model and runs only its TRIAL_PROFILES entry (fixed cases, stricter totals, no resume).
ALLOWED_MODELS = (MODEL, "gemini-4-hydrogen")
# requests = 12 generation requests (3 cases x 4 per-case calls) + 1 discovery; tokens = 3 x per-case cap.
# Per-case caps and the 2048 output cap are identical to the default run.
TRIAL_PROFILES = {
    "gemini-4-hydrogen": {
        "case_ids": ("heldout_top3_net_increase_september", "control_most_withdrawn_yesterday",
                     "heldout_value_of_low_stock"),
        "limits": {"requests": 13, "tokens": 60000, "case_calls": 4, "case_tokens": 20000, "output_tokens": 2048},
    },
}


class SafetyStop(BaseException):
    """Escape product Exception fallbacks; never serialize original exceptions."""


class CaseBudgetStop(SafetyStop):
    """Only the per-case cap was reached: the case is budget-limited and the run continues.

    Subclasses SafetyStop so any code that treats SafetyStop as fatal stays fail-closed;
    the case loop is the single place that catches this subtype first.
    """


class PromptCaptured(BaseException):
    pass


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, default=str, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def error_code(error: BaseException) -> str:
    name = type(error).__name__
    return name if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,79}", name) else "Error"


def content_texts(value):
    if isinstance(value, str):
        yield unicodedata.normalize("NFKC", value).casefold()
    elif isinstance(value, dict):
        for nested in value.values():
            yield from content_texts(nested)
    elif isinstance(value, (tuple, list)):
        for nested in value:
            yield from content_texts(nested)


class LeakScanner:
    def __init__(self, literals=(), secrets=()):
        self.literals = {unicodedata.normalize("NFKC", str(value)).casefold()
                         for value in literals if value is not None and str(value).strip()
                         and str(value).casefold() not in STATUS_LITERALS}
        self.secrets = {str(value).casefold() for value in secrets if value}

    def inspect(self, value) -> dict:
        texts = list(content_texts(value))
        literal_hits = sum(any(needle in text for text in texts) for needle in self.literals)
        secret_hits = sum(any(needle in text for text in texts) for needle in self.secrets)
        uri = any(re.search(r"[a-z][a-z0-9+.-]*://", text) for text in texts)
        return {"passed": not (literal_hits or secret_hits or uri),
                "literal_hits": literal_hits, "secret_hits": secret_hits, "uri_hits": int(uri)}

    def require(self, value):
        if not self.inspect(value)["passed"]:
            raise SafetyStop("prompt_leak_blocked")


class CaptureClient:
    def __init__(self, scanner):
        self.scanner = scanner
        self.messages = []
        self.offline = False

    def chat(self, messages, **kwargs):
        self.messages.append(json.loads(json.dumps(messages)))
        self.scanner.require([message.get("content", "") for message in messages])
        raise PromptCaptured()

    def chat_json(self, messages, **kwargs):
        return self.chat(messages, **kwargs)


@dataclass
class OutboundGuard:
    scanner: LeakScanner
    discovery_requests: int = 0
    requests: int = 0
    reserved_tokens: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    unknown_usage_requests: int = 0
    case_requests: int = 0
    case_tokens: int = 0
    receipts: list = field(default_factory=list)
    limits: dict = field(default_factory=lambda: dict(LIMITS))

    def begin_case(self):
        self.case_requests = self.case_tokens = 0

    def send(self, original, messages, temperature, options):
        self.scanner.require([message.get("content", "") for message in messages])
        capped = dict(options)
        for key in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
            if key in capped:
                capped[key] = min(int(capped[key]), 2048)
        if not any(key in capped for key in ("max_tokens", "max_completion_tokens", "max_output_tokens")):
            capped["max_tokens"] = 2048
        reservation = len(json.dumps(messages, ensure_ascii=False).encode("utf-8")) + 2048 + 1024
        if (self.requests + self.discovery_requests >= self.limits["requests"] or
                self.reserved_tokens + reservation > self.limits["tokens"]):
            raise SafetyStop("outbound_budget_blocked")
        if self.case_requests >= self.limits["case_calls"] or self.case_tokens + reservation > self.limits["case_tokens"]:
            raise CaseBudgetStop("case_budget_exhausted")
        self.requests += 1
        self.case_requests += 1
        self.reserved_tokens += reservation
        self.case_tokens += reservation
        receipt = {"prompt_sha256": digest(messages), "reserved_tokens_upper": reservation,
                   "output_cap": 2048, "usage_known": False}
        self.receipts.append(receipt)
        self.unknown_usage_requests += 1
        response = original(messages, temperature, capped)
        usage = getattr(response, "usage", None)
        if usage is not None:
            prompt = int(getattr(usage, "prompt_tokens", 0) or 0)
            completion = int(getattr(usage, "completion_tokens", 0) or 0)
            total = int(getattr(usage, "total_tokens", 0) or 0)
            completion = max(completion, total - prompt)
            if prompt or completion:
                self.prompt_tokens += prompt
                self.completion_tokens += completion
                self.unknown_usage_requests -= 1
                receipt.update(usage_known=True, prompt_tokens=prompt, completion_tokens=completion)
                if prompt + completion > reservation:
                    raise SafetyStop("provider_exceeded_token_reservation")
        return response


def canonical(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (float, int, Decimal)):
        return str(Decimal(str(value)).normalize())
    if isinstance(value, (dt.date, dt.datetime)):
        return value.isoformat()
    return str(value)


def row_bag(rows):
    return Counter(tuple(canonical(value) for value in row) for row in rows)


def period_ok(case_id, sql: str) -> bool:
    """Prove day windows conservatively; alias tolerance must not erase periods."""
    from sqlglot import exp, parse_one
    try:
        tree = parse_one(sql, read="duckdb")
        if tree.find(exp.Or) or any(tree.find(kind) for kind in (exp.Union, exp.Except, exp.Intersect)):
            return False
        if any(node.find(exp.Column) and any(column.name.lower() == "day" for column in node.find_all(exp.Column))
               for node in tree.find_all(exp.Not)):
            return False
        for group in tree.find_all(exp.Group):
            if any(column.name.lower() in ("day", "date") for column in group.find_all(exp.Column)):
                return False
        day_conditions = []
        for node in tree.walk():
            if isinstance(node, (exp.GTE, exp.GT, exp.LT, exp.LTE, exp.EQ, exp.Between)):
                if any(column.name.lower() == "day" for column in node.find_all(exp.Column)):
                    if node.find_ancestor(exp.Where) is None:
                        return False
                    text = node.sql(dialect="duckdb").lower()
                    text = re.sub(r'\b[a-z_][a-z_0-9]*\.day\b', 'day', text).replace('"', '')
                    text = re.sub(r"cast\('([^']+)' as date\)", r"'\1'", text)
                    text = text.replace("current_date()", "current_date")
                    text = re.sub(r"interval '(\d+)' day", r"interval \1 day", text)
                    day_conditions.append(text)
        windows = {"distinct_items_withdrawn_7d": 7, "control_items_received_week": 7,
                   "low_stock_and_withdrawn_30d": 30, "withdrawn_last_30_days": 30,
                   "most_withdrawn_90d": 90}
        if case_id in windows:
            return day_conditions == [f"day >= current_date - interval {windows[case_id]} day"]
        if case_id == "control_most_withdrawn_yesterday":
            return day_conditions in (
                ["day = current_date - interval 1 day"],
                ["day = cast(current_timestamp at time zone 'utc' as date) - 1"],
                ["day = cast(current_timestamp at time zone 'utc' as date) - interval 1 day"],
            )
        if case_id == "heldout_top3_net_increase_september":
            return sorted(day_conditions) == sorted(["day >= '2026-09-01'", "day < '2026-10-01'"])
        return not day_conditions
    except Exception:
        return False


def score(case, columns, rows, sql, today, identities) -> dict:
    case_id = case["id"]
    shape = "set" if case_id == "low_stock_and_withdrawn_30d" else ("pair" if case_id in PAIR_ALIASES else "scalar")
    canonical_columns = (["sku"] if shape == "set" else
                         ["sku", PAIR_ALIASES[case_id][0]] if shape == "pair" else [SCALAR_ALIASES[case_id][0]])
    result = {"strict": False, "tolerant": False, "reason": "column_shape_mismatch",
              "rows_count": len(rows), "rows_sha256": digest(rows), "date_offset_days": None}
    if len(columns) != len(set(columns)) or any(set(row) != set(columns) for row in rows):
        return {**result, "reason": "duplicate_or_missing_columns"}
    if not period_ok(case_id, sql):
        return {**result, "reason": "period_or_grouping_not_proven"}
    names = {column.lower(): column for column in columns}
    if len(names) != len(columns):
        return {**result, "reason": "ambiguous_columns"}
    key_names = [names[name] for name in ("sku", "item", "item_code", "product_code") if name in names]
    metric_aliases = PAIR_ALIASES.get(case_id, SCALAR_ALIASES.get(case_id, ()))
    metric_names = [names[name] for name in metric_aliases if name in names]
    if shape != "scalar" and len(key_names) != 1:
        return result
    if shape != "set" and len(metric_names) != 1:
        return result
    selected = key_names + metric_names
    extras = set(columns) - set(selected)
    permitted_extras = {"name"} if shape != "scalar" else set()
    if case_id == "most_withdrawn_90d":
        permitted_extras.add("days_with_withdrawals")
    if {name.lower() for name in extras} - permitted_extras:
        return result
    projected = []
    for row in rows:
        values = []
        if key_names:
            raw = str(row[key_names[0]])
            sku = raw if raw in identities else next((key for key, name in identities.items()
                                                      if raw == key + " - " + name), None)
            if sku is None:
                return {**result, "reason": "unknown_item_identity"}
            if "name" in names and str(row[names["name"]]) != identities[sku]:
                return {**result, "reason": "item_name_mismatch"}
            values.append(sku)
        if metric_names:
            value = row[metric_names[0]]
            try:
                value = None if value is None else Decimal(str(value))
                if value is not None and not value.is_finite():
                    raise ValueError()
            except Exception:
                return {**result, "reason": "non_numeric_metric"}
            if case_id == "heldout_value_of_low_stock" and value is not None:
                value = value.quantize(Decimal("0.01"))
            values.append(value)
        projected.append(tuple(values))
    if shape != "scalar" and len({row[0] for row in projected}) != len(projected):
        return {**result, "reason": "duplicate_item_group"}
    if shape == "scalar" and len(projected) != 1:
        return {**result, "reason": "scalar_requires_one_row"}
    for offset in (0, 1, -1):
        expected = case["ref"](today + dt.timedelta(days=offset))
        if row_bag(projected) == row_bag(expected):
            strict_rows = [tuple(row[column] for column in canonical_columns) for row in rows] if columns == canonical_columns else []
            result.update(tolerant=True, strict=offset == 0 and columns == canonical_columns and row_bag(strict_rows) == row_bag(expected),
                          reason="reference_match" if offset == 0 else "reference_match_adjacent_date",
                          date_offset_days=offset, reference_count=len(expected), reference_sha256=digest(expected))
            return result
    return {**result, "reason": "independent_reference_mismatch"}


def safe_sql(sql, scanner):
    if not scanner.inspect(sql)["passed"]:
        return {"sql": None, "sql_sha256": digest(sql), "sql_redacted": True}
    return {"sql": sql, "sql_sha256": digest(sql), "sql_redacted": False}


def clean_environment():
    for key in list(os.environ):
        if (key.startswith("LLM_") or key in {"LOCAL_ONLY", "CLOUD_MODELS", "OPENAI_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY",
                                                 "GOOGLE_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_BASE_URL", "GOOGLE_APPLICATION_CREDENTIALS"}):
            os.environ.pop(key, None)


def source_hashes(backend):
    paths = ["core/agent.py", "core/planner.py", "core/llm.py", "core/llm_budget.py", "core/privacy.py",
             "core/summarizer.py", "core/catalog.py", "core/executor.py", "services/runs.py", "config.py"]
    return {name: file_hash(backend / "insightforge" / name) for name in paths} | {
        "harness": file_hash(Path(__file__)), "reference_helpers": file_hash(Path(__file__).with_name("verify_experience.py"))}


def settings_from_dotenv(backend):
    from insightforge.config import Settings
    clean_environment()
    return Settings(_env_file=backend / ".env").model_copy(update={
        "llm_sdk_retries": 0, "llm_timeout_seconds": 60, "llm_max_output_tokens": 2048,
        "llm_reasoning_effort": "low"})


def configured_client(settings, model=MODEL):
    from insightforge.core.llm import _cloud_client, provider_api_key, resolved_model
    if model not in ALLOWED_MODELS:
        raise SafetyStop("model_not_allowlisted")
    if model == MODEL:
        configured = ((settings.llm_provider == "gemini" and resolved_model(settings) == MODEL) or
                      f"gemini:{MODEL}" in settings.cloud_models)
    else:
        # Explicit --model on the exact allowlist is the authorization; live app settings are neither
        # consulted for the model nor changed. The Gemini provider/key must still be the app's own.
        configured = settings.llm_provider == "gemini"
    key = provider_api_key(settings, "gemini")
    if not configured or not key or not key.strip() or key.lower() in {"not-needed", "test", "dummy", "changeme"}:
        raise SafetyStop("exact_model_or_credentials_not_configured")
    return _cloud_client(settings, "gemini", model)


def discover(client, scanner, model=MODEL):
    if model not in ALLOWED_MODELS:
        raise SafetyStop("model_not_allowlisted")
    listing = client.client.models.list()
    ids = []
    for item in listing.data:
        model_id = getattr(item, "id", "")
        if re.fullmatch(r"[A-Za-z0-9_./:-]{1,160}", model_id) and scanner.inspect(model_id)["secret_hits"] == 0:
            ids.append(model_id)
    # Gemini lists canonical "models/<id>"; accept only the exact bare ID or that exact prefix.
    # No alias, suffix, version or case substitution; generation keeps using the bare model ID.
    exact = model in ids or f"models/{model}" in ids
    return {"model_ids": sorted(set(ids)), "exact_model_available": exact,
            "discovery_requests": 1, "pagination_followed": False}


class CachedExtensionConnection:
    def __init__(self, inner):
        self.inner = inner

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def execute(self, sql, *args, **kwargs):
        if sql.strip().upper() == "INSTALL POSTGRES":
            return self.inner.execute("LOAD postgres")
        if re.match(r"\s*(INSTALL|FORCE\s+INSTALL)\b", sql, re.I):
            raise SafetyStop("extension_download_forbidden")
        return self.inner.execute(sql, *args, **kwargs)


def make_catalog(port, password):
    from insightforge.core.catalog import DataCatalog
    catalog = DataCatalog(memory_limit="512MB", threads=2, temp_limit="128MB")
    try:
        catalog.connection.execute("SET autoinstall_known_extensions=false")
        catalog.connection.execute("SET autoload_known_extensions=false")
        installed = catalog.connection.execute(
            "SELECT installed FROM duckdb_extensions() WHERE extension_name = 'postgres_scanner'").fetchone()
        if not installed or not installed[0]:
            raise SafetyStop("postgres_extension_not_cached_no_download_attempted")
        catalog.connection.execute("LOAD postgres")
        catalog.connection = CachedExtensionConnection(catalog.connection)
        uri = f"postgresql://inventory_analytics:{quote(password, safe='')}@127.0.0.1:{port}/inventory"
        catalog.attach("stockroom", uri, "postgres", schema="analytics", allow={"item_stock", "stock_movement_daily"})
        catalog.lock()
        if set(catalog.table_names()) != ALLOWED_TABLES:
            raise SafetyStop("catalog_scope_mismatch")
        return catalog
    except BaseException:
        catalog.close()
        raise


def agent_run(client, catalog, case, definition):
    from insightforge.core.agent import InsightForgeAgent
    from insightforge.core.llm_budget import BudgetedLLM, LLMBudget
    from insightforge.core.queries import ApprovedQuery
    from insightforge.core.relationships import Relationship
    from insightforge.core.schema import DatasetNotes
    budgeted = BudgetedLLM(client, LLMBudget(4, 20_000, 2048, deadline=time.monotonic() + 240))
    agent = InsightForgeAgent(budgeted, privacy_mode="schema_only", schema_sample_rows=0,
                             artifact_dir=None, render_png=False, sandbox=None, query_timeout=30,
                             local_llm=None)
    result = agent.run(case["goal"], catalog, memory=None, mode="quick", allow_clarification=False,
                       notes=DatasetNotes.model_validate(definition["notes"]),
                       relationships=[Relationship.model_validate(value) for value in definition["relationships"]],
                       queries=[ApprovedQuery.model_validate({**value, "approved": True}) for value in definition["queries"]],
                       approved_only=False, value_index=False)
    return result, budgeted.usage


def fingerprint(container):
    from verify_experience import inventory_fingerprint
    raw = inventory_fingerprint(container)
    return {key: raw[key] for key in ("items", "movements", "items_md5", "movements_md5", "app_users")}


def audit(catalog, cases, definition, scanner, prompt_path=None):
    receipts, local_prompts = [], []
    for case in cases:
        capture = CaptureClient(scanner)
        unsupported = case["kind"].endswith("unsupported")
        record = {"id": case["id"], "unsupported": unsupported}
        try:
            result, _ = agent_run(capture, catalog, case, definition)
            table_count = sum(artifact.type == "table" for artifact in result.artifacts)
            record.update(refused=bool(result.refusal), tables=table_count,
                          passed=(bool(result.refusal) and table_count == 0 and not capture.messages)
                          if unsupported else bool(table_count))
        except PromptCaptured:
            record.update(passed=not unsupported and case["kind"] != "approved-exact", captured=True)
        except BaseException as error:
            record.update(passed=False, error=error_code(error))
        record["captured_prompts"] = len(capture.messages)
        record["requests"] = 0
        record["prompt_sha256"] = [digest(messages) for messages in capture.messages]
        record["leak_checks"] = [scanner.inspect([message.get("content", "") for message in messages]) for messages in capture.messages]
        record["passed"] = record["passed"] and all(check["passed"] for check in record["leak_checks"])
        receipts.append(record)
        local_prompts.append({"id": case["id"], "messages": capture.messages})
    if prompt_path:
        prompt_path.write_text(json.dumps(local_prompts, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"cases": receipts, "passed": all(record["passed"] for record in receipts),
            "unsupported_count": sum(record["unsupported"] for record in receipts), "requests": 0}


def extra_column_diagnostic(case, columns, rows, sql, today, identities):
    """Informational only: would the unchanged scorer pass if only surplus columns were dropped?

    Returns None unless the original score failed on column shape. Never alters or feeds the
    original strict/tolerant fields; no names, rows or values are reported, only a flag and counts.
    """
    case_id = case["id"]
    base = score(case, columns, rows, sql, today, identities)
    if base["tolerant"] or base["reason"] != "column_shape_mismatch":
        return None
    shape = "set" if case_id == "low_stock_and_withdrawn_30d" else ("pair" if case_id in PAIR_ALIASES else "scalar")
    names = {column.lower(): column for column in columns}
    key_names = [names[name] for name in ("sku", "item", "item_code", "product_code") if name in names]
    metric_aliases = PAIR_ALIASES.get(case_id, SCALAR_ALIASES.get(case_id, ()))
    metric_names = [names[name] for name in metric_aliases if name in names]
    if (shape != "scalar" and len(key_names) != 1) or (shape != "set" and len(metric_names) != 1):
        return {"informational_only": True, "extra_column_only": False, "reason": "no_unique_key_or_metric"}
    keep = key_names + metric_names
    extras = [column for column in columns if column not in keep]
    if not extras:
        return {"informational_only": True, "extra_column_only": False, "reason": "no_extra_columns"}
    shadow = score(case, keep, [{column: row[column] for column in keep} for row in rows], sql, today, identities)
    return {"informational_only": True, "extra_column_only": bool(shadow["tolerant"]),
            "extra_column_count": len(extras), "shadow_reason": shadow["reason"],
            "shadow_tolerant": bool(shadow["tolerant"]), "shadow_strict": bool(shadow["strict"])}


def table_score(case, table, today, identities, scanner):
    sql = table.get("sql") or ""
    columns, rows = table.get("columns") or [], table.get("rows") or []
    record = {"id": case["id"], **score(case, columns, rows, sql, today, identities), **safe_sql(sql, scanner)}
    try:
        diagnostic = extra_column_diagnostic(case, columns, rows, sql, today, identities)
    except Exception:
        diagnostic = None
    if diagnostic is not None:
        record["extra_column_diagnostic"] = diagnostic
    return record


def rescore(path, catalog, cases, today, identities, scanner):
    data = json.loads(path.read_text(encoding="utf-8"))
    by_id = {case["id"]: case for case in cases if case["id"] in CASE_IDS}
    records = data.get("questions", data.get("cases", []))
    output = []
    for record in records:
        case = by_id.get(record.get("id"))
        if case is None:
            continue
        sql = record.get("model_sql") or record.get("sql")
        if not sql:
            output.append({"id": case["id"], "strict": False, "tolerant": False, "reason": "no_replayable_sql"})
            continue
        try:
            from insightforge.core.sql_guard import guard_sql
            bounded_sql = guard_sql(sql, default_limit=10000)
            frame = catalog.query(bounded_sql, timeout_seconds=30, max_bytes=4_000_000)
            output.append(table_score(case, {"sql": sql, "columns": list(frame.columns),
                                              "rows": frame.to_dict(orient="records")}, today, identities, scanner))
        except BaseException as error:
            output.append({"id": case["id"], "strict": False, "tolerant": False,
                           "reason": "replay_failed", "error": error_code(error), **safe_sql(sql, scanner)})
    return {"source_sha256": file_hash(path), "cases": output, "requests": 0,
            "reference_date": today.isoformat(), "historical_rows_replayed_at_current_snapshot": True}


def require_ignored_evidence_path(resolved):
    if EVIDENCE.resolve() not in resolved.parents:
        raise SafetyStop("evidence_path_must_be_ignored_local_directory")
    import subprocess
    check = subprocess.run(["git", "check-ignore", "--quiet", str(resolved)], cwd=ROOT, capture_output=True)
    if check.returncode != 0:
        raise SafetyStop("evidence_path_not_git_ignored")


def validate_output_path(path):
    resolved = path.resolve()
    require_ignored_evidence_path(resolved)
    if resolved.exists():
        raise SafetyStop("evidence_overwrite_forbidden")
    return resolved


def validate_input_path(path):
    resolved = path.resolve()
    require_ignored_evidence_path(resolved)
    if not resolved.is_file():
        raise SafetyStop("resume_evidence_not_found")
    return resolved


@dataclass
class ResumeState:
    """Spend and finished cases proven by a vetted prior run; counted against the original limits."""
    file: str
    sha256: str
    carried: list
    discovery: dict
    requests: int
    discovery_requests: int
    reserved_tokens: int
    prompt_tokens: int
    completion_tokens: int
    unknown_usage_requests: int
    attempts: list


def _count(value):
    return type(value) is int and value >= 0


def vet_resume(prior, file, sha256, *, definition_sha256, source_sha256, inventory, clock) -> ResumeState:
    """Accept a prior evidence file only if it provably describes the same run.

    Rejection reasons are fixed strings; nothing from the file is echoed.
    """
    def reject(reason):
        raise SafetyStop(f"resume_evidence_rejected_{reason}")

    if not isinstance(prior, dict) or prior.get("phase") != "run" or prior.get("model") != MODEL:
        reject("phase_or_model")
    if prior.get("limits") != LIMITS:
        reject("limits_changed")
    if prior.get("definition_sha256") != definition_sha256:
        reject("definition_changed")
    # The harness hash is excluded on purpose: this very fix changes it. Every product file must match.
    prior_sources, current_sources = prior.get("source_sha256"), source_sha256
    if (not isinstance(prior_sources, dict) or
            {k: v for k, v in prior_sources.items() if k != "harness"} !=
            {k: v for k, v in current_sources.items() if k != "harness"}):
        reject("sources_changed")
    if prior.get("inventory_unchanged") is not True or prior.get("inventory_after") != inventory:
        reject("inventory_changed")
    prior_clock = prior.get("clock")
    if (not isinstance(prior_clock, dict) or prior_clock.get("postgres_date") != clock["postgres_date"] or
            prior_clock.get("duckdb_date") != clock["duckdb_date"]):
        reject("reference_date_changed")
    stop = (prior.get("error"), prior.get("stop_reason"))
    if prior.get("fingerprint_error") or stop not in RESUMABLE_STOPS:
        reject("prior_stop_not_resumable")
    discovery = prior.get("discovery")
    if (not isinstance(discovery, dict) or discovery.get("exact_model_available") is not True or
            discovery.get("discovery_requests") != 1):
        reject("discovery")
    outbound = prior.get("outbound")
    if not isinstance(outbound, dict) or not isinstance(outbound.get("attempts"), list):
        reject("outbound_missing")
    attempts = outbound["attempts"]
    counters = {name: outbound.get(name) for name in ("requests", "reserved_tokens_upper", "prompt_tokens",
                                                      "completion_tokens", "unknown_usage_requests")}
    if not all(_count(value) for value in counters.values()):
        reject("outbound_counters")
    well_formed = all(isinstance(a, dict) and _count(a.get("reserved_tokens_upper")) and isinstance(a.get("usage_known"), bool)
                      and re.fullmatch(r"[0-9a-f]{64}", str(a.get("prompt_sha256"))) for a in attempts)
    if not well_formed:
        reject("attempt_receipts")
    known = [a for a in attempts if a["usage_known"]]
    if (len(attempts) != counters["requests"] or
            sum(a["reserved_tokens_upper"] for a in attempts) != counters["reserved_tokens_upper"] or
            len(attempts) - len(known) != counters["unknown_usage_requests"] or
            sum(int(a.get("prompt_tokens", 0)) for a in known) != counters["prompt_tokens"] or
            sum(int(a.get("completion_tokens", 0)) for a in known) != counters["completion_tokens"]):
        reject("outbound_inconsistent")
    if (counters["requests"] + 1 > LIMITS["requests"] or counters["reserved_tokens_upper"] > LIMITS["tokens"] or
            outbound.get("total_requests_including_discovery") != counters["requests"] + 1):
        reject("outbound_over_limit")
    records = prior.get("cases")
    if not isinstance(records, list) or not all(isinstance(r, dict) and r.get("id") in CASE_IDS and isinstance(r.get("reason"), str)
                                                  for r in records):
        reject("case_records")
    ids = [r["id"] for r in records]
    if len(ids) != len(set(ids)):
        reject("duplicate_case")
    if (sum(r.get("requests", 0) for r in records if _count(r.get("requests", 0))) > counters["requests"] or
            sum(r.get("reserved_tokens_upper", 0) for r in records if _count(r.get("reserved_tokens_upper", 0)))
            > counters["reserved_tokens_upper"]):
        reject("case_spend_exceeds_total")
    carried = [{**record, "carried_forward": True} for record in json.loads(json.dumps(records))]
    return ResumeState(file=file, sha256=sha256, carried=carried, discovery=dict(discovery),
                       requests=counters["requests"], discovery_requests=1,
                       reserved_tokens=counters["reserved_tokens_upper"], prompt_tokens=counters["prompt_tokens"],
                       completion_tokens=counters["completion_tokens"],
                       unknown_usage_requests=counters["unknown_usage_requests"], attempts=json.loads(json.dumps(attempts)))


def run_cases(cases, pending, guard, client, catalog, definition, today, identities, scanner, out):
    """Run each pending case once; a per-case cap marks it budget-limited and moves on.

    Any other SafetyStop (global limits, privacy, provider overspend) still ends the whole run.
    `out` receives each finished record immediately, so a later global stop keeps earlier results.
    """
    for case in cases:
        if case["id"] not in pending:
            continue
        guard.begin_case()
        calls_before = len(guard.receipts)
        try:
            result, usage = agent_run(client, catalog, case, definition)
            tables = [artifact for artifact in result.artifacts if artifact.type == "table"]
            record = table_score(case, tables[0].model_dump(), today, identities, scanner) if len(tables) == 1 else {
                "id": case["id"], "strict": False, "tolerant": False, "reason": "requires_one_table"}
            record["calls"] = usage.calls
            record["truncated"] = any(table.truncated for table in tables)
            if record["truncated"]:
                record.update(strict=False, tolerant=False, reason="truncated_result")
        except CaseBudgetStop:
            record = {"id": case["id"], "strict": False, "tolerant": False, "reason": "case_budget_exhausted",
                      "budget_limited": True, "calls": guard.case_requests}
        except SafetyStop:
            raise
        except Exception as error:
            record = {"id": case["id"], "strict": False, "tolerant": False,
                      "reason": "agent_failed", "error": error_code(error)}
        record.update(requests=guard.case_requests, reserved_tokens_upper=guard.case_tokens,
                      prompts=guard.receipts[calls_before:])
        if case["kind"] == "approved-exact" and guard.case_requests:
            record.update(strict=False, tolerant=False, reason="approved_exact_used_http")
        out.append(record)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("audit", "discover", "run", "rescore"))
    parser.add_argument("--confirm-cloud", action="store_true")
    parser.add_argument("--backend", type=Path, default=Path("E:/InsightForgeAI/backend"))
    parser.add_argument("--forwarder-port", type=int, default=55440)
    parser.add_argument("--db-container", default="cloud-inventory-db-1")
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--audit-prompts", type=Path)
    parser.add_argument("--audit-evidence", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--resume-evidence", type=Path)
    parser.add_argument("--model", default=MODEL)
    args = parser.parse_args(argv)
    if args.model not in ALLOWED_MODELS:
        raise SafetyStop("model_not_allowlisted")
    trial = TRIAL_PROFILES.get(args.model)
    active_case_ids = trial["case_ids"] if trial else CASE_IDS
    active_limits = dict(trial["limits"] if trial else LIMITS)
    if args.phase in ("discover", "run") and not args.confirm_cloud:
        parser.error("discover/run require --confirm-cloud; no network request made")
    if args.phase == "run" and args.audit_evidence is None:
        parser.error("run requires --audit-evidence reviewed by the parent")
    if args.phase == "rescore" and args.input is None:
        parser.error("rescore requires --input")
    if args.audit_prompts and args.phase != "audit":
        parser.error("--audit-prompts is audit-only")
    if args.resume_evidence and args.phase != "run":
        parser.error("--resume-evidence is run-only")
    if args.resume_evidence and trial is not None:
        raise SafetyStop("trial_model_resume_forbidden")
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    evidence_path = validate_output_path(args.evidence or EVIDENCE / f"{stamp}-schema-only-{args.phase}.json")
    prompt_path = validate_output_path(args.audit_prompts) if args.audit_prompts else None
    if prompt_path == evidence_path:
        raise SafetyStop("prompt_and_evidence_paths_must_differ")
    resume_path = validate_input_path(args.resume_evidence) if args.resume_evidence else None
    if resume_path == evidence_path:
        raise SafetyStop("resume_and_evidence_paths_must_differ")
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    evidence = {"phase": args.phase, "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                "model": args.model, "repetitions": 1, "cost_usd": None, "cost_status": "unknown",
                "limits": dict(active_limits),
                "bypasses": ["runs.py admission", "cost reservation", "model catalog"],
                "definition_sha256": file_hash(DEFINITION), "passed": False}
    if trial is not None:
        evidence["trial_case_ids"] = list(active_case_ids)
    catalog = client = guard = before = resume = pending = None
    logging.disable(logging.CRITICAL)
    try:
        backend = args.backend.resolve()
        sys.path.insert(0, str(backend))
        sys.dont_write_bytecode = True
        evidence["source_sha256"] = source_hashes(backend)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            settings = settings_from_dotenv(backend)
            password = os.environ.get("ANALYTICS_DB_PASSWORD")
            if not password:
                raise SafetyStop("analytics_password_missing")
            secret_values = [password] + [value for name, value in settings.model_dump().items()
                                         if isinstance(value, str) and any(part in name for part in ("api_key", "secret", "password", "database_url"))]
            scanner = LeakScanner(secrets=secret_values)
            before = fingerprint(args.db_container)
            evidence["inventory_before"] = before
            if args.phase == "discover":
                client = configured_client(settings, args.model)
                evidence["discovery"] = {"discovery_requests": 1, "outcome": "unknown"}
                evidence["discovery"] = discover(client, scanner, args.model)
                evidence["passed"] = evidence["discovery"]["exact_model_available"]
            else:
                from verify_experience import Analytics, build_cases
                db = Analytics(args.forwarder_port, password)
                inventory = db.rows("SELECT sku, name, cost_currency FROM analytics.item_stock")
                scanner = LeakScanner([value for row in inventory for value in row], secret_values)
                identities = {str(row[0]): str(row[1]) for row in inventory}
                postgres_date, timezone = db.rows("SELECT current_date, current_setting('TimeZone')")[0]
                catalog = make_catalog(args.forwarder_port, password)
                duck_date, duck_timezone = catalog.connection.execute("SELECT current_date, current_setting('TimeZone')").fetchone()
                evidence["clock"] = {"postgres_date": postgres_date.isoformat(), "postgres_timezone": timezone,
                                     "duckdb_date": duck_date.isoformat(), "duckdb_timezone": duck_timezone,
                                     "utc_date": dt.datetime.now(dt.timezone.utc).date().isoformat(), "reference_tolerance_days": [-1, 0, 1]}
                definition = json.loads(DEFINITION.read_text(encoding="utf-8-sig"))
                all_cases = build_cases(db, postgres_date)
                cases = [case for case in all_cases if case["id"] in CASE_IDS or case["kind"].endswith("unsupported")]
                if {case["id"] for case in cases if case["id"] in CASE_IDS} != set(CASE_IDS):
                    raise SafetyStop("missing_required_case")
                if sum(case["kind"].endswith("unsupported") for case in cases) != 12:
                    raise SafetyStop("unsupported_case_count_changed")
                evidence["literal_count"] = len(scanner.literals)
                evidence["catalog"] = {"tables": sorted(ALLOWED_TABLES), "locked": True, "sample_rows": 0,
                                       "cached_extension_only": True, "value_index": False, "approved_only": False}
                if args.phase == "audit":
                    evidence["audit"] = audit(catalog, cases, definition, scanner, prompt_path)
                    evidence["passed"] = evidence["audit"]["passed"]
                elif args.phase == "rescore":
                    evidence["rescore"] = rescore(args.input, catalog, cases, duck_date, identities, scanner)
                    evidence["passed"] = True
                else:
                    prior = json.loads(args.audit_evidence.read_text(encoding="utf-8"))
                    if not (prior.get("phase") == "audit" and prior.get("passed") and
                            prior.get("definition_sha256") == evidence["definition_sha256"] and
                            prior.get("source_sha256") == evidence["source_sha256"] and prior.get("inventory_after") == before):
                        raise SafetyStop("audit_not_successful_or_inputs_changed")
                    evidence["reviewed_audit_sha256"] = file_hash(args.audit_evidence)
                    if resume_path is not None:
                        resume = vet_resume(json.loads(resume_path.read_text(encoding="utf-8")), resume_path.name,
                                            file_hash(resume_path), definition_sha256=evidence["definition_sha256"],
                                            source_sha256=evidence["source_sha256"], inventory=before, clock=evidence["clock"])
                        carried_ids = {record["id"] for record in resume.carried}
                        evidence["resume"] = {"prior_evidence_file": resume.file, "prior_evidence_sha256": resume.sha256,
                                              "prior_requests": resume.requests, "prior_reserved_tokens_upper": resume.reserved_tokens,
                                              "carried_case_ids": [case_id for case_id in active_case_ids if case_id in carried_ids]}
                    pending = [case["id"] for case in cases if case["id"] in active_case_ids and
                               (resume is None or case["id"] not in carried_ids)]
                    if resume is not None:
                        evidence["resume"]["pending_case_ids"] = list(pending)
                        if not pending:
                            raise SafetyStop("no_unfinished_cases")
                    evidence["audit"] = audit(catalog, cases, definition, scanner)
                    if not evidence["audit"]["passed"]:
                        raise SafetyStop("fresh_audit_failed")
                    client = configured_client(settings, args.model)
                    if resume is None:
                        evidence["discovery"] = {"discovery_requests": 1, "outcome": "unknown"}
                        evidence["discovery"] = discover(client, scanner, args.model)
                        if not evidence["discovery"]["exact_model_available"]:
                            raise SafetyStop("exact_model_not_discovered")
                        guard = OutboundGuard(scanner, discovery_requests=1, limits=dict(active_limits))
                    else:
                        # The prior discovery already proved the exact model; repeating it would spend a request.
                        evidence["discovery"] = {**resume.discovery, "reused_from_resume": True}
                        guard = OutboundGuard(scanner, discovery_requests=resume.discovery_requests,
                                              requests=resume.requests, reserved_tokens=resume.reserved_tokens,
                                              prompt_tokens=resume.prompt_tokens, completion_tokens=resume.completion_tokens,
                                              unknown_usage_requests=resume.unknown_usage_requests, receipts=resume.attempts,
                                              limits=dict(active_limits))
                    original = client._send
                    client._send = lambda messages, temperature, options: guard.send(original, messages, temperature, options)
                    evidence["cases"] = list(resume.carried) if resume is not None else []
                    run_cases(cases, set(pending), guard, client, catalog, definition, duck_date, identities, scanner,
                              evidence["cases"])
                    evidence["passed"] = True
                if args.baseline:
                    evidence["baseline"] = rescore(args.baseline, catalog, cases, duck_date, identities, scanner)
    except BaseException as error:
        evidence["error"] = error_code(error)
        if isinstance(error, SafetyStop):
            evidence["stop_reason"] = str(error)
    finally:
        if client is not None:
            with contextlib.suppress(Exception):
                client.client.close()
        if guard is not None:
            evidence["outbound"] = {"requests": guard.requests, "reserved_tokens_upper": guard.reserved_tokens,
                                    "total_requests_including_discovery": guard.requests + guard.discovery_requests,
                                    "prompt_tokens": guard.prompt_tokens, "completion_tokens": guard.completion_tokens,
                                    "unknown_usage_requests": guard.unknown_usage_requests, "attempts": guard.receipts}
            if resume is not None:
                evidence["outbound"]["this_run"] = {"requests": guard.requests - resume.requests,
                                                    "reserved_tokens_upper": guard.reserved_tokens - resume.reserved_tokens}
        if "cases" in evidence:
            evidence["budget_limited_case_ids"] = [record["id"] for record in evidence["cases"] if record.get("budget_limited")]
            if pending is not None:
                recorded = {record["id"] for record in evidence["cases"]}
                evidence["unfinished_case_ids"] = [case_id for case_id in active_case_ids if case_id not in recorded]
        if catalog is not None:
            with contextlib.suppress(Exception):
                catalog.close()
        if before is not None:
            try:
                evidence["inventory_after"] = fingerprint(args.db_container)
                evidence["inventory_unchanged"] = evidence["inventory_after"] == before
                evidence["passed"] = evidence["passed"] and evidence["inventory_unchanged"]
            except BaseException as error:
                evidence.update(passed=False, fingerprint_error=error_code(error))
        evidence["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
        evidence_path.write_text(json.dumps(evidence, indent=2, default=str), encoding="utf-8")
    print(json.dumps({"passed": evidence["passed"], "phase": args.phase, "evidence_file": evidence_path.name,
                      "error": evidence.get("error"), "stop_reason": evidence.get("stop_reason"),
                      "budget_limited": len(evidence.get("budget_limited_case_ids", [])),
                      "unfinished": len(evidence.get("unfinished_case_ids", []))}))
    return 0 if evidence["passed"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SafetyStop as error:
        print(json.dumps({"passed": False, "error": "SafetyStop", "stop_reason": str(error)}))
        raise SystemExit(1)
    except Exception as error:
        print(json.dumps({"passed": False, "error": error_code(error)}))
        raise SystemExit(1)
