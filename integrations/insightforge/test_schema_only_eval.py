"""Focused offline tests; synthetic data only, no provider or live inventory calls."""
import datetime as dt
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import evaluate_schema_only as harness


TODAY = dt.date(2026, 11, 20)
IDENTITIES = {"TEST-A": "Example A", "TEST-B": "Example B"}
SQL_30 = "SELECT sum(issues) AS units_withdrawn FROM stockroom.stock_movement_daily WHERE day >= current_date - INTERVAL 30 DAY"
SQL_7 = "SELECT count(DISTINCT item_id) AS distinct_items FROM stockroom.stock_movement_daily WHERE issues > 0 AND day >= current_date - INTERVAL 7 DAY"
SQL_SEPTEMBER = "SELECT sku, sum(net) AS net_increase FROM stockroom.stock_movement_daily WHERE day >= '2026-09-01' AND day < '2026-10-01' GROUP BY sku ORDER BY net_increase DESC LIMIT 3"


class GuardTests(unittest.TestCase):
    def test_scans_all_content_and_never_echoes_literals(self):
        scanner = harness.LeakScanner(["TEST-A", "Example A", "USD", "out", "low", "in", "archived"], ["private-secret"])
        for value in ("TEST-A", "Example A", "usd", "private-secret", "postgresql://hidden"):
            with self.subTest(value=value):
                report = scanner.inspect([{"text": value}])
                self.assertFalse(report["passed"])
                self.assertNotIn(value, json.dumps(report))
        self.assertTrue(scanner.inspect("status IN ('out', 'low', 'in', 'archived')")["passed"])

    def test_capture_escapes_exception_fallback_and_keeps_exact_messages(self):
        messages = [{"role": "user", "content": "Count items"}]
        capture = harness.CaptureClient(harness.LeakScanner())
        with self.assertRaises(harness.PromptCaptured):
            capture.chat_json(messages)
        self.assertEqual(capture.messages, [messages])
        self.assertFalse(issubclass(harness.PromptCaptured, Exception))

    def test_leak_stops_before_sender(self):
        guard = harness.OutboundGuard(harness.LeakScanner(["TEST-A"]))
        sender = Mock()
        with self.assertRaises(harness.SafetyStop):
            guard.send(sender, [{"content": "TEST-A"}], 0, {})
        sender.assert_not_called()
        self.assertEqual(guard.requests, 0)

    def test_every_resend_is_capped_and_failed_attempts_count(self):
        guard = harness.OutboundGuard(harness.LeakScanner())
        sent = []
        def sender(messages, temperature, options):
            sent.append(options)
            if len(sent) == 1:
                raise RuntimeError("secret provider error must not be evidence")
            return SimpleNamespace(usage=SimpleNamespace(prompt_tokens=20, completion_tokens=10, total_tokens=50))
        with self.assertRaises(RuntimeError):
            guard.send(sender, [{"content": "safe"}], 0, {"max_tokens": 8192})
        guard.send(sender, [{"content": "safe"}], 0, {"max_completion_tokens": 16384})
        self.assertEqual(sent, [{"max_tokens": 2048}, {"max_completion_tokens": 2048}])
        self.assertEqual(guard.requests, 2)
        self.assertEqual(guard.unknown_usage_requests, 1)
        self.assertEqual(guard.completion_tokens, 30)

    def test_request_and_token_caps_fail_closed(self):
        for values in ({"requests": 40}, {"requests": 39, "discovery_requests": 1},
                       {"case_requests": 4}, {"reserved_tokens": 249999}, {"case_tokens": 19999}):
            with self.subTest(values=values):
                guard = harness.OutboundGuard(harness.LeakScanner(), **values)
                sender = Mock()
                with self.assertRaises(harness.SafetyStop):
                    guard.send(sender, [{"content": "safe"}], 0, {})
                sender.assert_not_called()

    def test_rescan_changed_retry_prompt(self):
        guard = harness.OutboundGuard(harness.LeakScanner(["TEST-A"]))
        sender = Mock(return_value=SimpleNamespace(usage=None))
        guard.send(sender, [{"content": "safe"}], 0, {})
        with self.assertRaises(harness.SafetyStop):
            guard.send(sender, [{"content": "repair includes TEST-A"}], 0, {})
        self.assertEqual(sender.call_count, 1)

    def test_actual_builtin_truncation_resend_is_capped(self):
        from insightforge.core.llm import OpenAICompatibleClient
        client = OpenAICompatibleClient.__new__(OpenAICompatibleClient)
        client.model = harness.MODEL
        client.max_output_tokens = 2048
        client.reasoning_effort = "low"
        options_seen = []
        def sender(messages, temperature, options):
            options_seen.append(options)
            truncated = len(options_seen) == 1
            return SimpleNamespace(usage=SimpleNamespace(prompt_tokens=10, completion_tokens=10, total_tokens=20),
                                   choices=[SimpleNamespace(message=SimpleNamespace(content='{"partial":' if truncated else '{"ok":true}'),
                                                            finish_reason="length" if truncated else "stop")])
        guard = harness.OutboundGuard(harness.LeakScanner())
        client._send = lambda messages, temperature, options: guard.send(sender, messages, temperature, options)
        parsed, _ = client.chat_json([{"role": "user", "content": "safe"}])
        self.assertEqual(parsed, {"ok": True})
        self.assertEqual([options["max_tokens"] for options in options_seen], [2048, 2048])
        self.assertEqual(guard.requests, 2)

    def test_error_and_sql_evidence_sanitized(self):
        self.assertEqual(harness.error_code(ValueError("private-secret")), "ValueError")
        record = harness.safe_sql("SELECT * FROM stockroom.item_stock WHERE sku='TEST-A'", harness.LeakScanner(["TEST-A"]))
        self.assertTrue(record["sql_redacted"])
        self.assertNotIn("TEST-A", json.dumps(record))

    def test_environment_cleared_without_enumerating_values(self):
        with patch.dict(os.environ, {"LLM_API_KEY": "secret", "LLM_PROVIDER": "fake", "GEMINI_API_KEY": "secret",
                                     "LOCAL_ONLY": "true", "CLOUD_MODELS": "", "ANALYTICS_DB_PASSWORD": "analytics"}, clear=True):
            harness.clean_environment()
            self.assertEqual(dict(os.environ), {"ANALYTICS_DB_PASSWORD": "analytics"})

    def test_discovery_exact_match_once_no_pagination(self):
        M = harness.MODEL
        cases = ((M, True), ("models/" + M, True), ("gemini-3.6-flash", False), ("models/gemini-3.6-flash", False),
                 ("models/" + M + "-preview", False), (M + "-latest", False), ("models/" + M.upper(), False),
                 ("Models/" + M, False), ("models/models/" + M, False), ("tunedModels/" + M, False),
                 ("models/ " + M, False), (M + "-001", False))
        for model_id, expected in cases:
            listing = Mock(return_value=SimpleNamespace(data=[SimpleNamespace(id=model_id)]))
            client = SimpleNamespace(client=SimpleNamespace(models=SimpleNamespace(list=listing)))
            result = harness.discover(client, harness.LeakScanner())
            self.assertEqual(result["exact_model_available"], expected)
            listing.assert_called_once_with()

    def test_cloud_confirmation_rejected_before_any_setup(self):
        for phase in ("discover", "run"):
            with patch.object(harness, "settings_from_dotenv") as settings, context_silence():
                with self.assertRaises(SystemExit):
                    harness.main([phase])
                settings.assert_not_called()

    def test_extension_install_intercepted(self):
        inner = Mock()
        connection = harness.CachedExtensionConnection(inner)
        connection.execute("INSTALL postgres")
        inner.execute.assert_called_once_with("LOAD postgres")
        with self.assertRaises(harness.SafetyStop):
            connection.execute("INSTALL mysql")

    def test_limits_are_unchanged(self):
        self.assertEqual(harness.LIMITS, {"requests": 40, "tokens": 250000, "case_calls": 4,
                                           "case_tokens": 20000, "output_tokens": 2048})

    def test_per_case_cap_is_distinct_from_global_and_privacy_stops(self):
        per_case = ({"case_requests": 4}, {"case_tokens": 19999})
        global_ = ({"requests": 40}, {"requests": 39, "discovery_requests": 1}, {"reserved_tokens": 249999})
        for values in per_case:
            with self.subTest(values=values):
                with self.assertRaises(harness.CaseBudgetStop) as caught:
                    harness.OutboundGuard(harness.LeakScanner(), **values).send(Mock(), [{"content": "safe"}], 0, {})
                self.assertEqual(str(caught.exception), "case_budget_exhausted")
        for values in global_:
            with self.subTest(values=values):
                with self.assertRaises(harness.SafetyStop) as caught:
                    harness.OutboundGuard(harness.LeakScanner(), **values).send(Mock(), [{"content": "safe"}], 0, {})
                self.assertNotIsInstance(caught.exception, harness.CaseBudgetStop)
                self.assertEqual(str(caught.exception), "outbound_budget_blocked")
        # Global wins when both are exhausted, so a per-case stop never hides a global one.
        with self.assertRaises(harness.SafetyStop) as caught:
            harness.OutboundGuard(harness.LeakScanner(), requests=40, case_requests=4).send(Mock(), [{"content": "safe"}], 0, {})
        self.assertNotIsInstance(caught.exception, harness.CaseBudgetStop)
        with self.assertRaises(harness.SafetyStop) as caught:
            harness.OutboundGuard(harness.LeakScanner(["TEST-A"]), case_requests=4).send(Mock(), [{"content": "TEST-A"}], 0, {})
        self.assertEqual(str(caught.exception), "prompt_leak_blocked")


def context_silence():
    import contextlib
    import io
    return contextlib.redirect_stderr(io.StringIO())


def fake_case(case_id, kind="free"):
    return {"id": case_id, "kind": kind, "goal": "safe"}


class RunCasesTests(unittest.TestCase):
    def run_cases(self, cases, pending, behaviour, guard=None):
        guard = guard or harness.OutboundGuard(harness.LeakScanner())
        out = []
        table = SimpleNamespace(type="table", truncated=False,
                                model_dump=lambda: {"sql": "", "columns": [], "rows": []})
        def run(client, catalog, case, definition):
            behaviour(guard, case)
            return SimpleNamespace(artifacts=[table]), SimpleNamespace(calls=guard.case_requests)
        with patch.object(harness, "agent_run", run), \
                patch.object(harness, "table_score", lambda case, *a: {"id": case["id"], "strict": False,
                                                                       "tolerant": True, "reason": "reference_match"}):
            try:
                harness.run_cases(cases, set(pending), guard, None, None, {}, TODAY, {}, harness.LeakScanner(), out)
            finally:
                self.out, self.guard = out, guard
        return out

    def test_case_cap_marks_budget_limited_and_continues_with_global_totals_intact(self):
        def behaviour(guard, case):
            guard.send(lambda m, t, o: SimpleNamespace(usage=None), [{"content": "x"}], 0, {})
            if case["id"] == "b":
                guard.case_tokens = harness.LIMITS["case_tokens"]
                guard.send(Mock(), [{"content": "x"}], 0, {})
        out = self.run_cases([fake_case("a"), fake_case("b"), fake_case("c")], ["a", "b", "c"], behaviour)
        self.assertEqual([record["id"] for record in out], ["a", "b", "c"])
        self.assertEqual([record["reason"] for record in out], ["reference_match", "case_budget_exhausted", "reference_match"])
        self.assertTrue(out[1]["budget_limited"])
        self.assertFalse(out[1]["tolerant"])
        self.assertNotIn("budget_limited", out[0])
        self.assertEqual(self.guard.requests, 3)
        self.assertEqual(len(self.guard.receipts), 3)
        self.assertEqual(len(out[1]["prompts"]), 1)

    def test_global_and_privacy_stops_still_end_the_run_keeping_earlier_records(self):
        for stop in ("outbound_budget_blocked", "prompt_leak_blocked", "provider_exceeded_token_reservation"):
            def behaviour(guard, case, stop=stop):
                if case["id"] == "b":
                    raise harness.SafetyStop(stop)
            with self.subTest(stop=stop):
                with self.assertRaises(harness.SafetyStop):
                    self.run_cases([fake_case("a"), fake_case("b"), fake_case("c")], ["a", "b", "c"], behaviour)
                self.assertEqual([record["id"] for record in self.out], ["a"])

    def test_only_pending_cases_run(self):
        seen = []
        out = self.run_cases([fake_case("a"), fake_case("b"), fake_case("c")], ["b"], lambda guard, case: seen.append(case["id"]))
        self.assertEqual(seen, ["b"])
        self.assertEqual([record["id"] for record in out], ["b"])


def sha(label):
    return harness.digest(label)


def prior_evidence():
    ids = harness.CASE_IDS
    attempts = [{"prompt_sha256": sha(i), "reserved_tokens_upper": 7000 + i, "output_cap": 2048, "usage_known": True,
                 "prompt_tokens": 1000, "completion_tokens": 100} for i in range(5)]
    return {"phase": "run", "model": harness.MODEL, "limits": dict(harness.LIMITS), "definition_sha256": "d" * 64,
            "source_sha256": {"core/agent.py": "a" * 64, "harness": "old"}, "inventory_unchanged": True,
            "inventory_after": {"items": 3}, "clock": {"postgres_date": "2026-11-20", "duckdb_date": "2026-11-20"},
            "error": "SafetyStop", "stop_reason": "outbound_budget_blocked",
            "discovery": {"exact_model_available": True, "discovery_requests": 1},
            "outbound": {"requests": 5, "reserved_tokens_upper": sum(a["reserved_tokens_upper"] for a in attempts),
                         "total_requests_including_discovery": 6, "prompt_tokens": 5000, "completion_tokens": 500,
                         "unknown_usage_requests": 0, "attempts": attempts},
            "cases": [{"id": ids[6], "reason": "reference_match", "requests": 2, "reserved_tokens_upper": 14001},
                      {"id": ids[7], "reason": "case_budget_exhausted", "budget_limited": True, "requests": 2,
                       "reserved_tokens_upper": 14003}]}


class ResumeTests(unittest.TestCase):
    def vet(self, prior, **overrides):
        arguments = dict(definition_sha256="d" * 64, source_sha256={"core/agent.py": "a" * 64, "harness": "new"},
                         inventory={"items": 3}, clock={"postgres_date": "2026-11-20", "duckdb_date": "2026-11-20"})
        arguments.update(overrides)
        return harness.vet_resume(prior, "prior.json", "f" * 64, **arguments)

    def test_valid_prior_is_accepted_and_carries_spend_and_finished_cases(self):
        state = self.vet(prior_evidence())
        self.assertEqual((state.requests, state.discovery_requests, len(state.attempts)), (5, 1, 5))
        self.assertEqual(state.prompt_tokens, 5000)
        self.assertEqual([record["id"] for record in state.carried], list(harness.CASE_IDS[6:8]))
        self.assertTrue(all(record["carried_forward"] for record in state.carried))

    def test_clean_prior_run_is_accepted(self):
        prior = prior_evidence()
        prior.pop("error"), prior.pop("stop_reason")
        self.assertEqual(self.vet(prior).requests, 5)

    def test_rejections_fail_closed_with_fixed_reasons(self):
        def mutate(change):
            prior = prior_evidence()
            change(prior)
            return prior
        cases = {
            "limits_changed": mutate(lambda p: p["limits"].update(case_tokens=30000)),
            "definition_changed": mutate(lambda p: p.update(definition_sha256="e" * 64)),
            "sources_changed": mutate(lambda p: p["source_sha256"].update({"core/agent.py": "b" * 64})),
            "inventory_changed": mutate(lambda p: p.update(inventory_after={"items": 4})),
            "reference_date_changed": mutate(lambda p: p["clock"].update(postgres_date="2026-11-19")),
            "prior_stop_not_resumable": mutate(lambda p: p.update(stop_reason="prompt_leak_blocked")),
            "discovery": mutate(lambda p: p["discovery"].update(exact_model_available=False)),
            "outbound_inconsistent": mutate(lambda p: p["outbound"].update(requests=4)),
            "outbound_counters": mutate(lambda p: p["outbound"].update(reserved_tokens_upper=-1)),
            "attempt_receipts": mutate(lambda p: p["outbound"]["attempts"][0].update(prompt_sha256="raw prompt")),
            "case_records": mutate(lambda p: p["cases"].append({"id": "not_a_case", "reason": "x"})),
            "duplicate_case": mutate(lambda p: p["cases"].append(dict(p["cases"][0]))),
            "case_spend_exceeds_total": mutate(lambda p: p["cases"][0].update(requests=99)),
            "phase_or_model": mutate(lambda p: p.update(phase="audit")),
        }
        for reason, prior in cases.items():
            with self.subTest(reason=reason):
                with self.assertRaises(harness.SafetyStop) as caught:
                    self.vet(prior)
                self.assertEqual(str(caught.exception), "resume_evidence_rejected_" + reason)
        with self.assertRaises(harness.SafetyStop):
            self.vet(mutate(lambda p: p.update(error="RuntimeError", stop_reason=None)))

    def test_harness_hash_may_change_but_product_hashes_may_not(self):
        self.vet(prior_evidence(), source_sha256={"core/agent.py": "a" * 64, "harness": "changed"})
        with self.assertRaises(harness.SafetyStop):
            self.vet(prior_evidence(), source_sha256={"core/agent.py": "a" * 64, "core/llm.py": "c" * 64, "harness": "x"})

    def test_resumed_guard_counts_prior_spend_against_original_totals(self):
        state = self.vet(prior_evidence())
        def guard(**changes):
            values = dict(discovery_requests=state.discovery_requests, requests=state.requests,
                          reserved_tokens=state.reserved_tokens, prompt_tokens=state.prompt_tokens,
                          completion_tokens=state.completion_tokens,
                          unknown_usage_requests=state.unknown_usage_requests, receipts=state.attempts)
            values.update(changes)
            return harness.OutboundGuard(harness.LeakScanner(), **values)
        resumed = guard()
        resumed.begin_case()
        resumed.send(lambda m, t, o: SimpleNamespace(usage=None), [{"content": "safe"}], 0, {})
        self.assertEqual((resumed.requests, len(resumed.receipts)), (6, 6))
        with self.assertRaises(harness.SafetyStop) as caught:  # remaining total reduced by prior spend
            guard(reserved_tokens=harness.LIMITS["tokens"] - 100).send(Mock(), [{"content": "safe"}], 0, {})
        self.assertNotIsInstance(caught.exception, harness.CaseBudgetStop)
        with self.assertRaises(harness.SafetyStop) as caught:
            guard(requests=harness.LIMITS["requests"] - 1).send(Mock(), [{"content": "safe"}], 0, {})
        self.assertNotIsInstance(caught.exception, harness.CaseBudgetStop)

    def test_resume_is_run_only_and_requires_confirmation(self):
        with patch.object(harness, "settings_from_dotenv") as settings, context_silence():
            for argv in (["audit", "--resume-evidence", "x.json"], ["run", "--audit-evidence", "a.json", "--resume-evidence", "x.json"]):
                with self.assertRaises(SystemExit):
                    harness.main(argv)
            settings.assert_not_called()


class ScoreTests(unittest.TestCase):
    def test_alias_tolerance_without_strict_credit(self):
        case = {"id": "withdrawn_last_30_days", "ref": lambda day: [(12,)]}
        result = harness.score(case, ["total_issues"], [{"total_issues": 12}], SQL_30, TODAY, IDENTITIES)
        self.assertTrue(result["tolerant"])
        self.assertFalse(result["strict"])
        result = harness.score(case, ["units_withdrawn"], [{"units_withdrawn": 12}], SQL_30, TODAY, IDENTITIES)
        self.assertTrue(result["strict"])

    def test_numeric_count_must_not_be_rounded(self):
        case = {"id": "withdrawn_last_30_days", "ref": lambda day: [(12,)]}
        result = harness.score(case, ["units_withdrawn"], [{"units_withdrawn": 12.001}], SQL_30, TODAY, IDENTITIES)
        self.assertFalse(result["tolerant"])

    def test_adjacent_date_is_explicit_and_never_strict(self):
        case = {"id": "distinct_items_withdrawn_7d", "ref": lambda day: [(day.day,)]}
        result = harness.score(case, ["distinct_items"], [{"distinct_items": 21}], SQL_7, TODAY, IDENTITIES)
        self.assertTrue(result["tolerant"])
        self.assertFalse(result["strict"])
        self.assertEqual(result["date_offset_days"], 1)

    def test_wrong_period_rejected_even_when_count_matches(self):
        case = {"id": "withdrawn_last_30_days", "ref": lambda day: [(0,)]}
        for sql in (SQL_30.replace("30 DAY", "7 DAY"), SQL_30.replace("day >=", "NOT day >="),
                    SQL_30 + " OR issues = 0", SQL_30.replace("WHERE", "WHERE 1=1 OR")):
            with self.subTest(sql=sql):
                result = harness.score(case, ["units_withdrawn"], [{"units_withdrawn": 0}], sql, TODAY, IDENTITIES)
                self.assertFalse(result["tolerant"])

    def test_duplicate_groups_not_collapsed(self):
        case = {"id": "heldout_top3_net_increase_september", "ref": lambda day: [("TEST-A", 10)]}
        rows = [{"sku": "TEST-A", "net_increase": 10}] * 2
        result = harness.score(case, ["sku", "net_increase"], rows, SQL_SEPTEMBER, TODAY, IDENTITIES)
        self.assertEqual(result["reason"], "duplicate_item_group")
        self.assertFalse(result["tolerant"])

    def test_wrong_grouping_not_hidden_by_column_projection(self):
        case = {"id": "heldout_top3_net_increase_september", "ref": lambda day: [("TEST-A", 10)]}
        for columns, rows, sql in ((["sku", "net_increase", "day"], [{"sku": "TEST-A", "net_increase": 10, "day": "2026-09-01"}], SQL_SEPTEMBER),
                                   (["sku", "net_increase"], [{"sku": "TEST-A", "net_increase": 10}], SQL_SEPTEMBER.replace("GROUP BY sku", "GROUP BY sku, day"))):
            result = harness.score(case, columns, rows, sql, TODAY, IDENTITIES)
            self.assertFalse(result["tolerant"])

    def test_combined_label_identity_is_verified(self):
        case = {"id": "heldout_top3_net_increase_september", "ref": lambda day: [("TEST-A", 10)]}
        for label, expected in (("TEST-A - Example A", True), ("TEST-A - Wrong name", False)):
            result = harness.score(case, ["item", "net_change"], [{"item": label, "net_change": 10}], SQL_SEPTEMBER, TODAY, IDENTITIES)
            self.assertEqual(result["tolerant"], expected)

    def test_scalar_extra_rows_and_ambiguous_aliases_rejected(self):
        case = {"id": "withdrawn_last_30_days", "ref": lambda day: [(12,)]}
        for columns, rows in ((["units_withdrawn"], [{"units_withdrawn": 12}] * 2),
                              (["units_withdrawn", "issues"], [{"units_withdrawn": 12, "issues": 12}])):
            self.assertFalse(harness.score(case, columns, rows, SQL_30, TODAY, IDENTITIES)["tolerant"])

    def test_september_bounds_are_both_required(self):
        self.assertTrue(harness.period_ok("heldout_top3_net_increase_september", SQL_SEPTEMBER))
        self.assertFalse(harness.period_ok("heldout_top3_net_increase_september", SQL_SEPTEMBER.replace("2026-10-01", "2026-09-30")))

    def test_extra_column_diagnostic_is_informational_and_preserves_original_score(self):
        case = {"id": "heldout_value_of_low_stock", "ref": lambda day: [(100.50,)]}
        table = {"sql": "SELECT sum(stock_value) AS total_stock_value, count(*) AS low_count FROM stockroom.item_stock WHERE status = 'low'",
                 "columns": ["total_stock_value", "low_count"], "rows": [{"total_stock_value": 100.50, "low_count": 3}]}
        scored = harness.table_score(case, table, TODAY, IDENTITIES, harness.LeakScanner())
        self.assertFalse(scored["tolerant"])
        self.assertFalse(scored["strict"])
        self.assertEqual(scored["reason"], "column_shape_mismatch")
        self.assertEqual(scored["extra_column_diagnostic"], {
            "informational_only": True, "extra_column_only": True, "extra_column_count": 1,
            "shadow_reason": "reference_match", "shadow_tolerant": True, "shadow_strict": True})

    def test_yesterday_saved_case_accepts_explicit_utc_previous_day_and_scores_strict(self):
        definition = json.loads(harness.DEFINITION.read_text(encoding="utf-8-sig"))
        yesterday_sql = next(q["sql"] for q in definition["queries"] if q["id"] == "control_most_withdrawn_yesterday")
        self.assertTrue(harness.period_ok("control_most_withdrawn_yesterday", yesterday_sql))
        self.assertTrue(harness.period_ok("control_most_withdrawn_yesterday",
                                          "SELECT sku, sum(issues) AS units_withdrawn FROM stockroom.stock_movement_daily WHERE day = current_date - INTERVAL 1 DAY GROUP BY sku"))
        self.assertFalse(harness.period_ok("control_most_withdrawn_yesterday",
                                           yesterday_sql.replace("- 1", "- 2")))
        case = {"id": "control_most_withdrawn_yesterday", "ref": lambda day: [("TEST-A", 12)]}
        scored = harness.score(case, ["sku", "units_withdrawn"], [{"sku": "TEST-A", "units_withdrawn": 12}],
                               yesterday_sql, TODAY, IDENTITIES)
        self.assertTrue(scored["strict"])
        self.assertTrue(scored["tolerant"])
        self.assertEqual(scored["reason"], "reference_match")
        # Empty day reference and empty result match cleanly without inventing a row
        empty_case = {"id": "control_most_withdrawn_yesterday", "ref": lambda day: []}
        empty_scored = harness.score(empty_case, ["sku", "units_withdrawn"], [], yesterday_sql, TODAY, IDENTITIES)
        self.assertTrue(empty_scored["strict"])
        self.assertTrue(empty_scored["tolerant"])


class TrialModelTests(unittest.TestCase):
    def test_default_model_and_exact_allowlist(self):
        self.assertEqual(harness.MODEL, "gemini-3.8-flash")
        self.assertEqual(harness.ALLOWED_MODELS, ("gemini-3.8-flash", "gemini-4-hydrogen"))
        profile = harness.TRIAL_PROFILES["gemini-4-hydrogen"]
        self.assertEqual(profile["case_ids"], (
            "heldout_top3_net_increase_september", "control_most_withdrawn_yesterday", "heldout_value_of_low_stock"))
        self.assertEqual(profile["limits"], {
            "requests": 13, "tokens": 60000, "case_calls": 4, "case_tokens": 20000, "output_tokens": 2048})

    def test_exact_allowlist_rejects_substitutions_and_unknown_models(self):
        for bad in ("gemini-4-argon", "gemini-4-hydrogen-preview", "GEMINI-4-HYDROGEN", "models/gemini-4-hydrogen", ""):
            with self.subTest(bad=bad):
                with self.assertRaises(harness.SafetyStop) as caught:
                    harness.configured_client(SimpleNamespace(llm_provider="gemini", cloud_models=[]), bad)
                self.assertEqual(str(caught.exception), "model_not_allowlisted")
                with self.assertRaises(harness.SafetyStop) as caught:
                    harness.discover(Mock(), harness.LeakScanner(), bad)
                self.assertEqual(str(caught.exception), "model_not_allowlisted")
                with patch.object(harness, "settings_from_dotenv") as settings:
                    with self.assertRaises(harness.SafetyStop) as caught:
                        harness.main(["audit", "--model", bad])
                    self.assertEqual(str(caught.exception), "model_not_allowlisted")
                    settings.assert_not_called()

    def test_trial_model_uses_existing_gemini_provider_without_mutating_live_settings(self):
        settings = SimpleNamespace(llm_provider="gemini", cloud_models=["gemini:gemini-3.8-flash"])
        with patch("insightforge.core.llm.provider_api_key", return_value="real-key"), \
                patch("insightforge.core.llm._cloud_client", return_value="trial-client") as cloud_client:
            client = harness.configured_client(settings, "gemini-4-hydrogen")
            self.assertEqual(client, "trial-client")
            cloud_client.assert_called_once_with(settings, "gemini", "gemini-4-hydrogen")
            self.assertEqual(settings.cloud_models, ["gemini:gemini-3.8-flash"])
        non_gemini = SimpleNamespace(llm_provider="local", cloud_models=["gemini:gemini-3.8-flash"])
        with patch("insightforge.core.llm.provider_api_key", return_value="real-key"):
            with self.assertRaises(harness.SafetyStop):
                harness.configured_client(non_gemini, "gemini-4-hydrogen")

    def test_trial_discovery_accepts_only_exact_hydrogen_id(self):
        H = "gemini-4-hydrogen"
        cases = ((H, True), ("models/" + H, True), (harness.MODEL, False), ("models/" + harness.MODEL, False),
                 ("models/" + H + "-preview", False), (H + "-latest", False), ("models/" + H.upper(), False))
        for model_id, expected in cases:
            listing = Mock(return_value=SimpleNamespace(data=[SimpleNamespace(id=model_id)]))
            client = SimpleNamespace(client=SimpleNamespace(models=SimpleNamespace(list=listing)))
            result = harness.discover(client, harness.LeakScanner(), H)
            self.assertEqual(result["exact_model_available"], expected)
            listing.assert_called_once_with()

    def test_trial_limits_cap_at_12_generation_requests_plus_discovery(self):
        limits = dict(harness.TRIAL_PROFILES["gemini-4-hydrogen"]["limits"])
        guard = harness.OutboundGuard(harness.LeakScanner(), discovery_requests=1, requests=12, limits=limits)
        with self.assertRaises(harness.SafetyStop) as caught:
            guard.send(Mock(), [{"content": "safe"}], 0, {})
        self.assertNotIsInstance(caught.exception, harness.CaseBudgetStop)
        self.assertEqual(str(caught.exception), "outbound_budget_blocked")

    def test_trial_model_forbids_resume(self):
        with patch.object(harness, "settings_from_dotenv") as settings:
            with self.assertRaises(harness.SafetyStop) as caught:
                harness.main(["run", "--confirm-cloud", "--model", "gemini-4-hydrogen",
                              "--audit-evidence", "a.json", "--resume-evidence", "r.json"])
            self.assertEqual(str(caught.exception), "trial_model_resume_forbidden")
            settings.assert_not_called()


class AgentAuditTests(unittest.TestCase):
    def test_all_twelve_unsupported_cases_refuse_before_model_request(self):
        from insightforge.core.catalog import DataCatalog
        from verify_experience import build_cases
        definition = json.loads(harness.DEFINITION.read_text(encoding="utf-8-sig"))
        database = Mock()
        database.rows.return_value = [("TEST-A", 1)]
        cases = [case for case in build_cases(database, TODAY) if case["kind"].endswith("unsupported")]
        self.assertEqual(len(cases), 12)
        catalog = DataCatalog(apply_settings=False)
        try:
            catalog.connection.execute("CREATE SCHEMA stockroom")
            catalog.connection.execute("CREATE TABLE stockroom.item_stock (id INTEGER, sku VARCHAR, name VARCHAR, status VARCHAR, quantity INTEGER, stock_value DOUBLE, archived BOOLEAN)")
            catalog.connection.execute("CREATE TABLE stockroom.stock_movement_daily (item_id INTEGER, sku VARCHAR, day DATE, receipts INTEGER, issues INTEGER, net INTEGER)")
            catalog.table_names = lambda: sorted(harness.ALLOWED_TABLES)
            catalog.lock()
            receipt = harness.audit(catalog, cases, definition, harness.LeakScanner(["TEST-A"]))
            self.assertTrue(receipt["passed"])
            self.assertEqual(receipt["unsupported_count"], 12)
            for case in receipt["cases"]:
                self.assertTrue(case["refused"])
                self.assertEqual(case["tables"], 0)
                self.assertEqual(case["captured_prompts"], 0)
                self.assertEqual(case["requests"], 0)
        finally:
            catalog.close()

    def test_approved_exact_audit_fails_if_prompt_would_be_sent(self):
        case = {"id": "approved_case", "kind": "approved-exact", "goal": "safe"}
        table = SimpleNamespace(type="table")
        outcomes = ((harness.PromptCaptured(), False),
                    (SimpleNamespace(refusal=None, artifacts=[table]), True))
        for outcome, expected in outcomes:
            def run(client, catalog, case, definition, outcome=outcome):
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome, None
            with self.subTest(expected=expected), patch.object(harness, "agent_run", run):
                receipt = harness.audit(None, [case], {}, harness.LeakScanner())
                self.assertEqual(receipt["passed"], expected)
                self.assertEqual(receipt["requests"], 0)

    def test_saved_yesterday_case_matches_deterministically_with_zero_model_calls_in_audit(self):
        from insightforge.core.catalog import DataCatalog
        from verify_experience import build_cases
        definition = json.loads(harness.DEFINITION.read_text(encoding="utf-8-sig"))
        database = Mock()
        database.rows.return_value = [("TEST-A", 1)]
        cases = [case for case in build_cases(database, TODAY)
                 if case["id"] in ("most_withdrawn_90d", "control_most_withdrawn_yesterday")]
        self.assertEqual([case["kind"] for case in cases], ["approved-exact", "approved-exact"])
        catalog = DataCatalog(apply_settings=False)
        try:
            catalog.connection.execute("CREATE SCHEMA stockroom")
            catalog.connection.execute("CREATE TABLE stockroom.item_stock (id INTEGER, sku VARCHAR, name VARCHAR, status VARCHAR, quantity INTEGER, stock_value DOUBLE, archived BOOLEAN)")
            catalog.connection.execute("CREATE TABLE stockroom.stock_movement_daily (item_id INTEGER, sku VARCHAR, day DATE, receipts INTEGER, issues INTEGER, net INTEGER)")
            catalog.table_names = lambda: sorted(harness.ALLOWED_TABLES)
            catalog.lock()
            receipt = harness.audit(catalog, cases, definition, harness.LeakScanner(["TEST-A"]))
            self.assertTrue(receipt["passed"])
            for record in receipt["cases"]:
                self.assertTrue(record["passed"])
                self.assertFalse(record["refused"])
                self.assertEqual(record["tables"], 1)
                self.assertEqual(record["captured_prompts"], 0)
                self.assertEqual(record["requests"], 0)
        finally:
            catalog.close()


if __name__ == "__main__":
    backend = Path("E:/InsightForgeAI/backend")
    sys.path.insert(0, str(backend))
    unittest.main()
