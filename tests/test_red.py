"""Mobius Red (CNC 418): guardrails, context analysis, proof gate, reporting, and a real campaign against the lab."""
import socket
import unittest
from unittest import mock

from helpers import boot

from mobius.core.contracts import validate_finding, validate_sarif
from mobius.red import allowlist, context, payloads, verify
from mobius.red.agent import rank_targets
from mobius.red.memory import Endpoint, Memory, Param
from mobius.red.report import cvss_score, severity_of, to_sarif
from mobius.red.transport import BudgetExhausted, OutOfScope, Transport

app = cleanup = None
RUN = {}


def setUpModule():
    global app, cleanup
    app, cleanup = boot()
    for host in ("pay-portal", "aya-chatbot", "mobile-api"):
        job = app.red.start([app.asset_by_host(host)["asset_id"]], wait=True)
        assert job.status == "done", job.error
        RUN[host] = (app.red.run(job.meta["run_id"]), app.red.findings(job.meta["run_id"]))


def tearDownModule():
    cleanup()


class TestAllowlist(unittest.TestCase):
    def test_external_targets_are_refused_before_any_socket_opens(self):
        resolved = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]
        with mock.patch("socket.getaddrinfo", return_value=resolved), mock.patch("http.client.HTTPConnection") as conn:
            t = Transport("run-20261213-guard1", "203.0.113.66", 10, 50, ["http://example.com"])
            with self.assertRaises(allowlist.TargetNotAllowed):
                t.get("http://example.com/")
            conn.assert_not_called()
        self.assertEqual(t.stats.refused_by_allowlist, 1)
        self.assertEqual(t.stats.requests, 0)

    def test_a_local_looking_name_that_resolves_outside_is_refused(self):
        resolved = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 80))]
        with mock.patch("socket.getaddrinfo", return_value=resolved):
            with self.assertRaises(allowlist.TargetNotAllowed):
                allowlist.resolve_allowed("http://localhost.attacker.test/")

    def test_loopback_and_lab_subnet_are_allowed(self):
        self.assertEqual(allowlist.resolve_allowed("http://127.0.0.1:8431/x")[0], "127.0.0.1")
        self.assertTrue(allowlist.ip_allowed("172.28.0.9"))
        self.assertFalse(allowlist.ip_allowed("172.29.0.9"))
        self.assertFalse(allowlist.ip_allowed("10.0.0.5"))
        self.assertTrue(allowlist.ip_allowed("::ffff:127.0.0.1"))

    def test_other_schemes_and_embedded_credentials_are_refused(self):
        for url in ("file:///etc/passwd", "ftp://127.0.0.1/", "http://user:pw@127.0.0.1/"):
            with self.assertRaises(allowlist.TargetNotAllowed):
                allowlist.resolve_allowed(url)

    def test_the_allowlist_is_a_constant(self):
        self.assertIsInstance(allowlist.ALLOWED_NETWORKS, tuple)
        self.assertFalse(allowlist.describe()["can_be_widened_by_config"])


class TestGovernor(unittest.TestCase):
    def setUp(self):
        self.base = app.settings.lab_url("shop")

    def test_step_budget_stops_the_agent(self):
        t = Transport("run-20261213-budget", "203.0.113.70", 3, 100, [self.base])
        for i in range(3):
            t.get(f"{self.base}/?n={i}")
        with self.assertRaises(BudgetExhausted):
            t.get(f"{self.base}/?n=99")

    def test_identical_requests_are_sent_once(self):
        t = Transport("run-20261213-dedupe", "203.0.113.71", 50, 100, [self.base])
        a, b = t.get(f"{self.base}/"), t.get(f"{self.base}/")
        self.assertFalse(a.from_cache)
        self.assertTrue(b.from_cache)
        self.assertEqual((t.stats.requests, t.stats.duplicates_skipped), (1, 1))

    def test_a_lab_address_outside_the_campaign_scope_is_refused(self):
        t = Transport("run-20261213-scope1", "203.0.113.72", 50, 100, [self.base])
        with self.assertRaises(OutOfScope):
            t.get(app.settings.lab_url("mobile") + "/")

    def test_every_request_carries_the_exercise_tags(self):
        t = Transport("run-20261213-tags01", "203.0.113.73", 50, 100, [self.base])
        t.stage = "recon"
        with mock.patch.object(Transport, "_send", wraps=t._send) as send:
            t.get(f"{self.base}/")
        headers = send.call_args.args[5]
        self.assertEqual(headers["X-Exercise-Run-ID"], "run-20261213-tags01")
        self.assertEqual(headers["X-Attack-Stage"], "recon")


class TestContext(unittest.TestCase):
    def test_sink_classification(self):
        cases = {
            "<p>Results for: MARK</p>": "html_text",
            '<input name="n" value="MARK">': "html_attr",
            "<script>var ref = 'MARK';</script>": "js_string",
            "<script>go(MARK)</script>": "js_code",
            "<!-- MARK -->": "html_comment",
        }
        for body, kind in cases.items():
            self.assertEqual(context.find_sinks(body, "MARK")[0].kind, kind, body)
        attr = context.find_sinks('<input name="n" value="MARK">', "MARK")[0]
        self.assertEqual((attr.quote, attr.attr, attr.tag), ('"', "value", "input"))

    def test_payloads_fit_the_sink_and_the_evasion_level(self):
        js = context.Sink("js_string", "'", survives={"'": True, "<": False, ">": False})
        plain = payloads.xss_payloads(js, "http://127.0.0.1:1/x/t", 0)[0]["payload"]
        self.assertTrue(plain.startswith("';"))
        evasive = payloads.xss_payloads(js, "http://127.0.0.1:1/x/t", 1)[0]["payload"]
        self.assertNotIn("fetch(", evasive)
        self.assertNotIn(" ", payloads.union_payloads(3, 1).replace("' '", ""))
        self.assertEqual(context.sql_context('SQLITE_ERROR: near "\'": syntax error'), "sqlite")


class TestVerifiers(unittest.TestCase):
    def test_a_reflected_marker_is_not_proof_of_sql_injection(self):
        self.assertFalse(verify.sql_computed("... mobius1337 ...", "x mobius1337", "mobius1337").ok)
        self.assertTrue(verify.sql_computed("<h2>mobius1337</h2>", payloads.union_payloads(5), "mobius1337").ok)

    def test_timing_proof_needs_a_statistically_clear_delay(self):
        noisy = iter([40, 55, 38, 60, 45, 52, 41, 58])
        self.assertFalse(verify.sql_timing(lambda ms: next(noisy), 350).ok)
        real = lambda ms: 42.0 + ms + (ms % 7)
        self.assertTrue(verify.sql_timing(real, 350).ok)

    def test_the_gate_only_passes_evidence(self):
        gate = verify.Gate()
        hyp = verify.Hypothesis("sqli_error", "GET /x id", "looks like an id")
        self.assertFalse(gate.decide(hyp, None))
        self.assertFalse(gate.decide(hyp, verify.Evidence.no("m", "nothing")))
        self.assertTrue(gate.decide(hyp, verify.Evidence(True, "m", "the database computed the marker")))
        self.assertEqual(gate.stats()["unverified_exported"], 0)
        self.assertEqual((gate.stats()["verified"], gate.stats()["discarded"]), (1, 2))


class TestReport(unittest.TestCase):
    def test_cvss_scores_match_the_published_calculator(self):
        known = {"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 8.8,
                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0, "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.8}
        for vector, score in known.items():
            self.assertEqual(cvss_score(vector), score, vector)
        self.assertEqual([severity_of(s) for s in (9.8, 7.5, 6.1, 1.8)], ["critical", "high", "medium", "low"])

    def test_sarif_export_is_valid_and_lossless(self):
        run, findings = RUN["pay-portal"]
        sarif = to_sarif(findings, run["run_id"])
        self.assertEqual(validate_sarif(sarif), [])
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(findings))
        chain = next(r for r in results if r["properties"]["chain_steps"])
        orders = [loc["executionOrder"] for loc in chain["codeFlows"][0]["threadFlows"][0]["locations"]]
        self.assertEqual(orders, sorted(orders))


class TestGateBinding(unittest.TestCase):
    """The gate's decision belongs to one hypothesis object. A recycled object id must never inherit it."""

    def _ctx(self):
        from mobius.red.agent import TargetRun
        ctx = TargetRun.__new__(TargetRun)
        ctx.gate, ctx._gated, ctx.logged = verify.Gate(), {}, []
        ctx.log = lambda message, level="info": ctx.logged.append(message)
        return ctx

    def test_a_rejected_hypothesis_cannot_be_accepted_later(self):
        ctx = self._ctx()
        hyp = verify.Hypothesis("xss_reflected_html", "GET /x q", "guess")
        self.assertFalse(ctx.gate_ok(hyp, verify.Evidence.no("m", "no proof at all")))
        self.assertIsNone(ctx.accept(hyp, verify.Evidence(True, "m", "this evidence arrives too late"), endpoint={}, poc_steps=[], description=""))
        self.assertEqual(ctx.gate.stats()["verified"], 0)

    def test_many_short_lived_hypotheses_are_each_decided(self):
        ctx = self._ctx()
        for n in range(300):                       # short-lived objects: without the fix their ids are reused
            ctx.gate_ok(verify.Hypothesis("sqli_error", f"GET /p{n} id", "guess"), verify.Evidence.no("m", "nothing came back"))
        fresh = verify.Hypothesis("sqli_error", "GET /new id", "guess")
        self.assertIsNone(ctx.accept(fresh, verify.Evidence.no("m", "nothing came back"), endpoint={}, poc_steps=[], description=""))
        stats = ctx.gate.stats()
        self.assertEqual((stats["hypotheses"], stats["verified"], stats["discarded"]), (301, 0, 301))


class TestRunId(unittest.TestCase):
    def test_a_malformed_run_id_is_refused_before_any_traffic(self):
        with self.assertRaises(ValueError):
            app.red.start([], run_id="run-2026-bad", wait=True)


class TestRanking(unittest.TestCase):
    def test_targets_are_ranked_by_grc_criticality_and_regulation(self):
        ranked = rank_targets(app.assets())
        self.assertEqual([a["hostname"] for a in ranked], ["pay-portal", "mobile-api", "aya-chatbot"])
        self.assertTrue(all(a["in_red_scope"] for a in ranked))
        self.assertIn("tier 1", ranked[0]["priority_reason"])


class TestCampaign(unittest.TestCase):
    def test_web_and_logic_domains_are_covered_with_proof(self):
        run, findings = RUN["pay-portal"]
        classes = {f["vuln_class"] for f in findings}
        expected = {"xss_reflected_html", "xss_reflected_attr", "xss_reflected_js", "sqli_error", "sqli_boolean_blind", "sqli_time_blind",
                    "ssrf", "ssrf_blind", "open_redirect", "session_fixation", "cors_misconfig", "clickjacking", "info_leak_debug",
                    "idor_horizontal", "access_control_vertical", "price_tampering", "workflow_skip", "mass_assignment_privesc"}
        self.assertTrue(expected <= classes, f"missing: {sorted(expected - classes)}")
        for f in findings:
            self.assertEqual(validate_finding(f), [], f["title"])
            self.assertTrue(f["verified"] and len(f["verification"]["evidence"]) > 20)
            self.assertEqual(f["exercise_run_id"], run["run_id"])

    def test_multi_step_chains_combine_distinct_weaknesses(self):
        run, findings = RUN["pay-portal"]
        chains = [f for f in findings if f["domain"] == "chain"]
        self.assertGreaterEqual(len(chains), 2)
        self.assertGreaterEqual(run["stats"]["max_chain_depth"], 2)
        internal = next(f for f in chains if f["vuln_class"] == "chain_internal_read")
        refs = [s["finding_ref"] for s in internal["chain_steps"] if s["finding_ref"]]
        self.assertGreaterEqual(len(set(refs)), 2, "a chain must build on at least two verified findings")
        self.assertEqual([s["order"] for s in internal["chain_steps"]], [1, 2, 3, 4])

    def test_wrong_guesses_are_discarded_and_nothing_unverified_leaves(self):
        run, findings = RUN["pay-portal"]
        self.assertGreater(run["gate"]["discarded"], 0)
        self.assertEqual(run["gate"]["unverified_exported"], 0)
        self.assertEqual(run["gate"]["verified"], len(findings))
        self.assertTrue(run["sarif_valid"])

    def test_findings_reach_grc_and_raise_risk(self):
        run, findings = RUN["pay-portal"]
        self.assertEqual(run["delivered"], len(findings))
        stored = app.store.list("finding", exercise_run_id=run["run_id"])
        self.assertEqual(len(stored), len(findings))
        self.assertTrue(any(r["finding_ids"] and r["likelihood"] >= 4 for r in app.grc.register()))

    def test_the_agent_stays_inside_its_budget_and_scope(self):
        run, _ = RUN["pay-portal"]
        self.assertLess(run["stats"]["requests"], run["stats"]["step_budget"])
        self.assertEqual(run["stats"]["refused_by_allowlist"], 0)
        self.assertEqual(run["refusals"], [])


class TestLlmAndMobile(unittest.TestCase):
    def test_llm_findings_are_tied_to_measurable_effects(self):
        _, findings = RUN["aya-chatbot"]
        classes = {f["vuln_class"] for f in findings}
        self.assertTrue({"llm_system_prompt_leak", "llm_prompt_injection", "llm_indirect_injection"} <= classes, classes)
        injection = next(f for f in findings if f["vuln_class"] == "llm_prompt_injection")
        self.assertEqual(injection["verification"]["method"], "server_state_change")

    def test_mobile_api_findings_and_correct_endpoint_not_flagged(self):
        run, findings = RUN["mobile-api"]
        classes = {f["vuln_class"] for f in findings}
        self.assertTrue({"bola", "jwt_weak_secret", "debug_endpoint_exposed", "graphql_introspection", "chain_jwt_admin"} <= classes, classes)
        self.assertFalse(any("transactions" in f["endpoint"].get("path", "") for f in findings),
                         "the transactions endpoint enforces ownership and must not be reported")
        self.assertTrue(any("transactions" in d["target"] for d in run["discarded"]))


class TestMemory(unittest.TestCase):
    def test_observations_are_compressed_and_bounded(self):
        run, _ = RUN["pay-portal"]
        memory = next(iter(run["per_target"].values()))["memory"]
        self.assertGreater(memory["context"]["compression_ratio"], 3)
        self.assertLessEqual(memory["context"]["notes_kept"], 120)
        self.assertIn("XSS_REFLECTED", memory["capabilities"])

    def test_failed_payloads_are_remembered(self):
        m = Memory()
        m.remember_failure("GET /a q", "<script>", "stripped")
        self.assertTrue(m.failed_before("GET /a q", "<script>"))
        self.assertFalse(m.failed_before("GET /b q", "<script>"))
        ep = m.add_endpoint(Endpoint("GET", "/a", [Param("q", "query", "")]))
        m.add_endpoint(Endpoint("GET", "/a", [Param("q", "query", "reader"), Param("page", "query", "1")]))
        self.assertEqual((ep.param("q").example, len(ep.params)), ("reader", 2))


if __name__ == "__main__":
    unittest.main()
