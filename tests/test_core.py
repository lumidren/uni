"""Core, identity and the four cross-course APIs (M01, E04, E06)."""
import copy
import time
import unittest

from helpers import Client, boot

from mobius.core import contracts
from mobius.core.ids import new_id, now_utc, plus_seconds
from mobius.core.llm import scrub
from mobius.red.report import build_finding
from mobius.red.verify import Evidence

app = cleanup = None


def setUpModule():
    global app, cleanup
    app, cleanup = boot(lab=False)


def tearDownModule():
    cleanup()


def sample_finding(hostname="ws-hr-03", run_id="run-20261213-test01", vuln="info_leak_debug"):
    asset = app.asset_by_host(hostname)
    ev = Evidence(True, "differential_response", "Synthetic evidence for an automated test.")
    return build_finding(vuln, run_id=run_id, asset=asset, evidence=ev,
                         endpoint={"method": "GET", "url": "http://127.0.0.1/x", "path": "/x", "param": ""},
                         poc_steps=[{"n": 1, "action": "test"}], description="test finding", stage="test")


def sample_incident(hostname="ws-hr-03", run_id=None):
    now = now_utc()
    return {"incident_id": new_id(), "exercise_run_id": run_id, "asset_id": app.asset_by_host(hostname)["asset_id"],
            "title": "test incident", "technique": "T1110.003", "severity": "low", "confidence": 0.9, "detection_source": "rule",
            "xai": {"summary": "summary of the test incident", "reasoning": "reasoning of the test incident",
                    "features": [{"name": "auth_fail_count", "value": 9.0, "contribution": 1.0}], "evidence_event_ids": ["e1"]},
            "timeline": {"attack_start_utc": plus_seconds(now, -30), "detected_utc": now, "contained_utc": None, "recovered_utc": None},
            "kpi": {"mttd_sec": 30.0, "mttc_sec": None, "mttr_sec": None}, "containment": {"status": "none", "actions": []},
            "status": "open", "sequence": 1, "updated_utc": now}


class TestSeed(unittest.TestCase):
    def test_registry_is_coherent_and_synthetic(self):
        assets = app.assets()
        self.assertGreaterEqual(len(assets), 15)
        types = {a["asset_type"] for a in assets}
        self.assertTrue({"web_app", "llm_chatbot", "windows_ad", "linux_host", "firewall", "mobile_backend"} <= types)
        ids = {a["asset_id"] for a in assets}
        for a in assets:
            self.assertTrue(a["synthetic"])
            self.assertIn(a["criticality_tier"], (1, 2, 3, 4))
            self.assertTrue(set(a["depends_on"]) <= ids, "dependencies must point at real assets")
            self.assertFalse(contracts.validate("asset_profile", {k: v for k, v in a.items()}))


class TestApi01(unittest.TestCase):
    def test_fields_and_speed(self):
        c = Client(app, "red.operator")
        started = time.perf_counter()
        status, body = c.get("/assets/profile")
        elapsed_ms = (time.perf_counter() - started) * 1000
        self.assertEqual(status, 200)
        self.assertLess(elapsed_ms, 500, "API-01 must answer in under 500 ms")
        for asset in body["assets"]:
            for field in ("asset_id", "hostname", "ip_or_url", "criticality_tier", "mtd_minutes", "rpo_minutes", "applicable_standards"):
                self.assertIn(field, asset)
            self.assertFalse(contracts.validate("asset_profile", asset))

    def test_requires_sign_in(self):
        self.assertEqual(Client(app).get("/assets/profile")[0], 401)

    def test_standalone_mode_uses_fixtures(self):
        app.store.set_setting("mode", "standalone")
        try:
            got = app.peers["red"].asset_profiles()
            self.assertEqual(got["source"], "fixture")
            self.assertGreaterEqual(len(got["assets"]), 15)
        finally:
            app.store.set_setting("mode", "integrated")


class TestApi03(unittest.TestCase):
    def setUp(self):
        self.peer = app.peers["red"]

    def test_verified_finding_is_accepted_once(self):
        f = sample_finding()
        s1, r1 = self.peer.call("grc", "POST", "/api/v1/findings", f)
        s2, r2 = self.peer.call("grc", "POST", "/api/v1/findings", f)
        self.assertEqual((s1, r1["accepted"]), (201, 1))
        self.assertEqual((s2, r2["duplicates"]), (200, 1))
        self.assertIn("risk_update", r1["results"][0])

    def test_unverified_finding_is_rejected(self):
        f = sample_finding()
        f["verified"] = False
        status, body = self.peer.call("grc", "POST", "/api/v1/findings", f)
        self.assertEqual(status, 422)
        self.assertFalse(app.store.exists("finding", f["finding_id"]))
        f2 = sample_finding()
        del f2["verification"]
        self.assertEqual(self.peer.call("grc", "POST", "/api/v1/findings", f2)[0], 422)

    def test_same_id_with_different_content_conflicts(self):
        f = sample_finding()
        self.peer.call("grc", "POST", "/api/v1/findings", f)
        self.assertEqual(self.peer.call("grc", "POST", "/api/v1/findings", {**f, "title": "changed title"})[0], 409)

    def test_unknown_asset_and_bad_types_are_rejected(self):
        f = sample_finding()
        f["asset_id"] = new_id()
        self.assertEqual(self.peer.call("grc", "POST", "/api/v1/findings", f)[0], 422)
        g = sample_finding()
        g["cvss"]["base_score"] = "high"
        status, body = self.peer.call("grc", "POST", "/api/v1/findings", g)
        self.assertEqual(status, 422)
        self.assertTrue(any("base_score" in d for d in body["details"]))

    def test_sarif_document_is_ingested(self):
        from mobius.red.report import to_sarif
        f = sample_finding(vuln="sqli_error")
        sarif = to_sarif([f], f["exercise_run_id"])
        self.assertFalse(contracts.validate_sarif(sarif))
        status, body = self.peer.call("grc", "POST", "/api/v1/findings", sarif)
        self.assertEqual((status, body["format"]), (201, "sarif-2.1.0"))
        self.assertTrue(app.store.exists("finding", f["finding_id"]))

    def test_people_cannot_publish_findings(self):
        self.assertEqual(Client(app, "red.operator").post("/findings", sample_finding())[0], 403)


class TestApi04(unittest.TestCase):
    def setUp(self):
        self.peer = app.peers["blue"]

    def test_out_of_order_updates_merge_by_sequence(self):
        first = sample_incident()
        third = copy.deepcopy(first)
        third.update(sequence=3, status="contained")
        third["timeline"]["contained_utc"] = plus_seconds(first["timeline"]["detected_utc"], 20)
        third["kpi"]["mttc_sec"] = 20.0
        third["containment"] = {"status": "contained", "actions": [{"intent": "block_ip", "status": "executed"}]}
        self.assertEqual(self.peer.call("grc", "POST", "/api/v1/incidents", third)[0], 201)
        status, body = self.peer.call("grc", "POST", "/api/v1/incidents", first)
        self.assertEqual((status, body["status"]), (201, "accepted_out_of_order"))
        stored = app.store.get("incident", first["incident_id"])
        self.assertEqual(stored["sequence"], 3)
        self.assertEqual(stored["containment"]["status"], "contained")
        self.assertEqual(stored["kpi"]["mttc_sec"], 20.0)
        self.assertEqual(self.peer.call("grc", "POST", "/api/v1/incidents", third)[1]["status"], "duplicate_ignored")

    def test_impossible_timeline_is_rejected(self):
        bad = sample_incident()
        bad["timeline"]["contained_utc"] = plus_seconds(bad["timeline"]["detected_utc"], -5)
        self.assertEqual(self.peer.call("grc", "POST", "/api/v1/incidents", bad)[0], 422)

    def test_incident_without_explanation_is_rejected(self):
        bad = sample_incident()
        bad["xai"]["features"] = []
        self.assertEqual(self.peer.call("grc", "POST", "/api/v1/incidents", bad)[0], 422)

    def test_malformed_json_gives_422(self):
        c = Client(app)
        c.token = app.auth.service_token("blue")
        self.assertEqual(c.request("POST", "/incidents", raw=b'{"incident_id": ')[0], 422)


class TestRbac(unittest.TestCase):
    def test_each_role_sees_only_its_workspace(self):
        red, soc, ciso, auditor = (Client(app, u) for u in ("red.operator", "soc.analyst", "ciso", "auditor"))
        self.assertEqual(red.get("/grc/risks")[0], 403)
        self.assertEqual(soc.get("/grc/risks")[0], 403)
        self.assertEqual(ciso.get("/grc/risks")[0], 200)
        self.assertEqual(red.get("/red/targets")[0], 200)
        self.assertEqual(ciso.post("/red/campaigns", {})[0], 403, "the CISO may read Red but not launch attacks")
        self.assertEqual(auditor.get("/grc/risks")[0], 200)
        self.assertEqual(auditor.post("/grc/optimise", {"budget": 1000})[0], 403, "the auditor is read-only")
        self.assertEqual(soc.get("/admin/users")[0], 403)

    def test_forged_and_unsigned_tokens_are_refused(self):
        from mobius.core import jwtlite
        c = Client(app)
        c.token = jwtlite.encode({"iss": "mobius-sso", "sub": "ciso", "role": "ciso", "exp": int(time.time()) + 600}, "", "none")
        self.assertEqual(c.get("/grc/risks")[0], 401)
        c.token = jwtlite.encode({"iss": "mobius-sso", "sub": "ciso", "role": "ciso", "exp": int(time.time()) + 600}, "wrong-key")
        self.assertEqual(c.get("/grc/risks")[0], 401)

    def test_one_token_works_across_all_portals(self):
        admin = Client(app, "admin")
        for path in ("/red/targets", "/blue/health", "/grc/posture", "/purple/runs", "/admin/system"):
            self.assertEqual(admin.get(path)[0], 200, path)

    def test_wrong_password_is_refused_and_logged(self):
        status, _ = Client(app).post("/auth/login", {"username": "ciso", "password": "not-the-password"})
        self.assertEqual(status, 401)
        self.assertTrue(any(e["action"] == "auth.login_failed" for e in app.audit.entries(50)))


class TestAudit(unittest.TestCase):
    def test_chain_verifies_and_database_refuses_edits(self):
        Client(app, "ciso").post("/grc/ask", {"question": "breach notification deadline"})
        Client(app, "admin").post("/admin/mode", {"mode": "integrated"})
        self.assertTrue(app.audit.verify()["ok"])
        with self.assertRaises(Exception):
            app.store.db.execute("UPDATE audit SET actor = 'nobody' WHERE seq = 1")
        with self.assertRaises(Exception):
            app.store.db.execute("DELETE FROM audit WHERE seq = 1")

    def test_tampering_with_the_file_is_detected(self):
        app.audit.record("tester", "admin", "test.entry", "one")
        app.audit.record("tester", "admin", "test.entry", "two")
        db = app.store.db
        db.execute("DROP TRIGGER audit_no_update")            # an attacker with direct file access
        seq = db.execute("SELECT MAX(seq) FROM audit").fetchone()[0] - 1
        db.execute("UPDATE audit SET detail = '{\"changed\":true}' WHERE seq = ?", (seq,))
        result = app.audit.verify()
        self.assertFalse(result["ok"])
        self.assertEqual(result["broken_at_seq"], seq)


class TestLlm(unittest.TestCase):
    def test_sensitive_tasks_never_leave_the_machine(self):
        app.store.set_setting("llm_provider", "anthropic")
        try:
            for row in app.ai.routing_table():
                if row["sensitivity"] == "sensitive":
                    self.assertEqual(row["routed_to"], "local", row["task"])
        finally:
            app.store.set_setting("llm_provider", "local")

    def test_provider_timeout_falls_back_to_local_and_queues_a_retry(self):
        app.store.set_setting("llm_provider", "simulated-external")
        app.ai.chaos_external_timeout = True
        before = len(app.ai.retry_queue())
        try:
            out = app.ai.narrate("grc.rag_answer", {"q": "x"}, lambda f: "local answer")
        finally:
            app.ai.chaos_external_timeout = False
            app.store.set_setting("llm_provider", "local")
        self.assertEqual((out.text, out.provider, out.fallback), ("local answer", "local", True))
        self.assertEqual(len(app.ai.retry_queue()), before + 1)

    def test_budget_is_enforced(self):
        app.store.set_setting("token_budget_per_run", 1)
        try:
            app.ai.narrate("red.plan", {"a": 1}, lambda f: "long wording", run_id="run-20261213-budget")
            out = app.ai.narrate("red.plan", {"a": 1}, lambda f: "long wording", run_id="run-20261213-budget", compact=lambda f: "short")
        finally:
            app.store.set_setting("token_budget_per_run", 120000)
        self.assertEqual(out.text, "short")
        self.assertIn("budget", out.note)

    def test_identifiers_are_scrubbed_before_external_calls(self):
        text = scrub("host 10.20.0.10 user a.b@example.test token eyJhbGciOi.eyJzdWIi.abc password=hunter2")
        for secret in ("10.20.0.10", "a.b@example.test", "eyJhbGciOi", "hunter2"):
            self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
