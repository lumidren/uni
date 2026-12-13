"""The integrated platform (E05 - E08): closed loop, trace, chaos, quality gates, FinOps and the evasion round."""
import os
import unittest

from helpers import Client, boot

from mobius.app import TRACE_STAGES

app = cleanup = None
LOOP = {}


def setUpModule():
    global app, cleanup
    app, cleanup = boot()
    job = app.purple.start_loop("ciso", hostname="pay-portal", wait=True)
    assert job.status == "done", job.error
    LOOP.update(job.result)


def tearDownModule():
    cleanup()


class TestClosedLoop(unittest.TestCase):
    def test_upstream_evidence_changes_downstream_state(self):
        g = LOOP["grc"]
        self.assertGreater(g["mean_inherent"][1], g["mean_inherent"][0], "verified findings must raise inherent risk")
        self.assertGreater(g["mean_residual"][1], g["mean_residual"][0], "a proven bypass must raise residual risk")
        self.assertLess(g["mean_residual"][2], g["mean_residual"][1], "containment and patches must lower residual risk")
        self.assertLess(g["residual_ale_usd"][2], g["residual_ale_usd"][1])

    def test_red_blue_and_grc_all_did_their_part(self):
        self.assertGreaterEqual(LOOP["red"]["verified"], 15)
        self.assertGreaterEqual(LOOP["red"]["max_chain_depth"], 2)
        self.assertGreaterEqual(LOOP["blue"]["incidents"], 3, "the web attack plus two post-exploitation techniques")
        self.assertIn("blocked by firewall", LOOP["blue"]["attacker_after_containment"])
        self.assertGreaterEqual(LOOP["blue"]["patches_validated"], 5)
        self.assertGreaterEqual(LOOP["grc"]["aars"], 1)

    def test_kpis_are_reported_to_grc(self):
        kpis = LOOP["blue"]["kpis"]
        for key in ("mttd_sec", "mttc_sec", "mttr_sec"):
            self.assertIsNotNone(kpis[key], key)
        stored = app.store.list("incident", exercise_run_id=LOOP["run_id"])
        self.assertEqual(len(stored), LOOP["blue"]["incidents"])
        rows = [r for r in app.grc.kpi_compliance() if r["incident_id"] in {i["incident_id"] for i in stored}]
        self.assertTrue(all(r["mttd"]["met"] for r in rows))

    def test_virtual_patches_stop_the_proof_of_concept_and_keep_the_site_working(self):
        patches = [p for p in app.store.list("virtual_patch") if p["run_id"] == LOOP["run_id"]]
        validated = [p for p in patches if p["status"] == "validated"]
        self.assertTrue(validated)
        for p in validated:
            self.assertEqual(p["after"]["status"], 403)
            self.assertTrue(p["after"]["rule"].startswith("VP-"))
            if p["benign_check"]:
                self.assertNotEqual(p["benign_check"]["status"], 403, f"{p['finding_title']}: the patch must not block normal use")
        logic = [p for p in patches if p["status"] == "not_patchable"]
        self.assertTrue(any(p["vuln_class"] == "price_tampering" for p in logic), "logic flaws are reported honestly as not patchable")

    def test_one_run_id_links_asset_to_after_action_review(self):
        client = Client(app, "auditor")
        status, t = client.get(f"/purple/timeline?run_id={LOOP['run_id']}")
        self.assertEqual(status, 200)
        present = {s["key"] for s in t["stages"] if s["count"]}
        self.assertEqual(present, set(TRACE_STAGES), "every stage of the chain must appear in the trace")
        times = [e["ts_utc"] for e in t["entries"]]
        self.assertEqual(times, sorted(times))
        run = next(r for r in client.get("/purple/runs")[1]["runs"] if r["run_id"] == LOOP["run_id"])
        self.assertTrue(run["complete_chain"])
        self.assertTrue(all(e["run_id"] == LOOP["run_id"] for e in t["entries"]))

    def test_blue_correlated_red_traffic_only_after_detecting_it(self):
        web = next(i for i in app.blue.incidents(LOOP["run_id"]) if i["technique"] == "T1190")
        self.assertEqual(web["exercise_run_id"], LOOP["run_id"])
        self.assertGreater(web["correlation"]["tagged_events"], 0)
        self.assertIn("recon", web["correlation"]["stages"])
        self.assertTrue(web["related_finding_ids"])

    def test_after_action_review_is_complete(self):
        aar = next(a for a in app.store.list("aar") if a.get("run_id") == LOOP["run_id"] and a["technique"] == "T1190")
        self.assertTrue(aar["root_causes"] and aar["recommendations"] and aar["went_well"])
        self.assertTrue(any("virtual patch" in line for line in aar["went_well"]))
        self.assertTrue(any("code" in line for line in aar["to_improve"]))


class TestChaos(unittest.TestCase):
    def test_every_fault_is_survived(self):
        before = (app.grc.posture()["mean_residual"], app.store.count("finding"))
        status, result = Client(app, "admin").post("/purple/chaos")
        self.assertEqual(status, 200)
        failed = [r for r in result["results"] if not r["passed"]]
        self.assertEqual(failed, [], failed)
        self.assertGreaterEqual(result["total"], 12)
        self.assertEqual(app.store.count("finding"), before[1], "the suite must clean up its synthetic records")
        self.assertEqual(app.store.outbox_list("queued"), [])

    def test_only_authorised_roles_can_inject_faults(self):
        self.assertEqual(Client(app, "red.operator").post("/purple/chaos")[0], 403)
        self.assertEqual(Client(app, "ciso").post("/purple/chaos/outage", {"service": "grc", "seconds": 5})[0], 403)


class TestQuality(unittest.TestCase):
    def test_release_gates_pass_after_a_real_exercise(self):
        status, g = Client(app, "admin").get("/admin/quality-gates")
        self.assertEqual(status, 200)
        failed = [x for x in g["gates"] if not x["passed"]]
        self.assertEqual(failed, [], failed)
        self.assertTrue(g["release_ready"])
        names = " ".join(x["gate"] for x in g["gates"])
        for required in ("Citation validity", "PoC precision", "XAI completeness"):
            self.assertIn(required, names)


class TestFinops(unittest.TestCase):
    def test_every_ai_call_is_metered_per_module_and_run(self):
        f = Client(app, "admin").get("/admin/finops")[1]
        self.assertTrue({"red", "blue", "grc"} <= set(f["by_module"]))
        self.assertGreater(f["totals"]["tokens"], 0)
        self.assertIn(LOOP["run_id"], f["by_run"])
        for row in f["by_module"].values():
            self.assertGreaterEqual(row["mean_latency_ms"], 0)
        self.assertEqual(f["totals"]["actual_cost_usd"], 0.0, "the local engine costs nothing")
        self.assertGreater(f["totals"]["if_external_usd"], 0)

    def test_licence_plan_is_enforced(self):
        admin, red = Client(app, "admin"), Client(app, "red.operator")
        ent = admin.post("/admin/plan", {"plan": "starter"})[1]
        self.assertFalse(ent["within_plan"])
        self.assertTrue(any("assets" in v for v in ent["violations"]))
        admin.request("POST", "/admin/plan", {"plan": "starter"})
        app.store.set_setting("plan", "starter")
        for _ in range(2):
            app.store.put("red_run", f"run-fake-{_}", {"run_id": f"run-fake-{_}", "started_utc": app.red.runs()[0]["started_utc"], "status": "done", "finding_ids": []})
        self.assertEqual(red.post("/red/campaigns", {})[0], 403)
        app.store.set_setting("plan", "enterprise")
        for _ in range(2):
            app.store.delete("red_run", f"run-fake-{_}")

    def test_budgets_can_be_changed_only_by_the_administrator(self):
        self.assertEqual(Client(app, "ciso").post("/admin/finops/budgets", {"daily": 10})[0], 403)
        admin = Client(app, "admin")
        self.assertEqual(admin.post("/admin/finops/budgets", {"daily": -5})[0], 422)
        self.assertEqual(admin.post("/admin/finops/budgets", {"daily": 3000000})[1]["daily"], 3000000)


@unittest.skipIf(os.environ.get("MOBIUS_SKIP_SLOW") == "1", "slow test skipped")
class TestEvasion(unittest.TestCase):
    """Closed-loop evasion round: three Red campaigns against a hardened target. About two minutes."""

    @classmethod
    def setUpClass(cls):
        job = app.purple.start_evasion("admin", hostname="pay-portal", wait=True)
        assert job.status == "done", job.error
        cls.r = job.result

    def test_red_adapts_to_the_waf(self):
        r1, r2 = self.r["rounds"][0], self.r["rounds"][1]
        self.assertGreater(r1["red"]["waf_blocks"], 0, "the plain attack must hit the WAF")
        self.assertGreater(r1["red"]["adaptations"], 0)
        self.assertGreater(r1["red"]["verified"], 0, "evasion must still find real weaknesses behind the WAF")
        self.assertLess(r2["red"]["waf_blocks"], r1["red"]["waf_blocks"], "starting with encoded payloads must trigger fewer signatures")

    def test_blue_detects_and_explains_every_round(self):
        for row in self.r["rounds"]:
            self.assertTrue(row["blue"]["detected"], row["title"])
            self.assertTrue(row["blue"]["explanation"])
            self.assertIn(row["blue"]["containment"], ("contained", "auto_contained"))

    def test_blue_adaptation_takes_findings_away_from_red(self):
        r2, r3 = self.r["rounds"][1], self.r["rounds"][2]
        self.assertLess(r3["red"]["verified"], r2["red"]["verified"])
        self.assertTrue(self.r["verdict"]["blue_adaptation_reduced_findings"])


if __name__ == "__main__":
    unittest.main()
