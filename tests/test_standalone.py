"""Standalone Mode (SRS A-04): each subsystem can be run and graded without the other two."""
import unittest

from helpers import Client, boot


class TestStandaloneGrc(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.cleanup = boot(service="grc", mode="standalone")
        cls.ciso = Client(cls.app, "ciso")

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    def test_only_grc_is_running(self):
        self.assertIsNone(self.app.red)
        self.assertIsNone(self.app.blue)
        self.assertEqual(self.ciso.get("/health")[1]["mode"], "standalone")
        self.assertEqual(self.ciso.get("/red/targets")[0], 404)

    def test_recorded_peer_data_arrived_through_the_real_contracts(self):
        findings = self.ciso.get("/findings")[1]
        incidents = self.ciso.get("/incidents")[1]
        self.assertGreaterEqual(findings["count"], 5)
        self.assertGreaterEqual(incidents["count"], 2)
        posture = self.ciso.get("/grc/risks")[1]["posture"]
        self.assertGreaterEqual(posture["elevated_by_red"], 1, "fixture findings must raise inherent risk")
        self.assertGreaterEqual(posture["reduced_by_blue"], 1, "fixture incidents must lower residual risk")


class TestStandaloneBlue(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.cleanup = boot(service="blue", mode="standalone")
        cls.soc = Client(cls.app, "soc.analyst")

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    def test_assets_come_from_the_fixture(self):
        self.assertIsNone(self.app.grc)
        self.assertEqual(self.app.blue.asset_source["source"], "fixture")
        self.assertEqual(len(self.app.blue.assets), 17)

    def test_detect_explain_and_contain_without_peers(self):
        self.assertEqual(self.soc.post("/blue/simulate", {"scenario": "kerberoasting"})[0], 200)
        incident = self.soc.get("/blue/incidents")[1]["incidents"][0]
        self.assertEqual(incident["technique"], "T1558.003")
        self.assertEqual(incident["containment_status"], "auto_contained", "the lone Blue must have lab devices to act on")
        full = self.soc.get(f"/blue/incidents/{incident['incident_id']}")[1]
        self.assertTrue(full["xai"]["features"])
        kept = self.app.store.list("standalone_incident")
        self.assertTrue(kept, "the outgoing API-04 body is kept locally so it can be inspected")

    def test_findings_for_virtual_patching_come_from_the_fixture(self):
        self.assertGreaterEqual(len(self.app.peers["blue"].findings()), 5)


class TestStandaloneRed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.cleanup = boot(service="red", mode="standalone")
        cls.red = Client(cls.app, "red.operator")

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    def test_targets_are_ranked_from_the_fixture(self):
        targets = self.red.get("/red/targets")[1]
        self.assertEqual(targets["source"], "fixture")
        self.assertEqual([a["hostname"] for a in targets["ranking"]], ["pay-portal", "mobile-api", "aya-chatbot"])

    def test_a_campaign_runs_and_keeps_its_findings_locally(self):
        job = self.app.red.start([self.app.asset_by_host("mobile-api")["asset_id"]], wait=True)
        self.assertEqual(job.status, "done", job.error)
        run = self.app.red.run(job.meta["run_id"])
        self.assertGreaterEqual(run["gate"]["verified"], 5)
        self.assertEqual(run["gate"]["unverified_exported"], 0)
        self.assertTrue(run["sarif_valid"])
        self.assertEqual(len(self.app.store.list("standalone_finding")), run["gate"]["verified"])


if __name__ == "__main__":
    unittest.main()
