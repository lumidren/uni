"""Mobius Blue (CNC 411): parsers, no-cheating rule, rules, model, XAI, drift, SOAR guardrails."""
import socket
import time
import unittest
from datetime import datetime, timezone

from helpers import Client, boot

from mobius.blue import ml, rules
from mobius.blue.features import ML_ALLOWED_FIELDS, NAMES, ml_view, window_features
from mobius.blue.normalize import Normalizer, sniff
from mobius.core.contracts import validate, validate_incident
from mobius.lab import logsim

app = cleanup = None


def setUpModule():
    global app, cleanup
    app, cleanup = boot()


def tearDownModule():
    cleanup()


def fresh():
    app.blue.reset()
    return app.blue


RAW = {
    "fortigate": '<189>date=2026-12-13 time=10:15:30 devname="fw-edge01" devid="FGT60FTK2209ABCD" eventtime=1797156930000 tz="+0000" '
                 'logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=203.0.113.66 srcport=51544 srcintf="wan1" '
                 'dstip=10.20.10.11 dstport=443 action="accept" service="HTTP" sentbyte=420 rcvdbyte=1830 url="/search?q=x" '
                 'exercise_run_id="run-20261213-abc123" attack_stage="recon"',
    "cisco": "<166>Dec 13 2026 10:15:30 asa-core01 : %ASA-6-302013: Built outbound TCP connection 8813 for inside:10.20.20.30/51544 "
             "(10.20.20.30/51544) to outside:203.0.113.9/4444 (203.0.113.9/4444)",
    "cisco_dai": "<188>Dec 13 10:15:30 sw-access01 5001: %SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Res) on Gi1/0/14, vlan 30."
                 "([0050.56aa.bb01/10.20.255.254/0000.0000.0000/10.20.30.107/10:15:30 UTC Sun Dec 13 2026])",
    "windows": '{"@timestamp":"2026-12-13T10:15:30.120Z","winlog":{"event_id":4769,"channel":"Security","computer_name":"dc01.mdb.lab",'
               '"event_data":{"TargetUserName":"fin.analyst02@MDB.LAB","ServiceName":"MSSQLSvc","TicketEncryptionType":"0x17","IpAddress":"10.20.30.107"}}}',
    "linux": "Dec 13 10:15:30 app-batch01 sudo[2211]: dev.lead01 : TTY=pts/1 ; PWD=/home/dev.lead01 ; USER=root ; COMMAND=/bin/bash",
    "auditd": 'node=app-batch01 type=SYSCALL msg=audit(1797156930.123:4567): arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid=2233 '
              'auid=1001 uid=0 comm="tee" exe="/usr/bin/tee" key="cron_persist" path="/etc/cron.d/backup-sync"',
    "nginx": '203.0.113.66 - - [13/Dec/2026:10:15:30 +0000] "GET /product?id=1%27 HTTP/1.1" 500 512 "-" "MobiusRed/1.0" host=pay-portal',
}


class TestParsers(unittest.TestCase):
    def setUp(self):
        self.n = Normalizer()
        self.n.load_assets(app.assets())

    def test_every_vendor_becomes_the_same_schema(self):
        for name, raw in RAW.items():
            source = sniff(raw)
            self.assertIsNotNone(source, name)
            event = self.n.parse(source, raw)
            self.assertIsNotNone(event, name)
            self.assertEqual(validate("event", {k: v for k, v in event.items() if k != "entity"}), [], name)
            self.assertEqual(event["raw_log"], raw)
            self.assertTrue(event["timestamp_utc"].endswith("Z"))

    def test_high_signal_fields_are_extracted(self):
        p = lambda name: self.n.parse(sniff(RAW[name]), RAW[name])
        kerb = p("windows")
        self.assertEqual((kerb["category"], kerb["details"]["rc4"], kerb["src_ip"], kerb["mitre_hint"]), ("kerberos", True, "10.20.30.107", "T1558.003"))
        self.assertEqual(kerb["entity"], "ws-fin-07", "a known address resolves to its asset")
        arp = p("cisco_dai")
        self.assertEqual((arp["category"], arp["details"]["claimed_ip"], arp["mitre_hint"]), ("arp", "10.20.255.254", "T1557.002"))
        sudo = p("linux")
        self.assertTrue(sudo["details"]["root_shell"])
        cron = p("auditd")
        self.assertEqual((cron["category"], cron["details"]["path"]), ("persistence", "/etc/cron.d/backup-sync"))
        conn = p("cisco")
        self.assertEqual((conn["dst_ip"], conn["dst_port"], conn["details"]["rare_port"]), ("203.0.113.9", 4444, True))
        web = p("fortigate")
        self.assertEqual(web["host_id"], app.asset_by_host("pay-portal")["asset_id"], "a firewall log is about its destination")

    def test_unparseable_lines_are_counted_not_crashed(self):
        self.assertIsNone(self.n.parse(None, "complete nonsense line"))
        self.assertEqual(self.n.stats["unparsed"], 1)


class TestNoCheating(unittest.TestCase):
    """DEP-02: the exercise run ID must never reach the model."""

    def test_ml_view_has_no_labels_and_no_raw_log(self):
        self.assertNotIn("labels", ML_ALLOWED_FIELDS)
        self.assertNotIn("raw_log", ML_ALLOWED_FIELDS)
        n = Normalizer()
        event = n.parse("fortigate", RAW["fortigate"])
        self.assertEqual(event["labels"]["exercise_run_id"], "run-20261213-abc123")
        self.assertNotIn("run-20261213-abc123", repr(ml_view(event)))

    def test_features_are_identical_with_and_without_the_tag(self):
        n = Normalizer()
        t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        tagged, plain = logsim.LogSim(99, run_id="run-20261213-zzz999"), logsim.LogSim(99)
        tagged.web_attack(t0)
        plain.web_attack(t0)
        feats = []
        for sim in (tagged, plain):
            events = [n.parse(src, line) for src, line in sim.lines()]
            feats.append(window_features([ml_view(e) for e in events]))
        self.assertTrue(any("exercise_run_id" in line for _, line in tagged.lines()))
        self.assertEqual(feats[0], feats[1])


class TestRules(unittest.TestCase):
    def test_each_classic_attack_fires_its_own_rule(self):
        expected = {"kerberoasting": "R-KERB-001", "password_spraying": "R-SPRAY-001", "arp_spoofing": "R-ARP-001", "dns_tunneling": "R-DNS-001",
                    "lateral_movement": "R-LAT-001", "linux_privesc_persistence": "R-LNX-001", "wmi_persistence": "R-WMI-001"}
        for scenario, rule_id in expected.items():
            blue = fresh()
            out = blue.simulate(scenario)
            fired = {r for i in blue.incidents() for r in i["xai"]["rule_ids"]}
            self.assertIn(rule_id, fired, f"{scenario}: {out}")

    def test_benign_lookalikes_do_not_fire_rules(self):
        n = Normalizer()
        n.load_assets(app.assets())
        ctx = {"protected_ips": {"10.20.255.254"}, "linux_admins": {"it.admin01"}, "expected_fanout": {"backup01"}, "authorised_scanners": set()}
        t0 = datetime.now(timezone.utc)
        for kind in ("benign_typo_burst", "benign_backup_fanout", "benign_cdn_dns", "benign_admin_linux", "benign_office_user"):
            sim = logsim.LogSim(5)
            entity = getattr(sim, kind)(t0)
            events = [e for e in (n.parse(s, l) for s, l in sim.lines()) if e]
            name = n.by_ip[entity]["hostname"] if entity in n.by_ip else entity
            mine = [e for e in events if e["entity"] == name]
            self.assertEqual(rules.evaluate(mine, {**ctx, "entity": name}), [], kind)

    def test_rule_catalogue_documents_logic(self):
        self.assertGreaterEqual(len(rules.catalogue()), 9)
        self.assertTrue(all(r["logic"] and r["technique"].startswith("T") for r in rules.catalogue()))


class TestModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = app.blue.evaluation()

    def test_confusion_matrix_is_complete_and_good(self):
        c = self.m["confusion"]
        self.assertEqual(c["tp"] + c["tn"] + c["fp"] + c["fn"], self.m["test_samples"])
        self.assertGreaterEqual(c["f1"], 0.90)
        self.assertGreaterEqual(c["accuracy"], 0.90)
        self.assertGreater(self.m["auc"], 0.95)
        for key in ("precision", "recall", "f1", "accuracy"):
            self.assertIn(key, c)

    def test_dataset_is_balanced_and_mixed_os(self):
        b = self.m["class_balance"]
        self.assertLess(abs(b["train_malicious"] - b["train_benign"]) / (b["train_malicious"] + b["train_benign"]), 0.1)
        self.assertEqual(set(self.m["by_platform"]), {"windows", "linux", "network", "web"})
        self.assertTrue(all(v["samples"] > 20 for v in self.m["by_platform"].values()))

    def test_threshold_sweep_shows_the_tradeoff(self):
        sweep = self.m["sweep"]
        recalls = [r["recall"] for r in sweep]
        self.assertEqual(recalls, sorted(recalls, reverse=True), "raising the threshold can only lower recall")
        self.assertGreaterEqual(sweep[-1]["precision"], sweep[0]["precision"])

    def test_training_is_reproducible(self):
        _, again = ml.train_and_evaluate()
        self.assertEqual(again["confusion"], self.m["confusion"])

    def test_threshold_can_be_changed_by_the_analyst(self):
        soc = Client(app, "soc.analyst")
        self.assertEqual(soc.post("/blue/model/threshold", {"threshold": 0.7})[0], 200)
        self.assertEqual(soc.get("/blue/model")[1]["active_threshold"], 0.7)
        self.assertEqual(soc.post("/blue/model/threshold", {"threshold": 2})[0], 422)
        soc.post("/blue/model/threshold", {"threshold": 0.5})


class TestXai(unittest.TestCase):
    def test_contributions_add_up_to_the_score(self):
        det = app.blue.ensure_model()
        row = ml.sample_window("password_spraying", "classic", 11, ml._static_normalizer())
        exp = det.explain(row["features"], top=len(NAMES))
        self.assertAlmostEqual(sum(f["contribution"] for f in exp["features"]) + exp["base_value"], exp["logit"], places=2)
        self.assertEqual(exp["additive_check"], 0.0)
        self.assertEqual(exp["features"][0]["name"], "auth_fail_distinct_users")

    def test_every_incident_explains_itself(self):
        blue = fresh()
        blue.simulate("kerberoasting")
        incident = blue.incidents()[0]
        self.assertEqual(validate_incident(blue.api_view(incident)), [])
        x = incident["xai"]
        self.assertGreater(len(x["features"]), 0)
        self.assertGreater(len(x["evidence_event_ids"]), 0)
        self.assertIn("R-KERB-001", x["reasoning"])
        full = blue.incident(incident["incident_id"])
        self.assertTrue(all("raw_log" in e for e in full["evidence"]))


class TestTriage(unittest.TestCase):
    def test_retrieval_and_asset_context(self):
        blue = fresh()
        blue.simulate("password_spraying")
        t = blue.incidents()[0]["triage"]
        self.assertEqual(t["retrieved"][0]["technique"], "T1110.003")
        self.assertTrue(t["retrieval_agrees"])
        self.assertEqual(t["asset_context"]["criticality_tier"], 1)
        self.assertEqual(t["asset_context_source"], "live")
        self.assertIn("Tier 1", t["brief"])

    def test_brief_always_matches_the_incident_state(self):
        """A brief that still says 'needs review' after a rule confirmed the alert would mislead the analyst."""
        blue = fresh()
        for scenario in ("kerberoasting", "web_attack", "lateral_movement"):
            blue.simulate(scenario)
        blue.simulate("dns_tunneling", "stealth")
        incidents = blue.incidents()
        self.assertGreaterEqual(len(incidents), 4)
        for i in incidents:
            self.assertEqual(i["triage"]["brief"].startswith("NEEDS HUMAN REVIEW"), bool(i["xai"]["uncertain"]), i["title"])
            self.assertIn(f"Confidence {i['confidence']:.0%}", i["triage"]["brief"], i["title"])


class TestDrift(unittest.TestCase):
    def test_unseen_variant_is_escalated_not_acted_on(self):
        blue = fresh()
        blue.simulate("kerberoasting", "stealth")
        incidents = blue.incidents()
        self.assertTrue(incidents, "the stealth variant must not pass silently")
        i = incidents[0]
        self.assertTrue(i["xai"]["uncertain"])
        self.assertEqual(i["containment"]["status"], "escalated_uncertain")
        self.assertFalse(any(a["status"] == "executed" for a in i["containment"]["actions"]))
        self.assertEqual(blue.soar.device_state()["isolated_hosts"], {})

    def test_evaluation_reports_unseen_variants(self):
        unseen = app.blue.evaluation()["unseen_variants"]
        self.assertEqual(sum(v["missed"] for v in unseen.values()), 0)
        self.assertGreater(sum(v["escalated_uncertain"] for v in unseen.values()), 0)


class TestSoar(unittest.TestCase):
    def test_tier3_is_contained_automatically_through_a_vendor_driver(self):
        blue = fresh()
        blue.simulate("kerberoasting")
        i = blue.incidents()[0]
        self.assertEqual((i["asset_tier"], i["containment"]["status"]), (3, "auto_contained"))
        isolate = next(a for a in i["containment"]["actions"] if a["intent"] == "isolate_host")
        self.assertIn("PowerShell", isolate["driver"])
        self.assertIn("Set-NetFirewallProfile", isolate["commands"][0])
        state = blue.soar.device_state()
        self.assertIn("ws-fin-07", state["isolated_hosts"])
        self.assertIn("fin.analyst02", state["disabled_users"])
        self.assertIsNotNone(i["kpi"]["mttc_sec"])

    def test_tier1_waits_for_a_human_and_then_executes(self):
        blue = fresh()
        blue.simulate("password_spraying")
        i = blue.incidents()[0]
        self.assertEqual((i["asset_tier"], i["containment"]["status"]), (1, "pending_approval"))
        self.assertEqual(blue.soar.device_state()["blocked_ips"], {})
        soc, red = Client(app, "soc.analyst"), Client(app, "red.operator")
        self.assertEqual(red.post(f"/blue/incidents/{i['incident_id']}/approval", {"approve": True, "note": "x"})[0], 403)
        self.assertEqual(soc.post(f"/blue/incidents/{i['incident_id']}/approval", {"approve": True, "note": ""})[0], 422)
        status, body = soc.post(f"/blue/incidents/{i['incident_id']}/approval", {"approve": True, "note": "confirmed spraying"})
        self.assertEqual((status, body["containment"]), (200, "contained"))
        state = blue.soar.device_state()
        self.assertEqual(state["blocked_ips"]["10.20.30.250"]["device"], "asa-core01", "internal addresses go to the core Cisco firewall")
        self.assertTrue(any("shun 10.20.30.250" in c["command"] for c in state["command_log"]))

    def test_spoofed_gateway_cannot_trigger_a_self_inflicted_outage(self):
        blue = fresh()
        blue.simulate("password_spraying", spoof_source="10.20.255.254")
        i = blue.incidents()[0]
        self.assertEqual(i["containment"]["status"], "blocked_by_guardrail")
        self.assertEqual(blue.soar.device_state()["blocked_ips"], {})
        approved = blue.approve(i["incident_id"], "soc.analyst", True, "trying anyway")
        self.assertEqual(blue.soar.device_state()["blocked_ips"], {}, "even an approval cannot block protected infrastructure")
        self.assertEqual(approved["containment"]["status"], "blocked_by_guardrail")

    def test_protected_hosts_are_never_isolated(self):
        self.assertIsNotNone(app.blue.soar.guardrail("isolate_host", "dc01"))
        self.assertIsNotNone(app.blue.soar.guardrail("disable_user", "svc_sql"))
        self.assertIsNone(app.blue.soar.guardrail("isolate_host", "ws-hr-03"))

    def test_external_addresses_use_the_fortigate_driver(self):
        action = app.blue.soar.action("block_ip", "203.0.113.66", "test", app.asset_by_host("pay-portal"))
        self.assertIn("FortiGate", action["driver"])
        self.assertIn("/api/v2/cmdb/firewall/address", action["commands"][0])

    def test_release_rolls_containment_back(self):
        blue = fresh()
        blue.simulate("wmi_persistence")
        i = blue.incidents()[0]
        self.assertIn("ws-hr-03", blue.soar.device_state()["isolated_hosts"])
        done = blue.resolve(i["incident_id"], "soc.analyst", "cleaned", release=True)
        self.assertEqual(done["status"], "resolved")
        self.assertNotIn("ws-hr-03", blue.soar.device_state()["isolated_hosts"])
        self.assertIsNotNone(done["kpi"]["mttr_sec"])


class TestSyslog(unittest.TestCase):
    def test_udp_syslog_collector_ingests_datagrams(self):
        blue = fresh()
        self.assertTrue(blue.start_syslog())
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for line in (RAW["cisco"], RAW["linux"], RAW["fortigate"]):
            sock.sendto(line.encode(), ("127.0.0.1", app.settings.syslog_port))
        sock.close()
        deadline = time.time() + 5
        while time.time() < deadline and app.store.event_count() < 3:
            time.sleep(0.1)
        self.assertEqual(app.store.event_count(), 3)
        vendors = {s["vendor"] for s in blue.health()["sources"]}
        self.assertTrue({"cisco", "linux", "fortinet"} <= vendors)

    def test_incidents_are_published_to_grc(self):
        blue = fresh()
        blue.simulate("dns_tunneling")
        i = blue.incidents()[0]
        self.assertTrue(i["delivery"]["delivered"])
        self.assertTrue(app.store.exists("incident", i["incident_id"]))


if __name__ == "__main__":
    unittest.main()
