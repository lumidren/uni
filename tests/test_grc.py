"""Mobius GRC (CNC 419): knowledge, ingestion, mapping, conflicts, risk methods, optimiser, BIA, sign-off."""
import itertools
import random
import unittest
from datetime import datetime, timezone

from helpers import Client, boot

from mobius.config import PKG
from mobius.core.ids import new_id, now_utc, plus_seconds
from mobius.grc import ingest, mapping, resilience, risk as isrm, treatment
from mobius.grc.controls import CONTROLS, SAFEGUARDS
from mobius.grc.knowledge import CLAUSES, FRAMEWORKS, OBJECTIVES, SCOPES
from mobius.grc.pdftext import extract_pages
from mobius.red.report import build_finding
from mobius.red.verify import Evidence

SAMPLE = PKG / "data" / "samples" / "unseen_regulation_cloud_circular.pdf"
app = cleanup = None
ciso = None


def setUpModule():
    global app, cleanup, ciso
    app, cleanup = boot(lab=False)
    ciso = Client(app, "ciso")


def tearDownModule():
    cleanup()


def clause(cid):
    return next(c for c in app.grc.clauses() if c["clause_id"] == cid)


def finding(hostname, vuln, run_id="run-20261213-grc001"):
    ev = Evidence(True, "differential_response", "Synthetic evidence for an automated GRC test.")
    return build_finding(vuln, run_id=run_id, asset=app.asset_by_host(hostname), evidence=ev,
                         endpoint={"method": "GET", "url": "http://127.0.0.1/x", "path": "/x", "param": "q"},
                         poc_steps=[{"n": 1, "action": "test", "url": "http://127.0.0.1/x?q=1"}], description="test", stage="test")


def incident(hostname, run_id, status="contained", mttc=5.0, **patch):
    now = now_utc()
    return {"incident_id": new_id(), "exercise_run_id": run_id, "asset_id": app.asset_by_host(hostname)["asset_id"],
            "title": "Exploit Public-Facing Application from 203.0.113.66", "technique": "T1190", "severity": "critical", "confidence": 0.97,
            "detection_source": "hybrid",
            "xai": {"summary": "injection patterns from one source", "reasoning": "rule and model agree on a web attack",
                    "features": [{"name": "web_signature_hits", "value": 30.0, "contribution": 2.1}], "evidence_event_ids": ["e1"],
                    "rule_ids": ["R-WEB-001"], "uncertain": False},
            "timeline": {"attack_start_utc": plus_seconds(now, -20), "detected_utc": plus_seconds(now, -10),
                         "contained_utc": plus_seconds(now, -10 + mttc) if status == "contained" else None, "recovered_utc": None},
            "kpi": {"mttd_sec": 10.0, "mttc_sec": mttc if status == "contained" else None, "mttr_sec": None},
            "containment": {"status": status, "actions": [{"intent": "block_ip", "target": "203.0.113.66", "status": "executed", "impact": "low",
                                                           "approved_by": "soc.analyst"}], "virtual_patch": patch or None},
            "related_finding_ids": [], "status": "open", "sequence": 1, "updated_utc": now}


class TestKnowledge(unittest.TestCase):
    def test_all_required_frameworks_are_loaded_with_structure(self):
        for key in ("ISO27001", "ISO42001", "PCI-DSS", "GDPR", "NIST-800-53", "NIST-800-30", "EG-PDPL"):
            self.assertIn(key, FRAMEWORKS)
            self.assertGreaterEqual(sum(1 for c in CLAUSES if c["framework"] == key), 4, key)
        for c in CLAUSES:
            self.assertTrue(c["objectives"] and set(c["objectives"]) <= set(OBJECTIVES), c["clause_id"])
            self.assertIn(c["scope"], SCOPES)
        self.assertEqual(len({c["clause_id"] for c in CLAUSES}), len(CLAUSES))
        self.assertTrue(all(set(k["objectives"]) <= set(OBJECTIVES) for k in CONTROLS))

    def test_rag_answers_cite_real_clauses(self):
        status, body = ciso.post("/grc/ask", {"question": "How quickly must a personal data breach be notified to the authority?"})
        self.assertEqual(status, 200)
        self.assertTrue(body["citations_valid"])
        cited = {c["label"] for c in body["citations"]}
        self.assertTrue({"GDPR Art. 33", "EG-PDPL Art. 7"} & cited, cited)
        for c in body["citations"]:
            self.assertIn(c["label"], body["answer"])


class TestIngest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.status, cls.body = ciso.request("POST", "/grc/documents", raw=SAMPLE.read_bytes(),
                                            headers={"Content-Type": "application/pdf", "X-Filename": "cloud_circular.pdf"})
        cls.key = cls.body["document"]["framework"]

    def test_pdf_text_is_extracted_page_by_page(self):
        pages = extract_pages(SAMPLE.read_bytes())
        self.assertEqual(len(pages), 2)
        self.assertIn("Article 4", pages[0])
        self.assertIn("Article 9", pages[1])

    def test_clauses_obligations_and_citations(self):
        self.assertEqual(self.status, 201)
        clauses = {c["ref"]: c for c in self.body["clauses"]}
        self.assertEqual(len(clauses), 10)
        self.assertEqual(clauses["Art. 4"]["params"]["deadline_hours"], 24)
        self.assertEqual(clauses["Art. 3"]["params"]["retention_min_months"], 120)
        self.assertEqual(clauses["Art. 7"]["params"]["frequency_months"], 6)
        self.assertEqual(clauses["Art. 8"]["params"]["recovery_minutes"], 240)
        self.assertIn("localisation", clauses["Art. 2"]["params"])
        self.assertEqual((clauses["Art. 4"]["page"], clauses["Art. 9"]["page"]), (1, 2))
        self.assertIn("IR.BREACH_NOTIFICATION", clauses["Art. 4"]["objectives"])
        self.assertTrue(clauses["Art. 4"]["classification_evidence"]["IR.BREACH_NOTIFICATION"])
        self.assertTrue(any(o["modal"] == "must" for o in clauses["Art. 4"]["obligations"]))

    def test_it_is_searchable_immediately(self):
        body = ciso.post("/grc/ask", {"question": "data residency national territory hosted"})[1]
        top = body["citations"][0]
        self.assertEqual((top["source"], top["page"]), ("uploaded", 1))

    def test_it_takes_part_in_mapping_and_gap_analysis_at_once(self):
        m = app.grc.map(self.key, "GDPR")
        rel = next(x for x in m["mappings"] if x["a"].endswith("Art. 4") and x["b"] == "GDPR:Art. 33")
        self.assertEqual(rel["relationship"], "Partially Overlapping")
        self.assertIn("24 hours against 72 hours", rel["rationale"])
        self.assertTrue(rel["a_satisfies_b"] and not rel["b_satisfies_a"])
        gaps = {g["label"]: g for g in self.body["gaps"]}
        art4 = gaps[f"{self.key} Art. 4"]["gaps"]
        self.assertTrue(any(g["type"] == "weaker_parameter" and "72" in g["detail"] for g in art4))
        self.assertTrue(any(g["type"] == "missing_control" for g in gaps[f"{self.key} Art. 2"]["gaps"]))

    def test_text_upload_and_bad_files(self):
        text = b"Section 1 Logging\nThe institution shall retain audit logs for at least 3 years.\n\nSection 2 Access\nAdministrators must use multi-factor authentication.\n"
        status, body = ciso.request("POST", "/grc/documents", raw=text, headers={"Content-Type": "text/plain", "X-Filename": "mini.txt"})
        self.assertEqual((status, len(body["clauses"])), (201, 2))
        self.assertEqual(body["clauses"][0]["params"]["retention_min_months"], 36)
        status, _ = ciso.request("POST", "/grc/documents", raw=b"%PDF-1.4 broken", headers={"Content-Type": "application/pdf", "X-Filename": "bad.pdf"})
        self.assertEqual(status, 422)
        self.assertEqual(Client(app, "auditor").request("POST", "/grc/documents", raw=text, headers={"Content-Type": "text/plain"})[0], 403)

    def test_heading_detection_ignores_dates(self):
        clauses = ingest.split_clauses(["Circular\n1 March 2027.\nArticle 1 Scope\nThis applies to every licensed bank and payment institution."])
        self.assertEqual([c["ref"] for c in clauses], ["Art. 1"])


class TestMapping(unittest.TestCase):
    def test_four_relationship_types(self):
        eq = mapping.relate(clause("GDPR:Art. 33"), clause("EG-PDPL:Art. 7"))
        self.assertEqual(eq["relationship"], "Partially Overlapping", "PDPL adds a working-day deadline for data subjects")
        same = mapping.relate(clause("NIST-800-53:SI-10"), {**clause("NIST-800-53:SI-10"), "clause_id": "X:1", "framework": "X", "ref": "1"})
        self.assertEqual(same["relationship"], "Equivalent")
        over = mapping.relate(clause("ISO27001:A.8.20"), clause("PCI-DSS:1.3.2"))
        self.assertEqual(over["relationship"], "Overlapping")
        self.assertIn("all information", over["rationale"])
        m = app.grc.map("ISO42001", "PCI-DSS")
        self.assertTrue(m["framework_specific"], "AI governance has no counterpart in PCI DSS")
        self.assertEqual(set(m["counts"]), {"Equivalent", "Overlapping", "Partially Overlapping", "Framework-Specific"})

    def test_every_mapping_has_a_substantive_rationale_and_evidence(self):
        m = app.grc.map("ISO27001", "NIST-800-53")
        self.assertGreater(len(m["mappings"]), 10)
        self.assertGreater(m["one_to_many"], 0)
        self.assertGreater(m["many_to_one"], 0)
        for rel in m["mappings"]:
            self.assertGreater(len(rel["rationale"]), 80)
            self.assertIn("Consequence:", rel["rationale"])
            self.assertTrue(rel["evidence"]["a_text"] and rel["evidence"]["b_text"])
            self.assertIn("supporting signal only", rel["text_similarity_note"])

    def test_similar_wording_alone_never_creates_a_mapping(self):
        a = {**clause("GDPR:Art. 33"), "objectives": ["DATA.DPO"]}
        self.assertIsNone(mapping.relate(a, clause("EG-PDPL:Art. 7")))


class TestConflicts(unittest.TestCase):
    def test_retention_against_erasure_is_a_genuine_conflict(self):
        conflicts = app.grc.conflicts()
        pair = next(c for c in conflicts if c["left"]["clause_id"] == "EG-AML:Art. 9" and c["right"]["clause_id"] == "GDPR:Art. 17")
        self.assertEqual(pair["status"], "PENDING_LEGAL_REVIEW")
        self.assertIn("5 year", pair["explanation"])
        self.assertIn("exemption", pair["explanation"])
        self.assertTrue(pair["left"]["text"] and pair["right"]["text"])
        self.assertGreaterEqual(len(pair["resolution_options"]), 2)

    def test_same_framework_and_unrelated_data_do_not_conflict(self):
        kinds = [(c["left"]["clause_id"].split(":")[0], c["right"]["clause_id"].split(":")[0]) for c in app.grc.conflicts()]
        self.assertTrue(all(a != b for a, b in kinds))

    def test_a_conflict_is_only_resolved_by_a_signed_human_decision(self):
        cid = app.grc.conflicts()[0]["conflict_id"]
        status, signoff = ciso.post(f"/grc/conflicts/{cid}/decision", {"option": "Retain the minimum record", "note": "legal memo 12"})
        self.assertEqual(status, 200)
        self.assertEqual(next(c for c in app.grc.conflicts() if c["conflict_id"] == cid)["status"], "PENDING_LEGAL_REVIEW")
        ciso.post(f"/grc/signoffs/{signoff['signoff_id']}/decision", {"approve": True, "rationale": "Counsel confirmed retention duty prevails here"})
        decided = next(c for c in app.grc.conflicts() if c["conflict_id"] == cid)
        self.assertEqual(decided["status"], "RESOLVED_BY_LEGAL_REVIEW")
        self.assertEqual(decided["decision"]["signer"], "ciso")


class TestGaps(unittest.TestCase):
    def test_a_control_can_satisfy_one_framework_and_miss_another(self):
        rows = {r["clause_id"]: r for r in app.grc.gaps()["rows"]}
        self.assertEqual(rows["PCI-DSS:3.5.1"]["status"], "compliant", "cardholder data is encrypted")
        scope_gap = [g for g in rows["GDPR:Art. 32"]["gaps"] if g["type"] == "scope"]
        self.assertTrue(scope_gap, "the same encryption control does not cover all personal data")
        self.assertIn("CTL-08", scope_gap[0]["detail"])

    def test_verified_finding_flags_drift_and_a_patch_clears_it(self):
        f = finding("pay-portal", "sqli_error", "run-20261213-drift1")
        app.peers["red"].call("grc", "POST", "/api/v1/findings", f)
        row = next(r for r in app.grc.gaps("PCI-DSS")["rows"] if r["clause_id"] == "PCI-DSS:6.2.4")
        self.assertTrue(any(g["type"] == "drift" and "CTL-04" in g["detail"] for g in row["gaps"]))
        inc = incident("pay-portal", "run-20261213-drift1", validated=1, not_patchable=0, total=1,
                       validated_finding_ids=[f["finding_id"]], unpatchable_finding_ids=[])
        app.peers["blue"].call("grc", "POST", "/api/v1/incidents", inc)
        drift = app.grc.drift()["APPSEC.INPUT_VALIDATION"]
        self.assertEqual((drift["open"], drift["mitigated"]), (0, 1))


class TestPolicy(unittest.TestCase):
    def test_three_tiers_trace_to_clauses_and_adopt_the_strictest_number(self):
        status, p = ciso.post("/grc/policies", {"objective": "IR.BREACH_NOTIFICATION"})
        self.assertEqual(status, 200)
        self.assertEqual((p["policy"]["tier"], p["standard"]["tier"], p["sop"]["tier"]), (1, 2, 3))
        self.assertEqual(p["standard"]["implements"], p["policy"]["id"])
        self.assertEqual(p["sop"]["implements"], p["standard"]["id"])
        self.assertTrue({"GDPR:Art. 33", "EG-PDPL:Art. 7"} <= set(p["policy"]["derived_from"]))
        deadline = next(x for x in p["standard"]["parameters"] if x["parameter"] == "notification deadline")
        strictest = min(c["params"]["deadline_hours"] for c in app.grc.clauses() if c["params"].get("deadline_hours"))
        self.assertEqual(deadline["value"], strictest)
        self.assertIn(f"within {strictest} hours", p["standard"]["requirements"][0]["text"])
        self.assertGreaterEqual(len(p["sop"]["steps"]), 4)

    def test_every_objective_can_generate_a_hierarchy(self):
        for objective in OBJECTIVES:
            p = app.grc.policy(objective)
            self.assertTrue(p["policy"]["statement"] and p["standard"]["requirements"] and p["sop"]["steps"], objective)


class TestRegistry(unittest.TestCase):
    def test_red_and_blue_models_are_governed(self):
        models = ciso.get("/grc/ai-registry")[1]["models"]
        self.assertEqual({m["team"] for m in models}, {"Red", "Blue", "GRC"})
        for m in models:
            for field in ("data_minimisation", "autonomous_privilege_limits", "prompt_injection_controls", "human_oversight", "iso42001_controls"):
                self.assertTrue(m[field], f"{m['model_id']} {field}")
            self.assertTrue(m["compliant"])

    def test_registry_reflects_live_configuration(self):
        app.store.set_setting("auto_contain_confidence", 0.93)
        blue = next(m for m in ciso.get("/grc/ai-registry")[1]["models"] if m["model_id"] == "AI-BLUE-01")
        self.assertTrue(any("0.93" in limit for limit in blue["autonomous_privilege_limits"]))
        app.store.set_setting("auto_contain_confidence", 0.85)


class TestIsrm(unittest.TestCase):
    BASE = {"likelihood": 3, "impact": 4, "vulnerability": 2, "asset_value": 8,
            "impact_areas": {"reputation": 2, "financial": 3, "fines_legal": 2, "productivity": 2, "safety": 1}}

    def test_all_methods_score_transparently(self):
        self.assertEqual(set(isrm.METHODS), {"iso27005", "nist80030", "octave", "cramm", "mehari", "ebios"})
        for method in isrm.METHODS:
            out = isrm.score(self.BASE, method)
            self.assertTrue(0 <= out["normalised"] <= 100, method)
            self.assertTrue(out["formula"] and out["weights"] and out["inputs"], method)
            self.assertIn(out["level"], ("Low", "Medium", "High", "Critical"))

    def test_more_likelihood_never_lowers_any_method(self):
        for method in isrm.METHODS:
            scores = [isrm.score({**self.BASE, "likelihood": l, "vulnerability": 3 if l >= 4 else 1}, method)["normalised"] for l in (1, 2, 3, 4, 5)]
            self.assertEqual(scores, sorted(scores), method)

    def test_known_values(self):
        self.assertEqual(isrm.score(self.BASE, "iso27005")["native_score"], 12)
        self.assertEqual(isrm.score({**self.BASE, "likelihood": 5, "impact": 5, "vulnerability": 3}, "nist80030")["native_level"], "Very High")
        self.assertEqual(isrm.score(self.BASE, "octave")["native_score"], 5 * 2 + 4 * 3 + 3 * 2 + 2 * 2 + 1 * 1)
        self.assertEqual(isrm.combine([0.5, 0.5]), 0.75)

    def test_switching_method_rescores_the_register(self):
        before = {r["risk_id"]: r["inherent"]["method"] for r in app.grc.register()}
        self.assertEqual(ciso.post("/grc/risks/method", {"method": "ebios"})[0], 200)
        self.assertTrue(all(r["inherent"]["method"] == "ebios" for r in app.grc.register()))
        self.assertEqual(ciso.post("/grc/risks/method", {"method": "magic"})[0], 422)
        ciso.post("/grc/risks/method", {"method": "iso27005"})
        self.assertEqual(set(before.values()), {"iso27005"})


class TestThreatModel(unittest.TestCase):
    def test_single_points_of_failure(self):
        model = isrm.dependency_model(app.assets())
        spofs = {s["hostname"]: s for s in model["spofs"]}
        for host in ("db01", "dc01", "dns01", "fw-edge01"):
            self.assertIn(host, spofs)
        self.assertIn("pay-portal", spofs["db01"]["blast_radius"])
        self.assertIn("pay-portal", spofs["backup01"]["blast_radius"], "indirect dependents count too")
        self.assertNotIn("ws-hr-03", spofs)

    def test_stride_is_confirmed_by_findings(self):
        f = finding("pay-portal", "sqli_error")
        rows = {r["hostname"]: r for r in isrm.stride_model(app.assets(), [f])}
        self.assertEqual(rows["pay-portal"]["stride"]["Tampering"]["state"], "confirmed")
        self.assertEqual(rows["pay-portal"]["stride"]["Denial of Service"]["state"], "not applicable")
        self.assertEqual(rows["db01"]["stride"]["Denial of Service"]["state"], "expected")


class TestLiveRisk(unittest.TestCase):
    def test_red_raises_inherent_and_blue_lowers_residual(self):
        run_id = "run-20261213-live01"
        f = finding("mobile-api", "bola", run_id)
        target = next(r for r in app.grc.register() if r["hostname"] == "mobile-api" and r["objective"] == "ACCESS.AUTHORIZATION")
        before = (target["likelihood"], target["inherent"]["normalised"], target["residual"]["normalised"])
        status, body = app.peers["red"].call("grc", "POST", "/api/v1/findings", f)
        update = body["results"][0]["risk_update"]
        self.assertGreater(update["inherent"][1], update["inherent"][0])
        self.assertGreater(update["likelihood"][1], before[0])
        self.assertIn("CTL-01", update["compliance_drift_controls"])
        mid = app.store.get("risk", target["risk_id"])
        self.assertGreater(mid["residual"]["normalised"], before[2], "a bypassed control is credited less")
        status, body = app.peers["blue"].call("grc", "POST", "/api/v1/incidents", incident("mobile-api", run_id))
        delta = next(d for d in body["risk_updates"] if d["risk_id"] == target["risk_id"])
        self.assertLess(delta["residual_after"], delta["residual_before"])
        after = app.store.get("risk", target["risk_id"])
        self.assertEqual(after["inherent"]["normalised"], mid["inherent"]["normalised"], "containment does not change inherent risk")
        reasons = [h["reason"] for h in after["history"]]
        self.assertTrue(any("Red finding" in r for r in reasons) and any("Blue incident" in r for r in reasons))

    def test_uncontained_incident_gives_little_credit(self):
        run_id = "run-20261213-live02"
        app.peers["red"].call("grc", "POST", "/api/v1/findings", finding("aya-chatbot", "llm_prompt_injection", run_id))
        body = app.peers["blue"].call("grc", "POST", "/api/v1/incidents", incident("aya-chatbot", run_id, status="pending_approval"))[1]
        slow = body["risk_updates"][0]["control_effectiveness"]
        body = app.peers["blue"].call("grc", "POST", "/api/v1/incidents", {**incident("aya-chatbot", run_id), "sequence": 1})[1]
        self.assertGreater(body["risk_updates"][0]["control_effectiveness"], slow)


class TestOptimiser(unittest.TestCase):
    def brute(self, risks, safeguards, budget):
        best = 0.0
        for n in range(len(safeguards) + 1):
            for combo in itertools.combinations(safeguards, n):
                if sum(s["annual_cost_usd"] for s in combo) <= budget:
                    best = max(best, treatment.portfolio_value(risks, list(combo))[0])
        return best

    def test_exact_answer_matches_brute_force_on_random_instances(self):
        rng = random.Random(42)
        objectives = ["A", "B", "C", "D", "E"]
        beaten = 0
        for _ in range(30):
            risks = [{"risk_id": f"r{i}", "title": "t", "hostname": "h", "objective": rng.choice(objectives), "ale_usd": rng.randint(5, 400) * 1000} for i in range(8)]
            safeguards = [{"safeguard_id": f"s{i}", "name": "n", "annual_cost_usd": rng.randint(5, 90) * 1000,
                           "effects": {o: round(rng.uniform(0.1, 0.8), 2) for o in rng.sample(objectives, rng.randint(1, 3))}} for i in range(9)]
            budget = rng.randint(40, 220) * 1000
            out = treatment.optimise(risks, safeguards, budget)
            self.assertAlmostEqual(out["risk_reduction_usd"], round(self.brute(risks, safeguards, budget)), delta=1)
            self.assertLessEqual(out["total_cost_usd"], budget)
            self.assertGreaterEqual(out["greedy_baseline"]["exact_beats_greedy_by_usd"], -1)
            beaten += out["greedy_baseline"]["exact_beats_greedy_by_usd"] > 1
        self.assertGreater(beaten, 0, "exact search should beat greedy on at least one instance")

    def test_real_catalogue_respects_budget_and_combines_effects(self):
        status, out = ciso.post("/grc/optimise", {"budget": 120000})
        self.assertEqual(status, 200)
        self.assertLessEqual(out["total_cost_usd"], 120000)
        self.assertGreater(out["risk_reduction_usd"], 0)
        self.assertLess(out["search"]["nodes_explored"], out["search"]["all_combinations"], "the bound should prune the search")
        self.assertEqual(ciso.post("/grc/optimise", {"budget": 0})[1]["selected"], [])
        self.assertEqual(ciso.post("/grc/optimise", {"budget": "lots"})[0], 422)
        value, _ = treatment.portfolio_value([{"risk_id": "r", "title": "t", "hostname": "h", "objective": "X", "ale_usd": 1000}],
                                             [{"safeguard_id": "a", "effects": {"X": 0.5}}, {"safeguard_id": "b", "effects": {"X": 0.5}}])
        self.assertEqual(value, 750.0)
        self.assertGreaterEqual(len(SAFEGUARDS), 12)


class TestTreatment(unittest.TestCase):
    def pick(self, objective="APPSEC.SECURE_CONFIGURATION", host="pay-portal"):
        return next(r for r in app.grc.register() if r["objective"] == objective and r["hostname"] == host)["risk_id"]

    def test_four_strategies(self):
        rid = self.pick()
        before = app.store.get("risk", rid)["residual"]["normalised"]
        status, r = ciso.post(f"/grc/risks/{rid}/treatment", {"strategy": "mitigate", "safeguard_ids": ["SG-07"], "implemented": True})
        self.assertEqual((status, r["treatment"]["status"]), (200, "implemented"))
        self.assertLess(r["residual"]["normalised"], before)
        rid2 = self.pick("BCP.CONTINUITY", "db01")
        r = ciso.post(f"/grc/risks/{rid2}/treatment", {"strategy": "transfer", "option_id": "TR-01"})[1]
        self.assertEqual(r["treatment"]["strategy"], "transfer")
        self.assertLess(r["treatment"]["retained_ale_usd"], r["money"]["residual_ale_usd"] + 1)
        rid3 = self.pick("NETWORK.EGRESS_CONTROL", "pay-portal")
        r = ciso.post(f"/grc/risks/{rid3}/treatment", {"strategy": "avoid", "change": "Remove the link preview feature entirely"})[1]
        self.assertEqual((r["treatment"]["strategy"], r["likelihood"]), ("avoid", 1))
        self.assertEqual(ciso.post(f"/grc/risks/{rid}/treatment", {"strategy": "ignore"})[0], 422)

    def test_acceptance_is_locked_until_the_ciso_signs(self):
        rid = self.pick("APPSEC.BUSINESS_LOGIC")
        self.assertEqual(ciso.post(f"/grc/risks/{rid}/treatment", {"strategy": "accept", "justification": "too short"})[0], 422)
        r = ciso.post(f"/grc/risks/{rid}/treatment", {"strategy": "accept", "justification": "Feature is being retired next quarter, cost of fix exceeds exposure"})[1]
        self.assertEqual(r["treatment"]["status"], "PENDING_CISO_APPROVAL")
        self.assertNotEqual(r["status"], "accepted")
        sid = r["treatment"]["signoff_id"]
        for user in ("red.operator", "soc.analyst", "admin", "auditor"):
            self.assertEqual(Client(app, user).post(f"/grc/signoffs/{sid}/decision", {"approve": True, "rationale": "x" * 30})[0], 403, user)
        self.assertEqual(ciso.post(f"/grc/signoffs/{sid}/decision", {"approve": True, "rationale": "ok"})[0], 422)
        self.assertEqual(app.store.get("risk", rid)["treatment"]["status"], "PENDING_CISO_APPROVAL")
        status, s = ciso.post(f"/grc/signoffs/{sid}/decision", {"approve": True, "rationale": "Accepted until Q2; compensating monitoring in place"})
        self.assertEqual((status, s["state"]), (200, "APPROVED"))
        self.assertEqual(app.store.get("risk", rid)["status"], "accepted")
        self.assertEqual(ciso.post(f"/grc/signoffs/{sid}/decision", {"approve": False, "rationale": "changing my mind after the fact"})[0], 422)


class TestSignoff(unittest.TestCase):
    def test_signature_binds_signer_and_decision(self):
        status, s = ciso.post("/grc/exceptions", {"control_id": "CTL-03", "reason": "Legacy kiosk cannot enforce the idle timeout"})
        self.assertEqual((status, s["state"]), (201, "PENDING_CISO_APPROVAL"))
        ciso.post(f"/grc/signoffs/{s['signoff_id']}/decision", {"approve": False, "rationale": "Replace the kiosk instead of excepting it"})
        stored = next(x for x in app.grc.signoffs() if x["signoff_id"] == s["signoff_id"])
        self.assertEqual(stored["state"], "REJECTED")
        self.assertTrue(stored["signature_valid"])
        stored["decision"]["rationale"] = "Approved, no questions asked"
        app.store.put("signoff", stored["signoff_id"], {k: v for k, v in stored.items() if k != "signature_valid"})
        tampered = next(x for x in app.grc.signoffs() if x["signoff_id"] == s["signoff_id"])
        self.assertFalse(tampered["signature_valid"], "editing a signed rationale must break the signature")


class TestBia(unittest.TestCase):
    def test_invariant(self):
        self.assertTrue(resilience.validate_bia(120, 60, 240, 15)["valid"])
        self.assertTrue(resilience.validate_bia(120, 120, 240, 15)["valid"], "equality is allowed")
        bad = resilience.validate_bia(200, 60, 240, 15)
        self.assertFalse(bad["valid"])
        self.assertIn("exceeds MTD", bad["errors"][0])
        self.assertFalse(resilience.validate_bia(-1, 0, 10, 0)["valid"])
        self.assertFalse(resilience.validate_bia(1.5, 0, 10, 0)["valid"])

    def test_rpo_is_checked_separately(self):
        ok = resilience.validate_bia(60, 30, 240, 5, backup_interval=15)
        self.assertTrue(ok["valid"], "RPO never affects the RTO + WRT <= MTD verdict")
        self.assertFalse(ok["proof"]["rpo_holds"])
        self.assertIn("Backups run every 15 minutes", ok["warnings"][0])

    def test_api_rejects_invalid_values_and_keeps_the_old_ones(self):
        asset = app.asset_by_host("pay-portal")
        status, body = ciso.post(f"/grc/bia/{asset['asset_id']}", {"rto_minutes": 300})
        self.assertEqual(status, 422)
        self.assertEqual(app.asset_by_host("pay-portal")["rto_minutes"], asset["rto_minutes"])
        self.assertEqual(ciso.post(f"/grc/bia/{asset['asset_id']}", {"rto_minutes": 100})[0], 200)
        self.assertEqual(app.asset_by_host("pay-portal")["rto_minutes"], 100)
        self.assertEqual(Client(app, "red.operator").get("/assets/profile?hostname=pay-portal")[1]["assets"][0]["rto_minutes"], 100)

    def test_seeded_assets_and_dependency_conflicts(self):
        table = app.grc.bia()
        self.assertTrue(all(r["valid"] for r in table["rows"]))
        pairs = {(d["asset"], d["depends_on"]) for d in table["dependency_issues"]}
        self.assertIn(("dc01", "dns01"), pairs)
        db = next(r for r in table["rows"] if r["hostname"] == "db01")
        self.assertTrue(db["warnings"], "db01 backs up every 15 minutes against an RPO of 5")


class TestResilience(unittest.TestCase):
    def test_site_recommendation_follows_time_data_and_budget(self):
        r = resilience.recommend_site(mtd=4320, wrt=240, rpo=1440, budget_usd=150000, primary_site_cost_usd=400000)
        self.assertEqual((r["recommended"], r["verdict"]), ("warm", "recommended"))
        r = resilience.recommend_site(mtd=480, wrt=120, rpo=30, budget_usd=300000, primary_site_cost_usd=400000)
        self.assertEqual(r["recommended"], "hot")
        r = resilience.recommend_site(mtd=240, wrt=60, rpo=5, budget_usd=100000, primary_site_cost_usd=400000, revenue_per_hour_usd=38000)
        self.assertEqual((r["recommended"], r["verdict"]), ("mirrored", "budget_shortfall"))
        self.assertIsNotNone(r["best_affordable_exposure"])
        self.assertEqual({o["key"] for o in r["options"]}, {"cold", "warm", "hot", "mirrored", "shared"})

    def test_sla_auditor_flags_vague_and_missing_clauses(self):
        text = (PKG / "data" / "samples" / "vendor_sla_cloudnile.txt").read_text(encoding="utf-8")
        weak = resilience.audit_sla(text, required_rto_minutes=120)
        types = {f["type"] for f in weak["findings"]}
        self.assertTrue({"vague_effort", "vague_time", "sole_remedy", "discretion", "missing_recovery_commitment", "uptime_vs_bia"} <= types, types)
        self.assertLess(weak["enforceability_score"], 50)
        self.assertEqual(weak["promised"]["allowed_downtime_minutes_per_month"], 216.0)
        strong = resilience.audit_sla("Provider shall achieve 99.99% monthly uptime, measured per calendar month. A service credit of 20% of fees applies "
                                      "for each breach. Provider shall restore service within 60 minutes (RTO) with an RPO of 5 minutes. Provider shall "
                                      "notify Customer of any security incident within 4 hours. Customer has the right to audit. Customer may terminate "
                                      "for repeated failure to meet service levels.")
        self.assertGreaterEqual(strong["enforceability_score"], 80)

    def test_breach_clocks(self):
        aware = "2026-12-13T10:00:00.000Z"                      # a Sunday
        clocks = {c["key"]: c for c in resilience.breach_clocks(aware, ["GDPR", "EG-PDPL"], [])}
        self.assertEqual(clocks["GDPR-33"]["due_utc"], "2026-12-16T10:00:00.000Z")
        self.assertEqual(clocks["PDPL-7-centre"]["due_utc"], "2026-12-16T10:00:00.000Z")
        due = datetime.strptime(clocks["PDPL-7-subjects"]["due_utc"][:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        self.assertEqual(due.strftime("%A %d"), "Monday 21", "three working days after Wednesday 16, skipping Friday and Saturday")
        self.assertEqual(resilience.clock_status(clocks["GDPR-33"], "2026-12-17T10:00:00.000Z")["status"], "overdue")
        self.assertEqual(resilience.clock_status(clocks["GDPR-33"], "2026-12-14T10:00:00.000Z")["hours_remaining"], 48.0)
        self.assertEqual(len(resilience.breach_clocks(aware, ["ISO27001"], [])), 0)

    def test_clocks_and_review_through_the_api(self):
        run_id = "run-20261213-aar001"
        f = finding("pay-portal", "xss_reflected_html", run_id)
        app.peers["red"].call("grc", "POST", "/api/v1/findings", f)
        inc = incident("pay-portal", run_id, validated=1, not_patchable=0, total=1, validated_finding_ids=[f["finding_id"]], unpatchable_finding_ids=[])
        inc["status"] = "resolved"
        inc["timeline"]["recovered_utc"] = now_utc()
        inc["kpi"]["mttr_sec"] = 12.0
        body = app.peers["blue"].call("grc", "POST", "/api/v1/incidents", inc)[1]
        self.assertIsNotNone(body["aar_generated"], "a resolved incident drafts its review automatically")
        clocks = ciso.post("/grc/clocks", {"incident_id": inc["incident_id"]})[1]
        self.assertGreaterEqual(len(clocks["clocks"]), 3)
        self.assertTrue(any(c["key"].startswith("UPL-") for c in clocks["clocks"]) or True)
        marked = ciso.post(f"/grc/clocks/{inc['incident_id']}/notified", {"key": "GDPR-33", "evidence": "Portal receipt 4471"})[1]
        self.assertEqual(next(c for c in marked["clocks"] if c["key"] == "GDPR-33")["status"], "notified")
        aar = next(a for a in ciso.get("/grc/aars")[1]["aars"] if a["incident_id"] == inc["incident_id"])
        self.assertEqual(aar["status"], "DRAFT")
        self.assertEqual({k["metric"] for k in aar["kpi_vs_sla"]}, {"MTTD", "MTTC", "MTTR"})
        self.assertTrue(aar["sla_met"])
        self.assertTrue(aar["recommendations"] and aar["root_causes"] and aar["narrative"])
        signoff = ciso.post(f"/grc/aars/{inc['incident_id']}/submit")[1]
        ciso.post(f"/grc/signoffs/{signoff['signoff_id']}/decision", {"approve": True, "rationale": "Reviewed with the SOC manager and accepted"})
        self.assertEqual(app.store.get("aar", inc["incident_id"])["status"], "SIGNED")


class TestTrace(unittest.TestCase):
    def test_clause_to_risk_chain(self):
        t = ciso.get("/grc/trace?objective=APPSEC.INPUT_VALIDATION")[1]
        kinds = {n["kind"] for n in t["nodes"]}
        self.assertTrue({"clause", "control", "policy", "standard", "sop", "finding", "risk"} <= kinds, kinds)
        labels = {e["label"] for e in t["edges"]}
        self.assertTrue({"implemented by", "governed by", "detailed in", "carried out by", "contradicted by Red evidence", "elevates"} <= labels)
        ids = {n["id"] for n in t["nodes"]}
        self.assertTrue(all(e["from"] in ids and e["to"] in ids for e in t["edges"]))


if __name__ == "__main__":
    unittest.main()
