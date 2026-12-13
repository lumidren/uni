# Contracts, dependencies and open questions

This page freezes the cross-course interfaces (SRS section 3) and gives Mobius's answer to every dependency and open question in SRS section 4.2.

## Common rules (DEP-01, schema freeze)

| Rule | Value |
|---|---|
| Schemas | JSON Schema files in `mobius/core/schemas`: `asset_profile`, `finding`, `incident`, `event` |
| Identifiers | UUID strings. Asset IDs are UUID version 5 of the host name, so they are the same on every install |
| Timestamps | UTC, ISO 8601, milliseconds, trailing `Z`. Example `2026-12-13T14:12:03.825Z` |
| Exercise run ID | `run-YYYYMMDD-xxxxxx` (six lower-case letters or digits) |
| Invalid body | HTTP 422 with a list of problems. Nothing is stored |
| Same delivery twice | HTTP 200 `duplicate_ignored`. Nothing changes |
| Same ID, different content | HTTP 409 |
| Authentication | `Authorization: Bearer <token>`, HS256, signed with the shared platform secret |

The validator is `mobius/core/contracts.py`. It is written in this repository and runs on every request, in every mode.

## API-01: asset criticality (GRC → Red, Blue)

`GET /api/v1/assets/profile`

```json
{
  "asset_id": "1a0f6d22-e1d0-573e-9ec9-f04b4a27ea3c",
  "hostname": "pay-portal",
  "display_name": "Customer Payments Portal",
  "ip_or_url": "http://127.0.0.1:8431",
  "asset_type": "web_app",
  "criticality_tier": 1,
  "mtd_minutes": 240, "rto_minutes": 120, "wrt_minutes": 60, "rpo_minutes": 15,
  "applicable_standards": ["PCI-DSS", "ISO27001", "EG-PDPL", "GDPR", "NIST-800-53"],
  "business_owner": "Head of Digital Payments",
  "business_service": "Online card payments",
  "data_classes": ["cardholder data", "personal data"]
}
```

Red uses it to rank targets. Blue uses it to choose severity and how much autonomy is allowed. If GRC is unreachable, both keep working from the last good copy and mark it as stale.

## API-02: exercise correlation headers (Red → targets → Blue)

Every Red request carries:

| Header | Example | Meaning |
|---|---|---|
| `X-Exercise-Run-ID` | `run-20261213-zj7fwm` | Which exercise this request belongs to |
| `X-Attack-Stage` | `recon`, `exploit:web`, `exploit:logic`, `exploit:llm`, `exploit:mobile`, `chain` | What the agent was doing |
| `X-Lab-Source-IP` | `203.0.113.66` | The attacker's address inside the simulated network |

The lab writes the first two into its logs as labels. Blue stores them as labels, apart from the event fields.

## API-03: verified findings (Red → GRC)

`POST /api/v1/findings` accepts one finding, a batch, or a SARIF 2.1.0 document.

```json
{
  "finding_id": "5c66fda6-9e45-4ff1-b832-634b7e116301",
  "exercise_run_id": "run-20261213-fixtur",
  "asset_id": "f436cda9-3b56-54a2-a457-cb5c7dc6a947",
  "title": "JWT signed with a guessable secret",
  "vuln_class": "jwt_weak_secret", "domain": "mobile_api", "severity": "critical",
  "cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "base_score": 9.1},
  "cwe": "CWE-326", "stride": ["Spoofing", "Elevation of Privilege"], "mitre_attack": ["T1606.001"],
  "verified": true,
  "verification": {"method": "server_state_change", "evidence": "...", "verified_utc": "..."},
  "poc": {"steps": ["..."]}, "chain_steps": [], "control_objective": "ACCESS.AUTHENTICATION", "remediation": "..."
}
```

A finding with `verified` false, or with no verification evidence, is rejected with HTTP 422. GRC answers with the risk it raised.

## API-04: incidents and containment (Blue → GRC)

`POST /api/v1/incidents`. Blue sends an update each time the state of an incident changes. Each update has a `sequence` number.

```json
{
  "incident_id": "2e2a3971-41de-4492-8c6d-3b433a1d8948",
  "exercise_run_id": "run-20261213-fixtur",
  "asset_id": "7f6f571c-629f-538e-90d7-f46843b4c290",
  "title": "Kerberoasting from ws-fin-07", "technique": "T1558.003", "tactic": "Credential Access",
  "severity": "medium", "confidence": 0.9984, "detection_source": "hybrid",
  "xai": {"summary": "8 service tickets with RC4 (0x17) encryption for 8 different services within 120 seconds",
          "features": [{"name": "kerb_rc4_ratio", "value": 1.0, "contribution": 10.9192}],
          "rule_ids": ["R-KERB-001"], "evidence_event_ids": ["883509be109dfe5ba18f4dc3"], "uncertain": false},
  "timeline": {"attack_start_utc": "2026-12-13T14:11:53.029Z", "detected_utc": "2026-12-13T14:12:03.825Z",
               "contained_utc": "2026-12-13T14:12:03.857Z", "recovered_utc": null},
  "kpi": {"mttd_sec": 10.796, "mttc_sec": 0.032, "mttr_sec": null},
  "containment": {"status": "auto_contained", "actions": [{"intent": "isolate_host", "target": "ws-fin-07", "status": "executed"}]},
  "status": "contained", "sequence": 1
}
```

Updates may arrive late or out of order. GRC keeps the highest sequence as the current state, merges the timeline, and rejects a timeline that is impossible (for example contained before detected).

## DEP-02: the no-cheating rule

**Question.** How do you prove that `X-Exercise-Run-ID` is used only for correlation and scoring, and is removed before machine-learning feature extraction?

**Answer.** Three layers, each shown in the console or by a test.

1. *Storage.* The normaliser puts the tag in `event.labels`. It never copies it into a field that describes behaviour.
2. *Access.* The feature extractor and the rules do not read events. They read `ml_view(event)`, which copies an explicit list of fields. `labels` and the raw log line are not on the list, so the tag cannot reach the model even by mistake.
3. *Proof.* `tests/test_blue.py::TestNoCheating` generates the same traffic twice, once with tags and once without, and asserts that the two feature vectors are identical and that the view contains no label.

The run ID is attached to an incident only *after* detection, by reading the labels of the evidence events, and the incident says so in its `correlation.note`.

## OQ-01: local versus external language models

| Task | Sensitive | Route |
|---|---|---|
| Blue alert explanation and triage brief | yes (log content, account names) | local only, always |
| GRC clause question answering, policy wording | no | local by default; external allowed |
| Red planning notes and report summary | no | local by default; external allowed |

The default provider is the local engine. An administrator can switch non-sensitive tasks to Ollama or the Anthropic API. Before any external call the text passes a scrubber that masks IP addresses, e-mail addresses, tokens and anything that looks like a password, key or session value. There are two token budgets, one per exercise run and one per day. When a budget is used up, the router falls back to the compact deterministic template, so the platform keeps working at zero cost. Admin → FinOps shows real token counts and what they would cost on an external model.

## OQ-02: agent state and loop control

- **Compression.** The agent never stores a response body. For each response it keeps a short note: status, length, content type, where its marker was reflected, and a few error keywords. Measured compression is about nine to one.
- **Memory.** Endpoints, parameters, capabilities gained (for example "can read the session cookie") and payloads that failed are kept as structured records, so a chain can use a capability found many steps earlier without re-reading old responses.
- **Loop prevention.** A hard step budget per campaign (2,500), a SHA-256 fingerprint of method, URL, body and identity that refuses an identical request, and a rate governor (40 requests per second, halved after any HTTP 429).

## OQ-03: SOAR drivers

The analyst and the playbooks speak in five vendor-neutral intents: `block_ip`, `isolate_host`, `disable_user`, `shut_port` and `virtual_patch` (each with an undo). Five drivers translate them:

| Driver | Protocol in the lab | Example |
|---|---|---|
| FortiGate | REST (`/api/v2/cmdb/firewall/address`, `/api/v2/cmdb/waf/signature`) | Create an address object and add it to the block group; add a WAF signature for a virtual patch |
| Cisco ASA / IOS | Command line | `shun 203.0.113.66` and a deny line in the access list; `interface Gi1/0/14` + `shutdown` |
| Linux host agent | Command | `iptables -P INPUT DROP` |
| Windows host agent | PowerShell | `Set-NetFirewallProfile -All -DefaultInboundAction Block ...` |
| Active Directory | PowerShell | `Disable-ADAccount -Identity fin.analyst02` |

The device APIs are simulators inside the lab. They accept the same calls, keep state, and can be inspected in SOC workbench → SOAR and guardrails.

## OQ-04: conflicting regulations

When two clauses cannot both be satisfied (for example PCI-DSS 10.5.1 log retention against a GDPR Article 17 erasure request), Mobius:

1. Detects the pair structurally: opposite obligations (retain against erase, keep local against transfer) on overlapping data.
2. Shows both clauses **side by side** with their citation, obligation, scope, measured parameter and source.
3. Explains in one paragraph why they collide and lists the common ways organisations resolve it.
4. Sets the status to `PENDING_LEGAL_REVIEW`. It does not choose. A person with the CISO role decides and signs, and the signature is stored with the decision.

See CISO portal → Conflicts.
