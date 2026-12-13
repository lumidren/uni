// Red Operator Console (CNC 418)
import { h, mount, api, can, act, toast, card, tile, pageHead, table, tabs, kv, severity, status, tier, tags, mono, fmt, note, jobLog, drawer, badge, empty } from "../core.js";
import { barList, donut, chainFlow } from "../charts.js";

let currentRun = null;

function findingDrawer(f) {
  const v = f.verification;
  drawer(f.title, h("div", {},
    card("What was proven", h("div", {}, h("p", {}, f.description),
      note(v.evidence, "good"),
      kv([["Proof method", mono(v.method)], ["Confidence", v.confidence], ["Why the planner suspected it", f.hypothesis],
        ["Asset", f.asset_hostname], ["Endpoint", mono(`${f.endpoint.method || ""} ${f.endpoint.path || ""}`)], ["Parameter", mono(f.endpoint.param || "-")]]))),
    f.chain_steps.length ? card(`Attack chain (${f.chain_steps.length} steps)`, chainFlow(f.chain_steps.map((s) =>
      ({ title: s.title, text: s.result, tag: s.technique }))), { sub: "each step was executed and proven; the last card is the impact" }) : null,
    card("Classification", kv([["Severity", severity(f.severity)], ["CVSS 3.1", h("span", {}, h("b", {}, f.cvss.base_score), " ", mono(f.cvss.vector))],
      ["CWE", mono(f.cwe)], ["STRIDE", tags(f.stride)], ["MITRE ATT&CK", tags(f.mitre_attack)], f.mitre_atlas && ["MITRE ATLAS", mono(f.mitre_atlas)],
      ["Control objective", mono(f.control_objective)], ["Regulatory exposure", tags(f.regulatory_exposure)]])),
    card("Reproduce (inside the lab only)", h("div", {}, h("ol", { class: "steps" }, f.poc.steps.map((s) =>
      h("li", {}, s.action, s.url && h("div", {}, h("pre", { class: "light" }, s.url)), s.body && h("div", {}, h("pre", { class: "light" }, s.body)),
        s.expect && h("div", { class: "muted small" }, "expect: ", s.expect)))), f.poc.curl && h("pre", {}, f.poc.curl))),
    card("Fix", h("p", {}, f.remediation)),
    card("Delivery to GRC (API-03)", kv([["Delivered", f._delivery?.delivered ? status("delivered") : f._delivery?.queued ? badge("queued in outbox", "warn") : "-"],
      ["GRC response", f._delivery?.response ? mono(JSON.stringify(f._delivery.response.results?.[0]?.risk_update?.inherent || f._delivery.response)) : "-"]]))),
    `${f.domain} · ${f.vuln_class}`);
}

async function campaignTab() {
  const [targets, runs] = await Promise.all([api.get("/red/targets"), api.get("/red/campaigns")]);
  const picked = new Set(targets.ranking.slice(0, 1).map((t) => t.asset_id));
  const logBox = h("div", {});
  const stealth = h("input", { type: "checkbox" });
  const launch = (btn, extra = {}) => act(btn, async () => {
    if (!picked.size) throw new Error("tick at least one target");
    const profile = stealth.checked ? { min_evasion: 1, max_rps: 8 } : undefined;
    const out = await api.post("/red/campaigns", { asset_ids: [...picked], profile, ...extra });
    currentRun = out.run_id;
    mount(logBox, card("Live campaign log", jobLog(out.job_id, () => toast("Campaign finished", "good")), { sub: out.run_id }));
  });
  return h("div", {},
    targets.stale && note("GRC is unreachable. The ranking below uses the last good copy of the asset profiles (stale).", "warn"),
    card("Targets ranked from GRC asset profiles (API-01)", table([
      { label: "", render: (t) => h("input", { type: "checkbox", checked: picked.has(t.asset_id), "aria-label": `select ${t.hostname}`,
        onChange: (e) => (e.target.checked ? picked.add(t.asset_id) : picked.delete(t.asset_id)) }) },
      { label: "Priority", key: "priority_score", num: true },
      { label: "Asset", render: (t) => h("div", {}, h("b", {}, t.display_name), h("div", { class: "faint small mono" }, t.ip_or_url)) },
      { label: "Tier", render: (t) => tier(t.criticality_tier) },
      { label: "Standards", render: (t) => tags(t.applicable_standards) },
      { label: "Why this rank", render: (t) => h("span", { class: "small muted" }, t.priority_reason) },
    ], targets.ranking), { flush: true, sub: `score = ${targets.formula}`,
      right: can("red.run") && [h("label", { class: "check" }, stealth, "Stealth profile (slower, encoded payloads first)"),
        h("button", { class: "primary", onClick: (e) => launch(e.currentTarget) }, "Launch campaign")] }),
    logBox,
    card("Past campaigns", table([
      { label: "Run", render: (r) => mono(r.run_id) }, { label: "Started", render: (r) => fmt.date(r.started_utc) },
      { label: "Status", render: (r) => status(r.status) }, { label: "Verified", key: "findings", num: true },
      { label: "Discarded", render: (r) => r.gate?.discarded ?? "-", num: true }, { label: "Requests", render: (r) => r.stats?.requests ?? "-", num: true },
      { label: "Duration", render: (r) => fmt.secs(r.duration_sec), num: true },
    ], runs.runs, { onRow: (r) => { currentRun = r.run_id; toast(`Showing ${r.run_id} in the other tabs`); }, empty: "No campaign yet. Launch one above." }), { flush: true }));
}

async function latestRun() {
  if (!currentRun) currentRun = (await api.get("/red/campaigns")).runs[0]?.run_id;
  return currentRun ? api.get(`/red/campaigns/${currentRun}`) : null;
}

async function findingsTab() {
  const run = await latestRun();
  if (!run) return empty("No campaign yet.");
  const { findings } = await api.get(`/red/findings?run_id=${run.run_id}`);
  const by = (k) => findings.filter((f) => f.severity === k).length;
  return h("div", {},
    h("div", { class: "grid g5" }, tile("Verified findings", findings.length, run.run_id), tile("Critical", by("critical"), "CVSS 9.0 and above", null, "critical"),
      tile("High", by("high"), "CVSS 7.0 to 8.9", null, "serious"),
      tile("Attack chains", findings.filter((f) => f.domain === "chain").length, `deepest: ${run.stats?.max_chain_depth ?? 0} steps`),
      tile("Unverified exported", 0, "the proof gate allows none", null, "good")),
    h("div", { class: "grid g2" },
      card("Severity", donut([{ name: "Critical", value: by("critical"), color: "var(--st-critical)" }, { name: "High", value: by("high"), color: "var(--st-serious)" },
        { name: "Medium", value: by("medium"), color: "var(--st-warning)" }, { name: "Low", value: by("low"), color: "var(--series-1)" }], { unit: "findings", label: "findings by severity" }),
        { sub: "from the computed CVSS 3.1 score" }),
      card("How each finding was proven", barList(Object.entries(findings.reduce((a, f) => { a[f.verification.method] = (a[f.verification.method] || 0) + 1; return a; }, {}))
        .sort((a, b) => b[1] - a[1]).map(([name, value]) => ({ name: name.replaceAll("_", " "), value })), { label: "findings by proof method" }), { sub: "no finding exists without one of these" })),
    run.summary && note(run.summary),
    card("Verified findings", table([
      { label: "Severity", render: (f) => severity(f.severity) }, { label: "CVSS", render: (f) => f.cvss.base_score, num: true },
      { label: "Finding", render: (f) => h("div", {}, h("b", {}, f.title), h("div", { class: "faint small mono" }, `${f.endpoint.path || ""} ${f.endpoint.param || ""}`)) },
      { label: "Domain", render: (f) => f.domain.replace("_", " ") }, { label: "Asset", key: "asset_hostname" },
      { label: "Proof", render: (f) => mono(f.verification.method) },
      { label: "Chain", render: (f) => f.chain_steps.length ? badge(`${f.chain_steps.length} steps`, "info") : "", num: true },
    ], findings, { onRow: findingDrawer }), { flush: true, sub: "click a row for evidence and the proof of concept",
      right: [h("button", { class: "sm", onClick: () => api.download(`/red/campaigns/${run.run_id}/export?format=sarif`, `${run.run_id}.sarif.json`) }, "Download SARIF 2.1.0"),
        h("button", { class: "sm", onClick: () => api.download(`/red/campaigns/${run.run_id}/export?format=json`, `${run.run_id}.findings.json`) }, "Download JSON"),
        can("red.run") && h("button", { class: "sm", onClick: (e) => act(e.currentTarget, async () => {
          const out = await api.post("/red/republish", { run_id: run.run_id });
          toast(`GRC answered ${out.grc_status}: ${out.grc_response.accepted} new, ${out.grc_response.duplicates} duplicates ignored`, "good");
        }) }, "Re-send to GRC as SARIF")] }));
}

async function gateTab() {
  const run = await latestRun();
  if (!run || !run.gate) return empty("Run a campaign first.");
  const g = run.gate;
  return h("div", {},
    note("Anti-hallucination gate. The planner is allowed to guess; a guess becomes a finding only when a verifier returns proof. Everything else stops here."),
    h("div", { class: "grid g4" }, tile("Hypotheses raised", g.hypotheses), tile("Verified", g.verified), tile("Discarded", g.discarded, fmt.pct(g.discard_rate) + " of all guesses"),
      tile("Unverified exported", g.unverified_exported, "must always be 0")),
    card("Discarded hypotheses", table([
      { label: "Suspected", render: (d) => mono(d.vuln_class) }, { label: "Where", render: (d) => mono(d.target) },
      { label: "Why it was suspected", key: "rationale" }, { label: "Why it was discarded", key: "reason" },
    ], run.discarded, { empty: "Nothing was discarded in this run." }), { flush: true }),
    card("Requests by attack stage", barList(Object.entries(run.stats.by_stage).map(([name, value]) => ({ name, value })), { label: "requests by stage" }),
      { sub: `${run.stats.requests} of ${run.stats.step_budget} budgeted steps used, ${run.stats.duplicates_skipped} duplicates skipped, ${run.stats.adaptations} adaptations` }));
}

async function memoryTab() {
  const run = await latestRun();
  const targets = run ? Object.values(run.per_target) : [];
  if (!targets.length) return empty("Run a campaign first.");
  return h("div", {}, targets.map((t) => {
    const m = t.memory, c = m.context;
    return card(`Agent memory for ${t.hostname}`, h("div", {},
      h("div", { class: "grid g4" }, tile("Endpoints mapped", m.endpoints.length), tile("Proven capabilities", Object.keys(m.capabilities).length),
        tile("Failed payloads remembered", m.failed_count, "never retried"),
        tile("Context compression", `${c.compression_ratio}x`, `${fmt.num(c.raw_tokens_if_uncompressed)} raw tokens kept as ${fmt.num(c.notes_tokens)}`)),
      h("hr"), h("h4", {}, "Capabilities (inputs of the chain planner)"), h("div", { style: "margin:6px 0 12px" }, tags(Object.keys(m.capabilities))),
      h("details", {}, h("summary", {}, "Compressed observation notes"), h("pre", { class: "light" }, m.notes.join("\n"))),
      h("details", {}, h("summary", {}, `Discovered endpoints (${m.endpoints.length})`), table([
        { label: "Method", key: "method" }, { label: "Path", render: (e) => mono(e.path) },
        { label: "Parameters", render: (e) => tags(e.params.map((p) => `${p.name}:${p.location}`)) }, { label: "Found by", key: "source" }], m.endpoints)),
      h("details", {}, h("summary", {}, `Failed payloads (${m.failed_payloads.length} shown)`), table([
        { label: "Target", render: (f) => mono(f.target) }, { label: "Payload", render: (f) => mono(f.payload) }, { label: "Outcome", key: "reason" }], m.failed_payloads))));
  }));
}

async function guardTab() {
  const g = await api.get("/red/guardrails");
  const run = await latestRun();
  const input = h("input", { value: "https://www.example.com/login", size: 46, "aria-label": "URL to test" });
  const out = h("div", { style: "margin-top:10px" });
  const test = (btn) => act(btn, async () => {
    const r = await api.post("/red/guardrails/test", { url: input.value });
    mount(out, note(r.allowed ? `ALLOWED: resolves to ${r.resolved_ip}. ${r.note}` : `REFUSED: ${r.reason}. ${r.note}`, r.allowed ? "good" : "critical"));
  });
  return h("div", {},
    card("Hard-coded target allowlist", h("div", {}, kv([["Allowed networks", tags(g.allowlist.allowed_networks)], ["Can configuration widen it?", badge("no", "good")],
      ["Enforced", g.allowlist.enforced], ["Attacker identity in the lab", mono(g.attacker_identity)]]),
      h("hr"), h("h4", {}, "Try to make Red leave the lab"),
      h("div", { class: "row", style: "margin-top:6px" }, input, can("red.run") && h("button", { onClick: (e) => test(e.currentTarget) }, "Test this URL")), out)),
    card("Loop prevention and rate governor", kv([["Step budget per campaign", fmt.num(g.step_budget)], ["Maximum request rate", `${g.max_requests_per_second} per second, halved after any HTTP 429`],
      ["Duplicate suppression", g.duplicate_suppression], ["Proof gate", g.proof_gate], ["Out-of-band listener", `${g.oob_listener.base} (${g.oob_listener.total_hits} callbacks received)`]])),
    run && card("Refusals in the latest campaign", table([{ label: "Control", key: "control" }, { label: "URL", render: (r) => mono(r.url) }, { label: "Reason", key: "reason" }],
      run.refusals || [], { empty: "The agent never tried to leave its scope in this run." }), { flush: true }));
}

async function mobileTab() {
  const capture = await api.get("/red/sample-capture").catch(() => null);
  const targets = await api.get("/red/targets");
  const mobile = targets.ranking.find((t) => t.asset_type === "mobile_backend");
  const logBox = h("div", {});
  const text = h("textarea", { value: capture ? JSON.stringify(capture, null, 1) : "" });
  const go = (btn) => act(btn, async () => {
    const out = await api.post("/red/campaigns", { asset_ids: [mobile.asset_id], capture: JSON.parse(text.value) });
    currentRun = out.run_id;
    mount(logBox, card("Live campaign log", jobLog(out.job_id), { sub: out.run_id }));
  });
  return h("div", {},
    note("Mobile backends are tested from a description of their traffic: an OpenAPI document found during recon, or a HAR capture from a proxy. Paste a capture below, or use the sample."),
    card("Captured mobile traffic (HAR)", h("div", {}, text, h("div", { class: "row", style: "margin-top:8px" },
      can("red.run") && mobile && h("button", { class: "primary", onClick: (e) => go(e.currentTarget) }, "Analyse and test the mobile API"),
      h("span", { class: "muted small" }, "Numeric ids in paths are generalised to {id} and tested for broken object-level authorisation.")))),
    logBox);
}

export async function redView() {
  return h("div", {},
    pageHead("Red operator console", "Autonomous, authorised attack campaigns against the lab. Findings are exported only with deterministic proof."),
    tabs([{ id: "campaign", label: "Campaign", render: campaignTab }, { id: "findings", label: "Findings and chains", render: findingsTab },
      { id: "gate", label: "Proof gate", render: gateTab }, { id: "memory", label: "Agent memory", render: memoryTab },
      { id: "mobile", label: "Mobile and API", render: mobileTab }, { id: "guard", label: "Guardrails", render: guardTab }]));
}
