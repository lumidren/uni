// SOC Analyst Workbench (CNC 411)
import { h, mount, api, can, act, toast, card, tile, pageHead, table, tabs, kv, severity, status, tier, tags, mono, fmt, note, drawer, badge, empty } from "../core.js";
import { contributionBars, confusionMatrix, lineChart, barList, stageStrip, donut } from "../charts.js";

const TACTICS = [["Initial Access", "Initial access"], ["Execution", "Execution"], ["Persistence", "Persist"], ["Privilege Escalation", "Privilege"], ["Credential Access", "Credentials"],
  ["Lateral Movement", "Lateral move"], ["Command and Control", "Command, control"]];
const SOURCE = { hybrid: ["rule + ML", "good"], rule: ["rule", "info"], ml: ["ML only", "warn"] };
const refresh = () => window.dispatchEvent(new HashChangeEvent("hashchange"));

async function incidentDrawer(row) {
  const i = await api.get(`/blue/incidents/${row.incident_id}`);
  const pending = i.containment.actions.filter((a) => ["pending_approval", "escalated"].includes(a.status));
  const noteBox = h("input", { placeholder: "Justification (required, kept in the audit log)", size: 48 });
  const d = drawer(i.title, h("div", {}), `${i.technique} · ${i.tactic}`);
  const decide = (btn, approve) => act(btn, async () => {
    await api.post(`/blue/incidents/${i.incident_id}/approval`, { approve, note: noteBox.value });
    d.close(); toast(approve ? "Containment approved and executed" : "Containment denied", "good"); refresh();
  });
  const x = i.xai;
  mount(d.body,
    x.uncertain && note(`Low confidence: ${x.uncertain_reasons.join("; ")}. The platform took no automatic action.`, "warn"),
    pending.length && can("blue.approve") ? card("Your decision is needed", h("div", {},
      h("p", {}, `This incident affects ${i.asset_hostname}, a Tier ${i.asset_tier} asset. Read the explanation below, then approve or deny.`),
      table([{ label: "Proposed action", render: (a) => h("b", {}, `${a.intent.replace("_", " ")} ${a.target}`) }, { label: "Impact", key: "impact" },
        { label: "Why a human", key: "decision_reason" }, { label: "Driver", key: "driver" }], pending),
      h("div", { class: "row", style: "margin-top:10px" }, noteBox,
        h("button", { class: "primary", onClick: (e) => decide(e.currentTarget, true) }, "Approve and execute"),
        h("button", { class: "danger", onClick: (e) => decide(e.currentTarget, false) }, "Deny")))) : null,
    card("Why this alert fired (explainable AI)", h("div", {}, h("p", {}, x.reasoning),
      x.rules.length ? h("div", { style: "margin-bottom:10px" }, x.rules.map((r) => h("div", {}, badge(r.rule_id, "info"), " ", h("b", {}, r.title), h("div", { class: "muted small" }, r.because)))) : null,
      h("h4", { style: "margin:10px 0 6px" }, `Feature contributions to the model score (${x.probability})`), contributionBars(x.features),
      h("p", { class: "faint small", style: "margin-top:8px" }, `Method: ${x.method}. Base value ${x.base_value}; the bars add up to the score before it is squashed to 0-1.`)),
      { sub: `detected by ${SOURCE[i.detection_source][0]}, confidence ${fmt.pct(i.confidence, 0)}` }),
    card("Analyst brief", h("div", {}, h("p", {}, i.triage.brief),
      h("h4", { style: "margin:10px 0 6px" }, "Retrieved ATT&CK context"),
      table([{ label: "Technique", render: (r) => mono(r.technique) }, { label: "Name", key: "name" }, { label: "Relevance", key: "score", num: true },
        { label: "Matched terms", render: (r) => tags(r.matched_terms) }], i.triage.retrieved),
      h("p", { class: "faint small", style: "margin-top:8px" }, `Asset context from GRC over API-01 (source: ${i.triage.asset_context_source}). Written by: ${i.triage.generated_by} engine.`))),
    card("Evidence (normalised events and their raw logs)", table([
      { label: "Time", render: (e) => mono(fmt.time(e.timestamp_utc)) }, { label: "Source", render: (e) => `${e.vendor}` },
      { label: "Action", render: (e) => mono(e.action) }, { label: "User / process", render: (e) => e.user || e.process || "-" },
      { label: "Raw log line", render: (e) => h("span", { class: "mono small" }, e.raw_log.slice(0, 190)) }], i.evidence || []),
      { flush: true, sub: `${x.evidence_event_ids.length} evidence events` }),
    card("Containment", h("div", {}, table([
      { label: "Action", render: (a) => h("b", {}, `${a.intent.replace("_", " ")} ${a.target}`) }, { label: "Status", render: (a) => status(a.status) },
      { label: "Decision", render: (a) => h("span", { class: "small" }, a.decision_reason) },
      { label: "Vendor command", render: (a) => h("div", {}, h("div", { class: "faint small" }, a.driver), h("pre", { class: "light" }, a.commands.join("\n"))) }],
      i.containment.actions, { empty: "No containment action was proposed for this technique. Follow the recovery guidance in the brief." }),
      i.containment.virtual_patch && note(`Virtual patches: ${i.containment.virtual_patch.validated} validated by replaying the Red PoC, ${i.containment.virtual_patch.not_patchable} need a code fix.`, "good"))),
    card("Timeline and KPIs", h("div", { class: "grid g3" },
      tile("MTTD", fmt.secs(i.kpi.mttd_sec), "first malicious event to detection"), tile("MTTC", fmt.secs(i.kpi.mttc_sec), "detection to containment"),
      tile("MTTR", fmt.secs(i.kpi.mttr_sec), "detection to recovery"))),
    card("Correlation with the Red exercise", kv([["Exercise run", i.exercise_run_id ? mono(i.exercise_run_id) : "none (not part of an exercise)"],
      ["Tagged events", i.correlation.tagged_events], ["Attack stages seen", tags(i.correlation.stages)], ["Note", i.correlation.note],
      ["Sent to GRC (API-04)", i.delivery?.delivered ? status("delivered") : i.delivery?.queued ? badge("queued in outbox", "warn") : "-"]])),
    can("blue.operate") && i.status !== "resolved" && h("div", { class: "row" },
      h("button", { onClick: (e) => act(e.currentTarget, async () => { await api.post(`/blue/incidents/${i.incident_id}/resolve`, { note: "resolved by analyst", release: true }); d.close(); refresh(); }) },
        "Resolve and release containment"),
      h("button", { onClick: (e) => act(e.currentTarget, async () => { await api.post(`/blue/incidents/${i.incident_id}/resolve`, { note: "resolved by analyst" }); d.close(); refresh(); }) },
        "Resolve, keep containment")));
}

async function incidentsTab() {
  const { incidents, kpis } = await api.get("/blue/incidents");
  const waiting = incidents.filter((i) => i.pending_actions).length;
  const outcome = (k) => incidents.filter((i) => i.containment_status === k).length;
  return h("div", {},
    waiting ? note(`${waiting} incident(s) on Tier 1 or 2 assets are waiting for your approval. Open them to see the explanation.`, "warn") : null,
    h("div", { class: "grid g5" }, tile("Incidents", kpis.incidents), tile("MTTD", fmt.secs(kpis.mttd_sec), "mean time to detect"),
      tile("MTTC", fmt.secs(kpis.mttc_sec), "mean time to contain"), tile("MTTR", fmt.secs(kpis.mttr_sec), "mean time to recover"),
      tile("Waiting for a human", waiting, "approval or review", null, waiting ? "warn" : "good")),
    incidents.length ? h("div", { class: "grid g-main" },
      card("Where in the attack lifecycle", stageStrip(TACTICS.map(([full, name]) => { const hits = incidents.filter((i) => (i.tactic || "").includes(full));
        return { name, value: hits.length, note: hits.length ? hits.map((i) => i.technique_name || i.technique).join(", ") : "nothing detected at this stage" }; })),
        { sub: "incidents by MITRE ATT&CK tactic" }),
      card("Outcome", donut([{ name: "Contained automatically", value: outcome("auto_contained"), color: "var(--st-good)" }, { name: "Contained after approval", value: outcome("contained"), color: "var(--series-1)" },
        { name: "Waiting for a person", value: outcome("pending_approval") + outcome("escalated_uncertain"), color: "var(--st-warning)" },
        { name: "Refused by a guardrail", value: outcome("blocked_by_guardrail"), color: "var(--series-2)" },
        { name: "No action", value: outcome("none") + outcome("failed") + outcome("denied"), color: "var(--axis)" }], { unit: "incidents", label: "incidents by containment outcome" }))) : null,
    card("Incident queue", table([
      { label: "Severity", render: (i) => severity(i.severity) },
      { label: "Incident", render: (i) => h("div", {}, h("b", {}, i.title), h("div", { class: "faint small" }, `${i.technique} ${i.tactic}`)) },
      { label: "Asset", render: (i) => h("span", { class: "row" }, tier(i.asset_tier), i.asset_hostname) },
      { label: "Detected by", render: (i) => badge(...SOURCE[i.detection_source]) },
      { label: "Confidence", render: (i) => fmt.pct(i.confidence, 0), num: true },
      { label: "Containment", render: (i) => status(i.containment_status) },
      { label: "MTTD", render: (i) => fmt.secs(i.kpi.mttd_sec), num: true }, { label: "Detected", render: (i) => fmt.time(i.timeline.detected_utc) },
    ], incidents, { onRow: incidentDrawer, empty: "No incidents. Run a simulation, a Red campaign or the closed loop." }), { flush: true, sub: "click a row for the explanation and the decision" }));
}

async function telemetryTab() {
  const [health, ev, check] = await Promise.all([api.get("/blue/health"), api.get("/blue/events?limit=60"), api.get("/blue/schema-check")]);
  const one = check.event;
  return h("div", {},
    h("div", { class: "grid g4" }, tile("Events stored", fmt.num(health.events_stored)), tile("Log sources", health.sources.length, health.sources.map((s) => s.vendor).join(", ") || "none yet"),
      tile("Unparsed lines", health.parser_stats.unparsed, `${fmt.num(health.parser_stats.parsed)} parsed`),
      tile("Asset profiles", health.asset_profiles.source, health.asset_profiles.stale ? "STALE: GRC unreachable" : "from GRC over API-01")),
    card("Collectors", table([{ label: "Vendor", key: "vendor" }, { label: "Events", render: (s) => fmt.num(s.events), num: true },
      { label: "Transport", render: (s) => tags(s.via) }, { label: "Last seen", render: (s) => fmt.time(s.last_seen_utc) }], health.sources,
      { empty: "No telemetry yet." }), { flush: true, sub: `UDP syslog listener on port ${health.syslog_listener.port}: ${health.syslog_listener.running ? "running" : "off"}, ${health.syslog_listener.datagrams} datagrams` }),
    one && card("One log line, before and after normalisation", h("div", { class: "split" },
      h("div", {}, h("h4", {}, `Raw ${one.vendor} log`), h("pre", { class: "light" }, one.raw_log)),
      h("div", {}, h("h4", {}, "Canonical event (same shape for every vendor)"),
        h("pre", { class: "light" }, JSON.stringify(Object.fromEntries(Object.entries(one).filter(([k]) => k !== "raw_log")), null, 1)))),
      { flush: true, sub: check.problems.length ? `schema problems: ${check.problems.join("; ")}` : "passes the frozen event schema" }),
    card("Latest normalised events", table([
      { label: "Time (UTC)", render: (e) => mono(e.timestamp_utc.slice(11, 23)) }, { label: "Vendor", key: "vendor" }, { label: "Category", key: "category" },
      { label: "Action", render: (e) => mono(e.action) }, { label: "Source", render: (e) => mono(e.src_ip || "-") }, { label: "Host", render: (e) => e.hostname || "-" },
      { label: "User", render: (e) => e.user || "-" }, { label: "ATT&CK hint", render: (e) => e.mitre_hint ? mono(e.mitre_hint) : "" },
      { label: "Exercise tag", render: (e) => e.labels.exercise_run_id ? badge("tagged", "info") : "" }], ev.events), { flush: true, sub: `${ev.count} of ${fmt.num(ev.total_stored)}` }));
}

async function detectionTab() {
  const [m, rules] = await Promise.all([api.get("/blue/model"), api.get("/blue/rules")]);
  const pane = h("div", {});
  const draw = (at) => mount(pane, h("div", { class: "grid g2" },
    h("div", {}, confusionMatrix(at)),
    h("div", {}, kv([["Precision", fmt.pct(at.precision)], ["Recall (sensitivity)", fmt.pct(at.recall)], ["F1 score", at.f1.toFixed(4)], ["Accuracy", fmt.pct(at.accuracy)],
      ["False-alarm rate", fmt.pct(at.false_alarm_rate)], ["Area under ROC", m.auc]]),
      h("p", { class: "faint small", style: "margin-top:8px" }, `${m.test_samples} labelled windows the model never saw in training (${m.class_balance.test_malicious} attack, ${m.class_balance.test_benign} benign).`))));
  const slider = h("input", { type: "range", min: 0.05, max: 0.95, step: 0.05, value: m.active_threshold, style: "width:260px", "aria-label": "alert threshold" });
  const shown = h("b", {}, m.active_threshold.toFixed(2));
  slider.addEventListener("input", () => { shown.textContent = Number(slider.value).toFixed(2); draw(m.sweep.find((r) => Math.abs(r.threshold - slider.value) < 0.001)); });
  draw(m.at_active_threshold);
  return h("div", {},
    card("Behavioural model: confusion matrix on the held-out test set", h("div", {},
      h("div", { class: "row", style: "margin-bottom:12px" }, "Alert threshold", slider, shown,
        can("blue.operate") && h("button", { class: "sm", onClick: (e) => act(e.currentTarget, () => api.post("/blue/model/threshold", { threshold: Number(slider.value) }), "Threshold saved") }, "Use this threshold"),
        can("blue.operate") && h("button", { class: "sm", onClick: (e) => act(e.currentTarget, async () => { await api.post("/blue/model/retrain"); refresh(); }, "Model retrained") }, "Retrain")),
      pane), { sub: `${m.model_version}, trained ${fmt.date(m.trained_utc)} on ${m.train_samples} balanced windows` }),
    card("False alarms against sensitivity", h("div", {}, lineChart([
      { name: "Precision (fewer false alarms)", points: m.sweep.map((r) => ({ x: `threshold ${r.threshold.toFixed(2)}`, y: r.precision })) },
      { name: "Recall (fewer missed attacks)", points: m.sweep.map((r) => ({ x: `threshold ${r.threshold.toFixed(2)}`, y: r.recall })) }],
      { fmt: (v) => v.toFixed(2), max: 1, min: 0.5, xLabel: "alert threshold, 0.05 to 0.95", label: "precision and recall by threshold" }),
      h("p", { class: "muted small" }, "Raising the threshold removes false alarms and costs missed attacks. Lowering it does the opposite. The table of every threshold is in the API at /api/v1/blue/model."))),
    h("div", { class: "grid g2" },
      card("By platform (mixed-OS test set)", table([{ label: "Platform", key: "platform" }, { label: "Samples", key: "samples", num: true },
        { label: "Precision", render: (r) => fmt.pct(r.precision), num: true }, { label: "Recall", render: (r) => fmt.pct(r.recall), num: true },
        { label: "F1", render: (r) => r.f1.toFixed(3), num: true }, { label: "FP", key: "fp", num: true }, { label: "FN", key: "fn", num: true }],
        Object.entries(m.by_platform).map(([platform, v]) => ({ platform, ...v }))), { flush: true }),
      card("Unseen attack variants (concept drift)", table([{ label: "Scenario", render: (r) => r.kind.replaceAll("_", " ") },
        { label: "Alerted", key: "alerted", num: true }, { label: "Escalated to a human", key: "escalated_uncertain", num: true }, { label: "Missed", key: "missed", num: true }],
        Object.entries(m.unseen_variants).map(([kind, v]) => ({ kind, ...v }))), { flush: true, sub: "stealth variants never used in training, 20 each" })),
    card("What the model learned", barList(m.feature_weights.slice(0, 10).map((w) => ({ name: w.meaning, value: Math.abs(w.weight), note: `weight ${w.weight}`,
      color: w.weight > 0 ? "var(--series-1)" : "var(--series-3)" })), { fmt: (v) => v.toFixed(2), label: "largest model weights" }),
      { sub: "largest absolute weights; blue raises the score, green lowers it" }),
    card("Correlation rules", table([
      { label: "Rule", render: (r) => mono(r.rule_id) }, { label: "Detects", render: (r) => h("div", {}, h("b", {}, r.name), " ", mono(r.technique)) },
      { label: "Sources", key: "platform" }, { label: "Logic", render: (r) => h("span", { class: "small" }, r.logic) },
      { label: "Enabled", render: (r) => h("input", { type: "checkbox", checked: r.enabled, disabled: !can("blue.operate"), "aria-label": `enable ${r.rule_id}`,
        onChange: (e) => api.post(`/blue/rules/${r.rule_id}`, { enabled: e.target.checked }).then(() => toast(`${r.rule_id} ${e.target.checked ? "enabled" : "disabled"}`)) }) }],
      rules.rules), { flush: true }));
}

async function simulatorTab() {
  const s = await api.get("/blue/scenarios");
  const variant = h("select", {}, s.variants.map((v) => h("option", { value: v }, v === "classic" ? "classic (textbook form)" : "stealth (unseen variant)")));
  const transport = h("select", {}, h("option", { value: "api" }, "HTTP API"), h("option", { value: "syslog" }, "UDP syslog"));
  const out = h("div", {});
  const fire = (btn, body) => act(btn, async () => {
    const r = await api.post("/blue/simulate", body);
    mount(out, note(body.scenario === "background" ? `Background: ${r.parsed} benign log lines ingested, ${r.incidents.length} incident(s) raised.`
      : `${r.scenario.replaceAll("_", " ")} (${r.variant}): ${r.lines} log lines from ${r.sources.join(", ")} over ${r.via}, spanning ${r.span_sec} s. ${r.incidents?.length ?? "See the"} incident(s).`, "good"));
  });
  if (!can("blue.operate")) return note("Your role can view the SOC workbench but cannot run simulations.");
  return h("div", {},
    note("Each button emits the raw logs a real device would write for that attack (FortiGate, Cisco, Windows, Linux). They enter through the same collectors and parsers as live telemetry."),
    card("Attack simulator", h("div", {}, h("div", { class: "row", style: "margin-bottom:12px" }, h("label", { class: "field" }, "Variant", variant), h("label", { class: "field" }, "Transport", transport)),
      h("div", { class: "row" }, s.scenarios.map((sc) => h("button", { onClick: (e) => fire(e.currentTarget, { scenario: sc.key, variant: variant.value, transport: transport.value }) },
        sc.title, h("span", { class: "faint small mono" }, sc.technique)))))),
    card("Safety tests", h("div", { class: "row" },
      h("button", { onClick: (e) => fire(e.currentTarget, { scenario: "background", windows: 12 }) }, "Benign background noise"),
      h("button", { onClick: (e) => fire(e.currentTarget, { scenario: "password_spraying", spoof_source: "10.20.255.254" }) }, "Attack that spoofs the gateway address"),
      h("button", { class: "danger", onClick: (e) => act(e.currentTarget, async () => { await api.post("/admin/reset").catch(() => { throw new Error("ask the administrator to reset the demo"); }); refresh(); }) }, "Reset demo data")),
      { sub: "the spoofed attack tries to trick SOAR into blocking the gateway; the guardrail must refuse" }),
    out);
}

async function soarTab() {
  const s = await api.get("/blue/soar");
  const d = s.device_state;
  return h("div", {},
    card("Vendor-neutral actions", h("div", { class: "grid g2" },
      h("div", {}, h("h4", {}, "Intents (what the analyst means)"), table([{ label: "Intent", render: (r) => mono(r[0]) }, { label: "Impact", render: (r) => r[1] }], Object.entries(s.intents))),
      h("div", {}, h("h4", {}, "Drivers (how each vendor does it)"), table([{ label: "Driver", key: "name" }, { label: "Handles", render: (r) => tags(r.intents) }], s.drivers)))),
    card("Guardrails", kv([["Protected hosts (never isolated)", tags(s.protected.hosts)], ["Protected addresses (never blocked)", tags(s.protected.ips)],
      ["Protected accounts", tags(s.protected.accounts)], ["Automatic containment needs confidence of at least", fmt.pct(s.auto_contain_confidence, 0)],
      ["Tier 1 and 2 assets", "always need human approval"], ["Blast-radius limit", `${s.max_auto_actions_per_10_min} automatic actions per 10 minutes`]])),
    d.error ? note(d.error, "critical") : frag2(
      card("Enforcement state on the lab devices", h("div", { class: "grid g3" },
        h("div", {}, h("h4", {}, "Blocked addresses"), Object.keys(d.blocked_ips).length ? Object.entries(d.blocked_ips).map(([ip, v]) => h("div", {}, mono(ip), h("span", { class: "faint small" }, ` on ${v.device}`))) : h("span", { class: "faint" }, "none")),
        h("div", {}, h("h4", {}, "Isolated hosts and ports"), Object.keys(d.isolated_hosts).length ? Object.keys(d.isolated_hosts).map((x) => h("div", {}, mono(x))) : h("span", { class: "faint" }, "none")),
        h("div", {}, h("h4", {}, "Disabled accounts"), Object.keys(d.disabled_users).length ? Object.keys(d.disabled_users).map((x) => h("div", {}, mono(x))) : h("span", { class: "faint" }, "none")))),
      card("Device command log", table([{ label: "Time", render: (c) => mono(c.ts.slice(11, 19)) }, { label: "Device", key: "device" }, { label: "Command sent", render: (c) => mono(c.command) },
        { label: "Effect", key: "effect" }, { label: "By", key: "by" }], [...d.command_log].reverse().slice(0, 40), { empty: "No commands sent yet." }), { flush: true })));
}
const frag2 = (...kids) => { const f = document.createDocumentFragment(); f.append(...kids); return f; };

async function patchTab() {
  const [runs, patches] = await Promise.all([api.get("/red/campaigns").catch(() => ({ runs: [] })), api.get("/blue/virtual-patches")]);
  const pick = h("select", { "aria-label": "campaign" }, runs.runs.map((r) => h("option", { value: r.run_id }, `${r.run_id} (${r.findings} findings)`)));
  return h("div", {},
    note("Virtual patching closes the gap between finding a flaw and fixing the code. Blue writes a WAF rule for the vulnerable parameter, then replays Red's own proof of concept. A patch counts only if the replay is blocked and a normal request still works."),
    card("Patch the findings of a Red campaign", h("div", { class: "row" }, pick,
      can("blue.operate") && h("button", { class: "primary", disabled: !runs.runs.length, onClick: (e) => act(e.currentTarget, async () => { await api.post("/blue/virtual-patch", { run_id: pick.value }); refresh(); }, "Patches deployed and re-tested") },
        "Deploy virtual patches and re-test"))),
    card("Results", table([
      { label: "Finding", render: (p) => h("div", {}, h("b", {}, p.finding_title), h("div", { class: "faint small mono" }, p.vuln_class)) },
      { label: "Result", render: (p) => status(p.status) },
      { label: "PoC before", render: (p) => p.before ? mono(`HTTP ${p.before.status}`) : "-" }, { label: "PoC after", render: (p) => p.after ? mono(`HTTP ${p.after.status}`) : "-" },
      { label: "Normal request", render: (p) => p.benign_check ? mono(`HTTP ${p.benign_check.status}`) : "-" },
      { label: "Rule or reason", render: (p) => p.signature ? h("div", {}, mono(`${p.signature.id}: ${p.signature.param} !~ ${p.signature.pattern}`), p.already_covered_by && h("div", { class: "faint small" }, `already stopped by ${p.already_covered_by}`)) : h("span", { class: "small muted" }, p.reason) }],
      patches.patches, { empty: "No patches yet." }), { flush: true }));
}

export async function blueView() {
  return h("div", {},
    pageHead("SOC workbench", "Every alert explains itself, every action goes through a guardrail, and anything that touches a critical asset waits for you."),
    tabs([{ id: "incidents", label: "Incidents", render: incidentsTab }, { id: "telemetry", label: "Telemetry", render: telemetryTab },
      { id: "detection", label: "Detection and model", render: detectionTab }, { id: "sim", label: "Simulator", render: simulatorTab },
      { id: "soar", label: "SOAR and guardrails", render: soarTab }, { id: "patch", label: "Virtual patching", render: patchTab }]));
}
