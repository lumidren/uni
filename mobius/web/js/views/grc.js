// Executive CISO and Compliance Portal (CNC 419)
import { h, mount, api, can, act, toast, card, tile, pageHead, table, tabs, kv, severity, status, tier, tags, mono, fmt, note, drawer, badge, empty, frag } from "../core.js";
import { lineChart, barList, sparkline, riskMatrix, donut } from "../charts.js";

const refresh = () => window.dispatchEvent(new HashChangeEvent("hashchange"));
const edit = () => can("grc.edit");
const pageRef = (p) => p ? h("span", { class: "faint small" }, ` p.${p}`) : null;

// ------------------------------------------------------------- executive
async function executiveTab() {
  const o = await api.get("/grc/overview");
  const p = o.posture, hist = o.posture_history;
  return h("div", {},
    h("div", { class: "grid g5" },
      tile("Mean inherent risk", p.mean_inherent, "before controls, 0 to 100"), tile("Mean residual risk", p.mean_residual, "after controls and Blue response"),
      tile("Residual loss expectancy", fmt.usd(p.residual_ale_usd), `of ${fmt.usd(p.ale_usd)} inherent, per year`),
      tile("Critical or high residual", p.residual_by_level.Critical + p.residual_by_level.High, `${p.risks} risks in the register`, null, "serious"),
      tile("Waiting for your signature", p.pending_signoffs, "risk acceptances, exceptions, reviews", null, p.pending_signoffs ? "warn" : "good")),
    h("div", { class: "grid g-main" },
      card("Risk posture over time", lineChart([
        { name: "Mean inherent risk", points: hist.map((s) => ({ x: fmt.time(s.ts_utc), y: s.mean_inherent, note: s.reason })) },
        { name: "Mean residual risk", points: hist.map((s) => ({ x: fmt.time(s.ts_utc), y: s.mean_residual, note: s.reason })) }],
        { fmt: (v) => v.toFixed(1), label: "risk posture over time", xLabel: "each point is one event: a Red finding, a Blue outcome or a treatment" }),
        { sub: `methodology: ${p.method_name}` }),
      card("Compliance coverage by framework", barList(Object.entries(o.coverage).map(([name, c]) => ({ name, value: c.coverage_percent,
        note: `${c.compliant} of ${c.clauses} clauses fully met, ${c.gap} with gaps, ${c.drift} drifting` })), { fmt: (v) => `${v}%`, max: 100, label: "coverage by framework" }),
        { sub: "share of clauses fully met by implemented controls" })),
    o.signoffs_pending.length ? card("Waiting for CISO sign-off", signoffTable(o.signoffs_pending), { flush: true }) : null,
    h("div", { class: "grid g2" },
      card("Top residual risks", table([{ label: "Risk", render: (r) => h("div", {}, h("b", {}, r.title), h("div", { class: "faint small" }, r.hostname)) },
        { label: "Inherent", render: (r) => severity(r.inherent.level) }, { label: "Residual", render: (r) => severity(r.residual.level) },
        { label: "Score", render: (r) => r.residual.normalised, num: true }], o.top_risks), { flush: true }),
      card("Compliance drift (controls failing in practice)", table([{ label: "Control objective", render: (d) => mono(d.objective) },
        { label: "Open", key: "open", num: true }, { label: "Patched", key: "mitigated", num: true }, { label: "Assets", render: (d) => d.assets.join(", ") }],
        Object.entries(o.drift).map(([objective, v]) => ({ objective, ...v })), { empty: "No verified finding contradicts a control." }), { flush: true, sub: "from verified Red findings" })),
    card("Response KPIs against service-level targets", table([
      { label: "Incident", render: (k) => h("div", {}, k.title, h("div", { class: "faint small" }, k.asset)) }, { label: "Tier", render: (k) => tier(k.tier) },
      ...["mttd", "mttc", "mttr"].map((key) => ({ label: key.toUpperCase(), render: (k) => k[key].actual_sec === null ? h("span", { class: "faint" }, "-")
        : h("span", {}, fmt.secs(k[key].actual_sec), " ", badge(k[key].met ? "met" : "missed", k[key].met ? "good" : "critical"), h("div", { class: "faint small" }, `target ${fmt.secs(k[key].target_sec)}`)) }))],
      o.kpi_compliance, { empty: "No incident has been reported by the Blue Team yet." }), { flush: true, sub: "from API-04" }));
}

function signoffTable(items) {
  return table([{ label: "Type", render: (s) => s.kind.replaceAll("_", " ") }, { label: "Subject", key: "title" }, { label: "Requested by", key: "requested_by" },
    { label: "State", render: (s) => status(s.state) },
    { label: "Decision", render: (s) => s.decision ? h("div", { class: "small" }, `${s.decision.signer}: ${s.decision.rationale}`,
      h("div", { class: "faint mono" }, `sig ${s.decision.signature.slice(0, 20)}... `, s.signature_valid ? badge("signature valid", "good") : badge("signature INVALID", "critical")))
      : can("grc.signoff") ? signoffButtons(s) : h("span", { class: "faint small" }, "only the CISO can sign") }], items);
}
function signoffButtons(s) {
  const why = h("input", { placeholder: "Signed rationale (at least 20 characters)", size: 34 });
  const go = (btn, approve) => act(btn, async () => { await api.post(`/grc/signoffs/${s.signoff_id}/decision`, { approve, rationale: why.value }); refresh(); }, approve ? "Signed and approved" : "Rejected");
  return h("div", { class: "row" }, why, h("button", { class: "primary sm", onClick: (e) => go(e.currentTarget, true) }, "Sign and approve"), h("button", { class: "danger sm", onClick: (e) => go(e.currentTarget, false) }, "Reject"));
}

// ---------------------------------------------------------------- assets
async function assetsTab() {
  const [a, model] = await Promise.all([api.get("/grc/assets"), api.get("/grc/threat-model")]);
  const cats = ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"];
  const mark = (c) => c.state === "confirmed" ? h("span", { title: c.evidence.join("; ") }, badge("confirmed", "critical")) : c.state === "expected" ? badge("expected", "neutral") : h("span", { class: "faint" }, "-");
  return h("div", {},
    card("Synthetic enterprise asset registry", table([
      { label: "Tier", render: (x) => tier(x.criticality_tier) }, { label: "Asset", render: (x) => h("div", {}, h("b", {}, x.display_name), h("div", { class: "faint small mono" }, `${x.hostname} ${x.ip}`)) },
      { label: "Type", render: (x) => x.asset_type.replace("_", " ") }, { label: "Owner", key: "business_owner" }, { label: "Standards", render: (x) => tags(x.applicable_standards) },
      { label: "Data", render: (x) => h("span", { class: "small" }, x.data_classes.join(", ") || "-") }, { label: "Protected", render: (x) => x.protected_infrastructure ? badge("never auto-contained", "info") : "" }],
      a.assets), { flush: true, sub: `${a.assets.length} assets, ${a.identities.length} identities, zero real personal data` }),
    card("Single points of failure", table([
      { label: "Asset", render: (s) => h("div", {}, h("b", {}, s.display_name), h("div", { class: "faint small mono" }, s.hostname)) }, { label: "Tier", render: (s) => tier(s.tier) },
      { label: "Critical services affected", key: "critical_services_affected", num: true }, { label: "Blast radius", render: (s) => h("span", { class: "small" }, s.blast_radius.join(", ")) },
      { label: "Graph cut point", render: (s) => s.articulation_point ? badge("yes", "serious") : "no" }, { label: "Tightest MTD", render: (s) => fmt.mins(s.tightest_mtd_minutes), num: true },
      { label: "Revenue at risk per hour", render: (s) => fmt.usd(s.revenue_at_risk_per_hour_usd), num: true }], model.spofs),
      { flush: true, sub: "from the dependency graph: an asset others depend on, with no redundant twin" }),
    card("STRIDE threat model per asset", table([{ label: "Asset", render: (r) => h("span", { class: "row" }, tier(r.tier), r.hostname) },
      ...cats.map((c) => ({ label: c, render: (r) => mark(r.stride[c]) }))], model.stride.filter((r) => Object.values(r.stride).some((c) => c.state !== "not applicable"))),
      { flush: true, sub: "expected from the asset type; confirmed when a verified Red finding proves it" }));
}

// ----------------------------------------------------------- regulations
function ingestResult(r) {
  return frag(
    note(`Read ${r.document.pages} page(s) and recognised ${r.document.clauses} clause(s). They are already in the retrieval index, the mapping engine and the gap analysis.`, "good"),
    r.conflicts.length ? note(`${r.conflicts.length} legal conflict(s) with existing obligations were found. See the Conflicts tab.`, "critical") : null,
    card("Clauses extracted, with page citations", table([
      { label: "Clause", render: (c) => h("span", {}, mono(c.ref), pageRef(c.page)) }, { label: "Title and text", render: (c) => h("div", {}, h("b", {}, c.title), h("div", { class: "small muted" }, c.text)) },
      { label: "Obligation", key: "obligation" }, { label: "Measured", render: (c) => tags(Object.entries(c.params).map(([k, v]) => `${k}=${v}`)) },
      { label: "Classified as", render: (c) => c.objectives.map((o) => h("div", { class: "small" }, mono(o), h("span", { class: "faint" }, ` because: ${(c.classification_evidence[o] || []).join(", ")}`))) }],
      r.clauses), { flush: true }),
    card("Gaps this document opens", table([{ label: "Clause", render: (g) => mono(g.label) }, { label: "Requirement", key: "title" },
      { label: "Why current controls fall short", render: (g) => g.gaps.map((x) => h("div", { class: "small" }, badge(x.type.replace("_", " "), "warn"), " ", x.detail)) }],
      r.gaps, { empty: "Existing controls already satisfy every clause." }), { flush: true, sub: r.coverage ? `${r.coverage.coverage_percent}% of its clauses are already met` : "" }));
}

async function regulationsTab() {
  const f = await api.get("/grc/frameworks");
  const result = h("div", {});
  const question = h("input", { value: "How quickly must a personal data breach be reported?", size: 60, "aria-label": "question" });
  const answer = h("div", { style: "margin-top:10px" });
  const ask = (btn) => act(btn, async () => {
    const r = await api.post("/grc/ask", { question: question.value });
    mount(answer, h("p", {}, r.answer), table([{ label: "Cited clause", render: (c) => h("span", {}, mono(c.label), pageRef(c.page)) }, { label: "Title", key: "title" },
      { label: "Relevance", key: "score", num: true }, { label: "Matched terms", render: (c) => tags(c.matched_terms) }], r.citations),
      h("p", { class: "faint small" }, `Citations valid: ${r.citations_valid ? "yes, every cited clause exists in the knowledge base" : "NO"}. Written by the ${r.generated_by} engine.`));
  });
  const file = h("input", { type: "file", accept: ".pdf,.txt,.md", "aria-label": "regulation file" });
  const done = (r) => { mount(result, ingestResult(r)); toast("Regulation ingested", "good"); };
  return h("div", {},
    card("Regulatory knowledge base", table([{ label: "Framework", render: (x) => h("div", {}, h("b", {}, x.name), h("div", { class: "faint small mono" }, x.key)) },
      { label: "Kind", key: "kind" }, { label: "Area", key: "area" }, { label: "Clauses", key: "clauses", num: true },
      { label: "Source", render: (x) => x.source === "uploaded" ? badge(`uploaded: ${x.uploaded.filename}`, "info") : badge("pre-loaded", "neutral") }], f.frameworks), { flush: true }),
    card("Ask the knowledge base", h("div", {}, h("div", { class: "row" }, question, h("button", { class: "primary", onClick: (e) => ask(e.currentTarget) }, "Ask")), answer),
      { sub: "retrieval-augmented: the answer may only use clauses it retrieved, and must cite them" }),
    edit() && card("Upload an unseen regulation", h("div", { class: "row" }, file,
      h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => { if (!file.files[0]) throw new Error("choose a PDF or text file first"); done(await api.upload("/grc/documents", file.files[0])); }) }, "Ingest file"),
      h("button", { onClick: (e) => act(e.currentTarget, async () => done(await api.post("/grc/documents/sample"))) }, "Use the bundled sample circular (PDF)")),
      { sub: "any PDF with a text layer, or .txt / .md" }),
    result);
}

// --------------------------------------------------------------- mapping
async function mappingTab() {
  const [f, matrix] = await Promise.all([api.get("/grc/frameworks"), api.get("/grc/mapping/matrix")]);
  const keys = matrix.frameworks;
  const a = h("select", { "aria-label": "framework A" }, keys.map((k) => h("option", { value: k, selected: k === "GDPR" }, k)));
  const b = h("select", { "aria-label": "framework B" }, keys.map((k) => h("option", { value: k, selected: k === "EG-PDPL" }, k)));
  const out = h("div", {});
  const load = async () => {
    if (a.value === b.value) return mount(out, note("Choose two different frameworks."));
    const m = await api.get(`/grc/mapping?a=${a.value}&b=${b.value}`);
    mount(out, h("div", { class: "grid g5" }, ...Object.entries(m.counts).map(([k, v]) => tile(k, v)), tile("One-to-many / many-to-one", `${m.one_to_many} / ${m.many_to_one}`)),
      card("Mappings with rationale", table([
        { label: a.value, render: (r) => h("div", {}, mono(r.a_label), pageRef(r.evidence.a_page), h("div", { class: "small muted" }, r.evidence.a_text)) },
        { label: b.value, render: (r) => h("div", {}, mono(r.b_label), pageRef(r.evidence.b_page), h("div", { class: "small muted" }, r.evidence.b_text)) },
        { label: "Relationship", render: (r) => status(r.relationship) },
        { label: "Why", render: (r) => h("div", { class: "small" }, r.rationale, h("div", { class: "faint" }, `text similarity ${r.text_similarity} (${r.text_similarity_note})`)) }],
        m.mappings, { empty: "These two frameworks share no control objective." }), { flush: true }),
      card(`Only in ${a.value}`, table([{ label: "Clause", render: (r) => mono(r.a_label) }, { label: "Text", render: (r) => h("span", { class: "small" }, r.evidence.a_text) },
        { label: "Why it stands alone", render: (r) => h("span", { class: "small" }, r.rationale) }], m.framework_specific, { empty: "Every clause has a counterpart." }), { flush: true }));
  };
  a.addEventListener("change", load); b.addEventListener("change", load);
  await load();
  const cell = (x, y) => { const c = matrix.cells[x][y]; return c ? h("span", { class: "small", title: "Equivalent / Overlapping / Partially overlapping" }, `${c.Equivalent} / ${c.Overlapping} / ${c["Partially Overlapping"]}`) : h("span", { class: "faint" }, "-"); };
  return h("div", {},
    note("Relationships are decided by comparing each clause's objective, scope and measurable parameters. Text similarity is displayed as a supporting signal and never decides a mapping."),
    card("Compare two frameworks", h("div", { class: "row" }, a, "with", b)), out,
    card("All frameworks at a glance", table([{ label: "", render: (k) => h("b", {}, k) }, ...keys.map((y) => ({ label: y, render: (x) => cell(x, y) }))], keys),
      { flush: true, sub: "each cell: equivalent / overlapping / partially overlapping mappings" }));
}

async function conflictsTab() {
  const { conflicts } = await api.get("/grc/conflicts");
  if (!conflicts.length) return note("No conflicting obligations in the current knowledge base. Upload the sample circular on the Regulations tab to see one involving an unseen regulation.");
  const side = (c) => h("div", {}, h("h4", {}, c.label, pageRef(c.page)), h("b", {}, c.title), h("p", { style: "margin-top:6px" }, c.text),
    kv([["Obligation", c.obligation], ["Applies to", c.scope], ["Measured", tags(Object.entries(c.params).map(([k, v]) => `${k}=${v}`))], ["Source", c.source]]));
  return h("div", {}, note("Both citations are shown side by side. Mobius explains why they collide and lists options, but it does not choose: a person with legal authority decides and signs.", "warn"),
    conflicts.map((c) => {
      const option = h("select", { "aria-label": "resolution option" }, c.resolution_options.map((o) => h("option", { value: o }, o)));
      const why = h("input", { placeholder: "Note for the CISO", size: 30 });
      return card(`${c.left.label}  versus  ${c.right.label}`, h("div", {},
        h("div", { class: "split", style: "border:1px solid var(--line);border-radius:6px;margin-bottom:12px" }, side(c.left), side(c.right)),
        h("p", {}, h("b", {}, "Why they conflict: "), c.explanation),
        c.decision ? note(`Decided by ${c.decision.signer}: ${c.decision.chosen_option}. Rationale: ${c.decision.rationale}`, "good")
          : edit() ? h("div", { class: "row" }, option, why, h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => {
            await api.post(`/grc/conflicts/${c.conflict_id}/decision`, { option: option.value, note: why.value || "submitted for legal review" }); refresh(); }, "Sent for CISO sign-off") }, "Propose this resolution")) : null),
        { right: status(c.status), sub: c.kind.replaceAll("_", " ") });
    }));
}

async function gapsTab() {
  const f = await api.get("/grc/frameworks");
  const pick = h("select", { "aria-label": "framework" }, h("option", { value: "" }, "All frameworks"), f.frameworks.map((x) => h("option", { value: x.key }, x.name)));
  const out = h("div", {});
  const load = async () => {
    const g = await api.get(`/grc/gaps${pick.value ? `?framework=${pick.value}` : ""}`);
    const rows = g.rows.filter((r) => r.status !== "compliant");
    mount(out, card("Clauses not fully met", table([{ label: "Clause", render: (r) => h("span", {}, mono(r.label), pageRef(r.page)) }, { label: "Requirement", key: "title" },
      { label: "State", render: (r) => status(r.status) },
      { label: "What is missing", render: (r) => r.gaps.map((x) => h("div", { class: "small" }, badge(x.type.replaceAll("_", " "), x.type === "drift" ? "critical" : "warn"), " ", x.detail)) }],
      rows, { empty: "Every clause is met." }), { flush: true, sub: `${rows.length} of ${g.rows.length} clauses` }));
  };
  pick.addEventListener("change", load); await load();
  const { controls } = await api.get("/grc/controls");
  return h("div", {}, card("Gap and drift analysis", h("div", { class: "row" }, pick, h("span", { class: "muted small" }, "A gap is a missing, partial, narrower or weaker control. Drift is a control that exists but that a verified Red finding shows failing."))), out,
    card("Organisational control library", table([{ label: "Control", render: (c) => h("div", {}, mono(c.control_id), " ", c.name) }, { label: "Objectives", render: (c) => tags(c.objectives) },
      { label: "Status", render: (c) => status(c.status) }, { label: "Covers", render: (c) => c.scope.replaceAll("_", " ") },
      { label: "Settings", render: (c) => tags(Object.entries(c.params).map(([k, v]) => `${k}=${v}`)) }, { label: "Owner", key: "owner" }], controls), { flush: true }));
}

async function policiesTab() {
  const [f, existing] = await Promise.all([api.get("/grc/frameworks"), api.get("/grc/policies")]);
  const pick = h("select", { "aria-label": "control objective" }, Object.entries(f.objectives).map(([k, v]) => h("option", { value: k, selected: k === "IR.BREACH_NOTIFICATION" }, v.name)));
  const out = h("div", {});
  const show = (p) => mount(out,
    note(`Traceability: ${p.trace}. Built from ${p.frameworks.join(", ")}.`),
    card(`Tier 1: ${p.policy.title}`, h("div", {}, h("p", {}, p.policy.statement), kv([["Document", mono(p.policy.id)], ["Owner", p.policy.owner], ["Approved by", p.policy.approved_by]])), { sub: p.policy.kind }),
    card(`Tier 2: ${p.standard.title}`, h("div", {}, h("ol", { class: "steps" }, p.standard.requirements.map((r) => h("li", {}, r.text))),
      p.standard.parameters.length ? table([{ label: "Parameter", key: "parameter" }, { label: "Value adopted", render: (x) => `${x.value} ${x.unit}` },
        { label: "Strictest source", render: (x) => mono(x.strictest_source) }], p.standard.parameters) : null,
      h("p", { class: "faint small", style: "margin-top:8px" }, `Implements ${p.standard.implements}. Controls: ${p.standard.controls.join(", ") || "none yet"}.`)), { sub: p.standard.kind }),
    card(`Tier 3: ${p.sop.title}`, h("div", {}, h("ol", { class: "steps" }, p.sop.steps.map((s) => h("li", {}, s.text))), h("p", { class: "faint small" }, `Implements ${p.sop.implements}. Evidence: ${p.sop.evidence}.`)), { sub: p.sop.kind }),
    card("Clauses this hierarchy is derived from", table([{ label: "Clause", render: (c) => h("span", {}, mono(c.label), pageRef(c.page)) }, { label: "Title", key: "title" }], p.citations), { flush: true }));
  const first = existing.policy_sets.find((p) => p.objective === pick.value);
  if (first) show(first);
  return h("div", {}, card("Generate a policy hierarchy", h("div", { class: "row" }, pick,
    edit() ? h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => show(await api.post("/grc/policies", { objective: pick.value }))) }, "Generate policy, standard and procedure") : null,
    h("span", { class: "muted small" }, "Where frameworks disagree on a number, the standard adopts the strictest and names its source."))), out);
}

async function registryTab() {
  const r = await api.get("/grc/ai-registry");
  return h("div", {}, note(`AI model governance registry (${r.standard}). Entries are computed from the running configuration, so they cannot drift from what the system does.`),
    r.models.map((m) => card(`${m.model_id}  ${m.name}`, h("div", {}, h("p", {}, m.purpose),
      kv([["Type", m.kind], ["Data minimisation", m.data_minimisation], ["Autonomous privilege limits", h("ul", { style: "margin:0;padding-left:18px" }, m.autonomous_privilege_limits.map((x) => h("li", {}, x)))],
        ["Prompt-injection controls", h("ul", { style: "margin:0;padding-left:18px" }, m.prompt_injection_controls.map((x) => h("li", {}, x)))], ["Human oversight", m.human_oversight],
        ["ISO/IEC 42001 controls", tags(m.iso42001_controls)], ["Routing", m.provider_routing.length ? m.provider_routing.map((x) => h("div", { class: "small" }, mono(x.task), ` (${x.sensitivity}) -> ${x.routed_to}`)) : "not a language model"]]),
      h("h4", { style: "margin:12px 0 6px" }, "Compliance checks"), table([{ label: "Check", key: "check" }, { label: "Result", render: (c) => badge(c.pass ? "pass" : "fail", c.pass ? "good" : "critical") },
        { label: "Basis", render: (c) => h("span", { class: "small muted" }, c.basis) }], m.compliance_checks)), { right: badge(m.compliant ? "compliant" : "action needed", m.compliant ? "good" : "critical"), sub: `${m.team} team` })));
}

// ------------------------------------------------------------------ risk
async function riskDrawer(row) {
  const d = await api.get(`/grc/risks/${row.risk_id}`), r = d.risk;
  const dr = drawer(`${r.risk_id}  ${r.title}`, h("div", {}), `${r.hostname} · ${r.objective}`);
  const treat = (btn, body) => act(btn, async () => { await api.post(`/grc/risks/${r.risk_id}/treatment`, body); dr.close(); refresh(); }, "Treatment recorded");
  const sg = h("select", { "aria-label": "safeguard" }, d.safeguards.map((s) => h("option", { value: s.safeguard_id }, `${s.name} (${fmt.usd(s.annual_cost_usd)}/yr)`)));
  const tr = h("select", { "aria-label": "transfer option" }, d.transfer_options.map((o) => h("option", { value: o.option_id }, `${o.name} (${fmt.usd(o.annual_premium_usd)}/yr)`)));
  const change = h("input", { placeholder: "What activity will be stopped?", size: 34 });
  const just = h("input", { placeholder: "Business justification (20+ characters)", size: 38 });
  mount(dr.body,
    h("div", { class: "grid g4" }, tile("Inherent", r.inherent.normalised, r.inherent.native_level), tile("Control effectiveness", fmt.pct(r.control_effectiveness, 0)),
      tile("Residual", r.residual.normalised, r.residual.level), tile("Residual loss / year", fmt.usd(r.money.residual_ale_usd), `of ${fmt.usd(r.money.ale_usd)}`)),
    card(`How ${r.inherent.method_name} scored it`, kv([["Formula", r.inherent.formula], ["Inputs", mono(JSON.stringify(r.inherent.inputs))], ["Weights", r.inherent.weights],
      ["Native result", `${r.inherent.native_score} on ${r.inherent.native_scale} = ${r.inherent.native_level}`], ["Residual", r.residual.formula], ["Money", r.money.formula]])),
    card("The same risk under every methodology", table([{ label: "Methodology", key: "method_name" }, { label: "Native score", render: (m) => `${m.native_score} (${m.native_scale})` },
      { label: "Native level", key: "native_level" }, { label: "Normalised 0-100", key: "normalised", num: true }, { label: "Level", render: (m) => severity(m.level) }], d.all_methods), { flush: true }),
    card("What reduces it", table([{ label: "Source", render: (p) => mono(p.source) }, { label: "Control", key: "name" }, { label: "Effect", render: (p) => fmt.pct(p.effect, 0), num: true },
      { label: "Note", render: (p) => h("span", { class: "small muted" }, p.note) }], r.effectiveness_parts, { empty: "No control currently reduces this risk." }), { flush: true }),
    card("History", table([{ label: "When", render: (x) => fmt.time(x.ts_utc) }, { label: "Event", key: "reason" }, { label: "Likelihood", key: "likelihood", num: true },
      { label: "Inherent", key: "inherent", num: true }, { label: "Residual", key: "residual", num: true }], [...r.history].reverse()), { flush: true }),
    d.findings.length ? card("Red evidence", table([{ label: "Finding", key: "title" }, { label: "CVSS", render: (f) => f.cvss.base_score, num: true }, { label: "Proof", render: (f) => mono(f.verification.method) }], d.findings), { flush: true }) : null,
    d.incidents.length ? card("Blue evidence", table([{ label: "Incident", key: "title" }, { label: "Containment", render: (i) => status(i.containment.status) }, { label: "MTTC", render: (i) => fmt.secs(i.kpi.mttc_sec), num: true }], d.incidents), { flush: true }) : null,
    card("Treatment", h("div", { class: "stack" },
      kv([["Current", r.treatment.strategy ? h("span", {}, h("b", {}, r.treatment.strategy), " ", status(r.treatment.status)) : "none chosen"]]),
      edit() ? frag(
        h("div", { class: "row" }, h("b", { style: "width:70px" }, "Mitigate"), d.safeguards.length ? sg : h("span", { class: "faint" }, "no safeguard addresses this objective"),
          d.safeguards.length ? h("button", { class: "sm", onClick: (e) => treat(e.currentTarget, { strategy: "mitigate", safeguard_ids: [sg.value], implemented: true }) }, "Implement") : null),
        h("div", { class: "row" }, h("b", { style: "width:70px" }, "Transfer"), tr, h("button", { class: "sm", onClick: (e) => treat(e.currentTarget, { strategy: "transfer", option_id: tr.value }) }, "Transfer")),
        h("div", { class: "row" }, h("b", { style: "width:70px" }, "Avoid"), change, h("button", { class: "sm", onClick: (e) => treat(e.currentTarget, { strategy: "avoid", change: change.value }) }, "Avoid")),
        h("div", { class: "row" }, h("b", { style: "width:70px" }, "Accept"), just, h("button", { class: "sm", onClick: (e) => treat(e.currentTarget, { strategy: "accept", justification: just.value }) }, "Request acceptance")),
        h("p", { class: "faint small" }, "Acceptance has no effect until a CISO signs it: the risk stays in PENDING_CISO_APPROVAL.")) : null)));
}

async function risksTab() {
  const d = await api.get("/grc/risks");
  const method = h("select", { "aria-label": "methodology" }, Object.entries(d.methods).map(([k, v]) => h("option", { value: k, selected: k === d.method }, v)));
  method.addEventListener("change", () => act(null, async () => { await api.post("/grc/risks/method", { method: method.value }); refresh(); }, "Register re-scored"));
  const p = d.posture;
  return h("div", {},
    card("Risk methodology", h("div", { class: "row" }, method, edit() ? null : h("span", { class: "faint small" }, "view only"),
      h("span", { class: "muted small" }, "Changing it re-scores every risk with that method's own formula. Open a risk to see the formula, inputs and weights."))),
    h("div", { class: "grid g4" }, tile("Risks", p.risks, `mean residual ${p.mean_residual}`), tile("Elevated by Red evidence", p.elevated_by_red, "a working exploit raised likelihood", null, "critical"),
      tile("Reduced by Blue response", p.reduced_by_blue, "containment and patches lowered residual", null, "good"),
      tile("Critical or high residual", p.residual_by_level.Critical + p.residual_by_level.High, "need treatment or a signed acceptance", null, "serious")),
    h("div", { class: "grid g-main" },
      card("Inherent risk matrix", riskMatrix(d.risks), { sub: "number of risks at each likelihood and impact; hover a cell for the list" }),
      card("Residual level", donut([{ name: "Critical", value: p.residual_by_level.Critical, color: "var(--st-critical)" }, { name: "High", value: p.residual_by_level.High, color: "var(--st-serious)" },
        { name: "Medium", value: p.residual_by_level.Medium, color: "var(--st-warning)" }, { name: "Low", value: p.residual_by_level.Low, color: "var(--st-good)" }], { unit: "risks", label: "risks by residual level" }),
        { sub: "after controls, response and patches" })),
    card("Risk register", table([
      { label: "Risk", render: (r) => h("div", {}, h("b", {}, r.title), h("div", { class: "faint small" }, mono(r.risk_id), ` ${r.hostname}`)) },
      { label: "Inherent", render: (r) => h("span", {}, severity(r.inherent.level), h("span", { class: "faint small" }, ` ${r.inherent.normalised}`)) },
      { label: "Residual", render: (r) => h("span", {}, severity(r.residual.level), h("span", { class: "faint small" }, ` ${r.residual.normalised}`)) },
      { label: "Trend", render: (r) => sparkline(r.history.map((x) => x.residual), { label: "residual risk" }) },
      { label: "Residual loss / yr", render: (r) => fmt.usd(r.money.residual_ale_usd), num: true },
      { label: "Evidence", render: (r) => h("span", { class: "small" }, r.finding_ids.length ? badge(`${r.finding_ids.length} Red`, "serious") : "", " ", r.incident_ids.length ? badge(`${r.incident_ids.length} Blue`, "info") : "") },
      { label: "Treatment", render: (r) => r.treatment.strategy ? h("span", {}, r.treatment.strategy, " ", status(r.treatment.status)) : h("span", { class: "faint" }, "none") }],
      d.risks, { onRow: riskDrawer }), { flush: true, sub: `scored with ${p.method_name}; click a risk for its formula and treatment` }));
}

async function treatmentTab() {
  const [s, so] = await Promise.all([api.get("/grc/safeguards"), api.get("/grc/signoffs")]);
  const budget = h("input", { type: "number", value: s.annual_budget_usd, min: 0, step: 5000, style: "width:140px", "aria-label": "budget in USD" });
  const out = h("div", {});
  const show = (r) => mount(out,
    h("div", { class: "grid g4" }, tile("Risk removed per year", fmt.usd(r.risk_reduction_usd), `${r.risk_reduction_percent}% of ${fmt.usd(r.ale_before_usd)}`),
      tile("Portfolio cost", fmt.usd(r.total_cost_usd), `${fmt.usd(r.unspent_usd)} of the budget unspent`), tile("Return on security investment", `${r.rosi}x`, r.rosi_formula),
      tile("Exact beats greedy by", fmt.usd(r.greedy_baseline.exact_beats_greedy_by_usd), `${fmt.num(r.search.nodes_explored)} of ${fmt.num(r.search.all_combinations)} combinations examined`)),
    card("Selected safeguards", table([{ label: "Safeguard", render: (x) => h("div", {}, mono(x.safeguard_id), " ", x.name) }, { label: "Cost / yr", render: (x) => fmt.usd(x.annual_cost_usd), num: true },
      { label: "Alone it removes", render: (x) => fmt.usd(x.standalone_reduction_usd), num: true }, { label: "Addresses", render: (x) => tags(x.addresses) }], r.selected, { empty: "Nothing fits this budget." }), { flush: true, sub: r.method }),
    card("Left out, and why", table([{ label: "Safeguard", render: (x) => h("div", {}, mono(x.safeguard_id), " ", x.name) }, { label: "Cost / yr", render: (x) => fmt.usd(x.annual_cost_usd), num: true },
      { label: "Alone it removes", render: (x) => fmt.usd(x.standalone_reduction_usd), num: true }, { label: "Reason", key: "reason" }], r.not_selected), { flush: true }),
    card("Effect on each risk", table([{ label: "Risk", render: (x) => h("div", {}, x.title, h("div", { class: "faint small" }, x.asset)) }, { label: "Loss before", render: (x) => fmt.usd(x.ale_before_usd), num: true },
      { label: "Loss after", render: (x) => fmt.usd(x.ale_after_usd), num: true }, { label: "Removed", render: (x) => fmt.usd(x.reduction_usd), num: true }, { label: "By", render: (x) => tags(x.safeguards) }], r.per_risk.slice(0, 14)), { flush: true }));
  if (s.latest_run) show(s.latest_run);
  const exc = { control: h("input", { placeholder: "Control id, for example CTL-03", size: 26 }), reason: h("input", { placeholder: "Reason for the exception (20+ characters)", size: 44 }) };
  return h("div", {},
    card("Budget-constrained optimiser", h("div", { class: "row" }, h("label", { class: "field" }, "Annual budget (USD)", budget),
      edit() ? h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => show(await api.post("/grc/optimise", { budget: Number(budget.value) }))) }, "Find the best portfolio") : null,
      h("span", { class: "muted small" }, "Exact search (branch and bound), not a heuristic and not a language model. Two safeguards on one risk combine as (1 - a) x (1 - b)."))),
    out,
    card("Sign-offs", signoffTable(so.signoffs), { flush: true, sub: "risk acceptances, policy exceptions, legal conflicts and reviews stay PENDING until a CISO signs" }),
    edit() && card("Request a policy exception", h("div", { class: "row" }, exc.control, exc.reason,
      h("button", { onClick: (e) => act(e.currentTarget, async () => { await api.post("/grc/exceptions", { control_id: exc.control.value.trim(), reason: exc.reason.value }); refresh(); }, "Exception sent for sign-off") }, "Request"))));
}

// ------------------------------------------------------------ resilience
async function resilienceTab() {
  const [bia, assets, csirt, clocks, aars, sla] = await Promise.all([api.get("/grc/bia"), api.get("/grc/assets"), api.get("/grc/csirt"), api.get("/grc/clocks"), api.get("/grc/aars"), api.get("/grc/sla/sample")]);
  // --- BIA editor with live validation
  const pick = h("select", { "aria-label": "asset" }, bia.rows.map((r) => h("option", { value: r.asset_id }, r.hostname)));
  const fields = Object.fromEntries(["rto", "wrt", "mtd", "rpo", "backup_interval"].map((k) => [k, h("input", { type: "number", min: 0, style: "width:90px", "aria-label": k })]));
  const verdict = h("div", {});
  const fill = () => { const r = bia.rows.find((x) => x.asset_id === pick.value); for (const k of Object.keys(fields)) fields[k].value = r[k] ?? r.rpo; check(); };
  const body = () => ({ rto_minutes: +fields.rto.value, wrt_minutes: +fields.wrt.value, mtd_minutes: +fields.mtd.value, rpo_minutes: +fields.rpo.value, backup_interval_minutes: +fields.backup_interval.value });
  const check = async () => { const v = await api.post("/grc/bia/validate", body());
    mount(verdict, note(v.proof ? `${v.proof.statement}  ->  ${v.valid ? "VALID" : "REJECTED"}. ${v.errors.join(" ")} ${v.warnings.join(" ")}` : v.errors.join(" "), v.valid ? (v.warnings.length ? "warn" : "good") : "critical")); };
  pick.addEventListener("change", fill); Object.values(fields).forEach((f) => f.addEventListener("input", check)); fill();
  // --- site recommender
  const sAsset = h("select", { "aria-label": "asset" }, assets.assets.filter((a) => a.criticality_tier <= 2).map((a) => h("option", { value: a.asset_id }, a.hostname)));
  const sBudget = h("input", { type: "number", value: 150000, step: 10000, style: "width:120px", "aria-label": "budget" });
  const sOut = h("div", { style: "margin-top:10px" });
  const site = (btn) => act(btn, async () => { const r = await api.post("/grc/site", { asset_id: sAsset.value, budget: +sBudget.value });
    mount(sOut, note(`${r.recommended_name} (${r.verdict.replaceAll("_", " ")}). ${r.reason} ${r.best_affordable_exposure || ""}`, r.verdict === "recommended" ? "good" : "warn"),
      table([{ label: "Site type", render: (o) => h("div", {}, h("b", {}, o.name), h("div", { class: "small muted" }, o.what)) }, { label: "Ready in", render: (o) => fmt.mins(o.activation_minutes), num: true },
        { label: "Data loss up to", render: (o) => fmt.mins(o.rpo_minutes), num: true }, { label: "Cost / yr", render: (o) => fmt.usd(o.annual_cost_usd), num: true },
        { label: "Meets time", render: (o) => badge(o.meets_recovery_time ? "yes" : "no", o.meets_recovery_time ? "good" : "critical") },
        { label: "Meets data", render: (o) => badge(o.meets_data_loss ? "yes" : "no", o.meets_data_loss ? "good" : "critical") },
        { label: "In budget", render: (o) => badge(o.affordable ? "yes" : "no", o.affordable ? "good" : "warn") }], r.options)); });
  // --- SLA auditor
  const slaText = h("textarea", { value: sla.text, "aria-label": "SLA text" });
  const slaOut = h("div", { style: "margin-top:10px" });
  const audit = (btn) => act(btn, async () => { const r = await api.post("/grc/sla/audit", { text: slaText.value, asset_id: sAsset.value });
    mount(slaOut, note(`Enforceability score ${r.enforceability_score} of 100: ${r.verdict}. ${r.counts.high} high, ${r.counts.medium} medium, ${r.counts.low} low issue(s).`, r.enforceability_score >= 80 ? "good" : "critical"),
      table([{ label: "Severity", render: (f) => severity(f.severity) }, { label: "Issue", render: (f) => f.type.replaceAll("_", " ") },
        { label: "Clause text", render: (f) => f.quote ? h("span", { class: "small" }, "“", f.quote, "”") : h("span", { class: "faint" }, "missing from the document") },
        { label: "Why it matters", render: (f) => h("span", { class: "small" }, f.why) }, { label: "Suggested fix", render: (f) => h("span", { class: "small muted" }, f.fix) }], r.findings)); });
  // --- breach clocks
  const incident = h("select", { "aria-label": "incident" }, clocks.incidents.map((i) => h("option", { value: i.incident_id }, `${i.title} (${i.asset})`)));
  const clockRow = (rec) => rec.clocks.map((c) => ({ ...c, incident_id: rec.incident_id, asset: rec.asset }));
  const countdown = (c) => { const el = h("span", { class: "countdown" }); const tick = () => { const s = Math.round((new Date(c.due_utc) - Date.now()) / 1000);
    const a = Math.abs(s); el.textContent = `${s < 0 ? "-" : ""}${String(Math.floor(a / 3600)).padStart(2, "0")}:${String(Math.floor((a % 3600) / 60)).padStart(2, "0")}:${String(a % 60).padStart(2, "0")}`;
    if (el.isConnected || !el.dataset.started) { el.dataset.started = "1"; setTimeout(tick, 1000); } }; tick(); return el; };
  return h("div", {},
    card("Business impact analysis: every asset checked against RTO + WRT <= MTD", table([
      { label: "Asset", render: (r) => h("span", { class: "row" }, tier(r.tier), r.hostname) }, { label: "RTO", render: (r) => fmt.mins(r.rto), num: true }, { label: "WRT", render: (r) => fmt.mins(r.wrt), num: true },
      { label: "MTD", render: (r) => fmt.mins(r.mtd), num: true }, { label: "Proof", render: (r) => mono(r.proof.statement) }, { label: "Slack", render: (r) => fmt.mins(r.proof.slack_minutes), num: true },
      { label: "RPO", render: (r) => fmt.mins(r.rpo), num: true }, { label: "Backup every", render: (r) => fmt.mins(r.backup_interval), num: true },
      { label: "Result", render: (r) => r.valid ? (r.warnings.length ? h("span", { title: r.warnings.join(" ") }, badge("valid, warning", "warn")) : badge("valid", "good")) : badge("invalid", "critical") }], bia.rows),
      { flush: true, sub: "RPO is a separate axis: it is checked against how often backups run" }),
    bia.dependency_issues.length ? card("Recovery-time conflicts between dependent assets", table([{ label: "Asset", key: "asset" }, { label: "Depends on", key: "depends_on" }, { label: "Problem", key: "detail" }], bia.dependency_issues), { flush: true }) : null,
    card("Change BIA values (invalid combinations are rejected)", h("div", {}, h("div", { class: "row" }, h("label", { class: "field" }, "Asset", pick),
      ...[["rto", "RTO min"], ["wrt", "WRT min"], ["mtd", "MTD min"], ["rpo", "RPO min"], ["backup_interval", "Backup every (min)"]].map(([k, l]) => h("label", { class: "field" }, l, fields[k])),
      edit() ? h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => { await api.post(`/grc/bia/${pick.value}`, body()); refresh(); }, "BIA values saved") }, "Save") : null), h("div", { style: "margin-top:10px" }, verdict))),
    h("div", { class: "grid g2" },
      card("Off-site resumption recommender", h("div", {}, h("div", { class: "row" }, h("label", { class: "field" }, "Asset", sAsset), h("label", { class: "field" }, "Annual budget (USD)", sBudget),
        h("button", { class: "primary", onClick: (e) => site(e.currentTarget) }, "Recommend a site")), sOut)),
      card("Vendor SLA auditor", h("div", {}, slaText, h("div", { class: "row", style: "margin-top:8px" }, h("button", { class: "primary", onClick: (e) => audit(e.currentTarget) }, "Audit this SLA"),
        h("span", { class: "muted small" }, "Paste any SLA. The sample is a synthetic contract.")), slaOut))),
    card("CSIRT role matrix", table([{ label: "Activity", key: "activity" }, ...csirt.roles.map((role, i) => ({ label: role, render: (r) => r.assignments[i] === "-" ? h("span", { class: "faint" }, "-") : h("b", {}, r.assignments[i]) }))], csirt.matrix),
      { flush: true, sub: Object.entries(csirt.legend).map(([k, v]) => `${k} = ${v}`).join("; ") }),
    card("Statutory breach-notification clocks", h("div", {},
      edit() && clocks.incidents.length ? h("div", { class: "row", style: "margin-bottom:12px" }, incident, h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => { await api.post("/grc/clocks", { incident_id: incident.value }); refresh(); }, "Clocks started") },
        "Declare a personal data breach and start the clocks")) : null,
      table([{ label: "Regime", render: (c) => h("div", {}, h("b", {}, c.regime), h("div", { class: "faint small" }, c.asset)) }, { label: "Notify", key: "notify" }, { label: "Rule", key: "rule" },
        { label: "Due", render: (c) => fmt.date(c.due_utc) }, { label: "Time left", render: (c) => c.notified_utc ? h("span", { class: "faint" }, "stopped") : countdown(c) }, { label: "Status", render: (c) => status(c.status) },
        { label: "", render: (c) => c.notified_utc ? h("span", { class: "small muted" }, c.evidence) : edit() ? h("button", { class: "sm", onClick: (e) => act(e.currentTarget, async () => {
          await api.post(`/grc/clocks/${c.incident_id}/notified`, { key: c.key, evidence: `Notification sent, reference ${Date.now()}` }); refresh(); }, "Marked as notified") }, "Mark notified") : "" }],
        clocks.clocks.flatMap(clockRow), { empty: "No breach has been declared." })), { sub: "GDPR Art. 33, Egypt PDPL Art. 7, and any deadline found in an uploaded regulation" }),
    card("After-action reviews", table([{ label: "Review", render: (a) => h("div", {}, h("b", {}, a.title), h("div", { class: "faint small" }, `${a.asset}, Tier ${a.asset_tier}`)) },
      { label: "SLA", render: (a) => badge(a.sla_met ? "met" : "missed", a.sla_met ? "good" : "critical") }, { label: "Recommendations", render: (a) => a.recommendations.length, num: true },
      { label: "Status", render: (a) => status(a.status) }, { label: "Generated", render: (a) => fmt.time(a.generated_utc) }], aars.aars,
      { onRow: aarDrawer, empty: "A review is drafted automatically when the Blue Team resolves an incident." }), { flush: true }));
}

function aarDrawer(a) {
  const d = drawer(a.title, h("div", {}), `${a.asset} · ${a.technique}`);
  mount(d.body, card("Summary", h("p", {}, a.narrative), { sub: `drafted by the ${a.generated_by} engine from the incident record` }),
    card("Timeline", table([{ label: "Event", key: "event" }, { label: "At (UTC)", render: (t) => t.at ? mono(t.at) : h("span", { class: "faint" }, "not reached") }], a.timeline), { flush: true }),
    card("KPIs against the service-level targets", table([{ label: "Metric", render: (k) => h("b", {}, k.metric) }, { label: "Meaning", key: "label" }, { label: "Actual", render: (k) => fmt.secs(k.actual_sec), num: true },
      { label: "Target", render: (k) => fmt.secs(k.target_sec), num: true }, { label: "Result", render: (k) => k.met === null ? "-" : badge(k.met ? "met" : "missed", k.met ? "good" : "critical") }], a.kpi_vs_sla), { flush: true }),
    h("div", { class: "grid g2" }, card("What went well", h("ul", { style: "margin:0;padding-left:18px" }, a.went_well.map((x) => h("li", {}, x)))), card("What to improve", h("ul", { style: "margin:0;padding-left:18px" }, a.to_improve.map((x) => h("li", {}, x))))),
    card("Root causes", table([{ label: "Verified weakness", key: "finding" }, { label: "Control objective", render: (r) => mono(r.objective) }, { label: "CWE", render: (r) => mono(r.cwe) }], a.root_causes, { empty: "No Red finding is linked to this incident." }), { flush: true }),
    card("Recommendations and policy updates", table([{ label: "Area", key: "area" }, { label: "Action", key: "action" }, { label: "Owner", key: "owner" }], a.recommendations), { flush: true }),
    a.status === "DRAFT" && edit() ? h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => { await api.post(`/grc/aars/${a.incident_id}/submit`); d.close(); refresh(); }, "Sent for CISO sign-off") }, "Submit for CISO sign-off") : null);
}

async function traceTab() {
  const f = await api.get("/grc/frameworks");
  const pick = h("select", { "aria-label": "control objective" }, Object.entries(f.objectives).map(([k, v]) => h("option", { value: k, selected: k === "APPSEC.INPUT_VALIDATION" }, v.name)));
  const out = h("div", {});
  const col = (title, items, text) => h("div", {}, h("h4", {}, `${title} (${items.length})`), h("div", { class: "pill-list" }, items.length ? items.map(text) : h("div", { class: "faint" }, "none")));
  const load = async () => { const t = await api.get(`/grc/trace?objective=${pick.value}`); const of = (k) => t.nodes.filter((n) => n.kind === k);
    mount(out, card(`${t.objective_name}: clause to risk`, h("div", { class: "cols5" },
      col("Regulatory clauses", of("clause"), (n) => h("div", {}, n.label, h("small", {}, n.title))),
      col("Organisational controls", of("control"), (n) => h("div", {}, n.label, h("small", {}, n.status))),
      col("Policy, standard, SOP", [...of("policy"), ...of("standard"), ...of("sop")], (n) => h("div", {}, n.label, h("small", {}, n.kind))),
      col("Live evidence", [...of("finding"), ...of("incident")], (n) => h("div", {}, n.label, h("small", {}, n.kind === "finding" ? `Red finding on ${n.asset}` : `Blue incident: ${n.status}`))),
      col("Risk register", of("risk"), (n) => h("div", {}, n.label, h("small", {}, `${n.asset}, residual ${n.level}`)))),
      { sub: `${t.edges.length} links: implemented by, governed by, contradicted by Red evidence, exercised by Blue evidence, elevates, reduces` })); };
  pick.addEventListener("change", load); await load();
  return h("div", {}, card("End-to-end traceability", h("div", { class: "row" }, pick, h("span", { class: "muted small" }, "Read left to right: what the law asks, what we do about it, how it is written down, what the exercise proved, and the risk that results."))), out);
}

export async function grcView() {
  return h("div", {},
    pageHead("CISO and compliance portal", "Regulations, controls, risk and resilience, kept current by evidence from the Red and Blue teams."),
    tabs([{ id: "exec", label: "Executive view", render: executiveTab, group: "Overview" },
      { id: "reg", label: "Regulations", render: regulationsTab, group: "Compliance" }, { id: "map", label: "Mapping", render: mappingTab, group: "Compliance" },
      { id: "conf", label: "Conflicts", render: conflictsTab, group: "Compliance" }, { id: "gaps", label: "Gaps and drift", render: gapsTab, group: "Compliance" },
      { id: "pol", label: "Policies", render: policiesTab, group: "Compliance" }, { id: "ai", label: "AI registry", render: registryTab, group: "Compliance" },
      { id: "assets", label: "Assets and threats", render: assetsTab, group: "Risk" }, { id: "risk", label: "Risk register", render: risksTab, group: "Risk" },
      { id: "treat", label: "Treatment and sign-off", render: treatmentTab, group: "Risk" },
      { id: "res", label: "Resilience", render: resilienceTab, group: "Continuity" }, { id: "trace", label: "Traceability", render: traceTab, group: "Evidence" }]));
}
