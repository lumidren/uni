// Platform Administrator and AI Governance (M01-06, E04, E05, E06)
import { h, mount, api, can, act, toast, card, tile, pageHead, table, tabs, kv, status, tags, mono, fmt, note, badge } from "../core.js";
import { barList } from "../charts.js";

const refresh = () => window.dispatchEvent(new HashChangeEvent("hashchange"));
const manage = () => can("admin.manage");

async function usersTab() {
  const u = await api.get("/admin/users");
  const perms = Object.keys(u.permissions), roles = Object.entries(u.roles);
  return h("div", {},
    card("Single sign-on", kv([["Identity provider", mono(u.sso.issuer)], ["Token", u.sso.token], ["Session length", `${u.sso.session_hours} hours`]])),
    card("Users", table([{ label: "User", render: (x) => h("div", {}, h("b", {}, x.display_name), h("div", { class: "faint small mono" }, x.username)) }, { label: "Role", key: "role_title" },
      { label: "Home workspace", key: "home" }, { label: "State", render: (x) => x.disabled ? badge("disabled", "critical") : badge("active", "good") },
      { label: "", render: (x) => manage() ? h("button", { class: "sm", onClick: (e) => act(e.currentTarget, async () => { await api.post(`/admin/users/${x.username}`, { disabled: !x.disabled }); refresh(); }) }, x.disabled ? "Enable" : "Disable") : "" }], u.users), { flush: true }),
    card("Role-based access control matrix", table([{ label: "Permission", render: (p) => h("div", {}, mono(p), h("div", { class: "faint small" }, u.permissions[p])) },
      ...roles.map(([, r]) => ({ label: r.title, render: (p) => r.permissions.includes(p) ? badge("yes", "good") : h("span", { class: "faint" }, "-") }))], perms),
      { flush: true, sub: "one table, checked by the API gateway on every request" }));
}

async function auditTab() {
  const a = await api.get("/admin/audit?limit=200");
  const v = a.verification;
  return h("div", {},
    note(v.ok ? `Audit chain intact: ${v.entries} entries, head hash ${v.head_hash.slice(0, 24)}...` : `AUDIT CHAIN BROKEN at entry ${v.broken_at_seq}: ${v.reason}`, v.ok ? "good" : "critical"),
    card("Append-only audit log", table([{ label: "#", key: "seq", num: true }, { label: "Time (UTC)", render: (e) => mono(e.ts_utc.slice(0, 19).replace("T", " ")) }, { label: "Actor", render: (e) => h("div", {}, e.actor, h("div", { class: "faint small" }, e.role)) },
      { label: "Action", render: (e) => mono(e.action) }, { label: "Target", render: (e) => h("span", { class: "small" }, e.target) }, { label: "Detail", render: (e) => h("span", { class: "mono small" }, JSON.stringify(e.detail).slice(0, 90)) },
      { label: "Hash", render: (e) => h("span", { class: "mono faint small" }, e.hash.slice(0, 12)) }], a.entries),
      { flush: true, sub: "each entry stores the hash of the one before it; the database refuses UPDATE and DELETE on this table",
        right: h("button", { class: "sm", onClick: (e) => act(e.currentTarget, async () => { const r = await api.get("/admin/audit/verify"); toast(r.ok ? `Chain verified: ${r.entries} entries` : `Broken at ${r.broken_at_seq}`, r.ok ? "good" : "error"); }) }, "Re-verify the chain") }));
}

async function finopsTab() {
  const f = await api.get("/admin/finops");
  const daily = h("input", { type: "number", value: f.budgets.daily_tokens, step: 10000, style: "width:130px", "aria-label": "daily token budget" });
  const perRun = h("input", { type: "number", value: f.budgets.per_run_tokens, step: 5000, style: "width:130px", "aria-label": "per-run token budget" });
  const plan = h("select", { "aria-label": "plan" }, Object.entries(f.entitlements.plans).map(([k, p]) => h("option", { value: k, selected: k === f.entitlements.plan }, `${p.label} (${fmt.usd(p.price_usd_year)}/yr)`)));
  const e = f.unit_economics, ent = f.entitlements;
  return h("div", {},
    h("div", { class: "grid g4" }, tile("AI calls", fmt.num(f.totals.calls)), tile("Tokens", fmt.num(f.totals.tokens)), tile("Actual AI cost", fmt.usdSmall(f.totals.actual_cost_usd), `provider: ${f.provider}`),
      tile("Same tokens on an external model", fmt.usdSmall(f.totals.if_external_usd), "frontier list price")),
    h("div", { style: "height:16px" }),
    h("div", { class: "grid g2" },
      card("Tokens by module", barList(Object.entries(f.by_module).map(([name, v]) => ({ name, value: v.tokens_in + v.tokens_out, note: `${v.calls} calls, mean ${v.mean_latency_ms} ms` })), { fmt: fmt.num, label: "tokens by module" })),
      card("Unit economics against the business canvas", table([{ label: "Unit", key: "unit" }, { label: "Measured (if external)", render: (r) => fmt.usdSmall(r.measured), num: true }, { label: "Canvas estimate", render: (r) => fmt.usdSmall(r.estimate), num: true }],
        [{ unit: "One Red campaign", measured: e.red_campaign_usd.measured_if_external, estimate: e.red_campaign_usd.srs_estimate },
          { unit: "One Blue incident triage", measured: e.blue_triage_usd.measured_if_external, estimate: e.blue_triage_usd.srs_estimate },
          { unit: "One GRC answer", measured: e.grc_answer_usd.measured_if_external, estimate: e.grc_answer_usd.srs_estimate }]), { flush: true, sub: e.note })),
    card("Per-task metering", table([{ label: "Task", render: (r) => mono(r.task) }, { label: "Calls", key: "calls", num: true }, { label: "Tokens in", render: (r) => fmt.num(r.tokens_in), num: true },
      { label: "Tokens out", render: (r) => fmt.num(r.tokens_out), num: true }, { label: "Mean latency", render: (r) => `${r.mean_latency_ms} ms`, num: true }, { label: "Fallbacks", key: "fallbacks", num: true },
      { label: "If external", render: (r) => fmt.usdSmall(r.if_external_usd), num: true }], Object.entries(f.by_task).map(([task, v]) => ({ task, ...v })), { empty: "No AI call has been metered yet." }), { flush: true }),
    card("Token budgets", h("div", {}, h("div", { class: "row" }, h("label", { class: "field" }, "Daily tokens", daily), h("label", { class: "field" }, "Per-run tokens", perRun),
      manage() ? h("button", { class: "primary", onClick: (ev) => act(ev.currentTarget, async () => { await api.post("/admin/finops/budgets", { daily: +daily.value, per_run: +perRun.value }); refresh(); }, "Budgets saved") }, "Save") : null),
      h("p", { class: "muted small", style: "margin-top:8px" }, `Used today: ${fmt.num(f.budgets.daily_used)} tokens (${f.budgets.daily_used_percent}%). When a budget is spent, the router falls back to the shortest deterministic wording, so features keep working.`))),
    card("Licence plan and entitlements", h("div", {}, h("div", { class: "row" }, plan, manage() ? h("button", { onClick: (ev) => act(ev.currentTarget, async () => { await api.post("/admin/plan", { plan: plan.value }); refresh(); }, "Plan changed") }, "Apply plan") : null,
      ent.within_plan ? badge("usage within plan", "good") : badge("over entitlement", "critical")),
      table([{ label: "Limit", key: "name" }, { label: "Used", key: "used", num: true }, { label: "Allowed", key: "allowed", num: true }],
        [{ name: "Monitored assets", used: ent.usage.assets, allowed: ent.plans[ent.plan].max_assets }, { name: "SOAR connectors (vendors)", used: ent.usage.soar_connectors, allowed: ent.plans[ent.plan].soar_connectors },
          { name: "Red campaigns today", used: ent.usage.campaigns_today, allowed: ent.plans[ent.plan].campaigns_per_day }]),
      ent.violations.length ? note(ent.violations.join(". ") + ". New Red campaigns are refused until the plan is raised.", "critical") : null)),
    card("Latency by service", table([{ label: "Service", key: "service" }, { label: "Requests", key: "requests", num: true }, { label: "p50", render: (r) => `${r.p50_ms} ms`, num: true }, { label: "p95", render: (r) => `${r.p95_ms} ms`, num: true },
      { label: "Max", render: (r) => `${r.max_ms} ms`, num: true }, { label: "Server errors", key: "server_errors", num: true }], f.latency_by_service), { flush: true, sub: "API-01 must answer in under 500 ms; see the grc row" }));
}

async function aiTab() {
  const [g, f] = await Promise.all([api.get("/admin/quality-gates"), api.get("/admin/finops")]);
  const provider = h("select", { "aria-label": "provider" }, [["local", "Local deterministic engine (default, offline)"], ["ollama", "Ollama (local LLM)"], ["anthropic", "Anthropic API (external, public tasks only)"],
    ["simulated-external", "Simulated external provider (for fallback tests)"]].map(([v, l]) => h("option", { value: v, selected: v === f.provider }, l)));
  return h("div", {},
    note(g.release_ready ? `Release gate: PASS. ${g.passed} of ${g.total} quality gates are met.` : `Release gate: BLOCKED. ${g.passed} of ${g.total} quality gates are met.`, g.release_ready ? "good" : "critical"),
    card("AI quality gates", table([{ label: "", render: (x) => badge(x.passed ? "pass" : "fail", x.passed ? "good" : "critical") }, { label: "Gate", render: (x) => h("b", {}, x.gate) }, { label: "Measured", render: (x) => mono(String(x.value)) },
      { label: "Threshold", key: "threshold" }, { label: "How it is measured", render: (x) => h("span", { class: "small muted" }, x.measured_by) }], g.gates), { flush: true, sub: `checked ${fmt.time(g.checked_utc)}` }),
    card("Model routing", h("div", {}, h("div", { class: "row", style: "margin-bottom:12px" }, provider,
      manage() ? h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => { await api.post("/admin/ai/provider", { provider: provider.value }); refresh(); }, "Provider changed") }, "Apply") : null,
      h("span", { class: "muted small" }, "Tasks marked sensitive stay on a local provider whatever is selected.")),
      table([{ label: "Task", render: (r) => mono(r.task) }, { label: "Purpose", key: "purpose" }, { label: "Data sensitivity", render: (r) => badge(r.sensitivity, r.sensitivity === "sensitive" ? "warn" : "neutral") },
        { label: "Runs on", render: (r) => badge(r.routed_to, r.routed_to === "local" || r.routed_to === "ollama" ? "good" : "info") }], f.routing))),
    card("Provider health", kv([["Calls metered", g.ai_health.calls], ["Fallbacks to the local engine", g.ai_health.fallbacks], ["Queued for retry", g.ai_health.queued_retries],
      ["Rule", "A language model may plan, translate and explain. It never decides a finding, a risk score, a BIA value or an approval."]])));
}

async function systemTab() {
  const s = await api.get("/admin/system");
  const variant = h("input", { value: "kilo7", size: 12, "aria-label": "variant name" });
  const mode = h("select", { "aria-label": "mode" }, ["integrated", "standalone"].map((m) => h("option", { value: m, selected: m === s.mode }, m)));
  return h("div", {},
    h("div", { class: "grid g5" }, tile("Events", fmt.num(s.store.events)), tile("Findings", s.store.findings), tile("Incidents", s.store.incidents), tile("Risks", s.store.risks), tile("Audit entries", fmt.num(s.store.audit_entries))),
    h("div", { style: "height:16px" }),
    card("Deployment mode", h("div", {}, h("div", { class: "row" }, mode, manage() ? h("button", { onClick: (e) => act(e.currentTarget, async () => { await api.post("/admin/mode", { mode: mode.value }); refresh(); }, "Mode changed") }, "Apply") : null),
      h("p", { class: "muted small", style: "margin-top:8px" }, "Integrated: Red, Blue and GRC call each other over live HTTP. Standalone: each subsystem answers peer calls from JSON fixtures, so one course can be graded alone."),
      kv([["This process serves", mono(s.service)], ["Peer URLs", mono(JSON.stringify(s.peers))], ["Started", fmt.date(s.started_utc)]]))),
    s.lab && card("Lab targets", h("div", {}, kv([["Current layout", mono(s.lab.variant)], ["Brand shown by the target", s.lab.brand], ["Apps", Object.entries(s.lab.apps).map(([k, v]) => h("div", { class: "small" }, `${k}: `, mono(v)))],
      ["Logs shipped to Blue", fmt.num(s.lab.logs_shipped)]]),
      manage() ? h("div", { class: "row", style: "margin-top:12px" }, variant, h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => { await api.post("/admin/lab/variant", { variant: variant.value }); refresh(); }, "A new unseen target is deployed") },
        "Deploy an unseen target layout"), h("span", { class: "muted small" }, "Any word gives a different, repeatable layout: routes, parameters, filters and which weaknesses exist all change. Use 'alpha' for the reference layout.")) : null)),
    manage() ? card("Demo controls", h("div", { class: "row" }, h("button", { class: "danger", onClick: (e) => act(e.currentTarget, async () => { await api.post("/admin/reset"); refresh(); }, "Telemetry, incidents and device state cleared") }, "Reset telemetry and incidents"),
      h("span", { class: "muted small" }, "Keeps findings, the risk register and the audit log."))) : null);
}

async function srsTab() {
  const t = await api.get("/admin/srs-traceability");
  const groups = [...new Set(t.features.map((f) => f.module))];
  const done = t.features.filter((f) => f.status === "implemented").length;
  return h("div", {},
    note(`${done} of ${t.features.length} SRS features are implemented. Each row names the code that implements it and the test that proves it.`, "good"),
    groups.map((g) => card(g, table([{ label: "Feature", render: (f) => mono(f.id) }, { label: "Name", render: (f) => h("b", {}, f.name) }, { label: "Priority", key: "priority" },
      { label: "Where in the code", render: (f) => h("span", { class: "mono small" }, f.code) }, { label: "Proved by", render: (f) => h("span", { class: "mono small" }, f.test) },
      { label: "See it", render: (f) => h("span", { class: "small" }, f.ui) }, { label: "", render: (f) => status(f.status) }], t.features.filter((f) => f.module === g)), { flush: true })));
}

export async function adminView() {
  const items = [];
  if (can("admin.view")) items.push({ id: "users", label: "Users and RBAC", render: usersTab });
  items.push({ id: "audit", label: "Audit log", render: auditTab });
  if (can("admin.view")) items.push({ id: "finops", label: "FinOps and licensing", render: finopsTab }, { id: "ai", label: "AI governance", render: aiTab }, { id: "system", label: "System", render: systemTab });
  items.push({ id: "srs", label: "SRS traceability", render: srsTab });
  return h("div", {}, pageHead("Admin and FinOps", "Identity, audit, AI cost and quality, deployment mode, and the map from every SRS feature to its code and test."), tabs(items));
}
