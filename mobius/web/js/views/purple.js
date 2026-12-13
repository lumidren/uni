// Purple Team: closed loop, unified trace timeline, evasion round and chaos suite (E07, E08)
import { h, mount, api, can, act, toast, card, tile, pageHead, table, tabs, kv, status, mono, fmt, note, jobLog, badge, empty } from "../core.js";

const refresh = () => window.dispatchEvent(new HashChangeEvent("hashchange"));
const wanted = () => new URLSearchParams(location.hash.split("?")[1] || "").get("run");

async function loopTab() {
  const out = h("div", {});
  const target = h("select", { "aria-label": "target" }, [["pay-portal", "Customer Payments Portal (Tier 1)"], ["mobile-api", "Mobile Banking API (Tier 2)"], ["aya-chatbot", "Aya Support Assistant (Tier 3)"]]
    .map(([v, l]) => h("option", { value: v }, l)));
  const human = h("input", { type: "checkbox" });
  const go = (btn) => act(btn, async () => {
    const r = await api.post("/purple/loop", { hostname: target.value, wait_for_human_sec: human.checked ? 180 : 0 });
    mount(out, card("Closed loop running", h("div", {}, human.checked && note("When step 5 is reached, sign in as the SOC analyst in another tab and approve the pending incident. The loop waits up to 3 minutes.", "warn"),
      jobLog(r.job_id, (job) => { if (job.result) mount(result, summary(job.result)); toast("Closed loop finished", "good"); })), { sub: r.run_id }));
  });
  const result = h("div", {});
  const summary = (s) => h("div", {},
    h("div", { class: "grid g4" }, tile("Red: verified findings", s.red.verified, `${s.red.chains} chains, deepest ${s.red.max_chain_depth} steps`),
      tile("Blue: incidents", s.blue.incidents, `MTTD ${fmt.secs(s.blue.kpis.mttd_sec)}, MTTC ${fmt.secs(s.blue.kpis.mttc_sec)}`),
      tile("Patches validated", s.blue.patches_validated, `${s.blue.not_patchable} need code fixes`),
      tile("Residual risk", s.grc.mean_residual[2], `before ${s.grc.mean_residual[0]} → peak ${s.grc.mean_residual[1]}`)),
    h("div", { style: "height:16px" }),
    card("What the loop proved", kv([["Run", h("a", { href: `#/purple?run=${s.run_id}` }, mono(s.run_id))], ["Attacker after containment", s.blue.attacker_after_containment],
      ["Inherent risk (before, after Red, after Blue)", s.grc.mean_inherent.join("  →  ")], ["Residual risk (before, after Red, after Blue)", s.grc.mean_residual.join("  →  ")],
      ["Residual loss expectancy", s.grc.residual_ale_usd.map(fmt.usd).join("  →  ")], ["After-action reviews drafted", s.grc.aars], ["Trace entries", s.timeline_entries]])));
  const runs = await api.get("/purple/runs");
  const last = runs.runs.find((r) => r.summary);
  if (last) mount(result, summary(last.summary));
  return h("div", {},
    note("One button runs the whole platform: GRC publishes criticality, Red attacks and proves, GRC raises inherent risk, Blue detects, explains and contains, Blue virtual-patches and replays Red's exploits, GRC lowers residual risk and drafts the review."),
    can("purple.run") ? card("Run the closed loop", h("div", { class: "row" }, h("label", { class: "field" }, "Target", target),
      h("label", { class: "check" }, human, "Pause for a real SOC analyst approval"), h("button", { class: "primary", onClick: (e) => go(e.currentTarget) }, "Run")),
      { sub: "takes about 30 seconds; starts from a clean telemetry slate" }) : note("Your role can watch exercises. The CISO or the administrator starts them."),
    out, result);
}

async function timelineTab() {
  const runs = (await api.get("/purple/runs")).runs;
  if (!runs.length) return empty("No exercise has run yet.");
  const pick = h("select", { "aria-label": "run" }, runs.map((r) => h("option", { value: r.run_id, selected: r.run_id === wanted() }, `${r.run_id}  (${r.entries} entries${r.complete_chain ? ", full chain" : ""})`)));
  const out = h("div", {});
  let filter = null;
  const load = async () => {
    const t = await api.get(`/purple/timeline?run_id=${pick.value}`);
    const chips = h("div", { class: "chips", style: "margin-bottom:14px" }, h("button", { class: `chip ${filter ? "" : "on"}`, onClick: () => { filter = null; load(); } }, "All", h("b", {}, t.entries.length)),
      t.stages.filter((s) => s.count).map((s) => h("button", { class: `chip ${filter === s.key ? "on" : ""}`, onClick: () => { filter = s.key; load(); } }, s.title, h("b", {}, s.count))));
    const rows = t.entries.filter((e) => !filter || e.stage === filter);
    mount(out, card("One trace, from asset to after-action review", h("div", {}, h("p", { class: "muted" }, t.chain), chips,
      h("div", { class: "timeline" }, rows.slice(0, 400).map((e) => h("div", { class: "tl" }, h("div", { class: "t" }, `${e.ts_utc.slice(11, 23)}  ${e.stage_title}${e.asset ? `  ·  ${e.asset}` : ""}  ·  ${e.actor}`),
        h("div", {}, h("b", {}, e.title)), Object.keys(e.detail).length ? h("div", { class: "d mono" }, JSON.stringify(e.detail).slice(0, 260)) : null)))),
      { sub: `${rows.length} entries, joined by the exercise run ID ${t.run_id}` }));
  };
  pick.addEventListener("change", () => { filter = null; load(); });
  await load();
  return h("div", {}, card("Exercise", h("div", { class: "row" }, pick, h("span", { class: "muted small" }, "Every subsystem writes to this trace with the same run ID: that single key is what links an asset to a finding, to telemetry, to an incident, to a risk update."))), out);
}

async function evasionTab() {
  const out = h("div", {});
  const past = (await api.get("/purple/evasion")).rounds;
  const board = (r) => h("div", {},
    h("div", { class: "grid g3" }, tile("Evasion helped Red", r.verdict.evasion_helped_red ? "yes" : "no", "fewer WAF blocks in round 2 than round 1"),
      tile("Blue detected every round", r.verdict.blue_detected_every_round ? "yes" : "no"), tile("Blue's adaptation worked", r.verdict.blue_adaptation_reduced_findings ? "yes" : "no", "fewer verified findings in round 3")),
    h("div", { style: "height:16px" }),
    card("Scoreboard", table([{ label: "Round", render: (x) => h("div", {}, h("b", {}, `Round ${x.round}`), h("div", { class: "small muted" }, x.title.replace(/^Round \d: /, ""))) },
      { label: "Red verified", render: (x) => x.red.verified, num: true }, { label: "WAF blocks", render: (x) => x.red.waf_blocks, num: true }, { label: "Rate limits", render: (x) => x.red.rate_limited, num: true },
      { label: "Adaptations", render: (x) => x.red.adaptations, num: true }, { label: "Blue detected", render: (x) => x.blue.detected ? badge(`${x.blue.source}, ${fmt.pct(x.blue.confidence, 0)}`, "good") : badge("missed", "critical") },
      { label: "MTTD", render: (x) => fmt.secs(x.blue.mttd_sec), num: true }, { label: "Containment", render: (x) => status(x.blue.containment) }], r.rounds), { flush: true, sub: `target ${r.target}` }),
    r.rounds.map((x) => card(`Round ${x.round}: what each side did`, h("div", { class: "grid g2" },
      h("div", {}, h("h4", {}, "Red adaptations"), x.red.adaptation_log.length ? h("ul", { style: "margin:6px 0 0;padding-left:18px" }, x.red.adaptation_log.map((l) => h("li", { class: "small" }, l.replace(/^\[[^\]]+\] adapting: /, "")))) : h("p", { class: "faint" }, "none needed")),
      h("div", {}, h("h4", {}, "Blue explanation"), h("p", { class: "small" }, x.blue.explanation || "no detection"), x.blue.adaptation && note(x.blue.adaptation, "good"))))));
  if (past[0]) mount(out, board(past[0]));
  return h("div", {},
    note("Closed-loop evasion round. Round 1: a plain attack against a signature WAF. Round 2: Red mutates timing and encoding to slip past the signatures. Then Blue adapts with virtual patches, and round 3 repeats the evasive attack."),
    can("purple.run") ? card("Run the evasion round", h("div", { class: "row" }, h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => {
      const r = await api.post("/purple/evasion", { hostname: "pay-portal" });
      mount(out, card("Evasion round running", jobLog(r.job_id, (job) => { if (job.result) mount(out, board(job.result)); }), { sub: "three Red campaigns, about two minutes" })); }) }, "Start"))) : null,
    out);
}

async function chaosTab() {
  const c = await api.get("/purple/chaos");
  const out = h("div", {});
  const show = (r) => mount(out, h("div", { class: "grid g3" }, tile("Chaos tests passed", `${r.passed} / ${r.total}`), tile("Last run", fmt.time(r.ran_utc), `by ${r.by}`), tile("Result", r.all_passed ? "resilient" : "attention")),
    h("div", { style: "height:16px" }),
    card("Fault injection results", table([{ label: "", render: (t) => badge(t.passed ? "pass" : "fail", t.passed ? "good" : "critical") }, { label: "Fault injected", render: (t) => h("b", {}, t.test) },
      { label: "Expected behaviour", render: (t) => h("span", { class: "small" }, t.expected) }, { label: "Observed", render: (t) => h("span", { class: "mono small" }, JSON.stringify(t.observed)) }], r.results), { flush: true }));
  if (c.latest) show(c.latest);
  const service = h("select", { "aria-label": "service" }, ["grc", "red", "blue"].map((s) => h("option", { value: s }, s.toUpperCase())));
  return h("div", {},
    note("Each test sends a real HTTP request through the API gateway: duplicates, out-of-order updates, malformed JSON, a peer outage and an AI-provider timeout. The suite cleans up after itself."),
    can("chaos.run") ? card("Run the chaos suite", h("div", { class: "row" }, h("button", { class: "primary", onClick: (e) => act(e.currentTarget, async () => show(await api.post("/purple/chaos")), "Chaos suite finished") }, "Run all fault-injection tests"))) : null,
    out,
    can("chaos.run") ? card("Manual outage", h("div", {}, h("div", { class: "row" }, service,
      h("button", { onClick: (e) => act(e.currentTarget, async () => { await api.post("/purple/chaos/outage", { service: service.value, seconds: 60 }); refresh(); }, "Outage started for 60 seconds") }, "Take its peer API down for 60 s"),
      h("button", { onClick: (e) => act(e.currentTarget, async () => { await api.post("/purple/chaos/outage", { service: service.value, seconds: 0 }); refresh(); }, "Outage cleared") }, "Restore"),
      h("button", { onClick: (e) => act(e.currentTarget, async () => { const r = await api.post("/purple/chaos/replay"); toast(`Replayed: ${JSON.stringify(r)}`, "good"); refresh(); }) }, "Replay the outbox")),
      h("p", { class: "muted small", style: "margin-top:8px" }, "While GRC is down, launch a Red campaign: it runs on cached asset profiles and its findings wait in the outbox. Restore, then replay."),
      kv([["Active outages", Object.keys(c.state.outages).length ? mono(JSON.stringify(c.state.outages)) : "none"]]))) : null,
    card("Outbox (calls waiting for a peer)", table([{ label: "Queued", render: (o) => fmt.time(o.created_utc) }, { label: "To", key: "peer" }, { label: "Call", render: (o) => mono(`${o.method} ${o.path}`) },
      { label: "Status", render: (o) => status(o.status) }, { label: "Attempts", key: "attempts", num: true }, { label: "Last error", render: (o) => o.last_error || "" }], c.outbox, { empty: "Nothing is waiting." }), { flush: true }));
}

export async function purpleView() {
  return h("div", {},
    pageHead("Purple loop and trace", "Red, Blue and GRC operating as one system: the closed loop, one trace timeline, the evasion round and the resilience tests."),
    tabs([{ id: "loop", label: "Closed loop", render: loopTab }, { id: "timeline", label: "Trace timeline", render: timelineTab },
      { id: "evasion", label: "Evasion round", render: evasionTab }, { id: "chaos", label: "Chaos and resilience", render: chaosTab }], wanted() ? "timeline" : undefined));
}
