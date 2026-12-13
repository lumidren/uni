// Shell: sign-in, sidebar built from the signed-in role's permissions, hash routing, and Mission control.
import { h, mount, api, state, can, logout, toast, act, card, tile, pageHead, table, status, fmt, note, jobLog, badge, icon, theme, TEAM, mono } from "./core.js";
import { loopDiagram, gauge } from "./charts.js";
import { redView } from "./views/red.js";
import { blueView } from "./views/blue.js";
import { grcView } from "./views/grc.js";
import { purpleView } from "./views/purple.js";
import { adminView } from "./views/admin.js";

const LOGO = '<svg viewBox="0 0 36 36" aria-hidden="true"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff6b6b"/><stop offset="0.5" stop-color="#8f7cf7"/><stop offset="1" stop-color="#34d399"/></linearGradient></defs>'
  + '<rect width="36" height="36" rx="10" fill="#0d1320" stroke="url(#lg)" stroke-width="1.5"/>'
  + '<path d="M7 18c0-3.6 2.4-6 5.5-6 5.5 0 5.5 12 11 12 3.100 0 5.500-2.400 5.500-6s-2.400-6-5.500-6c-5.500 0-5.500 12-11 12-3.100 0-5.500-2.400-5.500-6z" fill="none" stroke="url(#lg)" stroke-width="2.6" stroke-linecap="round"/></svg>';
const brand = () => h("div", { class: "brand" }, h("span", { html: LOGO }), h("div", {}, h("b", {}, "Mobius"), h("span", {}, "RED · BLUE · GRC")));

const ROUTES = [
  { path: "/", label: "Mission control", group: "Platform", perm: "assets.read", view: overview, team: "loop", icon: "loop", eyebrow: "One platform, one loop" },
  { path: "/purple", label: "Purple loop and trace", group: "Platform", perm: "purple.view", view: purpleView, team: "loop", icon: "trace", eyebrow: "Purple team" },
  { path: "/red", label: "Red operator console", group: "Workspaces", perm: "red.view", view: redView, course: "418", team: "red", icon: "red", eyebrow: "CNC 418 · Red team" },
  { path: "/blue", label: "SOC workbench", group: "Workspaces", perm: "blue.view", view: blueView, course: "411", team: "blue", icon: "blue", eyebrow: "CNC 411 · Blue team" },
  { path: "/grc", label: "CISO and compliance", group: "Workspaces", perm: "grc.view", view: grcView, course: "419", team: "grc", icon: "grc", eyebrow: "CNC 419 · Governance, risk, compliance" },
  { path: "/admin", label: "Admin and FinOps", group: "Governance", perm: "audit.view", view: adminView, team: "admin", icon: "admin", eyebrow: "Platform governance" },
];
const PERSONA = { red_operator: ["red", "red"], soc_analyst: ["blue", "blue"], ciso: ["grc", "grc"], admin: ["admin", "admin"], auditor: ["eye", "loop"] };

function shell(active) {
  document.body.dataset.team = active.team;
  document.body.dataset.eyebrow = active.eyebrow;
  const nav = h("nav", { class: "nav" });
  let group = "";
  for (const r of ROUTES.filter((r) => can(r.perm))) {
    if (r.group !== group) { group = r.group; nav.append(h("div", { class: "nav-group" }, group)); }
    nav.append(h("a", { href: `#${r.path}`, class: r === active ? "active" : "", "aria-current": r === active ? "page" : null, style: `--tc:${TEAM[r.team]}` },
      icon(r.icon), r.label, r.course && h("small", {}, r.course)));
  }
  const lab = h("div", { class: "lab" }, h("span", { class: "pulse off" }), "checking the lab");
  mount(document.getElementById("sidebar"), brand(), nav,
    h("div", { class: "side-foot" }, lab, "Synthetic data only. Red can reach loopback and the lab subnet, nothing else."));
  const u = state.user;
  const themeBtn = h("button", { class: "icon-btn", "aria-label": "Switch between dark and light", title: "Dark or light",
    onClick: () => { const now = theme.toggle(); mount(themeBtn, icon(now === "dark" ? "sun" : "moon")); } }, icon(theme.get() === "dark" ? "sun" : "moon"));
  mount(document.getElementById("topbar"),
    h("div", { class: "grow" }, h("span", { class: "crumb" }, active.group), h("b", {}, active.label)),
    h("span", { id: "mode-badge" }), themeBtn,
    h("div", { class: "who" }, h("div", { class: "avatar" }, u.display_name.split(" ").filter((w) => /^[A-Za-z]/.test(w)).map((w) => w[0]).slice(0, 2).join("")),
      h("div", {}, h("b", {}, u.display_name), h("span", {}, u.role_title))),
    h("button", { class: "icon-btn", "aria-label": "Sign out", title: "Sign out", onClick: logout }, icon("out")));
  api.get("/health").then((hl) => {
    mount(document.getElementById("mode-badge"), badge(`${hl.mode} mode`, hl.mode === "integrated" ? "info" : "warn"));
    mount(lab, h("span", { class: `pulse ${hl.lab ? "" : "off"}` }), hl.lab ? h("span", {}, "Lab online · layout ", mono(hl.lab.variant)) : "Lab not in this process");
  }).catch(() => {});
}

async function route() {
  const main = document.getElementById("main");
  const path = (location.hash.replace(/^#/, "") || "/").split("?")[0];
  if (!state.user) {
    if (state.token) { try { state.user = await api.get("/auth/me"); } catch { state.token = null; } }
    if (!state.user) { document.getElementById("app").classList.add("anon"); return loginView(); }
  }
  document.getElementById("app").classList.remove("anon");
  if (path === "/login") { location.hash = `#/${state.user.home || ""}`; return; }
  const allowed = ROUTES.filter((r) => can(r.perm));
  const active = allowed.find((r) => r.path === path) || allowed.find((r) => r.path === `/${state.user.home}`) || allowed[0];
  document.getElementById("sidebar").hidden = false;
  document.getElementById("topbar").hidden = false;
  shell(active);
  mount(main, h("div", { class: "empty" }, h("span", { class: "spinner" })));
  try { mount(main, await active.view()); } catch (e) { mount(main, note(`This page could not load: ${e.message}`, "critical")); }
  main.focus({ preventScroll: true });
}

async function loginView() {
  for (const id of ["sidebar", "topbar"]) { const el = document.getElementById(id); el.hidden = true; mount(el); }   // emptied: a hidden logo would keep its gradient id
  document.getElementById("app").classList.add("anon");
  document.body.dataset.team = "loop";
  const info = await api.get("/auth/personas").catch(() => ({ personas: [], demo_login: false }));
  const signIn = async (fn) => { const out = await fn(); state.token = out.token; state.user = out.user; localStorage.setItem("mobius_token", out.token); location.hash = `#/${out.user.home}`; route(); };
  const user = h("input", { name: "username", autocomplete: "username", placeholder: "Username", "aria-label": "Username" });
  const pass = h("input", { name: "password", type: "password", autocomplete: "current-password", placeholder: "Password", "aria-label": "Password" });
  const form = h("form", { class: "row", onSubmit: (e) => { e.preventDefault(); act(e.submitter, () => signIn(() => api.post("/auth/login", { username: user.value, password: pass.value }))); } },
    user, pass, h("button", { type: "submit" }, "Sign in"));
  const ring = loopDiagram([
    { step: "STEP 1 · GRC", name: "Publishes what matters", value: "criticality", color: TEAM.grc },
    { step: "STEP 2 · RED", name: "Proves what is exploitable", value: "evidence", color: TEAM.red },
    { step: "STEP 3 · BLUE", name: "Detects and contains", value: "response", color: TEAM.blue },
    { step: "STEP 4 · GRC", name: "Recalculates risk", value: "decision", color: TEAM.grc }]);
  mount(document.getElementById("main"), h("div", { class: "login" },
    h("div", { class: "login-hero" },
      brand(),
      h("div", {}, h("h1", {}, "Attack, defend and govern as ", h("em", {}, "one closed loop"), "."),
        h("p", { class: "lead" }, "Red proves what is really exploitable. Blue detects it, explains the alert and contains it safely. GRC recalculates risk from that evidence."),
        h("div", { style: "margin-top:26px" }, ring.el)),
      h("div", { class: "facts" },
        h("div", {}, h("b", {}, "59"), h("span", {}, "SRS features, each mapped to code, a test and a screen")),
        h("div", {}, h("b", {}, "4"), h("span", {}, "REST contracts between the three subsystems")),
        h("div", {}, h("b", {}, "0"), h("span", {}, "findings exported without deterministic proof")))),
    h("div", { class: "login-panel" },
      h("div", {}, h("h2", {}, "Choose a persona"), h("p", { class: "muted", style: "margin-top:4px" }, "Single sign-on simulation: one identity provider, one signed token accepted by every workspace.")),
      info.demo_login && h("div", { class: "personas" }, info.personas.map((p) => {
        const [ic, team] = PERSONA[p.role] || ["eye", "loop"];
        return h("button", { class: "persona", style: `--tc:${TEAM[team]}`, onClick: (e) => act(e.currentTarget, () => signIn(() => api.post("/auth/demo-login", { username: p.username }))) },
          h("span", { class: "ic" }, icon(ic)), h("span", {}, h("b", {}, p.role_title), h("span", {}, p.username)), h("span", { class: "go", "aria-hidden": "true" }, "→"));
      })),
      h("details", {}, h("summary", {}, "Sign in with a password instead"), form, h("p", { class: "faint small", style: "margin-top:8px" }, "Demo passwords are in mobius/data/demo_users.json")),
      h("p", { class: "faint small" }, "Everything here is synthetic. The organisation, its staff, its assets and its incidents do not exist."))));
}

// ------------------------------------------------------------ mission control
async function overview() {
  const [runs, health] = await Promise.all([api.get("/purple/runs").catch(() => ({ runs: [] })), api.get("/health")]);
  const latestRun = runs.runs.find((r) => r.summary);
  const latest = latestRun?.summary;
  const posture = can("grc.view") ? (await api.get("/grc/posture").catch(() => null))?.posture : null;
  const kpis = can("blue.view") ? (await api.get("/blue/incidents").catch(() => null))?.kpis : null;
  const red = can("red.view") ? (await api.get("/red/campaigns").catch(() => null))?.runs?.[0] : null;
  const trace = runs.runs[0] ? await api.get(`/purple/timeline?run_id=${runs.runs[0].run_id}`).catch(() => null) : null;

  const ring = loopDiagram([
    { step: "STEP 1 · GRC", name: "Publishes criticality", value: posture ? `${posture.risks} risks` : "-", color: TEAM.grc },
    { step: "STEP 2 · RED", name: "Attacks and proves", value: red ? `${red.findings} verified` : latest ? `${latest.red.verified} verified` : "-", color: TEAM.red },
    { step: "STEP 3 · BLUE", name: "Detects and contains", value: kpis ? `${kpis.incidents} incidents` : latest ? `${latest.blue.incidents} incidents` : "-", color: TEAM.blue },
    { step: "STEP 4 · GRC", name: "Recalculates risk", value: posture ? `residual ${posture.mean_residual}` : latest ? `residual ${latest.grc.mean_residual[2]}` : "-", color: TEAM.grc }]);
  const logBox = h("div", {});
  const run = (btn) => act(btn, async () => {
    const out = await api.post("/purple/loop", { hostname: "pay-portal" });
    ring.setActive(0);
    mount(logBox, card("Closed loop running", jobLog(out.job_id, () => { ring.setActive(null); toast("Closed loop finished", "good"); setTimeout(route, 1200); },
      (line) => { const m = /^STEP (\d)/.exec(line.message); if (m) ring.setActive(Math.min(3, Number(m[1]) - 1)); }), { sub: out.run_id }));
  });

  const residual = posture?.mean_residual ?? latest?.grc.mean_residual[2] ?? null;
  const postureCard = card("Risk posture", h("div", {},
    gauge(residual, { label: "mean residual risk", note: "0 is no risk, 100 is the worst case" }),
    latest ? h("div", { class: "trio" },
      h("div", {}, h("b", {}, latest.grc.mean_residual[0]), h("span", {}, "before the exercise")),
      h("div", {}, h("b", {}, latest.grc.mean_residual[1]), h("span", {}, "when Red proved it")),
      h("div", {}, h("b", {}, latest.grc.mean_residual[2]), h("span", {}, "after Blue responded")))
      : h("div", { class: "trio" },
        h("div", {}, h("b", {}, posture?.mean_inherent ?? "-"), h("span", {}, "mean inherent")),
        h("div", {}, h("b", {}, posture ? fmt.usd(posture.residual_ale_usd) : "-"), h("span", {}, "expected loss / yr")),
        h("div", {}, h("b", {}, posture?.pending_signoffs ?? "-"), h("span", {}, "awaiting sign-off")))),
    { sub: posture ? `scored with ${posture.method_name}` : "sign in as CISO to see the register" });

  const feed = trace && trace.entries.length
    ? h("div", { class: "feed" }, trace.entries.slice(-40).reverse().map((e) => h("div", { class: "it", "data-stage": e.stage },
      h("time", {}, e.ts_utc.slice(11, 19)), h("i", {}), h("div", {}, e.title, h("small", {}, `${e.stage_title}${e.asset ? ` · ${e.asset}` : ""} · ${e.actor}`)))))
    : h("div", { class: "empty" }, "Nothing has happened yet. Run the closed loop to fill this feed.");

  return h("div", {},
    pageHead("Mission control", "Each team's output is the next team's input. Every arrow below is a real API call that you can open and read.",
      can("purple.run") && h("button", { class: "primary", onClick: (e) => run(e.currentTarget) }, icon("play"), "Run the closed loop"),
      h("a", { class: "btn", href: "#/purple" }, "Open trace timeline")),
    h("div", { class: "hero" }, card(null, ring.el), postureCard),
    logBox,
    latest ? h("div", { class: "grid g4" },
      tile("Verified findings", latest.red.verified, `${latest.red.chains} chains · ${latest.red.discarded} guesses discarded · 0 unverified`, null, "critical"),
      tile("Time to detect", fmt.secs(latest.blue.kpis.mttd_sec), `mean over ${latest.blue.incidents} incidents in the last loop`),
      tile("Virtual patches validated", latest.blue.patches_validated, `${latest.blue.not_patchable} findings need a code fix`, null, "good"),
      tile("Attacker after containment", latest.blue.attacker_after_containment.startsWith("blocked") ? "Blocked" : "Not blocked", latest.blue.attacker_after_containment, null,
        latest.blue.attacker_after_containment.startsWith("blocked") ? "good" : "warn"))
      : note("No closed-loop run yet. Sign in as the CISO or the administrator and press Run the closed loop."),
    h("div", { class: "grid g-main" },
      card("Live activity", feed, { flush: true, sub: trace ? `latest exercise ${trace.run_id}, newest first` : "" }),
      card("Exercise runs", table([
        { label: "Run", render: (r) => h("a", { href: `#/purple?run=${r.run_id}` }, mono(r.run_id)) },
        { label: "Started", render: (r) => fmt.time(r.first_utc) },
        { label: "Entries", key: "entries", num: true },
        { label: "Chain", render: (r) => r.complete_chain ? badge("complete", "good") : badge("partial", "neutral") },
      ], runs.runs.slice(0, 7), { empty: "No exercise has run yet." }), { flush: true, sub: "one row per exercise run ID" })),
    card("Deployment", h("div", { class: "grid g3", style: "margin-bottom:0" },
      h("div", {}, h("h4", {}, "Mode"), h("p", { style: "margin-top:8px" }, status(health.mode === "integrated" ? "delivered" : "partial"), " ",
        health.mode === "integrated" ? "Integrated: subsystems call each other over live HTTP." : "Standalone: peer answers come from JSON fixtures.")),
      h("div", {}, h("h4", {}, "Lab targets"), h("div", { style: "margin-top:8px" }, health.lab ? Object.entries(health.lab.apps).map(([k, v]) => h("div", { class: "small" }, `${k}  `, mono(v))) : "not running in this process")),
      h("div", {}, h("h4", {}, "Safety"), h("p", { class: "small muted", style: "margin-top:8px" }, "Red can only reach loopback and the lab subnet. Every dataset is synthetic. A language model never decides a finding, a risk score or an approval.")))));
}

// Deep links for demos and for tools/screenshots.py:  /?demo=ciso&theme=light#/grc?tab=risk
// `demo` signs in as that persona through the same one-click demo sign-in the first page offers (the server decides whether it is enabled).
async function boot() {
  const q = new URLSearchParams(location.search);
  if (q.get("theme") === "light" || q.get("theme") === "dark") theme.apply(q.get("theme"));
  if (q.get("demo") && state.user?.username !== q.get("demo")) {
    try { const out = await api.post("/auth/demo-login", { username: q.get("demo") }); state.token = out.token; state.user = out.user; localStorage.setItem("mobius_token", out.token); } catch { /* fall through to the sign-in page */ }
  }
  window.addEventListener("hashchange", route);
  route();
}
boot();
