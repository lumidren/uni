// Shell: sign-in, sidebar built from the signed-in role's permissions, and hash routing.
import { h, mount, api, state, can, logout, toast, act, card, tile, pageHead, table, status, fmt, note, jobLog, badge } from "./core.js";
import { redView } from "./views/red.js";
import { blueView } from "./views/blue.js";
import { grcView } from "./views/grc.js";
import { purpleView } from "./views/purple.js";
import { adminView } from "./views/admin.js";

const LOGO = '<svg viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="7" fill="#14305a"/><path d="M6 16c0-3.3 2.2-5.5 5-5.5 5 0 5 11 10 11 2.8 0 5-2.2 5-5.5s-2.2-5.5-5-5.5c-5 0-5 11-10 11-2.8 0-5-2.2-5-5.5z" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round"/></svg>';
const brand = () => h("div", { class: "brand" }, h("span", { html: LOGO }), h("div", {}, h("b", {}, "Mobius"), h("span", {}, "Red · Blue · GRC")));

const ROUTES = [
  { path: "/", label: "Mission control", group: "Platform", perm: "assets.read", view: overview },
  { path: "/purple", label: "Purple loop and trace", group: "Platform", perm: "purple.view", view: purpleView },
  { path: "/red", label: "Red operator console", group: "Workspaces", perm: "red.view", view: redView, course: "CNC 418" },
  { path: "/blue", label: "SOC workbench", group: "Workspaces", perm: "blue.view", view: blueView, course: "CNC 411" },
  { path: "/grc", label: "CISO and compliance", group: "Workspaces", perm: "grc.view", view: grcView, course: "CNC 419" },
  { path: "/admin", label: "Admin and FinOps", group: "Governance", perm: "audit.view", view: adminView },
];

function shell(active) {
  const nav = h("nav", { class: "nav" });
  let group = "";
  for (const r of ROUTES.filter((r) => can(r.perm))) {
    if (r.group !== group) { group = r.group; nav.append(h("div", { class: "nav-group" }, group)); }
    nav.append(h("a", { href: `#${r.path}`, class: r === active ? "active" : "", "aria-current": r === active ? "page" : null }, r.label, r.course && h("small", {}, r.course)));
  }
  mount(document.getElementById("sidebar"), brand(), nav,
    h("div", { class: "side-foot" }, "Synthetic lab data only.", h("br"), "All targets are on loopback."));
  const u = state.user;
  mount(document.getElementById("topbar"),
    h("div", { class: "grow" }, h("div", { class: "crumb" }, active.group), h("b", {}, active.label)),
    h("span", { id: "mode-badge" }),
    h("div", { class: "who" }, h("div", { class: "avatar" }, u.display_name.split(" ").filter((w) => /^[A-Za-z]/.test(w)).map((w) => w[0]).slice(0, 2).join("")),
      h("div", {}, h("b", {}, u.display_name), h("span", {}, u.role_title))),
    h("button", { class: "sm", onClick: logout }, "Sign out"));
  api.get("/health").then((hl) => mount(document.getElementById("mode-badge"),
    badge(`${hl.mode} mode`, hl.mode === "integrated" ? "info" : "warn"), " ", hl.lab && badge(`lab: ${hl.lab.variant}`, "neutral"))).catch(() => {});
}

async function route() {
  const main = document.getElementById("main");
  const path = (location.hash.replace(/^#/, "") || "/").split("?")[0];
  if (!state.user) {
    if (state.token) { try { state.user = await api.get("/auth/me"); } catch { state.token = null; } }
    if (!state.user) { document.getElementById("app").classList.add("anon"); return loginView(); }
  }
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
  document.getElementById("sidebar").hidden = true;
  document.getElementById("topbar").hidden = true;
  const info = await api.get("/auth/personas").catch(() => ({ personas: [], demo_login: false }));
  const signIn = async (fn) => { const out = await fn(); state.token = out.token; state.user = out.user; localStorage.setItem("mobius_token", out.token); location.hash = `#/${out.user.home}`; route(); };
  const user = h("input", { name: "username", autocomplete: "username", placeholder: "Username" });
  const pass = h("input", { name: "password", type: "password", autocomplete: "current-password", placeholder: "Password" });
  const form = h("form", { class: "row", onSubmit: (e) => { e.preventDefault(); act(e.submitter, () => signIn(() => api.post("/auth/login", { username: user.value, password: pass.value }))); } },
    user, pass, h("button", { class: "primary", type: "submit" }, "Sign in"));
  mount(document.getElementById("main"), h("div", { class: "login" }, h("div", { class: "login-box" },
    brand(), h("p", { class: "muted", style: "margin:6px 0 18px" },
      "One platform for offensive validation (CNC 418), detection and response (CNC 411), and governance, risk and resilience (CNC 419)."),
    info.demo_login && card("Choose a persona", h("div", { class: "personas" }, info.personas.map((p) =>
      h("button", { class: "persona", onClick: (e) => act(e.currentTarget, () => signIn(() => api.post("/auth/demo-login", { username: p.username }))) },
        h("b", {}, p.role_title), h("span", {}, p.username)))),
      { sub: "Single sign-on simulation: one identity provider, one signed token accepted by every portal" }),
    card("Or sign in with a password", form, { sub: "Demo passwords are in mobius/data/demo_users.json" }),
    h("p", { class: "faint small" }, "Everything here is synthetic. The organisation, its staff, its assets and its incidents do not exist."))));
}

// ------------------------------------------------------------ mission control
async function overview() {
  const [runs, health] = await Promise.all([api.get("/purple/runs").catch(() => ({ runs: [] })), api.get("/health")]);
  const latest = runs.runs.find((r) => r.summary)?.summary;
  const posture = can("grc.view") ? (await api.get("/grc/posture").catch(() => null))?.posture : null;
  const kpis = can("blue.view") ? (await api.get("/blue/incidents").catch(() => null))?.kpis : null;
  const red = can("red.view") ? (await api.get("/red/campaigns").catch(() => null))?.runs?.[0] : null;
  const logBox = h("div", {});
  const run = (btn) => act(btn, async () => {
    const out = await api.post("/purple/loop", { hostname: "pay-portal" });
    mount(logBox, card("Closed loop running", jobLog(out.job_id, () => { toast("Closed loop finished", "good"); setTimeout(route, 1200); }), { sub: out.run_id }));
  });
  const flow = h("div", { class: "flow" },
    h("div", { class: "node" }, h("h3", {}, "1. GRC publishes"), h("p", {}, "Asset criticality, MTD and applicable standards over API-01."),
      h("div", { class: "big" }, posture ? `${posture.risks} risks` : "-")),
    h("div", { class: "node" }, h("h3", {}, "2. Red proves"), h("p", {}, "Ranks targets, attacks, and exports only what it can prove (API-03)."),
      h("div", { class: "big" }, red ? `${red.findings} verified` : latest ? `${latest.red.verified} verified` : "-")),
    h("div", { class: "node" }, h("h3", {}, "3. Blue contains"), h("p", {}, "Detects, explains, contains safely, and reports KPIs (API-04)."),
      h("div", { class: "big" }, kpis ? `${kpis.incidents} incidents` : latest ? `${latest.blue.incidents} incidents` : "-")),
    h("div", { class: "node" }, h("h3", {}, "4. GRC recalculates"), h("p", {}, "Inherent risk rises on proof, residual falls on containment."),
      h("div", { class: "big" }, posture ? `residual ${posture.mean_residual}` : latest ? `residual ${latest.grc.mean_residual[2]}` : "-")));
  return h("div", {},
    pageHead("Mission control", "The platform is one loop. Each team's output is the next team's input, and every hand-over is an API call you can inspect.",
      can("purple.run") && h("button", { class: "primary", onClick: (e) => run(e.currentTarget) }, "Run the closed loop"),
      h("a", { class: "btn", href: "#/purple" }, "Open trace timeline")),
    flow, h("div", { style: "height:16px" }), logBox,
    latest ? h("div", { class: "grid g4" },
      tile("Verified findings", latest.red.verified, `${latest.red.chains} chains, ${latest.red.discarded} hypotheses discarded`),
      tile("Mean time to detect", fmt.secs(latest.blue.kpis.mttd_sec), `${latest.blue.incidents} incidents in the last loop`),
      tile("Virtual patches validated", latest.blue.patches_validated, `${latest.blue.not_patchable} need a code fix`),
      tile("Residual risk", latest.grc.mean_residual[2], `before ${latest.grc.mean_residual[0]}, at peak ${latest.grc.mean_residual[1]}`))
      : note("No closed-loop run yet. Sign in as the CISO or the administrator and press Run the closed loop."),
    card("Exercise runs", table([
      { label: "Run", render: (r) => h("a", { href: `#/purple?run=${r.run_id}` }, h("span", { class: "mono" }, r.run_id)) },
      { label: "Started", render: (r) => fmt.date(r.first_utc) },
      { label: "Trace entries", key: "entries", num: true },
      { label: "Full chain", render: (r) => r.complete_chain ? badge("asset to review", "good") : badge("partial", "neutral") },
      { label: "Stages", render: (r) => r.stages.join(", ") },
    ], runs.runs.slice(0, 8), { empty: "No exercise has run yet." }), { flush: true, sub: "one row per exercise run ID" }),
    card("Deployment", h("div", { class: "grid g3" },
      h("div", {}, h("h4", {}, "Mode"), h("p", {}, status(health.mode === "integrated" ? "delivered" : "partial"), " ", `${health.mode}: `,
        health.mode === "integrated" ? "subsystems call each other over live HTTP." : "peer answers come from JSON fixtures.")),
      h("div", {}, h("h4", {}, "Lab targets"), health.lab ? Object.entries(health.lab.apps).map(([k, v]) => h("div", { class: "small" }, `${k}: `, h("span", { class: "mono" }, v))) : "not running here"),
      h("div", {}, h("h4", {}, "Safety"), h("p", { class: "small" }, "Red can only reach loopback and the lab subnet. Every dataset is synthetic. A language model never decides a finding, a risk score or an approval.")))));
}

window.addEventListener("hashchange", route);
route();
