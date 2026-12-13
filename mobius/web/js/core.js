// Mobius console toolkit: one small file of helpers shared by every view.
// No framework and no build step: plain ES modules, so the browser runs exactly what is in the repo.

export const state = { user: null, token: localStorage.getItem("mobius_token") || null };

// ------------------------------------------------------------------ DOM
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "html") el.innerHTML = v;          // only ever used with trusted, static markup
    else if (k === "value") el.value = v;
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c.nodeType ? c : document.createTextNode(String(c)));   // text nodes: API data is never parsed as HTML
  }
  return el;
}
export const frag = (...children) => { const f = document.createDocumentFragment(); f.append(...children.flat(Infinity).filter(Boolean)); return f; };
export function mount(target, ...children) { target.replaceChildren(...children.flat(Infinity).filter(Boolean)); return target; }

// ---------------------------------------------------------------- icons
const ICONS = {
  loop: "M6 16c-2.2 0-4-1.8-4-4s1.8-4 4-4c4 0 8 8 12 8 2.2 0 4-1.8 4-4s-1.8-4-4-4c-4 0-8 8-12 8z",
  trace: "M3 12h4l3-8 4 16 3-8h4",
  red: "M12 3a9 9 0 100 18 9 9 0 000-18z M12 8a4 4 0 100 8 4 4 0 000-8z M12 1v4 M12 19v4 M1 12h4 M19 12h4",
  blue: "M12 3l8 3v6c0 4.5-3.2 8.3-8 9.5C7.2 20.3 4 16.5 4 12V6l8-3z M9 12l2 2 4-4",
  grc: "M9 3h6v3H9z M7 4.5H5V21h14V4.5h-2 M8.5 14l2.5 2.5 4.5-5",
  admin: "M4 6h10 M18 6h2 M4 12h4 M12 12h8 M4 18h12 M16 4v4 M10 10v4 M18 16v4",
  sun: "M12 4V2 M12 22v-2 M4 12H2 M22 12h-2 M5.6 5.6L4.2 4.2 M19.8 19.8l-1.4-1.4 M5.6 18.4l-1.4 1.4 M19.8 4.2l-1.4 1.4 M12 8a4 4 0 100 8 4 4 0 000-8z",
  moon: "M20 14.5A8 8 0 019.5 4a8 8 0 1010.5 10.5z",
  play: "M7 4l13 8-13 8z",
  eye: "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z M12 9a3 3 0 100 6 3 3 0 000-6z",
  out: "M15 4h4v16h-4 M10 8l-4 4 4 4 M6 12h10",
  arrow: "M5 12h14 M13 6l6 6-6 6",
  loopback: "M20 7v4a4 4 0 01-4 4H5 M9 19l-4-4 4-4",
  chev: "M9 6l6 6-6 6",
};
/** A small line icon. Static markup from the table above, never from data. */
export function icon(name) {
  const t = document.createElement("template");
  t.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICONS[name] || ICONS.loop}"/></svg>`;
  return t.content.firstChild;
}
export const TEAM = { loop: "var(--accent)", red: "var(--team-red)", blue: "var(--team-blue)", grc: "var(--team-grc)", admin: "var(--ink-2)" };

// ---------------------------------------------------------------- theme
export const theme = {
  get: () => localStorage.getItem("mobius_theme") || "dark",
  apply: (name) => { document.documentElement.dataset.theme = name; localStorage.setItem("mobius_theme", name); },
  toggle: () => { theme.apply(theme.get() === "dark" ? "light" : "dark"); return theme.get(); },
};
theme.apply(theme.get());

// ------------------------------------------------------------------ API
export class ApiError extends Error {
  constructor(status, body) { super(body?.error || `HTTP ${status}`); this.status = status; this.details = body?.details; }
}
async function call(method, path, body, extra = {}) {
  const headers = { ...(extra.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  let payload = body;
  if (body !== undefined && !(body instanceof Blob) && !(body instanceof ArrayBuffer)) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
  const resp = await fetch(`/api/v1${path}`, { method, headers, body: payload });
  if (extra.raw) return resp;
  const data = await resp.json().catch(() => ({}));
  if (resp.status === 401 && state.token) { logout(); throw new ApiError(401, { error: "session expired, sign in again" }); }
  if (!resp.ok) throw new ApiError(resp.status, data);
  return data;
}
export const api = {
  get: (path) => call("GET", path),
  post: (path, body = {}) => call("POST", path, body),
  upload: (path, file) => call("POST", path, file, { headers: { "Content-Type": file.type || "application/octet-stream", "X-Filename": file.name } }),
  download: async (path, filename) => {
    const resp = await call("GET", path, undefined, { raw: true });
    const url = URL.createObjectURL(await resp.blob());
    h("a", { href: url, download: filename }).click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  },
};
export const can = (perm) => !!state.user && state.user.permissions.includes(perm);
export function logout() { state.user = null; state.token = null; localStorage.removeItem("mobius_token"); location.hash = "#/login"; }

/** Run an async action from a button: disables it, shows errors as a toast. */
export async function act(button, fn, okMessage) {
  const label = button?.textContent;
  if (button) { button.disabled = true; button.prepend(h("span", { class: "spinner" })); }
  try { const out = await fn(); if (okMessage) toast(okMessage, "good"); return out; }
  catch (e) { toast(e.details?.length ? `${e.message}: ${e.details.join("; ")}` : e.message, "error"); return null; }
  finally { if (button) { button.disabled = false; button.textContent = label; } }
}

// ------------------------------------------------------------- formatting
export const fmt = {
  // every timestamp in the platform is UTC, and the console shows it as UTC (the clock in the top bar is UTC too)
  time: (utc) => utc ? String(utc).slice(11, 19) : "-",
  date: (utc) => utc ? `${String(utc).slice(0, 10)} ${String(utc).slice(11, 19)}` : "-",
  secs: (s) => s === null || s === undefined ? "-" : s < 1 ? `${Math.round(s * 1000)} ms` : s < 90 ? `${s.toFixed(1)} s` : s < 5400 ? `${(s / 60).toFixed(1)} min` : `${(s / 3600).toFixed(1)} h`,
  mins: (m) => m === null || m === undefined ? "-" : m < 120 ? `${m} min` : m < 2880 ? `${(m / 60).toFixed(m % 60 ? 1 : 0)} h` : `${(m / 1440).toFixed(m % 1440 ? 1 : 0)} d`,
  usd: (n) => n === null || n === undefined ? "-" : "$" + Math.round(n).toLocaleString("en-US"),
  usdSmall: (n) => "$" + Number(n || 0).toFixed(n < 0.01 ? 5 : 3),
  num: (n) => n === null || n === undefined ? "-" : Number(n).toLocaleString("en-US"),
  pct: (x, digits = 1) => x === null || x === undefined ? "-" : `${(x * 100).toFixed(digits)}%`,
  short: (id) => (id || "").slice(0, 8),
};

// ------------------------------------------------------------- components
const ICON = { good: "✓", warn: "!", serious: "▲", critical: "✕", info: "i", neutral: "•" };
export function badge(text, tone = "neutral") { return h("span", { class: `badge ${tone}` }, h("i", { "aria-hidden": "true" }, ICON[tone] || ICON.neutral), text); }
const SEVERITY_TONE = { critical: "critical", high: "serious", medium: "warn", low: "info", info: "neutral", Critical: "critical", High: "serious", Medium: "warn", Low: "good" };
export const severity = (s) => badge(s, SEVERITY_TONE[s] || "neutral");
const STATUS_TONE = {
  auto_contained: "good", contained: "good", resolved: "good", validated: "good", executed: "good", APPROVED: "good", compliant: "good", implemented: "good",
  delivered: "good", done: "good", notified: "good", SIGNED: "good", Equivalent: "good", recommended: "good",
  pending_approval: "warn", PENDING_CISO_APPROVAL: "warn", PENDING_LEGAL_REVIEW: "warn", partial: "warn", running: "warn", open: "warn", planned: "warn",
  deployed_unverified: "warn", escalated_uncertain: "warn", escalated: "warn", gap: "warn", DRAFT: "warn", Overlapping: "info", "Partially Overlapping": "warn",
  blocked_by_guardrail: "info", not_patchable: "info", "Framework-Specific": "neutral", none: "neutral", rolled_back: "neutral", elevated: "serious",
  denied: "critical", failed: "critical", failed_validation: "critical", REJECTED: "critical", overdue: "critical", drift: "critical", notified_late: "critical",
  budget_shortfall: "serious", objectives_unreachable: "critical",
};
export const status = (s) => badge(String(s ?? "none").replaceAll("_", " ").toLowerCase(), STATUS_TONE[s] || "neutral");
export const tier = (n) => h("span", { class: `tier t${n}`, title: `Criticality tier ${n}` }, n);
export const tags = (items) => (items || []).map((t) => h("span", { class: "tag" }, t));
export const mono = (text) => h("span", { class: "mono" }, text);

export function card(title, body, opts = {}) {
  return h("section", { class: `card ${opts.class || ""}` },
    title && h("header", {}, h("h2", {}, title), opts.sub && h("span", { class: "sub" }, opts.sub), opts.right && h("div", { class: "right" }, opts.right)),
    h("div", { class: `body ${opts.flush ? "flush" : ""}` }, body));
}
export function tile(label, value, note, unit, tone) {
  return h("div", { class: `tile ${tone || ""}` }, h("div", { class: "label" }, label), h("div", { class: "value" }, value, unit && h("small", {}, unit)), note && h("div", { class: "hint" }, note));
}
export function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.filter(Boolean).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v ?? "-")]));
}
export function pageHead(title, description, ...actions) {
  const eyebrow = document.body.dataset.eyebrow;
  return h("div", { class: "page-head" }, h("div", {}, eyebrow && h("div", { class: "eyebrow" }, eyebrow), h("h1", {}, title), description && h("p", {}, description)),
    actions.filter(Boolean).length ? h("div", { class: "actions" }, actions) : null);
}
export const note = (text, tone = "") => h("div", { class: `note ${tone}` }, text);
export const empty = (text) => h("div", { class: "empty" }, text);

/** columns: [{label, key | render(row), num, width}] */
export function table(columns, rows, opts = {}) {
  if (!rows || !rows.length) return empty(opts.empty || "Nothing to show yet.");
  const body = rows.map((row) => h("tr", { class: opts.onRow ? "click" : "", tabindex: opts.onRow ? "0" : null,
    onClick: opts.onRow ? () => opts.onRow(row) : null, onKeydown: opts.onRow ? (e) => { if (e.key === "Enter") opts.onRow(row); } : null },
    columns.map((c) => h("td", { class: c.num ? "num" : "" }, c.render ? c.render(row) : row[c.key] ?? "-"))));
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, columns.map((c) => h("th", { class: c.num ? "num" : "", style: c.width ? `width:${c.width}` : null }, c.label)))),
    h("tbody", {}, body)));
}

export function tabs(items, initial) {
  const bar = h("div", { class: "tabs", role: "tablist" });
  const pane = h("div", {});
  const key = `tab:${location.hash.split("?")[0]}`;
  const link = new URLSearchParams(location.hash.split("?")[1] || "");
  const linked = link.get("tab");                                                          // #/grc?tab=risk opens that tab
  let wantOpen = link.get("open");
  let current = items.find((i) => i.id === (linked || initial || sessionStorage.getItem(key))) || items[0];
  async function show(item) {
    current = item;
    sessionStorage.setItem(key, item.id);
    bar.querySelectorAll("button").forEach((b) => { b.classList.toggle("active", b.dataset.id === item.id); b.setAttribute("aria-selected", b.dataset.id === item.id); });
    mount(pane, h("div", { class: "empty" }, h("span", { class: "spinner" })));
    try { mount(pane, await item.render()); } catch (e) { mount(pane, note(`Could not load this tab: ${e.message}`, "critical")); }
    if (wantOpen) {                                  // #/red?tab=findings&open=takeover opens the first row that mentions it (read-only: it only opens the detail panel)
      const row = [...pane.querySelectorAll("tbody tr.click")].find((r) => r.textContent.toLowerCase().includes(wantOpen.toLowerCase()));
      wantOpen = null;
      row?.click();
    }
  }
  // items may carry a `group`: tabs of one group sit together under a small caption, and the bar wraps instead of scrolling
  const groups = [];
  for (const i of items) { const name = i.group || ""; let g = groups.find((x) => x.name === name); if (!g) groups.push(g = { name, items: [] }); g.items.push(i); }
  for (const g of groups) bar.append(h("div", { class: "tab-group" }, g.name && h("span", {}, g.name),
    h("div", {}, g.items.map((i) => h("button", { "data-id": i.id, role: "tab", onClick: () => show(i) }, i.label)))));
  show(current);
  return frag(bar, pane);
}

export function toast(message, tone = "") {
  const t = h("div", { class: `toast ${tone}` }, message);
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), tone === "error" ? 7000 : 3500);
}
export function drawer(title, content, sub) {
  const close = () => { back.remove(); document.removeEventListener("keydown", onKey); };
  const onKey = (e) => { if (e.key === "Escape") close(); };
  const back = h("div", { class: "drawer-back", onClick: (e) => { if (e.target === back) close(); } },
    h("div", { class: "drawer", role: "dialog", "aria-label": title },
      h("header", {}, h("div", {}, h("h2", {}, title), sub && h("div", { class: "muted small" }, sub)), h("button", { class: "close", onClick: close }, "Close")),
      h("div", { class: "content" }, content)));
  document.body.append(back);
  document.addEventListener("keydown", onKey);
  back.querySelector(".close").focus();
  return { close, body: back.querySelector(".content") };
}

/** Live log for a background job. Polls until the job ends, then calls onDone(job). */
export function jobLog(jobId, onDone, onLine) {
  const box = h("div", { class: "log", "aria-live": "polite" }, "starting...\n");
  let seen = 0, stopped = false;
  async function tick() {
    if (stopped || !box.isConnected && seen > 0) return;
    try {
      const job = await api.get(`/jobs/${jobId}?since=${seen}`);
      if (seen === 0 && job.log.length) box.textContent = "";
      for (const line of job.log) { box.append(h("span", { class: line.level }, `${fmt.time(line.ts_utc)}  ${line.message}\n`)); onLine?.(line); }
      seen = job.log_total;
      box.scrollTop = box.scrollHeight;
      if (job.status !== "running") { stopped = true; if (job.error) box.append(h("span", { class: "error" }, `FAILED: ${job.error}\n`)); onDone?.(job); return; }
    } catch (e) { box.append(h("span", { class: "error" }, `${e.message}\n`)); stopped = true; return; }
    setTimeout(tick, 700);
  }
  setTimeout(tick, 300);
  return box;
}

// ---------------------------------------------------------------- tooltip
const tip = () => document.getElementById("tooltip");
export function hover(el, content) {
  el.addEventListener("mousemove", (e) => {
    const t = tip();
    mount(t, typeof content === "function" ? content() : content);
    t.hidden = false;
    const w = t.offsetWidth, x = Math.min(e.clientX + 14, window.innerWidth - w - 8);
    t.style.left = `${x}px`; t.style.top = `${e.clientY + 14}px`;
  });
  el.addEventListener("mouseleave", () => { tip().hidden = true; });
  return el;
}
