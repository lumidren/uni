// Console screenshots for the video: dark theme, 1440 x 810, taken by a headless Edge driven over DevTools.
// Needs the console running on 127.0.0.1:8418 with one closed-loop run done.
//   node tools/video/shots.mjs            all shots
//   node tools/video/shots.mjs red        only names containing "red"
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "out", "shots");
fs.mkdirSync(OUT, { recursive: true });
const EDGE = "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";
const BASE = "http://127.0.0.1:8418";
const W = 1440, H = 810, PORT = 9341;

// name, persona, hash, optional script run after the page settles (read-only actions only)
const SHOTS = [
  ["v-sign-in", null, "#/login"],
  ["v-mission", "ciso", "#/"],
  ["v-trace", "ciso", "#/purple?tab=timeline"],
  ["v-red-campaign", "red.operator", "#/red?tab=campaign"],
  ["v-red-gate", "ciso", "#/red?tab=gate"],
  ["v-red-findings", "ciso", "#/red?tab=findings"],
  ["v-red-guard", "red.operator", "#/red?tab=guard", "[...document.querySelectorAll('#main button')].find(b => b.textContent.includes('Test this URL')).click()"],
  ["v-blue-incidents", "ciso", "#/blue?tab=incidents"],
  ["v-blue-xai", "ciso", "#/blue?tab=incidents&open=Exploit%20Public-Facing"],
  ["v-blue-model", "ciso", "#/blue?tab=detection"],
  ["v-blue-patch", "ciso", "#/blue?tab=patch"],
  ["v-grc-conflicts", "ciso", "#/grc?tab=conf"],
  ["v-grc-risk", "ciso", "#/grc?tab=risk"],
  ["v-grc-optimiser", "ciso", "#/grc?tab=treat", "[...document.querySelectorAll('#main button')].find(b => b.textContent.includes('Find the best portfolio')).click()"],
  ["v-grc-bia", "ciso", "#/grc?tab=res"],
  ["v-grc-trace", "ciso", "#/grc?tab=trace"],
  ["v-admin-finops", "admin", "#/admin?tab=finops"],
];

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "mobius-shots-"));
const edge = spawn(EDGE, ["--headless=new", `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`, "--no-first-run",
  "--disable-extensions", "--hide-scrollbars", `--window-size=${W},${H}`, "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let target;
for (let i = 0; i < 50 && !target; i++) {
  try { target = (await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json()).find((t) => t.type === "page"); } catch { await sleep(200); }
}
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r));
let seq = 0;
const send = (method, params = {}) => new Promise((resolve, reject) => {
  const my = ++seq;
  const on = (ev) => { const m = JSON.parse(ev.data); if (m.id !== my) return; ws.removeEventListener("message", on); m.error ? reject(new Error(m.error.message)) : resolve(m.result); };
  ws.addEventListener("message", on);
  ws.send(JSON.stringify({ id: my, method, params }));
});
await send("Page.enable");
await send("Emulation.setDeviceMetricsOverride", { width: W, height: H, deviceScaleFactor: 1, mobile: false });

const only = process.argv[2] || "";
for (const [name, persona, hash, action] of SHOTS) {
  if (!name.includes(only)) continue;
  // a fresh sign-in per shot: clear the stored token, then load the deep link
  await send("Page.navigate", { url: `${BASE}/` });
  await sleep(600);
  await send("Runtime.evaluate", { expression: "localStorage.clear()" });
  const url = `${BASE}/?theme=dark${persona ? `&demo=${persona}` : ""}${hash}`;
  await send("Page.navigate", { url });
  await sleep(2600);
  if (action) {
    await send("Runtime.evaluate", { expression: action, userGesture: true });
    await sleep(2600);
  }
  await send("Runtime.evaluate", { expression: "window.scrollTo(0, 0)" });
  await sleep(200);
  const { data } = await send("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(path.join(OUT, `${name}.png`), Buffer.from(data, "base64"));
  console.log("wrote", name);
}
ws.close();
edge.kill();
