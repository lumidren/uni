// Renders every slide of script.json to out/slides/NN.png at 1920 x 1080 with a headless Edge.
// Needs server.mjs (port 5430) running.   node tools/video/build-slides.mjs [first-index]
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "out", "slides");
fs.mkdirSync(OUT, { recursive: true });
const script = JSON.parse(fs.readFileSync(path.join(HERE, "script.json"), "utf8"));
const EDGE = "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", PORT = 9343;
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "mobius-slides-"));
const edge = spawn(EDGE, ["--headless=new", `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`, "--no-first-run", "--hide-scrollbars", "--window-size=1920,1080", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let target;
for (let i = 0; i < 50 && !target; i++) { try { target = (await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json()).find((t) => t.type === "page"); } catch { await sleep(200); } }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r));
let seq = 0;
const send = (method, params = {}) => new Promise((resolve, reject) => {
  const my = ++seq;
  const on = (ev) => { const m = JSON.parse(ev.data); if (m.id !== my) return; ws.removeEventListener("message", on); m.error ? reject(new Error(m.error.message)) : resolve(m.result); };
  ws.addEventListener("message", on); ws.send(JSON.stringify({ id: my, method, params }));
});
await send("Emulation.setDeviceMetricsOverride", { width: 1920, height: 1080, deviceScaleFactor: 1, mobile: false });
const from = Number(process.argv[2] || 0);
for (let i = from; i < script.scenes.length; i++) {
  await send("Page.navigate", { url: `http://127.0.0.1:5430/tools/video/slides.html?n=${i}` });
  for (let k = 0; k < 60; k++) {
    const r = await send("Runtime.evaluate", { expression: "document.body && document.body.dataset.ready", returnByValue: true });
    if (r.result.value === "1") break;
    await sleep(100);
  }
  await sleep(150);
  const { data } = await send("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(path.join(OUT, `${String(i).padStart(2, "0")}.png`), Buffer.from(data, "base64"));
  process.stdout.write(`${i} `);
}
console.log("\ndone", script.scenes.length, "slides");
ws.close(); edge.kill();
