// Records every narration line of script.json with Edge's natural voice, captured from the headphones route.
//   node tools/video/record.mjs <voice-window-audio-pid> [--force]
// Safety: before every line it lists the audio sessions; it stops if the narration window's Edge session is on any
// device other than the headphones, and it cancels speech at once if the headphones capture device disappears.
// Resumable: lines already recorded with the same text are kept.
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { connect } from "./cdp.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "out", "voice");
fs.mkdirSync(OUT, { recursive: true });
const LOOPBACK = "C:/Users/mgoma/Desktop/Security Assignments/netsec-tiktok/tools/loopback.exe";
const SESSIONS = path.join(HERE, "out", "sessions.exe");
const VOICE = "Microsoft Andrew Multilingual Online (Natural) - English (United States)";
const PID = process.argv[2];
if (!/^\d+$/.test(PID || "")) throw new Error("give the narration window's audio service pid");
const script = JSON.parse(fs.readFileSync(path.join(HERE, "script.json"), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function routeSafe() {
  const out = execFileSync(SESSIONS, { encoding: "utf8" });
  let device = "", onHead = false, elsewhere = [];
  for (const line of out.split(/\r?\n/)) {
    if (line.startsWith("DEVICE ")) device = line.slice(7);
    else if (line.includes(`pid=${PID} `)) {
      if (/^Headphones/.test(device)) onHead = true; else elsewhere.push(device);
    }
  }
  if (elsewhere.length) return `narration session found on ${elsewhere.join(", ")}`;
  if (!onHead) return "narration session not found on the headphones";
  const m = out.match(new RegExp(`pid=${PID} state=\\w+ volume=([0-9.]+) muted=(\\w+)`));
  if (m && (Number(m[1]) < 0.5 || m[2] === "True")) return "the narration session was turned down or muted in the Volume mixer";
  return null;
}

const page = await connect(9334, "http://127.0.0.1:5420/");
let finished = false;
const stop = async (why) => {
  if (finished) return;
  finished = true;
  try { await page.evaluate("speechSynthesis.cancel()"); } catch {}
  console.error("STOPPED:", why);
  process.exit(2);
};

const rec = spawn(LOOPBACK, ["Headphones"], { stdio: ["pipe", "pipe", "pipe"] });
rec.on("exit", (c) => stop(`recorder exited (${c}), headphones gone?`));
rec.stderr.on("data", () => stop("recorder error, headphones gone?"));
let buf = "";
const waiters = [];
rec.stdout.on("data", (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const l = buf.slice(0, i).trim();
    buf = buf.slice(i + 1);
    if (l.startsWith("ERROR")) return stop(l);
    if (l.startsWith("DEVICE")) continue;
    waiters.shift()?.(l);
  }
});
const cmd = (c) => new Promise((r) => { waiters.push(r); rec.stdin.write(c + "\n"); });
await new Promise((r) => waiters.push(r)); // READY

function info(file) {
  const b = fs.readFileSync(file);
  const n = (b.length - 44) / 2;
  let a = 0, z = n - 1, peak = 0;
  while (a < n && Math.abs(b.readInt16LE(44 + a * 2)) < 300) a++;
  while (z > a && Math.abs(b.readInt16LE(44 + z * 2)) < 300) z--;
  for (let i = a; i <= z; i += 3) peak = Math.max(peak, Math.abs(b.readInt16LE(44 + i * 2)));
  return { seconds: +(n / 48000).toFixed(2), peak };   // the loopback writes mono 16-bit 48 kHz
}

const mPath = path.join(OUT, "manifest.json");
const manifest = fs.existsSync(mPath) && !process.argv.includes("--force") ? JSON.parse(fs.readFileSync(mPath, "utf8")) : {};
const say = (text) => page.evaluate(`new Promise((resolve, reject) => {
  const v = speechSynthesis.getVoices().find((x) => x.name === ${JSON.stringify(VOICE)});
  if (!v) return reject("voice missing");
  speechSynthesis.cancel();
  const u = new SpeechSynthesisUtterance(${JSON.stringify(text)}); u.voice = v; u.lang = v.lang; u.rate = 1;
  const dog = setTimeout(() => { speechSynthesis.cancel(); reject("timeout"); }, 25000 + ${text.length} * 150);
  u.onend = () => { clearTimeout(dog); resolve(1); };
  u.onerror = (e) => { clearTimeout(dog); reject("tts " + e.error); };
  speechSynthesis.speak(u);
})`);

let total = 0;
for (const [si, scene] of script.scenes.entries()) {
  for (const [li, text] of scene.lines.entries()) {
    const key = `${String(si).padStart(2, "0")}-${String(li).padStart(2, "0")}`;
    total++;
    if (manifest[key]?.text === text && fs.existsSync(path.join(OUT, `${key}.wav`))) continue;
    const unsafe = routeSafe();
    if (unsafe) await stop(unsafe);
    const file = path.join(OUT, `${key}.wav`);
    let ok = false;
    for (let attempt = 1; attempt <= 3 && !ok; attempt++) {
      await cmd("start " + file);
      await sleep(150);
      try { await say(text); } catch (e) { console.log(`${key}: ${e.message || e}, retry ${attempt}`); await cmd("stop"); await sleep(4000 * attempt); continue; }
      await sleep(400);
      await cmd("stop");
      const t = info(file);
      if (t.peak < 2000) { console.log(`${key}: too quiet (peak ${t.peak}), retry`); continue; }
      manifest[key] = { text, ...t };
      fs.writeFileSync(mPath, JSON.stringify(manifest, null, 1));
      console.log(`${key} ok ${t.seconds}s peak ${t.peak}`);
      ok = true;
    }
    if (!ok) await stop(`line ${key} failed three times`);
  }
}
finished = true;
rec.stdin.write("quit\n");
page.close();
console.log("done", total, "lines");
process.exit(0);
