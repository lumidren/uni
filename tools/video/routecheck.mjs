// Where does Edge's audio go? Plays a 1 s, 18 kHz tone at -46 dBFS in the voice window while recording the
// Headphones and the Speakers loopback at the same time, then reports which device carried it.
// Run this before recording narration: narration must never reach the speakers.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { connect } from "./cdp.mjs";

const LOOPBACK = "C:/Users/mgoma/Desktop/Security Assignments/netsec-tiktok/tools/loopback.exe";
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mobius-route-"));

function recorder(device) {
  const p = spawn(LOOPBACK, [device], { stdio: ["pipe", "pipe", "pipe"] });
  let buf = "";
  const waiters = [];
  p.stdout.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (line.startsWith("DEVICE")) continue;
      waiters.shift()?.(line);
    }
  });
  const cmd = (c) => new Promise((r) => { waiters.push(r); p.stdin.write(c + "\n"); });
  const ready = new Promise((r) => waiters.push(r));
  return { ready, cmd, quit: () => p.stdin.write("quit\n") };
}

function peak(file) {
  const b = fs.readFileSync(file);
  let m = 0;
  for (let o = 44; o + 1 < b.length; o += 2) m = Math.max(m, Math.abs(b.readInt16LE(o)));
  return m;
}

const page = await connect(9334, "http://127.0.0.1:5420/");
const head = recorder("Headphones");
const spk = recorder("Speakers (Realtek");
console.log("headphones:", await head.ready, " speakers:", await spk.ready);
const fh = path.join(tmp, "head.wav"), fs_ = path.join(tmp, "spk.wav");
await head.cmd("start " + fh);
await spk.cmd("start " + fs_);
if (process.argv.includes("--speech")) {
  // one word at 5% volume through the same speech path the narration uses
  await page.evaluate(`new Promise((resolve) => { const go = () => { const v = speechSynthesis.getVoices().find(x => /Andrew Multilingual/.test(x.name));
    if (!v) return setTimeout(go, 200); const u = new SpeechSynthesisUtterance("check"); u.voice = v; u.volume = 0.05; u.onend = () => resolve(1); u.onerror = () => resolve(0); speechSynthesis.speak(u); }; go(); })`);
} else {
  await page.evaluate(`(async () => { const ac = window.__ac || new AudioContext(); await ac.resume();
    const o = ac.createOscillator(); const g = ac.createGain(); o.frequency.value = 18000; g.gain.value = 0.005;
    o.connect(g).connect(ac.destination); o.start(); await new Promise(r => setTimeout(r, 1000)); o.stop(); return 1; })()`);
}
await new Promise((r) => setTimeout(r, 300));
await head.cmd("stop");
await spk.cmd("stop");
head.quit(); spk.quit(); page.close();
const h = peak(fh), s = peak(fs_);
console.log(`peak on headphones: ${h}   peak on speakers: ${s}`);
console.log(s > 0 ? "ROUTE NOT SAFE: something reached the speakers" : h > 60 ? "ROUTE OK: headphones only" : "headphones only, but the captured level is too low");
process.exit(0);
