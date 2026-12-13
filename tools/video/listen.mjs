// Listens on a device for a few seconds without playing anything, and prints the loudest sample.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
const LOOPBACK = "C:/Users/mgoma/Desktop/Security Assignments/netsec-tiktok/tools/loopback.exe";
const device = process.argv[2] || "Speakers (Realtek", secs = Number(process.argv[3] || 3);
const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "mobius-listen-")), "x.wav");
const p = spawn(LOOPBACK, [device], { stdio: ["pipe", "pipe", "pipe"] });
let buf = ""; const waiters = [];
p.stdout.on("data", (d) => { buf += d; let i; while ((i = buf.indexOf("\n")) >= 0) { const l = buf.slice(0, i).trim(); buf = buf.slice(i + 1); if (!l.startsWith("DEVICE")) waiters.shift()?.(l); } });
const cmd = (c) => new Promise((r) => { waiters.push(r); p.stdin.write(c + "\n"); });
await new Promise((r) => waiters.push(r));
await cmd("start " + file); await new Promise((r) => setTimeout(r, secs * 1000)); await cmd("stop"); p.stdin.write("quit\n");
const b = fs.readFileSync(file); let m = 0; for (let o = 44; o + 1 < b.length; o += 2) m = Math.max(m, Math.abs(b.readInt16LE(o)));
console.log(`${device}: loudest sample ${m} over ${secs}s, ${(b.length - 44) / 4} frames captured`);
