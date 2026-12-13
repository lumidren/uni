"""Headless browser helper (M04-02).

Mobius never trusts "the payload came back in the HTML" as proof of XSS. It
loads the page in a real browser engine (Edge or Chrome, already installed on
the machine, driven headless) and waits for the injected script to call home.

Used by two parties:
  * the Red verifier, to prove script execution
  * the lab's "support agent" bot, which plays the victim who opens a link
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
]
_lock = threading.Lock()          # one browser at a time keeps the laptop responsive
_cached: str | None = None


def find_browser() -> str | None:
    global _cached
    if _cached:
        return _cached
    override = os.environ.get("MOBIUS_BROWSER")
    if override:
        if override.lower() == "none":
            return None
        _cached = override
        return _cached
    for path in _CANDIDATES:
        if Path(path).is_file():
            _cached = path
            return path
    for name in ("chromium", "chromium-browser", "google-chrome", "msedge", "chrome"):
        found = shutil.which(name)
        if found:
            _cached = found
            return found
    return None


def visit(url: str, budget_ms: int = 3500, timeout_sec: int = 40) -> dict:
    """Open `url` headless, let scripts run for `budget_ms`, return the final DOM."""
    browser = find_browser()
    if not browser:
        return {"ok": False, "error": "no Chromium-based browser found", "dom": ""}
    with _lock, tempfile.TemporaryDirectory(prefix="mobius-browser-") as profile:
        cmd = [browser, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
               "--disable-extensions", "--disable-sync", "--mute-audio", "--no-sandbox",
               "--disable-background-networking", f"--user-data-dir={profile}",
               f"--virtual-time-budget={budget_ms}", "--dump-dom", url]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout_sec)
            return {"ok": proc.returncode == 0, "dom": proc.stdout.decode("utf-8", "replace"),
                    "browser": Path(browser).name, "error": None if proc.returncode == 0 else f"exit {proc.returncode}"}
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "browser timed out", "dom": ""}
        except OSError as exc:
            return {"ok": False, "error": str(exc), "dom": ""}
