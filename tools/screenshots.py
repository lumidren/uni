"""Capture console screenshots with the installed Edge or Chrome, headless (no extra tools).

    py mobius.py                         start the console first, and run the closed loop once
    py tools/screenshots.py              writes docs/img/*.png

Each shot is a deep link: persona, theme, page, tab and optionally a row to open. Shots that need a button press
(the guardrail test, the optimiser result) are taken by hand in the browser and are not listed here.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from mobius.lab.browser import find_browser  # noqa: E402

BASE = "http://127.0.0.1:8418"
# name, persona, theme, hash
SHOTS = [
    ("01-sign-in", None, "light", "#/login"),
    ("02-mission-control", "ciso", "light", "#/"),
    ("03-trace-timeline", "ciso", "light", "#/purple?tab=timeline"),
    ("04-red-campaign", "red.operator", "light", "#/red?tab=campaign"),
    ("05-red-findings", "ciso", "light", "#/red?tab=findings"),
    ("06-red-chain", "ciso", "light", "#/red?tab=findings&open=administrator%20session%20takeover"),
    ("07-red-proof-gate", "ciso", "light", "#/red?tab=gate"),
    ("09-blue-incidents", "ciso", "light", "#/blue?tab=incidents"),
    ("10-blue-model", "ciso", "light", "#/blue?tab=detection"),
    ("11-blue-virtual-patch", "ciso", "light", "#/blue?tab=patch"),
    ("18-blue-xai", "ciso", "light", "#/blue?tab=incidents&open=Exploit%20Public-Facing"),
    ("12-grc-executive", "ciso", "light", "#/grc?tab=exec"),
    ("13-grc-conflicts", "ciso", "light", "#/grc?tab=conf"),
    ("14-grc-risk-register", "ciso", "light", "#/grc?tab=risk"),
    ("15-grc-bia", "ciso", "light", "#/grc?tab=res"),
    ("16-grc-traceability", "ciso", "light", "#/grc?tab=trace"),
    ("17-admin-finops", "admin", "light", "#/admin?tab=finops"),
    ("dark-sign-in", None, "dark", "#/login"),
    ("dark-mission-control", "ciso", "dark", "#/"),
    ("dark-red-findings", "ciso", "dark", "#/red?tab=findings"),
    ("dark-blue-incidents", "ciso", "dark", "#/blue?tab=incidents"),
    ("dark-grc-risk-register", "ciso", "dark", "#/grc?tab=risk"),
]


def shoot(name: str, persona: str | None, theme: str, target: str, out: Path, size=(1360, 860)) -> bool:
    url = f"{BASE}/?theme={theme}" + (f"&demo={persona}" if persona else "") + target
    path = out / f"{name}.png"
    with tempfile.TemporaryDirectory(prefix="mobius-shot-") as profile:
        cmd = [find_browser(), "--headless", "--disable-gpu", "--no-first-run", "--disable-extensions", "--hide-scrollbars", "--force-device-scale-factor=1",
               f"--user-data-dir={profile}", f"--window-size={size[0]},{size[1]}", "--virtual-time-budget=9000", f"--screenshot={path}", url]
        subprocess.run(cmd, capture_output=True, timeout=120)
    ok = path.exists() and path.stat().st_size > 20_000
    print(("  wrote " if ok else "  FAILED ") + f"docs/img/{name}.png")
    return ok


if __name__ == "__main__":
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    out = ROOT / "docs" / "img"
    out.mkdir(parents=True, exist_ok=True)
    results = [shoot(*shot, out) for shot in SHOTS if only in shot[0]]
    sys.exit(0 if results and all(results) else 1)
