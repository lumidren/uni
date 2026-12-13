"""Mobius command line.

    py mobius.py                 start everything and open http://127.0.0.1:8418
    py mobius.py demo            run the full closed loop once in the terminal (no browser needed)
    py mobius.py chaos           run the chaos test suite and print the result
    py mobius.py test            run the automated tests
    py mobius.py fixtures        regenerate the Standalone Mode fixtures
    py mobius.py reset           delete the local database and start fresh

    py mobius.py serve --service grc|red|blue|lab --port N      one subsystem only (used by Docker)
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def _serve(args) -> None:
    if args.service:
        os.environ["MOBIUS_SERVICE"] = args.service
    if args.port:
        os.environ["MOBIUS_PORT"] = str(args.port)
    if args.variant:
        os.environ["MOBIUS_LAB_VARIANT"] = args.variant
    from mobius.platform import build_app
    app = build_app()
    s = app.settings
    print(f"\n  Mobius 1.0  |  service: {s.service}  |  mode: {app.store.setting('mode', s.mode)}")
    if s.service != "lab":
        print(f"  Console     http://{'127.0.0.1' if s.bind == '0.0.0.0' else s.bind}:{s.port}")
    if app.lab:
        for name, url in app.lab.describe()["apps"].items():
            print(f"  Lab {name:<8}{url}")
    if s.demo_login and s.service == "all":
        print("  Sign in     pick a persona on the login page (demo sign-in is on); passwords are in mobius/data/demo_users.json")
    print("  Stop        Ctrl+C\n")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("stopping")
        app.shutdown()


def _demo(args) -> None:
    from mobius.platform import build_app
    app = build_app()
    print("Running the closed loop: GRC -> Red -> Blue -> GRC ...\n")
    job = app.purple.start_loop("ciso", hostname=args.target, wait=True)
    for line in job.lines:
        if line["level"] in ("step", "success", "warn", "adapt", "wait", "error"):
            print(("\n" if line["level"] == "step" else "   ") + line["message"])
    print("\nSummary\n" + json.dumps(job.result, indent=2) if job.result else f"\nFAILED: {job.error}")
    app.shutdown()
    sys.exit(0 if job.status == "done" else 1)


def _chaos(args) -> None:
    from mobius.platform import build_app
    app = build_app()
    result = app.purple.chaos_suite("admin")
    for r in result["results"]:
        print(f"  {'PASS' if r['passed'] else 'FAIL'}  {r['test']}\n        expected: {r['expected']}\n        observed: {r['observed']}")
    print(f"\n{result['passed']}/{result['total']} chaos tests passed")
    app.shutdown()
    sys.exit(0 if result["all_passed"] else 1)


def _fixtures(args) -> None:
    from mobius.platform import build_app
    app = build_app(serve=False, lab=False)
    out = ROOT / "mobius" / "fixtures"
    for name, data in app.grc.fixtures().items():
        (out / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print("wrote", out / name)
    app.shutdown()


def _reset(args) -> None:
    from mobius.config import Settings
    path = Settings().data_dir
    shutil.rmtree(path, ignore_errors=True)
    print("deleted", path)


def _test(args) -> None:
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="mobius", description="Mobius: Red, Blue and GRC in one platform")
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="start the platform (default)")
    serve.add_argument("--service", choices=["all", "grc", "red", "blue", "lab"])
    serve.add_argument("--port", type=int)
    serve.add_argument("--variant", help="lab layout, for example alpha or kilo7")
    demo = sub.add_parser("demo", help="run the closed loop in the terminal")
    demo.add_argument("--target", default="pay-portal")
    sub.add_parser("chaos", help="run the chaos suite")
    test = sub.add_parser("test", help="run the tests")
    test.add_argument("-v", "--verbose", action="store_true")
    sub.add_parser("fixtures", help="regenerate standalone fixtures")
    sub.add_parser("reset", help="delete the local database")
    args = parser.parse_args()
    if args.command is None:
        args = parser.parse_args(["serve"])
    {"serve": _serve, "demo": _demo, "chaos": _chaos, "test": _test, "fixtures": _fixtures, "reset": _reset}[args.command](args)


if __name__ == "__main__":
    main()
