"""Regenerate the Standalone Mode fixtures (SRS A-04) from one real run.

    py tools/make_fixtures.py

Writes mobius/fixtures/{asset_profiles,findings,incidents}.json. In standalone mode a subsystem
answers its peer calls from these files, so each course can be demonstrated on its own.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from helpers import boot  # noqa: E402

app, cleanup = boot()
try:
    out = ROOT / "mobius" / "fixtures"
    job = app.red.start([app.asset_by_host("mobile-api")["asset_id"]], run_id="run-20261213-fixtur", wait=True)
    findings = [{k: v for k, v in f.items() if not k.startswith("_")} for f in app.red.findings("run-20261213-fixtur")]
    app.blue.reset()
    app.blue.simulate("kerberoasting", run_id="run-20261213-fixtur")
    app.blue.simulate("password_spraying", run_id="run-20261213-fixtur")
    incidents = [app.blue.api_view(i) for i in app.blue.incidents()]
    files = {"asset_profiles.json": app.grc.fixtures()["asset_profiles.json"], "findings.json": findings, "incidents.json": incidents}
    for name, data in files.items():
        text = json.dumps(data, indent=1)
        for port in (app.settings.shop_port, app.settings.chatbot_port, app.settings.mobile_port):
            text = text.replace(f"127.0.0.1:{port}", {app.settings.shop_port: "127.0.0.1:8431", app.settings.chatbot_port: "127.0.0.1:8432",
                                                      app.settings.mobile_port: "127.0.0.1:8433"}[port])
        (out / name).write_text(text + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {name}: {len(data)} record(s)")
finally:
    cleanup()
