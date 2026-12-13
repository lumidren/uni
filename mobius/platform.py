"""Assembles the platform: which engines and routes exist in this process.

`service` decides the shape (SRS assumption A-04, dual-mode deployment):

    all    one process serves everything, plus the lab        (default, `py mobius.py`)
    grc    only the GRC engine and the four cross-course APIs (one container)
    red    only the Red engine                                (one container)
    blue   only the Blue engine                               (one container)
    lab    only the vulnerable targets and device simulators  (one container)
"""
from __future__ import annotations

from .api import routes_bridge, routes_core, routes_red
from .api.server import Router, start_server
from .app import App
from .config import Settings


def build_app(settings: Settings | None = None, *, serve: bool = True, lab: bool | None = None) -> App:
    app = App(settings)
    s = app.settings
    app.seed()
    router = Router()
    app.router = router
    routes_core.register(router, app)

    app.grc = app.red = app.blue = app.purple = None
    if s.serves("grc"):
        from .api import routes_grc
        from .grc.engine import GrcEngine
        app.grc = GrcEngine(app)
        routes_bridge.register(router, app)
        routes_grc.register(router, app)
    if s.serves("blue"):
        from .api import routes_blue
        from .blue.engine import BlueEngine
        app.blue = BlueEngine(app)
        routes_blue.register(router, app)
    if s.serves("red"):
        from .red.agent import RedEngine
        app.red = RedEngine(app)
        routes_red.register(router, app)
    if s.service == "all":
        from .api import routes_admin, routes_purple
        from .purple.loop import PurpleEngine
        app.purple = PurpleEngine(app)
        routes_purple.register(router, app)
        routes_admin.register(router, app)

    if serve and s.service != "lab":
        app.servers.append(start_server(app, router, s.bind, s.port))
    want_lab = s.start_lab if lab is None else lab
    if want_lab and (s.service in ("all", "lab")):
        from .lab.runtime import LabRuntime
        app.lab = LabRuntime(s)
        app.lab.start()
    if app.blue and serve:
        app.blue.refresh_assets(force=True)          # first pull of asset criticality over API-01
        app.blue.ensure_model()
        app.blue.start_syslog()
    if app.red and serve:
        app.red.ensure_oob()
    return app
