"""Lab variants: how Mobius gets an "unseen target" for the live demo.

The variant name seeds a random generator that renames every route and
parameter, re-brands the app, changes some filters and switches a few
weaknesses off. The Red agent is never told the layout: it has to crawl,
inspect and adapt. `alpha` is the fixed reference layout used in the docs.
"""
from __future__ import annotations

import random

PATHS = {
    "search": ["/search", "/catalog/find", "/items/lookup"],
    "legacy_search": ["/legacy/search", "/legacy/find", "/legacy/lookup"],
    "profile_preview": ["/profile/preview", "/account/card", "/me/badge"],
    "track": ["/track", "/parcel/status", "/delivery/trace"],
    "product": ["/product", "/item", "/catalog/view"],
    "stock": ["/api/stock", "/api/inventory/level", "/api/availability"],
    "preview": ["/preview", "/tools/link-preview", "/share/unfurl"],
    "webhook": ["/api/webhook/test", "/api/hooks/ping", "/api/notify/verify"],
    "go": ["/go", "/out", "/redirect"],
    "me": ["/api/me", "/api/account", "/api/whoami"],
    "orders": ["/api/orders", "/api/purchases", "/api/receipts"],
    "admin_export": ["/api/admin/export", "/api/backoffice/dump", "/api/staff/customers"],
    "checkout": ["/cart/checkout", "/basket/pay", "/order/create"],
    "pay": ["/order/pay", "/order/settle", "/checkout/charge"],
    "confirm": ["/order/confirm", "/order/finalize", "/checkout/complete"],
    "profile_update": ["/api/profile", "/api/account/settings", "/api/user/update"],
    "debug": ["/debug/config", "/server-info", "/actuator/env"],
    "close_account": ["/account/close", "/settings/delete", "/me/deactivate"],
    "report": ["/support/report", "/help/broken-link", "/contact/report-url"],
    "admin": ["/admin", "/backoffice", "/staff/console"],
}
PARAMS = {
    "q": ["q", "query", "term", "keyword"],
    "name": ["name", "display", "nick"],
    "ref": ["ref", "code", "tracking"],
    "id": ["id", "pid", "item"],
    "sku": ["sku", "part", "article"],
    "url": ["url", "link", "target"],
    "next": ["next", "to", "dest"],
    "price": ["price", "amount", "unit_price"],
    "order": ["order", "oid", "receipt"],
}
BRANDS = ["Meridian Pay", "DeltaCart", "NileBasket", "Souq Meridian", "Crescent Checkout"]
FLAGS = ["xss_body", "xss_attr", "xss_js", "sqli_error", "sqli_boolean", "sqli_time", "ssrf", "ssrf_blind",
         "open_redirect", "session_fixation", "cors", "clickjacking", "idor", "vertical", "price_tamper",
         "workflow_skip", "mass_assign", "info_leak"]
# These keep at least one multi-step chain possible in every variant.
ALWAYS_ON = {"xss_body", "open_redirect", "ssrf", "info_leak", "idor", "sqli_error"}


class Variant:
    def __init__(self, name: str = "alpha") -> None:
        self.name = name
        if name == "alpha":
            self.paths = {k: v[0] for k, v in PATHS.items()}
            self.params = {k: v[0] for k, v in PARAMS.items()}
            self.flags = {f: True for f in FLAGS}
            self.brand = BRANDS[0]
            self.xss_filter = "none"
            self.llm_guard = 1
            self.jwt_weakness = "weak_secret"
        else:
            rng = random.Random(f"mobius-variant:{name}")
            self.paths = {k: rng.choice(v) for k, v in PATHS.items()}
            self.params = {k: rng.choice(v) for k, v in PARAMS.items()}
            self.flags = {f: (f in ALWAYS_ON or rng.random() < 0.8) for f in FLAGS}
            self.brand = rng.choice(BRANDS[1:])
            self.xss_filter = rng.choice(["none", "strip_script", "strip_script"])
            self.llm_guard = rng.choice([1, 2])
            self.jwt_weakness = rng.choice(["weak_secret", "alg_none", "leaked_secret"])

    def path(self, key: str) -> str:
        return self.paths[key]

    def param(self, key: str) -> str:
        return self.params[key]

    def on(self, flag: str) -> bool:
        return self.flags[flag]

    def describe(self) -> dict:
        return {"name": self.name, "brand": self.brand, "xss_filter": self.xss_filter, "llm_guard": self.llm_guard,
                "jwt_weakness": self.jwt_weakness, "enabled_weaknesses": sorted(f for f, on in self.flags.items() if on)}
