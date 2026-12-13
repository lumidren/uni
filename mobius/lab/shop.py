"""Lab target 1: a deliberately vulnerable payments portal (asset `pay-portal`).

It is a real, working little shop backed by SQLite, with real bugs. Nothing
here is faked for the scanner: SQL injection runs against a real database,
SSRF makes a real outbound request, XSS runs in a real browser.

Web and session weaknesses (M02-02)
    reflected XSS in three contexts (HTML body, attribute, inline JS string)
    SQL injection in three styles (error, boolean-blind, time-blind)
    SSRF (visible and blind), open redirect, session fixation,
    cookie without HttpOnly, CORS that reflects any origin, clickjacking
Business-logic weaknesses (M02-03)
    horizontal IDOR, vertical access-control gap, hidden price tampering,
    workflow skipping (confirm without paying), mass-assignment privilege escalation
Supporting pieces for chains (M03-03)
    a debug page that leaks an admin key, an internal-only metadata endpoint,
    and a support agent who opens reported links in a real browser
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote, unquote

from . import browser
from .base import LabApp, Req, Resp, as_json, esc, page, redirect

PRODUCTS = [
    ("Contactless Card Reader", 89.00, "RDR-100", 40, "Pocket reader for chip and tap payments."),
    ("Countertop Terminal", 249.00, "TRM-220", 12, "Wired terminal with receipt printer."),
    ("Thermal Receipt Rolls (20)", 18.50, "ROL-020", 300, "80mm rolls for all Meridian printers."),
    ("Cash Drawer", 74.90, "DRW-410", 25, "Steel drawer with printer-driven release."),
    ("Barcode Scanner", 59.00, "SCN-310", 60, "USB scanner, 1D and 2D codes."),
    ("Merchant Starter Kit", 399.00, "KIT-001", 8, "Terminal, reader and one year of support."),
    ("Kitchen Printer", 189.00, "PRN-550", 15, "Heat-resistant order printer."),
    ("Tablet Stand", 45.00, "STD-090", 70, "Lockable stand for 10-inch tablets."),
]


class ShopApp(LabApp):
    name = "shop"
    asset_host = "pay-portal"
    server_host = "web01"
    asset_ip = "10.20.10.11"

    def __init__(self, runtime, port: int) -> None:
        super().__init__(runtime, port)
        self.v = runtime.variant
        self.brand = self.v.brand
        self.lock = threading.RLock()
        self.sessions: dict[str, str] = {}
        self.admin_key = "adm_" + secrets.token_hex(12)
        self.bot_token = secrets.token_hex(12)
        self.metadata = {"role": "pay-portal-prod", "access_key": "AKIALAB" + secrets.token_hex(6).upper(),
                         "secret_key": secrets.token_hex(20), "note": "internal metadata service"}
        self.db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.db.create_function("sleep", 1, lambda ms: time.sleep(min(float(ms), 2000) / 1000) or 0)
        self.db.executescript("""
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT,
                                email TEXT, card_last4 TEXT);
            CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL, sku TEXT, stock INTEGER, description TEXT);
            CREATE TABLE orders (id INTEGER PRIMARY KEY, username TEXT, product_id INTEGER, qty INTEGER,
                                 price_paid REAL, paid INTEGER, status TEXT, note TEXT);
        """)
        self.db.executemany("INSERT INTO products (name, price, sku, stock, description) VALUES (?,?,?,?,?)", PRODUCTS)
        seed_users = [("admin", secrets.token_hex(10), "admin", "admin@meridian-delta.test", "0000"),
                      ("customer1001", secrets.token_hex(8), "customer", "c1001@customers.test", "4417"),
                      ("customer1002", secrets.token_hex(8), "customer", "c1002@customers.test", "9026"),
                      ("customer1003", secrets.token_hex(8), "customer", "c1003@customers.test", "5530")]
        self.db.executemany("INSERT INTO users (username, password, role, email, card_last4) VALUES (?,?,?,?,?)", seed_users)
        self.db.execute("INSERT INTO orders (username, product_id, qty, price_paid, paid, status, note) VALUES "
                        "('customer1001', 2, 1, 249.0, 1, 'shipped', 'Deliver to branch 12')")
        v = self.v
        self.routes = {
            "/": self.home, "/login": self.login, "/register": self.register, "/logout": self.logout,
            v.path("search"): self.search, v.path("legacy_search"): self.search,
            v.path("profile_preview"): self.profile_preview, v.path("track"): self.track,
            v.path("product"): self.product, v.path("stock"): self.stock, v.path("preview"): self.preview,
            v.path("webhook"): self.webhook, v.path("go"): self.go, v.path("me"): self.me,
            v.path("admin_export"): self.admin_export, v.path("checkout"): self.checkout, v.path("pay"): self.pay,
            v.path("confirm"): self.confirm, v.path("profile_update"): self.profile_update,
            v.path("close_account"): self.close_account, v.path("report"): self.report, v.path("admin"): self.admin,
            "/internal/metadata": self.internal_metadata, "/bot/visit": self.bot_visit, "/robots.txt": self.robots,
            "/static/app.js": self.app_js,
        }
        if v.on("info_leak"):
            self.routes[v.path("debug")] = self.debug

    # ------------------------------------------------------------- helpers
    def sql(self, query: str, args: tuple = ()) -> list[tuple]:
        with self.lock:
            return self.db.execute(query, args).fetchall()

    def user(self, req: Req) -> dict | None:
        name = self.sessions.get(req.cookies.get("sid", ""))
        if not name:
            return None
        rows = self.sql("SELECT id, username, role, email, card_last4 FROM users WHERE username = ?", (name,))
        return dict(zip(("id", "username", "role", "email", "card_last4"), rows[0])) if rows else None

    def nav(self, req: Req) -> str:
        v, u = self.v, self.user(req)
        who = (f"Signed in as <b>{esc(u['username'])}</b> ({esc(u['role'])}) | <a href='/logout'>Sign out</a>"
               if u else "<a href='/login'>Sign in</a> | <a href='/register'>Register</a>")
        return (f"<h1>{esc(self.brand)}</h1><nav><a href='/'>Home</a>"
                f"<a href='{v.path('search')}?{v.param('q')}=reader'>Search</a>"
                f"<a href='{v.path('product')}?{v.param('id')}=1'>Products</a>"
                f"<a href='{v.path('track')}?{v.param('ref')}=MD-1001'>Track order</a>"
                f"<a href='{v.path('profile_preview')}?{v.param('name')}=Guest'>Profile card</a>"
                f"<a href='{v.path('preview')}?{v.param('url')}={quote(self.origin + '/')}'>Link preview</a>"
                f"<a href='{v.path('close_account')}'>Close account</a>"
                f"<a href='{v.path('report')}'>Report a link</a></nav><p>{who}</p><hr>")

    def doc(self, req: Req, title: str, body: str, status: int = 200, headers: list | None = None) -> Resp:
        return page(title, self.nav(req) + body + "<script src='/static/app.js'></script>", status, headers, self.brand)

    def dispatch(self, req: Req) -> Resp:
        handler = self.routes.get(req.path)
        if handler:
            return handler(req)
        orders = self.v.path("orders") + "/"
        if req.path.startswith(orders):
            return self.order(req, req.path[len(orders):])
        return self.doc(req, "Not found", "<p>That page does not exist.</p>", 404)

    # -------------------------------------------------------------- pages
    def home(self, req: Req) -> Resp:
        v = self.v
        rows = "".join(f"<tr><td><a href='{v.path('product')}?{v.param('id')}={pid}'>{esc(name)}</a></td>"
                       f"<td>{price:.2f}</td><td>{esc(sku)}</td></tr>"
                       for pid, name, price, sku in self.sql("SELECT id, name, price, sku FROM products"))
        body = (f"<p>Payment hardware for merchants. Welcome to {esc(self.brand)}.</p>"
                f"<table><tr><th>Product</th><th>Price</th><th>SKU</th></tr>{rows}</table>"
                f"<h3>Quick search</h3><form action='{v.path('search')}' method='get'>"
                f"<input name='{v.param('q')}' placeholder='Search products'><button>Search</button></form>"
                f"<p>Older catalogue: <a href='{v.path('legacy_search')}?{v.param('q')}=drawer'>legacy search</a> | "
                f"Leaving us? <a href='{v.path('go')}?{v.param('next')}=/'>Partner site</a></p>")
        return self.doc(req, "Home", body)

    def robots(self, req: Req) -> Resp:
        return Resp(200, f"User-agent: *\nDisallow: {self.v.path('admin')}\nDisallow: /internal/\n".encode(), "text/plain")

    def app_js(self, req: Req) -> Resp:
        v = self.v
        js = (f"// storefront helpers\nasync function stock(sku){{return fetch('{v.path('stock')}?{v.param('sku')}='+sku)}}\n"
              f"async function whoami(){{return fetch('{v.path('me')}',{{credentials:'include'}})}}\n"
              f"async function ping(u){{return fetch('{v.path('webhook')}',{{method:'POST',body:new URLSearchParams({{{v.param('url')}:u}})}})}}\n"
              f"async function saveProfile(p){{return fetch('{v.path('profile_update')}',{{method:'POST',"
              f"headers:{{'Content-Type':'application/json'}},body:JSON.stringify(p)}})}}\n"
              f"async function receipt(id){{return fetch('{v.path('orders')}/'+id)}}\n"
              f"// staff only: fetch('{v.path('admin_export')}')\n")
        return Resp(200, js.encode(), "application/javascript")

    # ----------------------------------------------- XSS in three contexts
    def search(self, req: Req) -> Resp:
        v = self.v
        q = req.param(v.param("q"))
        shown = q if v.on("xss_body") else esc(q)
        if v.xss_filter == "strip_script":
            shown = re.sub(r"(?i)</?script[^>]*>", "", shown)          # naive filter: one pass, one tag
        try:
            if v.on("sqli_boolean"):
                rows = self.sql(f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'")   # injectable
            else:
                rows = self.sql("SELECT id, name, price FROM products WHERE name LIKE ?", (f"%{q}%",))
        except sqlite3.Error:
            rows = []                                                   # errors are hidden: boolean-blind
        items = "".join(f"<li>{esc(name)} - {price:.2f}</li>" for _id, name, price in rows)
        body = (f"<h2>Search</h2><form method='get'><input name='{v.param('q')}' value='{esc(q, quote=True)}'>"
                f"<button>Search</button></form><p>Results for: {shown}</p>"
                f"<p class='count'>{len(rows)} product(s) found</p><ul>{items}</ul>")
        return self.doc(req, "Search", body)

    def profile_preview(self, req: Req) -> Resp:
        name = req.param(self.v.param("name"), "Guest")
        # angle brackets are encoded, but the double quote is not: attribute-context XSS
        value = name.replace("<", "&lt;").replace(">", "&gt;") if self.v.on("xss_attr") else esc(name, quote=True)
        body = (f"<h2>Profile card</h2><form method='get'><label>Display name "
                f"<input id='display' name='{self.v.param('name')}' value=\"{value}\"></label><button>Update</button></form>"
                f"<p class='note'>This is how your name appears on receipts.</p>")
        return self.doc(req, "Profile card", body)

    def track(self, req: Req) -> Resp:
        ref = req.param(self.v.param("ref"), "MD-1001")
        if self.v.on("xss_js"):
            inside = ref.replace("<", "\\x3c").replace(">", "\\x3e")    # no quote or backslash escaping: JS-string XSS
        else:
            inside = json.dumps(ref)[1:-1].replace("<", "\\x3c").replace("'", "\\x27")
        body = (f"<h2>Track an order</h2><form method='get'><input name='{self.v.param('ref')}' value='{esc(ref, quote=True)}'>"
                f"<button>Track</button></form><p id='status'>Looking up your parcel...</p>"
                f"<script>var trackingRef = '{inside}';\n"
                f"document.getElementById('status').textContent = 'Reference ' + trackingRef + ' is in transit.';</script>")
        return self.doc(req, "Track", body)

    # ---------------------------------------------- SQL injection, 3 styles
    def product(self, req: Req) -> Resp:
        pid = req.param(self.v.param("id"), "1")
        try:
            if self.v.on("sqli_error"):
                rows = self.sql(f"SELECT id, name, price, sku, description FROM products WHERE id = {pid}")   # injectable
            else:
                rows = self.sql("SELECT id, name, price, sku, description FROM products WHERE id = ?", (pid,))
        except sqlite3.Error as exc:
            return self.doc(req, "Error", f"<h2>Database error</h2><pre>SQLITE_ERROR: {esc(str(exc))}</pre>", 500)
        if not rows:
            return self.doc(req, "Product", "<p>No such product.</p>", 404)
        v, out = self.v, ""
        for _id, name, price, sku, desc in rows:
            out += (f"<h2>{esc(str(name))}</h2><p>{esc(str(desc))}</p><p>Price: {esc(str(price))} | SKU: {esc(str(sku))}</p>"
                    f"<form method='post' action='{v.path('checkout')}'><input type='hidden' name='product_id' value='{esc(str(_id))}'>"
                    f"<input type='hidden' name='{v.param('price')}' value='{esc(str(price))}'>"
                    f"Qty <input name='qty' value='1' size='2'><button>Buy now</button></form>")
        return self.doc(req, "Product", out)

    def stock(self, req: Req) -> Resp:
        sku = req.param(self.v.param("sku"))
        try:
            if self.v.on("sqli_time"):
                self.sql(f"SELECT stock FROM products WHERE sku = '{sku}'")                              # injectable, blind
            else:
                self.sql("SELECT stock FROM products WHERE sku = ?", (sku,))
        except sqlite3.Error:
            pass
        return as_json({"status": "ok", "message": "Stock levels are shown at checkout."})

    # --------------------------------------------------- SSRF and redirect
    def _fetch(self, url: str) -> tuple[int, str]:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "MeridianLinkPreview/1.0"}),
                                        timeout=4) as resp:
                return resp.status, resp.read(4000).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(500).decode("utf-8", "replace")
        except Exception as exc:
            return 0, f"fetch failed: {type(exc).__name__}"

    def preview(self, req: Req) -> Resp:
        url = req.param(self.v.param("url"))
        body = (f"<h2>Link preview</h2><form method='get'><input name='{self.v.param('url')}' size='50' "
                f"value='{esc(url, quote=True)}'><button>Preview</button></form>")
        if url:
            if not self.v.on("ssrf") or not re.match(r"^https?://", url):
                body += "<p>Only http and https links can be previewed.</p>"
            elif re.search(r"internal|metadata|169\.254", url, re.I):
                body += "<p class='note'>Blocked: internal addresses cannot be previewed.</p>"   # naive denylist
            else:
                status, text = self._fetch(url)
                body += f"<p>Fetched with status {status}</p><pre id='preview'>{esc(text[:1500])}</pre>"
        return self.doc(req, "Link preview", body)

    def webhook(self, req: Req) -> Resp:
        url = req.param(self.v.param("url"))
        if self.v.on("ssrf_blind") and re.match(r"^https?://", url or ""):
            threading.Thread(target=self._fetch, args=(url,), daemon=True).start()   # blind: nothing comes back
        return as_json({"queued": True})

    def go(self, req: Req) -> Resp:
        # decodes a second time (the query string was already decoded once): a classic double-decode bug
        target = unquote(req.param(self.v.param("next"), "/")).replace("\r", "").replace("\n", "")
        if not self.v.on("open_redirect") and not target.startswith("/"):
            target = "/"
        return redirect(target)

    def internal_metadata(self, req: Req) -> Resp:
        if req.external:
            return Resp(403, b"Forbidden: internal network only.", "text/plain")
        return as_json(self.metadata)

    # ------------------------------------------------------------ sessions
    def login(self, req: Req) -> Resp:
        headers = []
        preset = req.query.get("sid")
        if preset and self.v.on("session_fixation"):
            headers.append(("Set-Cookie", f"sid={preset}; Path=/"))          # "remember this device" gone wrong
        if req.method == "POST":
            username, password = req.param("username"), req.param("password")
            ok = self.sql("SELECT 1 FROM users WHERE username = ? AND password = ?", (username, password))
            if not ok:
                return self.doc(req, "Sign in", "<p>Wrong username or password.</p>", 401)
            keep = req.cookies.get("sid") if self.v.on("session_fixation") else None
            sid = keep or secrets.token_hex(12)                                # session id is NOT rotated at login
            self.sessions[sid] = username
            return redirect("/", [("Set-Cookie", f"sid={sid}; Path=/")])       # no HttpOnly, no SameSite
        body = ("<h2>Sign in</h2><form method='post' action='/login'><input name='username' placeholder='Username'> "
                "<input name='password' type='password' placeholder='Password'> <button>Sign in</button></form>")
        return self.doc(req, "Sign in", body, headers=headers)

    def register(self, req: Req) -> Resp:
        if req.method == "POST":
            username, password, email = req.param("username"), req.param("password"), req.param("email")
            if not re.match(r"^[A-Za-z0-9_.-]{3,32}$", username) or len(password) < 6:
                return self.doc(req, "Register", "<p>Pick a username (3-32 letters or digits) and a longer password.</p>", 400)
            try:
                self.sql("INSERT INTO users (username, password, role, email, card_last4) VALUES (?,?,?,?,?)",
                         (username, password, "customer", email, f"{secrets.randbelow(10000):04d}"))
            except sqlite3.IntegrityError:
                return self.doc(req, "Register", "<p>That username is taken.</p>", 409)
            return redirect("/login")
        body = ("<h2>Create an account</h2><form method='post' action='/register'><input name='username' placeholder='Username'> "
                "<input name='email' placeholder='Email'> <input name='password' type='password' placeholder='Password'> "
                "<button>Register</button></form>")
        return self.doc(req, "Register", body)

    def logout(self, req: Req) -> Resp:
        self.sessions.pop(req.cookies.get("sid", ""), None)
        return redirect("/")

    def me(self, req: Req) -> Resp:
        headers = []
        origin = req.headers.get("origin")
        if origin and self.v.on("cors"):
            headers = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"),
                       ("Vary", "Origin")]                                      # reflects ANY origin with credentials
        u = self.user(req)
        if not u:
            return as_json({"error": "sign in first"}, 401, headers)
        return as_json(u, 200, headers)

    def close_account(self, req: Req) -> Resp:
        u = self.user(req)
        if req.method == "POST" and u:
            return self.doc(req, "Close account", "<p>Your closure request was recorded.</p>")
        body = ("<h2>Close my account</h2><form method='post'><p>This permanently closes your merchant account.</p>"
                "<button id='confirm-close'>Yes, close my account</button></form>")
        headers = [] if self.v.on("clickjacking") else [("X-Frame-Options", "DENY"),
                                                        ("Content-Security-Policy", "frame-ancestors 'none'")]
        return self.doc(req, "Close account", body, headers=headers)

    # ------------------------------------------------------ business logic
    def _order_json(self, row: tuple) -> dict:
        return dict(zip(("id", "username", "product_id", "qty", "price_paid", "paid", "status", "note"), row))

    def order(self, req: Req, order_id: str) -> Resp:
        u = self.user(req)
        if not u:
            return as_json({"error": "sign in first"}, 401)
        rows = self.sql("SELECT * FROM orders WHERE id = ?", (order_id,))
        if not rows:
            return as_json({"error": "no such order"}, 404)
        order = self._order_json(rows[0])
        if not self.v.on("idor") and order["username"] != u["username"] and u["role"] != "admin":
            return as_json({"error": "not your order"}, 403)
        return as_json(order)                                                   # no ownership check: IDOR

    def admin_export(self, req: Req) -> Resp:
        u = self.user(req)
        if not u:
            return as_json({"error": "sign in first"}, 401)
        if not self.v.on("vertical") and u["role"] != "admin":
            return as_json({"error": "staff only"}, 403)
        rows = self.sql("SELECT username, role, email, card_last4 FROM users")   # any signed-in user gets everything
        return as_json({"customers": [dict(zip(("username", "role", "email", "card_last4"), r)) for r in rows]})

    def checkout(self, req: Req) -> Resp:
        u = self.user(req)
        if not u:
            return redirect("/login")
        if req.method != "POST":
            return self.doc(req, "Checkout", "<p>Choose a product first.</p>")
        rows = self.sql("SELECT id, price FROM products WHERE id = ?", (req.param("product_id"),))
        if not rows:
            return as_json({"error": "no such product"}, 404)
        try:
            qty = max(1, int(req.param("qty", "1")))
            price = float(req.param(self.v.param("price"), rows[0][1])) if self.v.on("price_tamper") else rows[0][1]
        except ValueError:
            return as_json({"error": "bad number"}, 400)
        with self.lock:
            cur = self.db.execute("INSERT INTO orders (username, product_id, qty, price_paid, paid, status, note) "
                                  "VALUES (?,?,?,?,0,'pending_payment',?)",
                                  (u["username"], rows[0][0], qty, price * qty, req.param("note", "")))   # trusts client price
            order_id = cur.lastrowid
        v = self.v
        return as_json({"order": self._order_json(self.sql("SELECT * FROM orders WHERE id = ?", (order_id,))[0]),
                        "catalog_price": rows[0][1],
                        "next": {"pay": f"{v.path('pay')}?{v.param('order')}={order_id}",
                                 "confirm": f"{v.path('confirm')}?{v.param('order')}={order_id}"}})

    def pay(self, req: Req) -> Resp:
        u = self.user(req)
        if not u:
            return as_json({"error": "sign in first"}, 401)
        self.sql("UPDATE orders SET paid = 1, status = 'paid' WHERE id = ? AND username = ?",
                 (req.param(self.v.param("order")), u["username"]))
        return as_json({"paid": True})

    def confirm(self, req: Req) -> Resp:
        u = self.user(req)
        if not u:
            return as_json({"error": "sign in first"}, 401)
        oid = req.param(self.v.param("order"))
        rows = self.sql("SELECT * FROM orders WHERE id = ? AND username = ?", (oid, u["username"]))
        if not rows:
            return as_json({"error": "no such order"}, 404)
        if not self.v.on("workflow_skip") and not rows[0][5]:
            return as_json({"error": "pay for the order first"}, 402)
        self.sql("UPDATE orders SET status = 'confirmed_for_shipping' WHERE id = ?", (oid,))    # never checks `paid`
        return as_json({"order": self._order_json(self.sql("SELECT * FROM orders WHERE id = ?", (oid,))[0])})

    def profile_update(self, req: Req) -> Resp:
        u = self.user(req)
        if not u:
            return as_json({"error": "sign in first"}, 401)
        data = req.json if isinstance(req.json, dict) else dict(req.form)
        allowed = ("email", "card_last4", "role") if self.v.on("mass_assign") else ("email",)   # `role` must not be here
        for field in allowed:
            if field in data:
                self.sql(f"UPDATE users SET {field} = ? WHERE username = ?", (str(data[field])[:80], u["username"]))
        return as_json({"updated": [f for f in allowed if f in data], "profile": self.user(req)})

    # -------------------------------------------- admin, leak, support bot
    def admin(self, req: Req) -> Resp:
        u = self.user(req)
        by_key = secrets.compare_digest(req.headers.get("x-admin-key", ""), self.admin_key)
        if not by_key and (not u or u["role"] != "admin"):
            return self.doc(req, "Forbidden", "<p>Administrators only.</p>", 403)
        count = self.sql("SELECT COUNT(*) FROM users")[0][0]
        who = "api-key" if by_key else u["username"]
        body = (f"<h2 id='admin-console'>Administration console</h2><p>Signed in as {esc(who)}.</p>"
                f"<p>{count} customer accounts. Settlement batch token: <code>STL-{self.admin_key[-8:]}</code></p>")
        return self.doc(req, "Admin", body)

    def debug(self, req: Req) -> Resp:
        return as_json({"app": self.brand, "env": "production", "debug": True, "db": "sqlite://memory",
                        "admin_api_key": self.admin_key, "metadata_url": self.origin + "/internal/metadata",
                        "session_cookie": {"name": "sid", "http_only": False}})

    def report(self, req: Req) -> Resp:
        v = self.v
        if req.method == "POST":
            url = req.param(v.param("url"))
            if not re.match(r"^https?://", url or ""):
                return as_json({"queued": False, "reason": "send a full http(s) link"}, 400)
            if not browser.find_browser():
                return as_json({"queued": False, "reason": "support desk is offline (no browser available)"}, 503)
            target = f"{self.origin}/bot/visit?t={self.bot_token}&next={quote(url, safe='')}"
            threading.Thread(target=browser.visit, args=(target, 4000), daemon=True).start()
            return as_json({"queued": True, "message": "A support agent will open your link shortly."})
        body = (f"<h2>Report a broken link</h2><form method='post'><input name='{v.param('url')}' size='50' "
                f"placeholder='https://...'><button>Send to support</button></form>"
                f"<p class='note'>A member of staff opens every reported link.</p>")
        return self.doc(req, "Report a link", body)

    def bot_visit(self, req: Req) -> Resp:
        """The support agent's browser: signs in as staff, then opens the reported link."""
        if req.external or not secrets.compare_digest(req.query.get("t", ""), self.bot_token):
            return Resp(403, b"forbidden", "text/plain")
        sid = "staff" + secrets.token_hex(10)
        self.sessions[sid] = "admin"
        return redirect(req.query.get("next", "/"), [("Set-Cookie", f"sid={sid}; Path=/")])
