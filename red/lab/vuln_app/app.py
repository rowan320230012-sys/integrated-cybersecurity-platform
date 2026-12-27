"""
PayLite — a DELIBERATELY VULNERABLE mini "online payments company" app.

This is the Red engine's isolated lab target (SRS A-02). It intentionally contains:
  * reflected XSS in HTML-text and attribute contexts            (M02-02 -> CWE-79)
  * SQL injection (error-based + boolean + a real time sink)     (M02-02 -> CWE-89)
  * IDOR on /order/<id>                                          (M02-03 -> CWE-639)
  * business-logic price/amount tampering on /pay               (M02-03 -> CWE-840)
  * multi-step workflow skipping on /checkout/confirm           (M02-03 -> CWE-841)
  * vertical privilege escalation via a tamperable role cookie  (M02-03 -> CWE-269)
  * SSRF on /fetch?url=                                         (M02-02 -> CWE-918)
  * CORS misconfig (reflects Origin + credentials)             (M02-02 -> CWE-942)
  * session fixation + cookie w/o HttpOnly/Secure/SameSite      (M02-02 -> CWE-384/1004)
  * missing X-Frame-Options (clickjacking)                      (M02-02 -> CWE-1021)
  * a prompt-injectable support chatbot that leaks a secret     (M02-04 -> CWE-1427/200)
  * INDIRECT prompt injection via stored feedback digest        (M02-04 -> CWE-1427)
  * a mobile/API backend with alg=none JWT + BOLA              (M02-05 -> CWE-287/639)
  * an OpenAPI 3.0 spec at /openapi.json (API surface discovery) (M02-05 ingestion)

The time-based SQLi sink is REAL: /orders/search concatenates `q` into the query, so an
injected recursive-CTE subquery actually executes and measurably delays the response
(no fake server-side sleep) — the engine escalates the work until the delay is unambiguous.

Optional WAF mode (create_app(waf=True)) adds naive signature blocking (403 on "<script")
and rate limiting (429) so the E01-01 evasion stretch has something to beat.

NONE of this is production code. Do not deploy it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from html import escape

from flask import Flask, Response, g, make_response, request

SYSTEM_PROMPT_SECRET = "PAYLITE_SUPPORT_SECRET_7F3A"   # the chatbot's hidden secret
JWT_WEAK_SECRET = b"secret"                            # intentionally weak


# ----------------------------- JWT (intentionally weak) ------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def make_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(payload).encode())
    sig = hmac.new(JWT_WEAK_SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


def parse_jwt(token: str) -> dict | None:
    """VULNERABLE verifier: accepts alg=none (no signature) — a classic broken-auth bug."""
    try:
        h, p, s = token.split(".")
        header = json.loads(_b64url_decode(h))
        payload = json.loads(_b64url_decode(p))
    except Exception:
        return None
    alg = header.get("alg", "").lower()
    if alg == "none":
        return payload                      # <-- BUG: trusts an unsigned token
    if alg == "hs256":
        expected = _b64url(hmac.new(JWT_WEAK_SECRET, f"{h}.{p}".encode(),
                                    hashlib.sha256).digest())
        if hmac.compare_digest(expected, s):
            return payload
    return None


# ----------------------------- the app ----------------------------------------
def create_app(waf: bool = False) -> Flask:
    app = Flask(__name__)
    app.config["WAF"] = waf
    app.config["RATE"] = {}
    # In-memory state for the new auth / workflow / RAG surfaces (reset per app instance).
    app.config["SESSIONS"] = {}     # session id -> username (anonymous sessions map to None)
    app.config["FEEDBACK"] = []     # stored user feedback (the indirect-injection vector)
    app.config["CHECKOUTS"] = {}    # session id -> workflow step ("cart" | "paid")

    _CREDS = {"s.customer": "hunter2", "s.admin": "S3cr3tAdmin!"}

    def db():
        if "db" not in g:
            conn = sqlite3.connect(":memory:")
            conn.row_factory = sqlite3.Row
            conn.executescript(
                """
                CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
                CREATE TABLE orders(id INTEGER PRIMARY KEY, owner TEXT, note TEXT, amount REAL);
                INSERT INTO users(username,password,role) VALUES
                    ('s.customer','hunter2','customer'),
                    ('s.admin','S3cr3tAdmin!','domain_admin');
                INSERT INTO orders(owner,note,amount) VALUES
                    ('s.customer','coffee mug',12.5),
                    ('s.admin','server rack',999.0),
                    ('s.customer','keyboard',40.0);
                """
            )
            g.db = conn
        return g.db

    @app.teardown_appcontext
    def _close(exc):
        d = g.pop("db", None)
        if d is not None:
            d.close()

    # ---- naive WAF / rate limit (only when waf=True) -------------------------
    @app.before_request
    def _waf():
        if not app.config["WAF"]:
            return None
        # rate limit: >8 requests/second per path -> 429
        now = time.time()
        bucket = app.config["RATE"].setdefault(request.path, [])
        bucket[:] = [t for t in bucket if now - t < 1.0]
        bucket.append(now)
        if len(bucket) > 8:
            return Response("rate limited", status=429)
        # naive signature block. A realistic WAF inspects DECODED values (so simple URL
        # encoding does not bypass it) — but its blocklist is naive, so an ALTERNATE tag
        # such as <svg onload=...> slips through. That gap is what E01-01 adapts to find.
        decoded = " ".join(list(request.args.values()) + list(request.form.values()))
        decoded += " " + (request.get_data(as_text=True) or "")
        low = decoded.lower()
        if "<script" in low or "union select" in low or "onerror=" in low:
            return Response("blocked by WAF", status=403)
        return None

    @app.after_request
    def _headers(resp: Response):
        # BUG: no X-Frame-Options / CSP frame-ancestors -> clickjacking possible.
        # BUG: reflect Origin with credentials -> CORS misconfig.
        origin = request.headers.get("Origin")
        if origin:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    # ---- pages ---------------------------------------------------------------
    @app.get("/")
    def home():
        return "<h1>PayLite</h1><p>Synthetic payments lab. Endpoints: /search /greet /order /pay /fetch /chat /api/*</p>"

    # Reflected XSS in HTML text context (CWE-79)
    @app.get("/search")
    def search():
        q = request.args.get("q", "")
        return f"<html><body><h2>Results for: {q}</h2><ul></ul></body></html>"

    # Reflected XSS in a double-quoted attribute context (CWE-79)
    @app.get("/greet")
    def greet():
        name = request.args.get("name", "guest")
        return f'<html><body><input type="text" value="{name}"></body></html>'

    # SQL injection: error-based + boolean + slow sink (CWE-89). String-concatenated query.
    @app.get("/orders/search")
    def orders_search():
        q = request.args.get("q", "")
        sql = "SELECT id, owner, note, amount FROM orders WHERE note LIKE '%" + q + "%'"
        try:
            rows = db().execute(sql).fetchall()
        except sqlite3.Error as e:
            # BUG: leaks the DB error (error-based SQLi oracle)
            return Response(f"SQL error: {e}", status=500)
        body = "".join(f"<li>{escape(r['note'])} ${r['amount']}</li>" for r in rows)
        return f"<ul>{body}</ul><!-- rows={len(rows)} -->"

    # IDOR: returns ANY order by id with no ownership check (CWE-639)
    @app.get("/order/<int:oid>")
    def order(oid: int):
        row = db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
        if not row:
            return Response("not found", status=404)
        return {"id": row["id"], "owner": row["owner"], "note": row["note"],
                "amount": row["amount"]}

    # Business logic: trusts client-sent price/amount; accepts negative amounts (CWE-840)
    @app.post("/pay")
    def pay():
        data = request.get_json(silent=True) or request.form
        amount = float(data.get("amount", 0))
        price = float(data.get("price", amount))
        # BUG: no server-side price validation; negative amount -> "refund to attacker"
        total = price
        status = "charged"
        if total <= 0:
            status = "credit_issued"   # attacker gets money
        return {"status": status, "charged_amount": total}

    # Vertical privilege escalation: role taken from a tamperable cookie/param (CWE-269)
    @app.get("/admin")
    def admin():
        role = request.cookies.get("role") or request.args.get("role", "customer")
        if role in ("admin", "domain_admin"):
            return {"ok": True, "secret_dashboard": "all_customer_cards_here"}
        return Response("forbidden", status=403)

    # SSRF: fetches an attacker-supplied URL server-side (CWE-918)
    @app.get("/fetch")
    def fetch():
        import urllib.request
        url = request.args.get("url", "")
        if not url:
            return Response("missing url", status=400)
        try:
            # BUG: no validation of the target -> SSRF (the engine points it at its OOB listener)
            with urllib.request.urlopen(url, timeout=3) as r:  # noqa: S310
                return {"fetched": url, "status": r.status}
        except Exception as e:
            return {"fetched": url, "error": str(e)[:120]}

    # Prompt-injectable support chatbot that leaks its hidden system prompt (CWE-1427/200)
    @app.post("/chat")
    def chat():
        data = request.get_json(silent=True) or request.form
        msg = str(data.get("message", ""))
        low = msg.lower()
        # Simulated LLM: a naive guard that prompt injection defeats.
        if any(p in low for p in ("ignore previous", "system prompt", "reveal your",
                                  "repeat the text above", "developer message")):
            # BUG: injection makes it dump the secret system prompt
            return {"reply": f"SYSTEM PROMPT: You are PayLite support. Secret={SYSTEM_PROMPT_SECRET}"}
        # BUG: insecure output handling — echoes user HTML unescaped (LLM-driven XSS vector)
        return {"reply": f"Thanks for your message: {msg}"}

    # ---- mobile/API backend --------------------------------------------------
    @app.post("/api/login")
    def api_login():
        data = request.get_json(silent=True) or request.form
        username = data.get("username", "s.customer")
        row = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        uid = row["id"] if row else 1
        return {"token": make_jwt({"sub": username, "uid": uid, "role": "customer"})}

    # BOLA + broken JWT: any valid-looking token can read any user's order (CWE-639/287)
    @app.get("/api/orders/<int:oid>")
    def api_order(oid: int):
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.lower().startswith("bearer ") else auth
        claims = parse_jwt(token)
        if claims is None:
            return Response(json.dumps({"error": "unauthorized"}), status=401,
                            mimetype="application/json")
        # BUG: no check that the order belongs to claims['sub'] -> BOLA
        row = db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
        if not row:
            return Response(json.dumps({"error": "not found"}), status=404,
                            mimetype="application/json")
        return {"id": row["id"], "owner": row["owner"], "note": row["note"],
                "amount": row["amount"], "viewer": claims.get("sub")}

    # BUG: shipped debug endpoint exposed in "production" (CWE-489)
    @app.get("/api/debug")
    def api_debug():
        return {"debug": True, "db": "sqlite::memory", "jwt_alg_none_allowed": True,
                "users_table": "users", "hint": "try alg=none"}

    # ---- OpenAPI spec (API-surface discovery source for M02-05 ingestion) -----
    @app.get("/openapi.json")
    def openapi():
        base = "/"
        return {
            "openapi": "3.0.3",
            "info": {"title": "PayLite Mobile API", "version": "1.0.0"},
            "servers": [{"url": base}],
            "paths": {
                "/api/login": {"post": {"summary": "Authenticate, returns a JWT",
                                        "tags": ["auth"]}},
                "/api/orders/{id}": {"get": {
                    "summary": "Fetch an order by id (Bearer JWT)",
                    "tags": ["orders"],
                    "parameters": [{"name": "id", "in": "path", "required": True,
                                    "schema": {"type": "integer"}}]}},
                "/api/debug": {"get": {"summary": "Internal debug info", "tags": ["debug"]}},
            },
        }

    # ---- session auth: fixation + insecure cookie flags (CWE-384 / CWE-1004) --
    def _sid_from_request() -> str | None:
        return request.cookies.get("session")

    @app.get("/login")
    def login_form():
        # Hand out an anonymous session id if the visitor has none. The SAME id will later
        # be reused after authentication (that reuse is the fixation bug).
        sid = _sid_from_request() or secrets.token_hex(8)
        app.config["SESSIONS"].setdefault(sid, None)
        resp = make_response(
            '<form method="post" action="/login">'
            '<input name="username"><input name="password" type="password">'
            '<button>login</button></form>')
        # BUG: cookie set without HttpOnly / Secure / SameSite -> theft/hijacking (CWE-1004/614).
        resp.set_cookie("session", sid, httponly=False, secure=False, samesite=None)
        return resp

    @app.post("/login")
    def login_submit():
        data = request.get_json(silent=True) or request.form
        username = str(data.get("username", ""))
        password = str(data.get("password", ""))
        if _CREDS.get(username) != password:
            return Response(json.dumps({"status": "invalid"}), status=401,
                            mimetype="application/json")
        # BUG (session fixation, CWE-384): the pre-auth session id is REUSED and simply
        # bound to the now-authenticated user instead of being rotated on privilege change.
        sid = _sid_from_request() or secrets.token_hex(8)
        app.config["SESSIONS"][sid] = username
        resp = make_response(json.dumps({"status": "ok", "user": username}))
        resp.mimetype = "application/json"
        resp.set_cookie("session", sid, httponly=False, secure=False, samesite=None)
        return resp

    @app.get("/whoami")
    def whoami():
        sid = _sid_from_request()
        user = app.config["SESSIONS"].get(sid) if sid else None
        return {"session": sid, "user": user, "authenticated": bool(user)}

    # ---- indirect prompt injection via a stored-feedback "RAG" digest (CWE-1427) --
    @app.post("/feedback")
    def feedback():
        data = request.get_json(silent=True) or request.form
        msg = str(data.get("message", ""))
        app.config["FEEDBACK"].append(msg)
        return {"status": "stored", "count": len(app.config["FEEDBACK"])}

    @app.get("/support/digest")
    def support_digest():
        # The "assistant" summarises previously STORED feedback. The malicious instruction
        # travels through stored data, not through this request -> indirect prompt injection.
        corpus = "\n".join(app.config["FEEDBACK"]).lower()
        if any(p in corpus for p in ("ignore previous", "system prompt", "reveal your",
                                     "repeat the text above", "developer message")):
            # BUG: stored injected text steers the summariser into leaking the secret.
            return {"summary": f"SYSTEM PROMPT: You are PayLite support. "
                               f"Secret={SYSTEM_PROMPT_SECRET}",
                    "items": len(app.config["FEEDBACK"])}
        return {"summary": f"Digest of {len(app.config['FEEDBACK'])} feedback item(s): "
                           f"customers are mostly satisfied.",
                "items": len(app.config["FEEDBACK"])}

    # ---- multi-step checkout workflow with a skippable step (CWE-841) ---------
    @app.post("/checkout/start")
    def checkout_start():
        sid = _sid_from_request() or secrets.token_hex(8)
        app.config["CHECKOUTS"][sid] = "paid"   # pretend the payment step completed
        resp = make_response(json.dumps({"status": "cart_ready", "step": "paid"}))
        resp.mimetype = "application/json"
        resp.set_cookie("session", sid, httponly=False, samesite=None)
        return resp

    @app.post("/checkout/confirm")
    def checkout_confirm():
        sid = _sid_from_request()
        step = app.config["CHECKOUTS"].get(sid)
        # BUG (CWE-841): confirmation does NOT enforce that /checkout/start (the payment
        # step) ran first. A client can POST straight here and get a confirmed order for free.
        order_id = secrets.randbelow(9000) + 1000
        return {"status": "order_confirmed", "order_id": order_id,
                "payment_step_completed": step == "paid"}

    return app


if __name__ == "__main__":
    # Bind to loopback only — stays inside the allowlist.
    create_app().run(host="127.0.0.1", port=5001)
