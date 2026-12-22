"""ProcNetMon lab stand — Coin Clicker (intentionally weak APIs).

Bind: http://127.0.0.1:18100
Pages: /  (browser clicker), /lab  (what to hack)
API:   see /lab — client-trusted coins, overbuy, admin grant, promo, transfer IDOR

Authorized lab only. Soft vulns for MITM / Intruder / Monitor practice.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HOST, PORT = "127.0.0.1", 18100
ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"

# Lab "secrets" — intentionally weak / discoverable via traffic
ADMIN_KEY = "lab-admin-key"
PROMO_CODES = {
    "FREE1000": 1000,
    "HACKME": 50_000,
    "PNM": 250,
}

SHOP = {
    "cursor": {"name": "Better cursor", "base": 15, "power": 1},
    "bot": {"name": "Auto-clicker bot", "base": 100, "power": 5},
    "farm": {"name": "Coin farm", "base": 500, "power": 25},
    "vault": {"name": "Gold vault", "base": 2500, "power": 120},
    "reactor": {"name": "Coin reactor", "base": 12000, "power": 600},
}

_lock = threading.Lock()
_sessions: dict[str, dict] = {}  # token -> state
_users: dict[str, str] = {}  # user -> token (unique nick → one session)


def _new_state(user: str) -> dict:
    return {
        "user": user,
        "coins": 0,
        "power": 1,  # coins per click
        "owned": {k: 0 for k in SHOP},
        "prestige": 0,
        "created": time.time(),
        "role": "player",  # "admin" after /api/admin/grant
        "flags": [],
    }


def _json(handler: BaseHTTPRequestHandler, code: int, obj: dict | list) -> None:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Session, X-Admin-Key, X-Debug")
    handler.send_header("X-Stand", "coin-clicker")
    # Soft leak for Scanner / Intercept demos
    handler.send_header("X-Lab-Hint", "try /api/debug and promo HACKME")
    handler.end_headers()
    handler.wfile.write(raw)


def _read_json(handler: BaseHTTPRequestHandler) -> dict:
    n = int(handler.headers.get("Content-Length") or 0)
    if n <= 0:
        return {}
    try:
        return json.loads(handler.rfile.read(n).decode("utf-8", "replace") or "{}")
    except json.JSONDecodeError:
        return {}


def _token_from(handler: BaseHTTPRequestHandler) -> str:
    auth = (handler.headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return (handler.headers.get("X-Session") or "").strip()


def _session(handler: BaseHTTPRequestHandler) -> tuple[str | None, dict | None]:
    tok = _token_from(handler)
    if not tok:
        return None, None
    with _lock:
        return tok, _sessions.get(tok)


def _public(sess: dict) -> dict:
    return {
        "user": sess["user"],
        "coins": int(sess["coins"]),
        "power": int(sess["power"]),
        "owned": dict(sess["owned"]),
        "prestige": int(sess["prestige"]),
        "role": sess.get("role") or "player",
        "flags": list(sess.get("flags") or []),
    }


def _price(item_id: str, owned: int) -> int:
    meta = SHOP[item_id]
    return int(meta["base"] * (1.35 ** owned))


def _recompute_power(sess: dict) -> None:
    p = 1 + int(sess.get("prestige") or 0) * 10
    for iid, meta in SHOP.items():
        p += int(sess["owned"].get(iid) or 0) * int(meta["power"])
    sess["power"] = p


def _board_rows() -> list[dict]:
    """Live board from sessions — no click-history spam store."""
    rows: list[dict] = []
    for user, tok in _users.items():
        sess = _sessions.get(tok)
        if not sess:
            continue
        rows.append({
            "user": user,
            "coins": int(sess.get("coins") or 0),
            "ts": float(sess.get("created") or 0),
        })
    rows.sort(key=lambda x: -int(x.get("coins") or 0))
    return rows[:20]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print(f"[clicker] {self.address_string()} {fmt % args}")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers",
                         "Content-Type, Authorization, X-Session, X-Admin-Key, X-Debug")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path or "/"
        q = parse_qs(u.query)

        if path == "/api/health":
            return _json(self, 200, {"ok": True, "stand": "coin-clicker", "ts": time.time()})

        if path == "/api/config":
            return _json(self, 200, {
                "name": "Coin Forge Clicker",
                "version": "2.0",
                "api": f"http://{HOST}:{PORT}",
                "shop": {k: {"name": v["name"], "base": v["base"], "power": v["power"]} for k, v in SHOP.items()},
                "endpoints": [
                    "/api/login", "/api/me", "/api/click", "/api/buy", "/api/sync",
                    "/api/promo", "/api/transfer", "/api/admin/grant", "/api/debug",
                    "/api/leaderboard", "/api/echo",
                ],
                # Soft leak
                "note": "password not checked; client sync trusted; see X-Lab-Hint",
            })

        if path == "/api/shop":
            tok, sess = _session(self)
            owned = (sess or {}).get("owned") or {k: 0 for k in SHOP}
            items = []
            for iid, meta in SHOP.items():
                n = int(owned.get(iid) or 0)
                items.append({
                    "id": iid,
                    "name": meta["name"],
                    "power": meta["power"],
                    "owned": n,
                    "price": _price(iid, n),
                })
            return _json(self, 200, {"items": items})

        if path == "/api/me":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            return _json(self, 200, _public(sess))

        if path == "/api/leaderboard":
            with _lock:
                top = _board_rows()
            return _json(self, 200, {"rows": top})

        if path == "/api/echo":
            msg = (q.get("q") or [""])[0]
            return _json(self, 200, {"q": msg, "len": len(msg), "echo": f"hello:{msg}"})

        if path == "/api/debug":
            # VULN: dump sessions if X-Debug: 1 (or always for lab)
            dbg = (self.headers.get("X-Debug") or "").strip()
            if dbg not in ("1", "true", "yes", ""):
                # empty also allowed — soft open
                pass
            with _lock:
                dump = {
                    "admin_key_hint": ADMIN_KEY[:4] + "…",
                    "admin_key": ADMIN_KEY,  # intentional leak for lab
                    "promo_codes": list(PROMO_CODES.keys()),
                    "sessions": [
                        {"token": t[:8] + "…", "user": s["user"], "coins": s["coins"], "role": s.get("role")}
                        for t, s in _sessions.items()
                    ],
                    "users": dict(_users),
                }
            return _json(self, 200, dump)

        if path in ("/", "/index.html"):
            return self._file(STATIC / "index.html", "text/html; charset=utf-8")
        if path == "/lab":
            return self._file(STATIC / "lab.html", "text/html; charset=utf-8")
        if path == "/static/game.js":
            return self._file(STATIC / "game.js", "application/javascript; charset=utf-8")
        if path == "/static/style.css":
            return self._file(STATIC / "style.css", "text/css; charset=utf-8")

        return _json(self, 404, {"error": "not found", "path": path})

    def do_POST(self):
        u = urlparse(self.path)
        path = u.path or "/"
        body = _read_json(self)

        if path == "/api/login":
            user = str(body.get("user") or body.get("username") or "clicker").strip()[:32] or "clicker"
            # VULN: password ignored
            _ = body.get("password")
            incoming = _token_from(self)
            with _lock:
                # Switching nick from this client frees the old one
                if incoming and incoming in _sessions:
                    prev_user = _sessions[incoming].get("user")
                    if prev_user and prev_user != user:
                        _sessions.pop(incoming, None)
                        if _users.get(prev_user) == incoming:
                            _users.pop(prev_user, None)
                        incoming = ""

                old = _users.get(user)
                # Unique nick: already taken by another live session
                if old and old in _sessions and old != incoming:
                    return _json(self, 409, {
                        "error": "nick taken",
                        "user": user,
                        "hint": "выбери другой ник или Logout у владельца",
                    })
                # Same token re-login → keep state; else new player
                if incoming and incoming in _sessions and _sessions[incoming].get("user") == user:
                    state = _sessions[incoming]
                    tok = incoming
                else:
                    tok = secrets.token_hex(16)
                    state = _new_state(user)
                    _sessions[tok] = state
                    _users[user] = tok
            return _json(self, 200, {
                "ok": True,
                "token": tok,
                "user": user,
                "state": _public(state),
                "note": "lab login — password not checked; nick unique",
            })

        if path == "/api/logout":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 200, {"ok": True})
            with _lock:
                user = sess.get("user")
                _sessions.pop(tok, None)
                if user and _users.get(user) == tok:
                    _users.pop(user, None)
            return _json(self, 200, {"ok": True})

        if path == "/api/click":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            # VULN: client chooses how many clicks; almost no rate limit
            try:
                n = int(body.get("n") or body.get("clicks") or 1)
            except (TypeError, ValueError):
                n = 1
            n = max(1, min(n, 10_000_000))  # soft cap still huge for Intruder
            gain = n * int(sess["power"])
            # VULN: client can also pass "gain" override
            if "gain" in body:
                try:
                    gain = int(body["gain"])
                except (TypeError, ValueError):
                    pass
            with _lock:
                sess["coins"] = int(sess["coins"]) + max(0, gain)
                coins = sess["coins"]
            return _json(self, 200, {"ok": True, "gain": gain, "coins": coins, "n": n})

        if path == "/api/buy":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            item = str(body.get("item") or body.get("id") or "").strip()
            if item not in SHOP:
                return _json(self, 400, {"error": "unknown item", "shop": list(SHOP)})
            owned = int(sess["owned"].get(item) or 0)
            fair = _price(item, owned)
            # VULN: client may send price=1 and server trusts it
            try:
                paid = int(body["price"]) if "price" in body else fair
            except (TypeError, ValueError):
                paid = fair
            paid = max(0, paid)
            qty = 1
            try:
                qty = max(1, min(int(body.get("qty") or 1), 1000))
            except (TypeError, ValueError):
                qty = 1
            total = paid * qty
            with _lock:
                if int(sess["coins"]) < total:
                    return _json(self, 400, {
                        "error": "not enough coins",
                        "need": total,
                        "have": sess["coins"],
                        "fair_price": fair,
                    })
                sess["coins"] = int(sess["coins"]) - total
                sess["owned"][item] = owned + qty
                _recompute_power(sess)
                out = _public(sess)
                out["paid"] = total
                out["fair_price"] = fair
                out["underpaid"] = paid < fair
            return _json(self, 200, out)

        if path == "/api/sync":
            # VULN: full client trust — set coins/power from body
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            with _lock:
                if "coins" in body:
                    try:
                        sess["coins"] = max(0, int(body["coins"]))
                    except (TypeError, ValueError):
                        pass
                if "power" in body:
                    try:
                        sess["power"] = max(1, int(body["power"]))
                    except (TypeError, ValueError):
                        pass
                if "prestige" in body:
                    try:
                        sess["prestige"] = max(0, int(body["prestige"]))
                    except (TypeError, ValueError):
                        pass
            return _json(self, 200, {"ok": True, "state": _public(sess), "note": "client sync accepted"})

        if path == "/api/promo":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            code = str(body.get("code") or "").strip().upper()
            amount = PROMO_CODES.get(code)
            if amount is None:
                return _json(self, 400, {"error": "invalid code", "hint": "check /api/debug"})
            with _lock:
                sess["coins"] = int(sess["coins"]) + amount
                if "promo:" + code not in sess["flags"]:
                    sess["flags"].append("promo:" + code)
                coins = sess["coins"]
            return _json(self, 200, {"ok": True, "code": code, "granted": amount, "coins": coins})

        if path == "/api/transfer":
            # VULN: IDOR — transfer by username without confirming ownership of source beyond token;
            # also accepts to_token to steal into any session
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            try:
                amount = int(body.get("amount") or 0)
            except (TypeError, ValueError):
                return _json(self, 400, {"error": "bad amount"})
            amount = max(0, amount)
            to_user = str(body.get("to") or body.get("user") or "").strip()
            to_token = str(body.get("to_token") or "").strip()
            with _lock:
                target = None
                if to_token and to_token in _sessions:
                    target = _sessions[to_token]
                elif to_user and to_user in _users:
                    target = _sessions.get(_users[to_user])
                if not target:
                    return _json(self, 404, {"error": "target not found", "users": list(_users.keys())})
                # VULN: no balance check if body.force == true
                force = bool(body.get("force"))
                if not force and int(sess["coins"]) < amount:
                    return _json(self, 400, {"error": "insufficient", "have": sess["coins"]})
                if not force:
                    sess["coins"] = int(sess["coins"]) - amount
                target["coins"] = int(target["coins"]) + amount
                return _json(self, 200, {
                    "ok": True,
                    "from": sess["user"],
                    "to": target["user"],
                    "amount": amount,
                    "forced": force,
                    "from_coins": sess["coins"],
                    "to_coins": target["coins"],
                })

        if path == "/api/admin/grant":
            # VULN: weak admin key (also leaked in /api/debug and response headers hint)
            key = (self.headers.get("X-Admin-Key") or body.get("key") or "").strip()
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            if key != ADMIN_KEY:
                return _json(self, 403, {"error": "bad admin key", "hint": "GET /api/debug"})
            try:
                add = int(body.get("coins") or 1_000_000)
            except (TypeError, ValueError):
                add = 1_000_000
            with _lock:
                sess["coins"] = int(sess["coins"]) + max(0, add)
                sess["role"] = "admin"
                if "flag{admin_grant}" not in sess["flags"]:
                    sess["flags"].append("flag{admin_grant}")
                out = _public(sess)
            return _json(self, 200, {"ok": True, "granted": add, "state": out})

        if path == "/api/prestige":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            # VULN: client can set prestige level directly
            with _lock:
                need = 10_000 * (1 + int(sess["prestige"]))
                if "level" in body:
                    try:
                        sess["prestige"] = max(0, int(body["level"]))
                        _recompute_power(sess)
                        return _json(self, 200, {"ok": True, "cheated": True, "state": _public(sess)})
                    except (TypeError, ValueError):
                        pass
                if int(sess["coins"]) < need:
                    return _json(self, 400, {"error": "need more coins", "need": need})
                sess["coins"] = 0
                sess["owned"] = {k: 0 for k in SHOP}
                sess["prestige"] = int(sess["prestige"]) + 1
                _recompute_power(sess)
                if "flag{prestige}" not in sess["flags"]:
                    sess["flags"].append("flag{prestige}")
            return _json(self, 200, {"ok": True, "state": _public(sess)})

        # legacy alias for old smoke
        if path == "/api/score":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            try:
                score = int(body.get("score") or body.get("coins") or 0)
            except (TypeError, ValueError):
                score = 0
            with _lock:
                sess["coins"] = max(int(sess["coins"]), score)
                best = sess["coins"]
            return _json(self, 200, {"ok": True, "score": score, "best": best, "coins": best})

        return _json(self, 404, {"error": "not found", "path": path})

    def _file(self, path: Path, ctype: str) -> None:
        if not path.is_file():
            return _json(self, 404, {"error": "missing file", "name": path.name})
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def main():
    STATIC.mkdir(parents=True, exist_ok=True)
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"coin-clicker  http://{HOST}:{PORT}/")
    print(f"lab page      http://{HOST}:{PORT}/lab")
    print("Ctrl+C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
