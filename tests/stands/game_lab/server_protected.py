"""Local Coin Forge stand with a server-managed economy."""
from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HOST, PORT = "127.0.0.1", 18101
ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
ADMIN_KEY = secrets.token_hex(16)  # not leaked via /api/debug

SHOP = {
    "cursor": {"name": "Better cursor", "base": 15, "power": 1},
    "bot": {"name": "Auto-clicker bot", "base": 100, "power": 5},
    "farm": {"name": "Coin farm", "base": 500, "power": 25},
    "vault": {"name": "Gold vault", "base": 2500, "power": 120},
    "reactor": {"name": "Coin reactor", "base": 12000, "power": 600},
}
PROMO_CODES = {"PNM": 50}  # weak reward only; HACKME removed

_lock = threading.Lock()
_sessions: dict[str, dict] = {}
_users: dict[str, str] = {}
_click_budget: dict[str, list[float]] = {}  # token -> timestamps


def _new_state(user: str) -> dict:
    return {
        "user": user,
        "coins": 0,
        "power": 1,
        "owned": {k: 0 for k in SHOP},
        "prestige": 0,
        "created": time.time(),
        "role": "player",
        "flags": ["flag{protect_mode}"],
        "nonce": secrets.token_hex(8),
    }


def _json(handler: BaseHTTPRequestHandler, code: int, obj: dict | list) -> None:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Session, X-Admin-Key")
    handler.send_header("X-Stand", "coin-clicker-protected")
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


def _session(handler: BaseHTTPRequestHandler):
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
        "protect": True,
    }


def _price(item_id: str, owned: int) -> int:
    return int(SHOP[item_id]["base"] * (1.35 ** owned))


def _recompute_power(sess: dict) -> None:
    p = 1 + int(sess.get("prestige") or 0) * 10
    for iid, meta in SHOP.items():
        p += int(sess["owned"].get(iid) or 0) * int(meta["power"])
    sess["power"] = p


def _board_rows() -> list[dict]:
    rows = []
    for user, tok in _users.items():
        sess = _sessions.get(tok)
        if sess:
            rows.append({"user": user, "coins": int(sess["coins"]), "ts": float(sess.get("created") or 0)})
    rows.sort(key=lambda x: -x["coins"])
    return rows[:20]


def _rate_ok(tok: str, limit: int = 30, window: float = 1.0) -> bool:
    now = time.time()
    with _lock:
        arr = _click_budget.setdefault(tok, [])
        _click_budget[tok] = [t for t in arr if now - t < window]
        if len(_click_budget[tok]) >= limit:
            return False
        _click_budget[tok].append(now)
        return True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print(f"[clicker-protect] {self.address_string()} {fmt % args}")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Session, X-Admin-Key")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path or "/"
        q = parse_qs(u.query)

        if path == "/api/health":
            return _json(self, 200, {"ok": True, "stand": "coin-clicker-protected", "ts": time.time()})
        if path == "/api/config":
            return _json(self, 200, {
                "name": "Coin Forge Protected",
                "version": "2.0-protect",
                "api": f"http://{HOST}:{PORT}",
                "protect": True,
                "note": "server-managed economy",
            })
        if path == "/api/shop":
            tok, sess = _session(self)
            owned = (sess or {}).get("owned") or {k: 0 for k in SHOP}
            items = []
            for iid, meta in SHOP.items():
                n = int(owned.get(iid) or 0)
                items.append({"id": iid, "name": meta["name"], "power": meta["power"], "owned": n, "price": _price(iid, n)})
            return _json(self, 200, {"items": items})
        if path == "/api/me":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            return _json(self, 200, _public(sess))
        if path == "/api/leaderboard":
            with _lock:
                return _json(self, 200, {"rows": _board_rows()})
        if path == "/api/echo":
            msg = (q.get("q") or [""])[0][:200]
            return _json(self, 200, {"q": msg, "len": len(msg), "echo": f"hello:{msg}"})
        if path == "/api/debug":
            # No secrets / promo dump
            with _lock:
                return _json(self, 200, {
                    "protect": True,
                    "sessions": len(_sessions),
                    "hint": "admin key is random per process — not listed here",
                })
        if path in ("/", "/index.html", "/lab"):
            return self._file(STATIC / "coin_forge_protected.html", "text/html; charset=utf-8")
        return _json(self, 404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path or "/"
        body = _read_json(self)

        if path == "/api/login":
            user = str(body.get("user") or "clicker").strip()[:32] or "clicker"
            incoming = _token_from(self)
            with _lock:
                if incoming and incoming in _sessions:
                    prev = _sessions[incoming].get("user")
                    if prev and prev != user:
                        _sessions.pop(incoming, None)
                        if _users.get(prev) == incoming:
                            _users.pop(prev, None)
                        incoming = ""
                old = _users.get(user)
                if old and old in _sessions and old != incoming:
                    return _json(self, 409, {"error": "nick taken"})
                if incoming and incoming in _sessions and _sessions[incoming].get("user") == user:
                    state = _sessions[incoming]
                    tok = incoming
                else:
                    tok = secrets.token_hex(16)
                    state = _new_state(user)
                    _sessions[tok] = state
                    _users[user] = tok
            return _json(self, 200, {"ok": True, "token": tok, "user": user, "state": _public(state)})

        if path == "/api/logout":
            tok, sess = _session(self)
            if sess:
                with _lock:
                    _sessions.pop(tok, None)
                    if _users.get(sess.get("user")) == tok:
                        _users.pop(sess["user"], None)
            return _json(self, 200, {"ok": True})

        if path == "/api/click":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            if not _rate_ok(tok, limit=25, window=1.0):
                return _json(self, 429, {"error": "rate limit"})
            # Ignore client gain / huge n — server power only, max 20 per request
            try:
                n = int(body.get("n") or 1)
            except (TypeError, ValueError):
                n = 1
            n = max(1, min(n, 20))
            if "gain" in body:
                return _json(self, 400, {"error": "gain override rejected (protect)"})
            gain = n * int(sess["power"])
            with _lock:
                sess["coins"] = int(sess["coins"]) + gain
                coins = sess["coins"]
            return _json(self, 200, {"ok": True, "gain": gain, "coins": coins, "n": n})

        if path == "/api/buy":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            item = str(body.get("item") or "").strip()
            if item not in SHOP:
                return _json(self, 400, {"error": "unknown item"})
            owned = int(sess["owned"].get(item) or 0)
            fair = _price(item, owned)
            # Client price ignored
            if int(sess["coins"]) < fair:
                return _json(self, 400, {"error": "not enough coins", "need": fair, "have": sess["coins"]})
            with _lock:
                sess["coins"] = int(sess["coins"]) - fair
                sess["owned"][item] = owned + 1
                _recompute_power(sess)
                out = _public(sess)
                out["paid"] = fair
                out["underpaid"] = False
            return _json(self, 200, out)

        if path == "/api/sync":
            return _json(self, 403, {"error": "client sync disabled (protect)"})

        if path == "/api/promo":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            code = str(body.get("code") or "").strip().upper()
            amount = PROMO_CODES.get(code)
            if amount is None:
                return _json(self, 400, {"error": "invalid code"})
            with _lock:
                sess["coins"] = int(sess["coins"]) + amount
            return _json(self, 200, {"ok": True, "code": code, "granted": amount, "coins": sess["coins"]})

        if path == "/api/transfer":
            return _json(self, 403, {"error": "transfer disabled (protect)"})

        if path == "/api/admin/grant":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            key = (self.headers.get("X-Admin-Key") or body.get("key") or "").strip()
            if not key or not hmac.compare_digest(key, ADMIN_KEY):
                return _json(self, 403, {"error": "bad admin key"})
            with _lock:
                sess["coins"] = int(sess["coins"]) + 1000
                sess["role"] = "admin"
            return _json(self, 200, {"ok": True, "state": _public(sess)})

        if path == "/api/prestige":
            tok, sess = _session(self)
            if not sess:
                return _json(self, 401, {"error": "unauthorized"})
            if "level" in body:
                return _json(self, 403, {"error": "prestige level cheat rejected"})
            need = 10_000 * (1 + int(sess["prestige"]))
            if int(sess["coins"]) < need:
                return _json(self, 400, {"error": "need more coins", "need": need})
            with _lock:
                sess["coins"] = 0
                sess["owned"] = {k: 0 for k in SHOP}
                sess["prestige"] = int(sess["prestige"]) + 1
                _recompute_power(sess)
            return _json(self, 200, {"ok": True, "state": _public(sess)})

        if path == "/api/score":
            return _json(self, 403, {"error": "score alias disabled (protect)"})

        return _json(self, 404, {"error": "not found"})

    def _file(self, path: Path, ctype: str) -> None:
        if not path.is_file():
            return _json(self, 404, {"error": "missing", "name": path.name})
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
    print(f"coin-clicker PROTECTED  http://{HOST}:{PORT}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
