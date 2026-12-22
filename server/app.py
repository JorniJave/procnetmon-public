#!/usr/bin/env python3
"""
ProcNetMon telemetry + hidden ops panel (stdlib only — works on Python 3.14).

Security:
  - Obscure admin path (PNM_ADMIN_PATH)
  - Password + HMAC-signed HttpOnly Secure cookie
  - Login rate-limit / lockout
  - Telemetry HMAC-SHA256; bad sig → 404
  - Parameterized SQLite; HTML escaped; size limits
  - No /docs; fail-closed auth; clients fail-open if down
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.parse
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("PNM_DATA", str(ROOT / "data")))
ENV_FILE = Path(os.environ.get("PNM_ENV", str(DATA / ".env")))


def _load_env() -> None:
    if not ENV_FILE.is_file():
        return
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


_load_env()

TELEMETRY_SECRET = os.environ.get("PNM_TELEMETRY_SECRET", "").encode("utf-8")
ADMIN_PATH = re.sub(r"[^a-zA-Z0-9_-]", "", os.environ.get("PNM_ADMIN_PATH", "ops-admin"))[:64]
SESSION_SECRET = os.environ.get("PNM_SESSION_SECRET", secrets.token_hex(32)).encode("utf-8")
ADMIN_PASSWORD = os.environ.get("PNM_ADMIN_PASSWORD", "")
SETUP_FILE = Path(os.environ.get("PNM_SETUP_FILE", "/var/www/html/procnetmon/ProcNetMon-Setup-2.0.3.exe"))
LATEST_FILE = Path(
    os.environ.get(
        "PNM_LATEST_FILE",
        "/var/www/html/procnetmon/latest.json",
    )
)
DB_PATH = Path(os.environ.get("PNM_DB", str(DATA / "pnm.sqlite3")))
BIND = os.environ.get("PNM_BIND", "127.0.0.1")
PORT = int(os.environ.get("PNM_PORT", "8767"))
COOKIE_NAME = "pnm_ops"
MAX_BODY = 64 * 1024
LOGIN_WINDOW = 900
LOGIN_MAX = 8

DATA.mkdir(parents=True, exist_ok=True)


def load_latest() -> dict:
    defaults = {
        "version": "2.0.3",
        "min_version": "2.0.3",
        "force": True,
        "url": "https://procnetmon.xyz/api/v1/dl/setup",
        "notes": "Official build from https://procnetmon.xyz — bundled API, no system Python",
    }
    try:
        if LATEST_FILE.is_file():
            data = json.loads(LATEST_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                out = {**defaults, **data}
                out["version"] = str(out.get("version", ""))[:32]
                out["min_version"] = str(out.get("min_version", out["version"]))[:32]
                out["url"] = str(out.get("url", defaults["url"]))[:300]
                out["notes"] = str(out.get("notes", ""))[:500]
                out["force"] = bool(out.get("force", True))
                if "sha256" in out:
                    out["sha256"] = re.sub(r"[^0-9a-fA-F]", "", str(out["sha256"]))[:64]
                return out
    except Exception:
        pass
    return defaults


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS visits (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL NOT NULL, ip TEXT NOT NULL, path TEXT NOT NULL, ua TEXT, ref TEXT
            );
            CREATE TABLE IF NOT EXISTS downloads (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL NOT NULL, ip TEXT NOT NULL, ua TEXT, file TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS telemetry (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL NOT NULL, kind TEXT NOT NULL, ip TEXT NOT NULL,
              hwid TEXT, app_ver TEXT, os TEXT, cpu TEXT, ram_mb INTEGER,
              message TEXT, detail TEXT
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
              ip TEXT PRIMARY KEY, fails INTEGER NOT NULL, first_ts REAL NOT NULL, lock_until REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_vis_ts ON visits(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_dl_ts ON downloads(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_tel_ts ON telemetry(ts DESC);
            """
        )


init_db()


def _esc(s: Any) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def verify_hmac(body: bytes, sig_hex: str) -> bool:
    if not TELEMETRY_SECRET or not sig_hex or len(sig_hex) > 128:
        return False
    if not re.fullmatch(r"[0-9a-fA-F]+", sig_hex):
        return False
    expect = hmac.new(TELEMETRY_SECRET, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expect.lower(), sig_hex.lower())


def sign_session() -> str:
    payload = f"ops|{int(time.time())}"
    sig = hmac.new(SESSION_SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def check_session(tok: str) -> bool:
    parts = tok.split("|")
    if len(parts) != 3:
        return False
    role, iat_s, sig = parts
    if role != "ops":
        return False
    try:
        iat = int(iat_s)
    except ValueError:
        return False
    if abs(time.time() - iat) > 12 * 3600:
        return False
    expect = hmac.new(SESSION_SECRET, f"{role}|{iat_s}".encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expect, sig)


def login_blocked(ip: str) -> bool:
    with db() as conn:
        row = conn.execute(
            "SELECT fails, first_ts, lock_until FROM login_attempts WHERE ip=?", (ip,)
        ).fetchone()
    if not row:
        return False
    now = time.time()
    if row["lock_until"] > now:
        return True
    if now - row["first_ts"] > LOGIN_WINDOW:
        return False
    return False


def login_fail(ip: str) -> None:
    now = time.time()
    with db() as conn:
        row = conn.execute(
            "SELECT fails, first_ts FROM login_attempts WHERE ip=?", (ip,)
        ).fetchone()
        if not row or now - row["first_ts"] > LOGIN_WINDOW:
            conn.execute(
                "INSERT OR REPLACE INTO login_attempts(ip,fails,first_ts,lock_until) VALUES(?,?,?,?)",
                (ip, 1, now, 0.0),
            )
        else:
            fails = int(row["fails"]) + 1
            lock = now + LOGIN_WINDOW if fails >= LOGIN_MAX else 0.0
            conn.execute(
                "UPDATE login_attempts SET fails=?, lock_until=? WHERE ip=?",
                (fails, lock, ip),
            )


def login_ok(ip: str) -> None:
    with db() as conn:
        conn.execute("DELETE FROM login_attempts WHERE ip=?", (ip,))


def strip_ctrl(s: str, n: int) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)[:n]


class Handler(BaseHTTPRequestHandler):
    server_version = "pnm/1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return  # quiet

    def client_ip(self) -> str:
        xff = self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()[:64]
        return (self.client_address[0] if self.client_address else "0.0.0.0")[:64]

    def send_json(self, code: int, obj: Any) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._sec_headers()
        self.end_headers()
        self.wfile.write(raw)

    def send_html(self, code: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        self._sec_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _sec_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def read_body(self, limit: int = MAX_BODY) -> bytes:
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        if n < 0 or n > limit:
            return b""
        return self.rfile.read(n) if n else b""

    def cookie_get(self, name: str) -> str:
        c = SimpleCookie()
        raw = self.headers.get("Cookie", "")
        try:
            c.load(raw)
        except Exception:
            return ""
        if name in c:
            return c[name].value
        return ""

    def admin_page(self, inner: str, title: str = "ops") -> None:
        html = f"""<!doctype html><html lang="en"><head>
<meta charset="utf-8"/><meta name="robots" content="noindex,nofollow"/>
<title>{_esc(title)}</title>
<style>
body{{font:13px/1.45 ui-monospace,Consolas,monospace;background:#0b0d12;color:#d7dbe6;margin:0;padding:24px}}
a{{color:#e8b84a}} table{{border-collapse:collapse;width:100%;margin:12px 0}}
th,td{{border:1px solid #222836;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-all}}
th{{background:#141821;color:#9aa3b5}} .card{{background:#11141c;border:1px solid #222836;border-radius:10px;padding:16px;max-width:480px}}
input,button{{font:inherit;padding:8px 10px;border-radius:8px;border:1px solid #333;background:#0a0c10;color:#eee}}
button{{cursor:pointer;background:#1a1e28}} .muted{{color:#7a8296}} .err{{color:#e5484d}}
</style></head><body>{inner}</body></html>"""
        self.send_html(200, html)

    def require_admin(self) -> bool:
        tok = self.cookie_get(COOKIE_NAME)
        if not tok or not check_session(tok):
            self.send_response(303)
            self.send_header("Location", f"/{ADMIN_PATH}/login")
            self._sec_headers()
            self.end_headers()
            return False
        return True

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        low = path.lower()
        if any(x in low for x in ("../", "..\\", "%2e%2e", "wp-admin", ".env", "phpmyadmin")):
            self.send_json(404, {"detail": "not found"})
            return

        if path == "/api/v1/health":
            self.send_json(200, {"ok": True, "service": "pnm-telemetry"})
            return

        if path == "/api/v1/latest":
            self.send_json(200, load_latest())
            return

        if path == "/api/v1/dl/setup":
            if not SETUP_FILE.is_file():
                self.send_json(404, {"detail": "setup missing"})
                return
            ip = self.client_ip()
            ua = (self.headers.get("User-Agent") or "")[:300]
            with db() as conn:
                conn.execute(
                    "INSERT INTO downloads(ts,ip,ua,file) VALUES(?,?,?,?)",
                    (time.time(), ip, ua, SETUP_FILE.name),
                )
            # Log then let nginx serve the static file (avoid buffering 80MB in Python)
            self.send_response(302)
            self.send_header("Location", f"/{SETUP_FILE.name}")
            self._sec_headers()
            self.end_headers()
            return

        if path in (f"/{ADMIN_PATH}/login", f"/{ADMIN_PATH}/login/"):
            self.admin_page(
                f"""
                <div class="card">
                  <h1>ops</h1>
                  <form method="post" action="/{ADMIN_PATH}/login">
                    <p><input type="password" name="password" placeholder="password" autocomplete="current-password" required/></p>
                    <p><button type="submit">enter</button></p>
                  </form>
                  <p class="muted">authorized only</p>
                </div>""",
                "login",
            )
            return

        if path in (f"/{ADMIN_PATH}/", f"/{ADMIN_PATH}"):
            if not self.require_admin():
                return
            with db() as conn:
                visits = conn.execute(
                    "SELECT ts,ip,path,ua FROM visits ORDER BY id DESC LIMIT 80"
                ).fetchall()
                dls = conn.execute(
                    "SELECT ts,ip,ua,file FROM downloads ORDER BY id DESC LIMIT 80"
                ).fetchall()
                tels = conn.execute(
                    "SELECT ts,kind,ip,hwid,app_ver,os,cpu,ram_mb,message FROM telemetry ORDER BY id DESC LIMIT 100"
                ).fetchall()

            def rows(rs, cols):
                h = "".join(f"<th>{_esc(c)}</th>" for c in cols)
                body = []
                for r in rs:
                    tds = []
                    for c in cols:
                        v = r[c]
                        if c == "ts":
                            v = datetime.fromtimestamp(float(v), tz=timezone.utc).strftime(
                                "%Y-%m-%d %H:%M:%SZ"
                            )
                        tds.append(f"<td>{_esc(v)}</td>")
                    body.append("<tr>" + "".join(tds) + "</tr>")
                return (
                    f"<table><tr>{h}</tr>"
                    + ("".join(body) or '<tr><td colspan=9 class=muted>empty</td></tr>')
                    + "</table>"
                )

            self.admin_page(
                f"""
                <p><strong>ProcNetMon ops</strong> ·
                  <form style="display:inline" method="post" action="/{ADMIN_PATH}/logout"><button type="submit">logout</button></form>
                </p>
                <h2>Downloads</h2>{rows(dls, ['ts','ip','file','ua'])}
                <h2>Visits</h2>{rows(visits, ['ts','ip','path','ua'])}
                <h2>App telemetry</h2>{rows(tels, ['ts','kind','ip','app_ver','os','cpu','ram_mb','hwid','message'])}
                """
            )
            return

        self.send_json(404, {"detail": "not found"})

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        low = path.lower()
        if any(x in low for x in ("../", "..\\", "%2e%2e", "wp-admin", ".env", "phpmyadmin")):
            self.send_json(404, {"detail": "not found"})
            return

        if path == "/api/v1/visit":
            raw = self.read_body(4096)
            try:
                data = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                data = {}
            pth = str(data.get("path", "/"))[:256]
            pth = re.sub(r"[^\w\-./?#=&%]", "", pth) or "/"
            ip = self.client_ip()
            ua = (self.headers.get("User-Agent") or "")[:300]
            ref = (self.headers.get("Referer") or "")[:300]
            with db() as conn:
                conn.execute(
                    "INSERT INTO visits(ts,ip,path,ua,ref) VALUES(?,?,?,?,?)",
                    (time.time(), ip, pth, ua, ref),
                )
            self.send_json(200, {"ok": True})
            return

        if path == "/api/v1/telemetry":
            raw = self.read_body(MAX_BODY)
            sig = self.headers.get("X-PNM-Sig") or ""
            if not verify_hmac(raw, sig):
                self.send_json(404, {"detail": "not found"})
                return
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self.send_json(400, {"detail": "bad"})
                return
            kind = strip_ctrl(str(data.get("kind", "")).lower(), 32)
            if kind not in ("launch", "error", "heartbeat"):
                self.send_json(400, {"detail": "kind"})
                return
            ip = self.client_ip()
            with db() as conn:
                conn.execute(
                    """INSERT INTO telemetry(ts,kind,ip,hwid,app_ver,os,cpu,ram_mb,message,detail)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (
                        time.time(),
                        kind,
                        ip,
                        strip_ctrl(str(data.get("hwid", "")), 128),
                        strip_ctrl(str(data.get("app_ver", "")), 32),
                        strip_ctrl(str(data.get("os", "")), 256),
                        strip_ctrl(str(data.get("cpu", "")), 256),
                        max(0, min(2_000_000, int(data.get("ram_mb") or 0))),
                        strip_ctrl(str(data.get("message", "")), 2000),
                        strip_ctrl(str(data.get("detail", "")), 8000),
                    ),
                )
            self.send_json(200, {"ok": True})
            return

        if path == f"/{ADMIN_PATH}/login":
            raw = self.read_body(4096)
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            password = (form.get("password") or [""])[0]
            ip = self.client_ip()
            if login_blocked(ip) or len(password) > 256 or not ADMIN_PASSWORD or not hmac.compare_digest(
                password, ADMIN_PASSWORD
            ):
                if not login_blocked(ip):
                    login_fail(ip)
                time.sleep(0.35)
                self.admin_page('<div class="card err">denied</div>', "login")
                return
            login_ok(ip)
            tok = sign_session()
            self.send_response(303)
            self.send_header("Location", f"/{ADMIN_PATH}/")
            self.send_header(
                "Set-Cookie",
                f"{COOKIE_NAME}={tok}; HttpOnly; Secure; SameSite=Strict; Path=/{ADMIN_PATH}; Max-Age={12*3600}",
            )
            self._sec_headers()
            self.end_headers()
            return

        if path == f"/{ADMIN_PATH}/logout":
            self.send_response(303)
            self.send_header("Location", f"/{ADMIN_PATH}/login")
            self.send_header(
                "Set-Cookie",
                f"{COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/{ADMIN_PATH}; Max-Age=0",
            )
            self._sec_headers()
            self.end_headers()
            return

        self.send_json(404, {"detail": "not found"})


def main() -> None:
    httpd = ThreadingHTTPServer((BIND, PORT), Handler)
    print(f"pnm-telemetry on {BIND}:{PORT} admin=/{ADMIN_PATH}/", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
