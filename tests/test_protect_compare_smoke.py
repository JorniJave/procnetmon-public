"""Compare open (:18100) vs protected (:18101) clicker stands."""
from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPEN = ROOT / "tests" / "stands" / "game_lab" / "server.py"
PROT = ROOT / "tests" / "stands" / "game_lab" / "server_protected.py"


def _json(base: str, method: str, path: str, body=None, token="", headers=None):
    data = None
    hdrs = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"error": raw}


def _wait(base: str):
    for _ in range(40):
        try:
            c, j = _json(base, "GET", "/api/health")
            if c == 200 and j.get("ok"):
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise AssertionError("server down " + base)


def test_open_vs_protected():
    p1 = subprocess.Popen([sys.executable, str(OPEN)], cwd=str(ROOT),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p2 = subprocess.Popen([sys.executable, str(PROT)], cwd=str(ROOT),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait("http://127.0.0.1:18100")
        _wait("http://127.0.0.1:18101")

        _, lo = _json("http://127.0.0.1:18100", "POST", "/api/login", {"user": "atk_open"})
        _, lp = _json("http://127.0.0.1:18101", "POST", "/api/login", {"user": "atk_prot"})
        to, tp = lo["token"], lp["token"]

        # gain override: open accepts, protect rejects
        co, jo = _json("http://127.0.0.1:18100", "POST", "/api/click", {"n": 1, "gain": 99999}, to)
        cp, jp = _json("http://127.0.0.1:18101", "POST", "/api/click", {"n": 1, "gain": 99999}, tp)
        assert co == 200 and jo.get("coins", 0) >= 99999
        assert cp == 400 and "protect" in str(jp.get("error", "")).lower()

        # sync: open ok, protect 403
        so, _ = _json("http://127.0.0.1:18100", "POST", "/api/sync", {"coins": 777}, to)
        sp, _ = _json("http://127.0.0.1:18101", "POST", "/api/sync", {"coins": 777}, tp)
        assert so == 200
        assert sp == 403

        # underpay: open underpaid, protect fair-only
        # give open coins via sync already; protect needs clicks
        for _ in range(5):
            _json("http://127.0.0.1:18101", "POST", "/api/click", {"n": 20}, tp)
        bo, jo2 = _json("http://127.0.0.1:18100", "POST", "/api/buy", {"item": "cursor", "price": 1}, to)
        bp, jp2 = _json("http://127.0.0.1:18101", "POST", "/api/buy", {"item": "cursor", "price": 1}, tp)
        assert bo == 200 and jo2.get("underpaid") is True
        # protect either buys at fair or rejects not enough — never underpaid
        assert jp2.get("underpaid") is not True

        print("ok open vs protected")
    finally:
        for p in (p1, p2):
            p.terminate()
            try:
                p.wait(timeout=2)
            except Exception:
                p.kill()


if __name__ == "__main__":
    test_open_vs_protected()
    print("ALL OK")
