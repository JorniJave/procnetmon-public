"""Smoke: coin-clicker lab APIs (hackable endpoints)."""
from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "tests" / "stands" / "game_lab" / "server.py"
BASE = "http://127.0.0.1:18100"


def _json(method: str, path: str, body: dict | None = None, token: str = "",
          headers: dict | None = None) -> dict:
    data = None
    hdrs = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(BASE + path, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=3) as r:
        return json.loads(r.read().decode("utf-8"))


def test_game_lab_api_flow():
    proc = subprocess.Popen(
        [sys.executable, str(SERVER)],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ok = False
        for _ in range(40):
            try:
                if _json("GET", "/api/health").get("ok"):
                    ok = True
                    break
            except Exception:
                time.sleep(0.1)
        assert ok, "clicker server did not start"

        cfg = _json("GET", "/api/config")
        assert "Clicker" in str(cfg.get("name") or "") or "Coin" in str(cfg.get("name") or "")

        login = _json("POST", "/api/login", {"user": "smokepilot", "password": "ignored"})
        tok = login.get("token") or ""
        assert tok
        me = _json("GET", "/api/me", token=tok)
        assert me.get("user") == "smokepilot"

        # click with inflated n
        cl = _json("POST", "/api/click", {"n": 10}, token=tok)
        assert cl.get("ok") and cl.get("coins") >= 10

        # underpay buy
        buy = _json("POST", "/api/buy", {"item": "cursor", "price": 1}, token=tok)
        assert buy.get("underpaid") is True
        assert int(buy.get("owned", {}).get("cursor") or 0) >= 1

        # sync trust
        syn = _json("POST", "/api/sync", {"coins": 12345}, token=tok)
        assert syn.get("state", {}).get("coins") == 12345

        # promo from debug leak surface
        dbg = _json("GET", "/api/debug")
        assert "HACKME" in (dbg.get("promo_codes") or [])
        assert dbg.get("admin_key") == "lab-admin-key"

        pr = _json("POST", "/api/promo", {"code": "PNM"}, token=tok)
        assert pr.get("ok") and pr.get("granted") == 250

        # admin grant
        adm = _json(
            "POST", "/api/admin/grant", {"coins": 100},
            token=tok, headers={"X-Admin-Key": "lab-admin-key"},
        )
        assert adm.get("ok")
        assert "flag{admin_grant}" in (adm.get("state", {}).get("flags") or [])

        # legacy score alias
        sc = _json("POST", "/api/score", {"score": 42}, token=tok)
        assert sc.get("ok")

        board = _json("GET", "/api/leaderboard")
        rows = board.get("rows") or []
        assert any(r.get("user") == "smokepilot" for r in rows)
        # one nick → one board row (no click-history spam)
        assert sum(1 for r in rows if r.get("user") == "smokepilot") == 1

        # unique nick
        try:
            _json("POST", "/api/login", {"user": "smokepilot"})
            raise AssertionError("expected nick taken")
        except urllib.error.HTTPError as e:
            assert e.code == 409

        with urllib.request.urlopen(BASE + "/", timeout=3) as r:
            html = r.read().decode("utf-8", "replace")
        assert "Coin Forge" in html
        print("ok coin-clicker smoke")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    test_game_lab_api_flow()
    print("ALL OK")
