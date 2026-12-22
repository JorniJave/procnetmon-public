"""Smoke: GET /api/monitor/system-net (may be empty on non-Windows CI)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("PNM_AUTOSTART_PROXY", "0")


def test_system_net_list_smoke():
    from fastapi.testclient import TestClient
    from pnm.app.main import create_app

    client = TestClient(create_app())
    resp = client.get("/api/monitor/system-net?limit=50")
    assert resp.status_code == 200
    data = resp.json()
    assert "endpoints" in data
    assert isinstance(data["endpoints"], list)
    assert data["count"] == len(data["endpoints"])
    assert "note" in data


def test_watch_exe_stub_or_list():
    from fastapi.testclient import TestClient
    from pnm.app.main import create_app

    client = TestClient(create_app())
    resp = client.get("/api/watch/exe?limit=10")
    assert resp.status_code == 200
    body = resp.json()
    assert "events" in body
    assert isinstance(body["events"], list)
    assert "file_actions" in body


if __name__ == "__main__":
    test_system_net_list_smoke()
    test_watch_exe_stub_or_list()
    print("ok")