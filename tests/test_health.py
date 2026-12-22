"""Smoke: /api/health via FastAPI TestClient."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("PNM_AUTOSTART_PROXY", "0")


def test_health_ok():
    from fastapi.testclient import TestClient
    from pnm.app.main import create_app

    client = TestClient(create_app())
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data.get("ok") is True
    assert data.get("service") == "procnetmon"
    assert "ui_table_limit" in data
    assert "packets" in data
    assert "http_events" in data


def test_rules_reject_empty_host_drop():
    from fastapi.testclient import TestClient
    from pnm.app.main import create_app

    client = TestClient(create_app())
    bad = {
        "rules": [
            {
                "enable": True,
                "action": "drop",
                "host": "",
                "name": "silence-all",
            }
        ]
    }
    resp = client.put("/api/rules", json=bad)
    assert resp.status_code == 400


if __name__ == "__main__":
    test_health_ok()
    test_rules_reject_empty_host_drop()
    print("ok")
