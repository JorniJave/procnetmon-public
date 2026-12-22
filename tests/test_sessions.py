"""API smoke for named sessions."""
from __future__ import annotations

import os
import sys

from fastapi.testclient import TestClient

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from pnm.app.main import create_app  # noqa: E402


def test_sessions_crud():
    app = create_app()
    client = TestClient(app)
    save = client.post("/api/sessions", json={
        "name": "ui-test",
        "pid": 4242,
        "ports": [443, 80],
        "notes": "pytest",
        "rules_snapshot": [],
        "monitor": {"preset": "lab"},
    })
    assert save.status_code == 200, save.text
    sid = save.json()["session"]["id"]
    lst = client.get("/api/sessions")
    assert any(r["id"] == sid for r in lst.json()["sessions"])
    loaded = client.post(f"/api/sessions/{sid}/load")
    assert loaded.status_code == 200
    assert loaded.json()["session"]["name"] == "ui-test"
    assert client.delete(f"/api/sessions/{sid}").status_code == 200