"""Engagement HTML report smoke (no pytest required)."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from pnm.app import state as S  # noqa: E402
from pnm.app.deps import EVENT_LOCK  # noqa: E402
from pnm.app.main import create_app  # noqa: E402
import pnm.app.routes.sessions as sessions_mod  # noqa: E402


def test_report_html_writes_file(tmp_path=None):
    base = Path(tmp_path) if tmp_path else Path(tempfile.mkdtemp(prefix="pnm-report-"))
    reports = base / "reports"
    old_out = getattr(sessions_mod, "OUT_DIR", None)
    old_rep = getattr(sessions_mod, "REPORTS_DIR", None)
    sessions_mod.OUT_DIR = base
    sessions_mod.REPORTS_DIR = reports
    try:
        with EVENT_LOCK:
            S.http_events.clear()
            S.http_events.append({
                "kind": "http",
                "dir": "C→S",
                "proto": "HTTP",
                "ts": 1.0,
                "exchange_id": 7,
                "method": "GET",
                "host": "lab.local",
                "path": "/api",
                "info": "GET /api",
                "modified": True,
            })
            S.http_events.append({
                "kind": "http",
                "dir": "S→C",
                "proto": "HTTP",
                "ts": 1.1,
                "exchange_id": 7,
                "http": "HTTP/1.1 200 OK",
                "info": "HTTP/1.1 200 OK",
            })

        app = create_app()
        client = TestClient(app)
        r = client.post("/api/sessions/report-html", json={
            "name": "pytest-engagement",
            "notes": "Lab notes for report",
            "exchange_ids": [7],
            "rules": [{"name": "demo", "action": "replace", "host": "lab.local", "path": "/"}],
        })
        assert r.status_code == 200, r.text
        body = r.json()
        out = Path(body["path"])
        assert out.is_file()
        html = out.read_text(encoding="utf-8")
        assert "Lab notes for report" in html
        assert "demo" in html
        assert "Exchange #7" in html
    finally:
        if old_out is not None:
            sessions_mod.OUT_DIR = old_out
        if old_rep is not None:
            sessions_mod.REPORTS_DIR = old_rep


if __name__ == "__main__":
    test_report_html_writes_file()
    print("test_report_html OK")
