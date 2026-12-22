"""Basic local OAST service + API."""
from __future__ import annotations

import os
import sys
import threading
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("PNM_AUTOSTART_PROXY", "0")


def test_oast_hit_local():
    from pnm.weblab.oast import OastService

    svc = OastService(host="127.0.0.1", port=0)
    # bind ephemeral
    sock = __import__("socket").socket()
    sock.bind(("127.0.0.1", 0))
    svc.port = sock.getsockname()[1]
    sock.close()
    rep = svc.start()
    assert rep.get("ok") is True
    try:
        token = svc.new_id("t")["token"]
        url = f"http://127.0.0.1:{svc.port}/{token}?x=1"
        with urllib.request.urlopen(url, timeout=3) as resp:
            assert resp.status == 200
        hits = svc.hits()
        assert any(h.get("token") == token for h in hits)
    finally:
        svc.stop()


def test_oast_api_new_id():
    from fastapi.testclient import TestClient
    from pnm.app.main import create_app

    client = TestClient(create_app())
    started = client.post("/api/oast/start")
    assert started.status_code == 200
    nid = client.post("/api/oast/new-id", json={}).json()
    assert nid.get("url")
    assert nid.get("token")
    status = client.get("/api/oast/status").json()
    assert status.get("running") is True


if __name__ == "__main__":
    test_oast_hit_local()
    test_oast_api_new_id()
    print("ok")