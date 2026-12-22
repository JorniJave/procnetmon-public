"""Basic SiteMap store + API."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("PNM_AUTOSTART_PROXY", "0")


def test_sitemap_ingest_and_tree():
    from pnm.weblab.sitemap import SiteMapStore

    sm = SiteMapStore()
    sm.clear()
    assert sm.ingest_event({
        "kind": "http", "dir": "C→S", "method": "GET",
        "host": "Example.COM", "path": "/api/v1/users",
        "proto": "HTTPS",
    })
    assert not sm.ingest_event({"kind": "http", "dir": "S→C", "method": "GET", "host": "x", "path": "/"})
    assert not sm.ingest_event({"kind": "http", "dir": "C→S", "method": "CONNECT", "host": "x", "path": ":443"})
    flat = sm.list_flat()
    assert len(flat) == 1
    assert flat[0]["host"] == "example.com"
    tree = sm.tree_for_host("example.com")
    names = [c["name"] for c in tree["children"]]
    assert "api" in names


def test_sitemap_api_clear_add():
    from fastapi.testclient import TestClient
    from pnm.app.main import create_app
    from pnm.weblab.sitemap import site_map

    site_map.clear()
    client = TestClient(create_app())
    resp = client.post("/api/sitemap", json={"action": "add", "host": "lab.local", "path": "/x", "method": "POST"})
    assert resp.status_code == 200
    assert resp.json().get("ok") is True
    snap = client.get("/api/sitemap").json()
    assert snap.get("paths") == 1
    cleared = client.post("/api/sitemap", json={"action": "clear"}).json()
    assert cleared.get("paths") == 0


if __name__ == "__main__":
    test_sitemap_ingest_and_tree()
    test_sitemap_api_clear_add()
    print("ok")