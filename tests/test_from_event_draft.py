from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.app.routes.httpclient import build_draft


def test_local_http_post():
    raw = (
        "POST /api/demo HTTP/1.1\r\n"
        "Content-Type: application/json\r\n"
        "Host: 127.0.0.1:36234\r\n"
        "\r\n"
        '{"count":1}'
    )
    d = build_draft(
        host="127.0.0.1",
        path="/api/demo",
        method="POST",
        payload_text=raw,
        port=36234,
        proto="HTTP",
        event_id="e1",
    )
    assert d["method"] == "POST"
    assert d["url"] == "http://127.0.0.1:36234/api/demo"
    assert d["body"] == '{"count":1}'
    assert "Host" not in d["headers"] and "host" not in d["headers"]
    assert d["headers"].get("Content-Type") == "application/json"


if __name__ == "__main__":
    test_local_http_post()
    print("ok", build_draft(host="127.0.0.1", path="/api/x", method="GET", port=80, proto="HTTP"))
