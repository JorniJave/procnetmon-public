import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.app.routes.http_events import filter_http_events  # noqa: E402

SAMPLE = [
    {
        "method": "GET",
        "host": "api.lab",
        "path": "/users",
        "info": "ok",
        "payload_text": "admin=1",
        "http": "HTTP/1.1 200 OK",
    },
    {
        "method": "POST",
        "host": "other.test",
        "path": "/login",
        "info": "created",
        "payload_text": "user=guest",
        "http": "HTTP/1.1 201 Created",
        "status": 201,
    },
    {
        "method": "GET",
        "host": "api.lab",
        "path": "/health",
        "info": "HTTP/1.1 404 Not Found",
        "payload_text": "",
    },
]


def test_filter_method_host_status():
    got = filter_http_events(SAMPLE, method="post")
    assert len(got) == 1
    assert got[0]["path"] == "/login"
    got = filter_http_events(SAMPLE, host="api.lab")
    assert len(got) == 2
    got = filter_http_events(SAMPLE, status="404")
    assert len(got) == 1
    assert got[0]["path"] == "/health"


def test_filter_q_plain_and_regex():
    got = filter_http_events(SAMPLE, q="admin")
    assert len(got) == 1
    got = filter_http_events(SAMPLE, q=r"api\.lab.*users", regex=True)
    assert len(got) == 1
    got = filter_http_events(SAMPLE, q=r"^POST", regex=True)
    assert len(got) == 1


if __name__ == "__main__":
    test_filter_method_host_status()
    test_filter_q_plain_and_regex()
    print("test_http_search OK")