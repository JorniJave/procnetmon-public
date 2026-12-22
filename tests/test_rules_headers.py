import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.core.mitm.proxy import HttpMessage  # noqa: E402
from pnm.core.mitm.rules import Rule  # noqa: E402


def test_set_header():
    msg = HttpMessage(is_request=True)
    msg.method = "GET"
    msg.path = "/"
    msg.headers = [("Cookie", "a=1")]
    r = Rule(enable=True, action="set-header", pattern="X-Lab", value="probe")
    assert r.apply(msg) == "changed"
    assert msg.get_header("X-Lab") == "probe"
    assert msg.get_header("Cookie") == "a=1"


def test_remove_header():
    msg = HttpMessage(is_request=True)
    msg.headers = [("Cookie", "a=1"), ("X-Trace", "yes")]
    r = Rule(enable=True, action="remove-header", pattern="X-Trace")
    assert r.apply(msg) == "changed"
    assert msg.get_header("X-Trace") == ""
    assert msg.get_header("Cookie") == "a=1"


def test_add_query():
    msg = HttpMessage(is_request=True)
    msg.path = "/api?foo=1"
    r = Rule(enable=True, action="add-query", pattern="bar", value="2")
    assert r.apply(msg) == "changed"
    assert "bar=2" in msg.path
    assert "foo=1" in msg.path


if __name__ == "__main__":
    test_set_header()
    test_remove_header()
    test_add_query()
    print("test_rules_headers OK")