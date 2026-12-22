import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.core.mitm.rules import Rule, _match_host  # noqa: E402


def test_exact_and_subdomain():
    assert _match_host("example.com", "example.com")
    assert _match_host("example.com", "a.example.com")
    assert not _match_host("example.com", "notexample.com")
    assert not _match_host("example.com", "example.com.evil")


def test_no_accidental_substring():
    assert not _match_host("api", "myapi.cdn.net")
    assert _match_host("contains:api", "myapi.cdn.net")


def test_wildcard():
    assert _match_host("*.cdn.net", "x.cdn.net")
    assert _match_host("*.cdn.net", "cdn.net")
    assert not _match_host("*.cdn.net", "cdn.net.evil")


def test_drop_rule_host_scope():
    r = Rule(enable=True, host="evil.com", action="drop", direction="request")
    assert r.matches("request", "evil.com", "/", "GET")
    assert r.matches("request", "a.evil.com", "/", "GET")
    assert not r.matches("request", "good.com", "/", "GET")


if __name__ == "__main__":
    test_exact_and_subdomain()
    test_no_accidental_substring()
    test_wildcard()
    test_drop_rule_host_scope()
    print("test_rules_host OK")
