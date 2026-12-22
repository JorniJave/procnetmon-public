"""Unit tests for HTTP/2 header helpers (no TLS)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    import h2  # noqa: F401
except ImportError:
    h2 = None


def _skip_no_h2():
    if h2 is None:
        raise RuntimeError("hyper-h2 not installed (pip install h2)")


def test_h2_available():
    _skip_no_h2()
    from pnm.core.mitm import http2 as h2mod

    assert h2mod.h2_available() is True


def test_alpn_default_includes_h2():
    _skip_no_h2()
    from pnm.core.mitm.http2 import alpn_protocol_list, http2_negotiation_enabled

    assert http2_negotiation_enabled() is True
    assert alpn_protocol_list() == ["h2", "http/1.1"]


def test_request_headers_roundtrip():
    _skip_no_h2()
    from pnm.core.mitm.http2 import h2_headers_to_http_message, http_message_to_h2_headers
    from pnm.core.mitm.proxy import HttpMessage

    raw = [
        (b":method", b"GET"),
        (b":path", b"/api/foo?q=1"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b"user-agent", b"ProcNetMonTest/1"),
    ]
    msg = h2_headers_to_http_message(raw, is_request=True)
    assert msg.method == "GET"
    assert msg.path == "/api/foo?q=1"
    assert msg.version == "HTTP/2"
    assert msg.get_header("Host") == "example.com"
    msg.set_header("X-Lab", "ok")
    out = http_message_to_h2_headers(msg, is_request=True)
    keys = {k.decode() for k, _ in out}
    assert ":method" in keys
    assert "x-lab" in keys


def test_response_headers_status():
    _skip_no_h2()
    from pnm.core.mitm.http2 import h2_headers_to_http_message

    raw = [(b":status", b"404"), (b"content-type", b"text/plain")]
    msg = h2_headers_to_http_message(raw, is_request=False)
    assert msg.status_code == 404
    assert msg.is_request is False


def test_client_alpn_matches_server():
    _skip_no_h2()
    from pnm.core.mitm.http2 import client_alpn_for_server

    assert client_alpn_for_server("h2") == ["h2", "http/1.1"]
    assert client_alpn_for_server("http/1.1") == ["http/1.1"]
    assert client_alpn_for_server(None) == ["http/1.1"]


def test_is_h2_preface():
    _skip_no_h2()
    from pnm.core.mitm.http2 import H2_PREFACE, is_h2_preface

    assert is_h2_preface(H2_PREFACE) is True
    assert is_h2_preface(b"GET / HTTP/1.1\r\n") is False


if __name__ == "__main__":
    test_h2_available()
    test_alpn_default_includes_h2()
    test_request_headers_roundtrip()
    test_response_headers_status()
    test_client_alpn_matches_server()
    test_is_h2_preface()
    print("ok")