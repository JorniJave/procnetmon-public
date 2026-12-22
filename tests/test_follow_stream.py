"""TCP follow-stream index + reassembly (synthetic IPv4 payloads)."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.core.net.dissect import dissect_ip, match_filter
from pnm.core.net.follow_stream import (
    follow_stream,
    list_streams,
    quad_from_rec,
    stream_id_for_packet,
)


def _build_ipv4_tcp(
    src: str,
    sport: int,
    dst: str,
    dport: int,
    seq: int,
    payload: bytes,
    *,
    syn: bool = False,
) -> bytes:
    src_b = bytes(int(x) for x in src.split("."))
    dst_b = bytes(int(x) for x in dst.split("."))
    flags = 0x02 if syn else 0x18  # SYN or PSH|ACK
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        0,
        (5 << 4),
        flags,
        65535,
        0,
        0,
    )
    tcp = tcp_hdr + payload
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 6, 0, src_b, dst_b)
    return ip + tcp


def _rec(raw: bytes, packet_id: str, tcp_stream: int | None = None) -> dict:
    d = dissect_ip(raw)
    d["packet_id"] = packet_id
    d["ts"] = 1.0
    if tcp_stream is not None:
        d["tcp_stream"] = tcp_stream
    return d


def test_quad_and_stream_ids():
    a = _rec(_build_ipv4_tcp("10.0.0.1", 4000, "10.0.0.2", 80, 1, b""), "a")
    b = _rec(_build_ipv4_tcp("10.0.0.2", 80, "10.0.0.1", 4000, 1, b""), "b")
    assert quad_from_rec(a) == quad_from_rec(b)
    assert stream_id_for_packet([], a) == 0
    assert stream_id_for_packet([{**a, "tcp_stream": 0}], b) == 0
    c = _rec(_build_ipv4_tcp("10.0.0.1", 4001, "10.0.0.2", 443, 1, b""), "c")
    assert stream_id_for_packet([{**a, "tcp_stream": 0}], c) == 1


def test_reassemble_client_server_payloads():
    raw1 = _build_ipv4_tcp("192.168.1.10", 55000, "93.184.216.34", 80, 100, b"GET /")
    raw2 = _build_ipv4_tcp("192.168.1.10", 55000, "93.184.216.34", 80, 104, b" HTTP/1.1\r\n")
    raw3 = _build_ipv4_tcp("93.184.216.34", 80, "192.168.1.10", 55000, 500, b"HTTP/1.1 200\r\n")
    packets = []
    raws = {}
    for i, raw in enumerate((raw1, raw2, raw3)):
        rec = _rec(raw, f"p{i}")
        rec["tcp_stream"] = stream_id_for_packet(packets, rec)
        packets.append(rec)
        raws[rec["packet_id"]] = raw
    detail = follow_stream(0, packets, raws)
    assert detail is not None
    assert "GET /" in detail["ascii_client"] and "HTTP/1.1" in detail["ascii_client"]
    assert "HTTP/1.1 200" in detail["ascii_server"]
    assert "GET" in detail["ascii"]
    streams = list_streams(packets, raws)
    assert len(streams) == 1
    assert streams[0]["packets"] == 3


def test_display_filter_tokens():
    http_raw = _build_ipv4_tcp("10.0.0.1", 1234, "10.0.0.2", 80, 1, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    rec = dissect_ip(http_raw)
    rec["tcp_stream"] = 7
    assert match_filter('tcp.stream == 7', rec)
    assert match_filter('http.host == example.com', rec)
    assert not match_filter('tcp.stream == 8', rec)

    src_b, dst_b = b"\x0a\x00\x00\x01", b"\x08\x08\x08\x08"
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(q), 0) + q
    total = 20 + len(udp)
    dns = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 17, 0, src_b, dst_b) + udp
    drec = dissect_ip(dns)
    assert match_filter("dns.qry.name == example.com", drec)


def test_list_streams_summary():
    raw = _build_ipv4_tcp("127.0.0.1", 60000, "127.0.0.1", 18080, 10, b"hello-stand")
    rec = dissect_ip(raw)
    rec["packet_id"] = "api1"
    rec["tcp_stream"] = 0
    raws = {"api1": raw}
    rows = list_streams([rec], raws)
    assert rows and rows[0]["id"] == 0
    detail = follow_stream(0, [rec], raws)
    combined = (detail.get("ascii_client") or "") + (detail.get("ascii_server") or "") + (detail.get("ascii") or "")
    assert detail and "hello-stand" in combined