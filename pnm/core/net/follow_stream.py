"""TCP stream index + best-effort payload reassembly. Full decode: Wireshark handoff."""
from __future__ import annotations

import struct
from typing import Any

from pnm.core.net.dissect import hexdump

MAX_STREAM_BYTES = 512_000


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("!H", b, o)[0]


def quad_from_rec(rec: dict) -> tuple[tuple[str, int], tuple[str, int]] | None:
    """Canonical ordered endpoint pair for a TCP-ish flow."""
    src, dst = str(rec.get("src") or ""), str(rec.get("dst") or "")
    sport, dport = int(rec.get("sport") or 0), int(rec.get("dport") or 0)
    if not src or not dst or (sport == 0 and dport == 0):
        return None
    proto = str(rec.get("proto") or "").upper()
    if proto.startswith("UDP") or proto in ("UDP", "DNS", "ICMP") or proto.startswith("ICMP"):
        return None
    a, b = (src, sport), (dst, dport)
    return (a, b) if a <= b else (b, a)


def is_tcpish(rec: dict) -> bool:
    return quad_from_rec(rec) is not None


def stream_id_for_packet(existing: list[dict], rec: dict) -> int | None:
    q = quad_from_rec(rec)
    if q is None:
        return None
    for p in existing:
        pq = quad_from_rec(p)
        if pq == q and p.get("tcp_stream") is not None:
            return int(p["tcp_stream"])
    mx = max((int(p.get("tcp_stream", -1)) for p in existing), default=-1)
    return mx + 1


def tcp_segment_from_ip(raw: bytes) -> dict[str, Any] | None:
    """Parse IPv4/IPv6 TCP header + payload from raw IP capture bytes."""
    if len(raw) < 20:
        return None
    ver = raw[0] >> 4
    if ver == 4:
        ihl = (raw[0] & 0xF) * 4
        if raw[9] != 6 or len(raw) < ihl + 20:
            return None
        src = ".".join(map(str, raw[12:16]))
        dst = ".".join(map(str, raw[16:20]))
        l4 = raw[ihl:]
    elif ver == 6 and len(raw) >= 40 and raw[6] == 6:
        import socket

        src = socket.inet_ntop(socket.AF_INET6, raw[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, raw[24:40])
        l4 = raw[40:]
    else:
        return None
    if len(l4) < 20:
        return None
    sport, dport = _u16(l4, 0), _u16(l4, 2)
    seq, ack = struct.unpack_from("!II", l4, 4)
    doff = (l4[12] >> 4) * 4
    if len(l4) < doff:
        return None
    flags = l4[13]
    payload = l4[doff:]
    return {
        "src": src, "dst": dst, "sport": sport, "dport": dport,
        "seq": seq, "ack": ack, "flags": flags, "payload": payload,
    }


def _client_is_low(quad: tuple[tuple[str, int], tuple[str, int]], src: str, sport: int) -> bool:
    return (src, sport) == quad[0]


def _merge_segments(segments: list[tuple[int, bytes]]) -> bytes:
    if not segments:
        return b""
    segments.sort(key=lambda x: x[0])
    out = bytearray()
    next_seq: int | None = None
    for seq, data in segments:
        if not data:
            continue
        if next_seq is None:
            out.extend(data)
            next_seq = seq + len(data)
            continue
        if seq < next_seq:
            overlap = next_seq - seq
            if overlap < len(data):
                out.extend(data[overlap:])
                next_seq = seq + len(data)
            continue
        if seq > next_seq:
            # gap: still append (best-effort, gaps not filled)
            out.extend(data)
            next_seq = seq + len(data)
            continue
        out.extend(data)
        next_seq = seq + len(data)
    return bytes(out)


def _ascii_view(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def _chunks_for_stream(
    packets: list[dict],
    packet_raw: dict[str, bytes],
    stream_id: int,
) -> tuple[
    tuple[tuple[str, int], tuple[str, int]] | None,
    list[tuple[float, str, int, bytes]],
]:
    """Segments tagged client→server vs server→client by canonical quad."""
    quad: tuple[tuple[str, int], tuple[str, int]] | None = None
    segs: list[tuple[float, str, int, bytes]] = []
    for rec in packets:
        if int(rec.get("tcp_stream", -1)) != stream_id:
            continue
        q = quad_from_rec(rec)
        if q is None:
            continue
        if quad is None:
            quad = q
        pid = str(rec.get("packet_id") or "")
        raw = packet_raw.get(pid) or b""
        seg = tcp_segment_from_ip(raw)
        if not seg:
            seq = int(rec.get("tcp_seq") or 0)
            # fallback: no payload bytes available
            continue
        direction = "cs" if _client_is_low(quad, seg["src"], seg["sport"]) else "sc"
        segs.append((float(rec.get("ts") or 0), direction, int(seg["seq"]), bytes(seg["payload"])))
    return quad, segs


def list_streams(packets: list[dict], packet_raw: dict[str, bytes]) -> list[dict[str, Any]]:
    by_id: dict[int, dict[str, Any]] = {}
    for rec in packets:
        sid = rec.get("tcp_stream")
        if sid is None:
            continue
        sid = int(sid)
        q = quad_from_rec(rec)
        if q is None:
            continue
        row = by_id.setdefault(sid, {
            "id": sid,
            "endpoint_a": f"{q[0][0]}:{q[0][1]}",
            "endpoint_b": f"{q[1][0]}:{q[1][1]}",
            "packets": 0,
            "bytes": 0,
            "proto_hint": "",
        })
        row["packets"] += 1
        pid = str(rec.get("packet_id") or "")
        raw = packet_raw.get(pid) or b""
        seg = tcp_segment_from_ip(raw)
        if seg:
            row["bytes"] += len(seg["payload"])
        hint = str(rec.get("proto") or "")
        if hint and not row["proto_hint"]:
            row["proto_hint"] = hint
    return sorted(by_id.values(), key=lambda x: x["id"])


def follow_stream(
    stream_id: int,
    packets: list[dict],
    packet_raw: dict[str, bytes],
) -> dict[str, Any] | None:
    quad, segs = _chunks_for_stream(packets, packet_raw, stream_id)
    if quad is None:
        return None
    cs_parts: list[tuple[int, bytes]] = []
    sc_parts: list[tuple[int, bytes]] = []
    for _, direction, seq, payload in segs:
        if direction == "cs":
            cs_parts.append((seq, payload))
        else:
            sc_parts.append((seq, payload))
    data_cs = _merge_segments(cs_parts)[:MAX_STREAM_BYTES]
    data_sc = _merge_segments(sc_parts)[:MAX_STREAM_BYTES]
    combined = bytearray()
    lines_ascii: list[str] = []
    for ts, direction, seq, payload in sorted(segs, key=lambda x: (x[0], x[2])):
        if not payload:
            continue
        tag = "[C→S]" if direction == "cs" else "[S→C]"
        combined.extend(payload)
        lines_ascii.append(f"{tag} seq={seq} ({len(payload)}B)\n{_ascii_view(payload)}")
    combined_b = bytes(combined[:MAX_STREAM_BYTES])
    ep_a, ep_b = f"{quad[0][0]}:{quad[0][1]}", f"{quad[1][0]}:{quad[1][1]}"
    return {
        "id": stream_id,
        "endpoint_a": ep_a,
        "endpoint_b": ep_b,
        "client_endpoint": ep_a,
        "packets": sum(1 for s in segs if s[3]),
        "bytes_client": len(data_cs),
        "bytes_server": len(data_sc),
        "ascii": "\n\n".join(lines_ascii) if lines_ascii else _ascii_view(combined_b),
        "hex": hexdump(combined_b),
        "ascii_client": _ascii_view(data_cs),
        "ascii_server": _ascii_view(data_sc),
        "hex_client": hexdump(data_cs),
        "hex_server": hexdump(data_sc),
        "wireshark_note": "Для полного TCP reassembly и TLS decrypt используйте Wireshark (кнопка в панели пакетов).",
    }