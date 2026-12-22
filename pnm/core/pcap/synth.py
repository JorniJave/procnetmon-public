"""Build minimal IPv4+TCP frames so Wireshark can Follow Stream on MITM plaintext."""
from __future__ import annotations

import socket
import struct
import threading


def _csum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def ipv4_tcp(src_ip: str, dst_ip: str, sport: int, dport: int,
             payload: bytes, seq: int, ack: int, flags: int = 0x18) -> bytes:
    try:
        src = socket.inet_aton(src_ip)
        dst = socket.inet_aton(dst_ip)
    except OSError:
        src = socket.inet_aton(_fake_ip(src_ip))
        dst = socket.inet_aton(_fake_ip(dst_ip))
    ihl = 20
    total = ihl + 20 + len(payload)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, 0, 0, 64, 6, 0, src, dst,
    )
    ip = ip[:10] + struct.pack("!H", _csum(ip)) + ip[12:]
    tcp_wo = struct.pack("!HHIIBBHHH", sport & 0xFFFF, dport & 0xFFFF,
                         seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                         (5 << 4), flags, 65535, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, 20 + len(payload)) + tcp_wo + payload
    tcp = tcp_wo[:16] + struct.pack("!H", _csum(pseudo)) + tcp_wo[18:]
    return ip + tcp + payload


def _fake_ip(host: str) -> str:
    if not host:
        return "10.255.255.1"
    h = abs(hash(host.lower())) & 0xFFFFFF
    return f"10.{(h >> 16) & 0xFF}.{(h >> 8) & 0xFF}.{h & 0xFF or 1}"


def resolve_ip(host: str) -> str:
    host = (host or "").split("%")[0].strip("[]")
    if not host:
        return "10.255.255.1"
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError:
        return _fake_ip(host)


class SeqTracker:
    def __init__(self):
        self._m: dict[tuple, int] = {}
        self._lock = threading.Lock()

    def next(self, src: str, sport: int, dst: str, dport: int, n: int) -> tuple[int, int]:
        a = (src, sport, dst, dport)
        b = (dst, dport, src, sport)
        with self._lock:
            seq = self._m.get(a, 1000)
            ack = self._m.get(b, 2000)
            self._m[a] = seq + max(n, 1)
            return seq, ack
