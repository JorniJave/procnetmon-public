"""Classic pcap writer (Wireshark stdin / file). LINKTYPE_RAW=101 (IPv4/IPv6)."""
from __future__ import annotations

import struct
import threading
import time
from pathlib import Path

LINKTYPE_RAW = 101  # raw IP
LINKTYPE_ETHERNET = 1


def _now_ts():
    t = time.time()
    sec = int(t)
    usec = int((t - sec) * 1_000_000)
    return sec, usec


class PcapWriter:
    def __init__(self, path: Path | None = None, linktype: int = LINKTYPE_RAW):
        self.path = Path(path) if path else None
        self.linktype = linktype
        self._lock = threading.Lock()
        self._fp = None
        self._sinks: list = []  # file-like write()
        self.packets = 0
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._fp = open(self.path, "wb")
            self._sinks.append(self._fp)
            self._write_header(self._fp)

    def add_sink(self, fp):
        with self._lock:
            self._write_header(fp)
            self._sinks.append(fp)

    def remove_sink(self, fp):
        with self._lock:
            if fp in self._sinks:
                self._sinks.remove(fp)

    def _write_header(self, fp):
        # magic, v2.4, tz, sigfigs, snaplen, linktype
        fp.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, self.linktype))
        try:
            fp.flush()
        except Exception:
            pass

    def write_ip(self, ip_bytes: bytes, ts: tuple[int, int] | None = None):
        if not ip_bytes:
            return
        sec, usec = ts or _now_ts()
        rec = struct.pack("<IIII", sec, usec, len(ip_bytes), len(ip_bytes)) + ip_bytes
        with self._lock:
            dead = []
            for fp in self._sinks:
                try:
                    fp.write(rec)
                    fp.flush()
                except Exception:
                    dead.append(fp)
            for fp in dead:
                self._sinks.remove(fp)
            self.packets += 1

    def close(self):
        with self._lock:
            if self._fp:
                try:
                    self._fp.close()
                except Exception:
                    pass
                self._fp = None
            self._sinks.clear()


def read_pcap(path: Path) -> tuple[int, list[tuple[float, bytes]]]:
    """Return (linktype, [(ts, packet_bytes), ...]). Classic pcap only."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError("file too small")
    magic = struct.unpack_from("<I", data, 0)[0]
    endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    if magic not in (0xA1B2C3D4, 0xD4C3B2A1, 0xA1B23C4D, 0x4D3CB2A1):
        raise ValueError("not a classic pcap (try pcapng via scapy / Wireshark)")
    _vmaj, _vmin, _z, _sf, _snap, linktype = struct.unpack_from(endian + "HHIIII", data, 4)
    ns = magic in (0xA1B23C4D, 0x4D3CB2A1)
    off, out = 24, []
    while off + 16 <= len(data):
        sec, frac, incl, orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        pkt = data[off:off + incl]
        off += incl
        ts = sec + (frac / 1_000_000_000 if ns else frac / 1_000_000)
        out.append((ts, pkt))
    return int(linktype), out


def to_ip_bytes(pkt: bytes, linktype: int) -> bytes | None:
    if linktype == LINKTYPE_RAW:
        return pkt if pkt and pkt[0] >> 4 in (4, 6) else None
    if linktype == LINKTYPE_ETHERNET:
        if len(pkt) < 14:
            return None
        et = struct.unpack_from("!H", pkt, 12)[0]
        if et == 0x0800 or et == 0x86DD:
            return pkt[14:]
        if et == 0x8100 and len(pkt) >= 18:  # VLAN
            et = struct.unpack_from("!H", pkt, 16)[0]
            if et in (0x0800, 0x86DD):
                return pkt[18:]
        return None
    if linktype == 12:  # LINKTYPE_RAW some dumps
        return pkt
    if linktype == 276:  # LINUX_SLL2 skip 20
        return pkt[20:] if len(pkt) > 20 else None
    if linktype == 113:  # LINUX_SLL skip 16
        return pkt[16:] if len(pkt) > 16 else None
    return pkt if pkt and (pkt[0] >> 4) in (4, 6) else None
