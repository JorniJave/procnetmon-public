"""Lightweight dissectors + display filter + hex dump."""
from __future__ import annotations

import struct
from typing import Any


def hexdump(data: bytes, width: int = 16) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hexpart:<{width * 3}} {asc}")
    return "\n".join(lines) if lines else "(empty)"


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("!H", b, o)[0]


def dissect_ip(ip_bytes: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False, "proto": "RAW", "src": "", "dst": "", "sport": 0, "dport": 0,
        "info": "", "layers": [], "payload": ip_bytes, "length": len(ip_bytes),
    }
    if len(ip_bytes) < 20:
        out["info"] = f"short ({len(ip_bytes)} B)"
        return out
    ver = ip_bytes[0] >> 4
    if ver == 4:
        ihl = (ip_bytes[0] & 0xF) * 4
        total = _u16(ip_bytes, 2)
        proto = ip_bytes[9]
        src = ".".join(map(str, ip_bytes[12:16]))
        dst = ".".join(map(str, ip_bytes[16:20]))
        out.update(ok=True, src=src, dst=dst, ipver=4)
        out["layers"].append(("IPv4", f"{src} → {dst}  proto={proto}  len={total}"))
        l4 = ip_bytes[ihl:]
        if proto == 6:
            _tcp(out, l4, src, dst)
        elif proto == 17:
            _udp(out, l4, src, dst)
        elif proto == 1:
            out["proto"] = "ICMP"
            out["info"] = f"ICMP type={l4[0] if l4 else '?'}"
            out["layers"].append(("ICMP", out["info"]))
        else:
            out["proto"] = f"IP/{proto}"
            out["info"] = f"IPv4 proto {proto}"
    elif ver == 6 and len(ip_bytes) >= 40:
        proto = ip_bytes[6]
        src = _v6(ip_bytes[8:24])
        dst = _v6(ip_bytes[24:40])
        out.update(ok=True, src=src, dst=dst, ipver=6, proto=f"IPv6/{proto}")
        out["layers"].append(("IPv6", f"{src} → {dst}"))
        out["info"] = f"IPv6 nh={proto}"
        l4 = ip_bytes[40:]
        if proto == 6:
            _tcp(out, l4, src, dst)
        elif proto == 17:
            _udp(out, l4, src, dst)
    else:
        out["info"] = f"unknown ver={ver}"
    return out


def _v6(b: bytes) -> str:
    import socket
    return socket.inet_ntop(socket.AF_INET6, b)


def _tcp(out: dict, l4: bytes, src: str, dst: str):
    if len(l4) < 20:
        out["info"] = "TCP truncated"
        return
    sport, dport = _u16(l4, 0), _u16(l4, 2)
    seq, ack = struct.unpack_from("!II", l4, 4)
    doff = (l4[12] >> 4) * 4
    flags = l4[13]
    names = []
    for bit, n in [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
                   (0x10, "ACK"), (0x20, "URG")]:
        if flags & bit:
            names.append(n)
    payload = l4[doff:]
    out.update(proto="TCP", sport=sport, dport=dport, payload=payload, tcp_seq=seq, tcp_ack=ack)
    info = f"{sport} → {dport} [{' '.join(names)}] seq={seq} ack={ack} {len(payload)}B"
    if payload[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD", b"HTTP"):
        out["proto"] = "HTTP"
        first = payload.split(b"\r\n", 1)[0].decode("latin-1", "replace")[:120]
        info = first
        out["layers"].append(("HTTP", first))
        for line in payload.split(b"\r\n")[1:40]:
            if line.lower().startswith(b"host:"):
                hh = line.split(b":", 1)[1].strip().decode("latin-1", "replace").split(":")[0]
                out["http_host"] = hh
                out["host"] = hh
                break
    elif payload and payload[0] in (0x14, 0x15, 0x16, 0x17) and len(payload) >= 5 and payload[1] == 0x03:
        ti = _tls_record_info(payload)
        out["proto"] = "HTTPS" if ti.get("rec") == "AppData" else "TLS"
        sni = ti.get("sni") or ""
        out["sni"] = sni
        if sni:
            out["host"] = sni
        if ti.get("alpn"):
            out["alpn"] = ti["alpn"]
        if ti.get("cert_cn"):
            out["cert_cn"] = ti["cert_cn"]
            out["cert_fp"] = ti.get("cert_fp") or ""
            out["cert_san"] = ti.get("cert_san") or ""
            if ti.get("cert_der_hex"):
                out["cert_der_hex"] = ti["cert_der_hex"]
            if not out.get("host") and ti["cert_cn"]:
                out["host"] = ti["cert_cn"]
        bits = [f"TLS {ti.get('rec') or 'record'} {sport}→{dport}"]
        if ti.get("ver"):
            bits.append(ti["ver"])
        if sni:
            bits.append(f"SNI={sni}")
        if ti.get("alpn"):
            bits.append(f"ALPN={ti['alpn']}")
        if ti.get("hello"):
            bits.append(ti["hello"])
        if ti.get("cert_cn"):
            bits.append(f"CN={ti['cert_cn']}")
        if ti.get("cert_fp"):
            bits.append(f"fp={ti['cert_fp'][:16]}")
        info = " ".join(bits)
        out["layers"].append(("TLS", info))
    out["info"] = info
    out["layers"].insert(0 if not out["layers"] else len(out["layers"]),
                         ("TCP", f"{src}:{sport} → {dst}:{dport} flags={'+'.join(names)}"))


def _udp(out: dict, l4: bytes, src: str, dst: str):
    if len(l4) < 8:
        out["info"] = "UDP truncated"
        return
    sport, dport, ulen = _u16(l4, 0), _u16(l4, 2), _u16(l4, 4)
    payload = l4[8:]
    out.update(proto="UDP", sport=sport, dport=dport, payload=payload)
    info = f"{sport} → {dport} len={ulen}"
    if sport == 53 or dport == 53:
        q = _dns_qname(payload)
        out["proto"] = "DNS"
        out["dns_q"] = q
        if q:
            out["host"] = q
        info = f"DNS {q or ''}"
        out["layers"].append(("DNS", info))
    out["info"] = info
    out["layers"].append(("UDP", f"{src}:{sport} → {dst}:{dport}"))


def _tls_sni(data: bytes) -> str:
    return _tls_record_info(data).get("sni") or ""


def _tls_record_info(data: bytes) -> dict[str, str]:
    """Parse first TLS record: ClientHello SNI/ALPN, or Certificate leaf (TLS≤1.2 cleartext)."""
    out: dict[str, str] = {
        "sni": "", "alpn": "", "rec": "", "ver": "", "hello": "",
        "cert_cn": "", "cert_san": "", "cert_fp": "", "cert_der_hex": "",
    }
    try:
        if len(data) < 5:
            return out
        rec_type = data[0]
        names = {0x14: "CCS", 0x15: "Alert", 0x16: "Handshake", 0x17: "AppData"}
        out["rec"] = names.get(rec_type, f"0x{rec_type:02x}")
        if data[1] == 3:
            minor = data[2]
            ver_map = {1: "TLS1.0", 2: "TLS1.1", 3: "TLS1.2", 4: "TLS1.3"}
            out["ver"] = ver_map.get(minor, f"TLS 3.{minor}")
        if rec_type != 0x16 or len(data) < 9:
            return out
        # Walk handshake messages inside this record (Certificate often follows ServerHello)
        pos = 5
        rec_len = int.from_bytes(data[3:5], "big")
        end = min(len(data), 5 + rec_len)
        while pos + 4 <= end:
            hs_type = data[pos]
            hs_len = int.from_bytes(data[pos + 1:pos + 4], "big")
            hs = data[pos:pos + 4 + hs_len]
            pos += 4 + hs_len
            if hs_type == 0x01:
                out["hello"] = "ClientHello"
                ch = _parse_client_hello(hs)
                out["sni"] = ch.get("sni") or ""
                out["alpn"] = ch.get("alpn") or ""
            elif hs_type == 0x02:
                if not out["hello"]:
                    out["hello"] = "ServerHello"
            elif hs_type == 0x0b:
                out["hello"] = "Certificate"
                cert = _parse_certificate_hs(hs)
                if cert:
                    out.update(cert)
            elif hs_type == 0x14:
                if not out["hello"]:
                    out["hello"] = "Finished"
    except Exception:
        return out
    return out


def _parse_certificate_hs(hs: bytes) -> dict[str, str]:
    """TLS 1.2 Certificate handshake → leaf CN/SAN/fp (+ DER hex for save).

    TLS 1.3 Certificate is usually encrypted after ServerHello — cleartext parse is rare.
    Try TLS 1.2 layout first (certs_len is often 0x00xxxx — do NOT treat as 1.3 context).
    """
    empty = {"cert_cn": "", "cert_san": "", "cert_fp": "", "cert_der_hex": ""}
    if len(hs) < 7 or hs[0] != 0x0b:
        return empty
    hlen = int.from_bytes(hs[1:4], "big")
    body = hs[4:4 + hlen]
    if len(body) < 6:
        return empty

    def _leaf_from(off: int) -> bytes | None:
        if off + 3 > len(body):
            return None
        list_len = int.from_bytes(body[off:off + 3], "big")
        off += 3
        end = min(len(body), off + list_len)
        if off + 3 > end:
            return None
        cert_len = int.from_bytes(body[off:off + 3], "big")
        off += 3
        if cert_len <= 0 or off + cert_len > len(body):
            return None
        return body[off:off + cert_len]

    candidates = [_leaf_from(0)]
    # TLS 1.3: uint8 context_len + context + certificate_list
    if len(body) > 4:
        ctx_len = body[0]
        if ctx_len < 64 and 1 + ctx_len + 3 <= len(body):
            candidates.append(_leaf_from(1 + ctx_len))

    try:
        from pnm.core.mitm.tls_capture import parse_der_cert
    except Exception:
        return empty

    for der in candidates:
        if not der:
            continue
        meta = parse_der_cert(der)
        if not meta:
            continue
        return {
            "cert_cn": meta.get("cn") or "",
            "cert_san": ", ".join(meta.get("san") or [])[:200],
            "cert_fp": meta.get("fp") or "",
            "cert_der_hex": der.hex(),
        }
    return empty


def _parse_client_hello(hs: bytes) -> dict[str, str]:
    """hs = handshake header + ClientHello body (no TLS record header)."""
    out = {"sni": "", "alpn": ""}
    if len(hs) < 4 or hs[0] != 0x01:
        return out
    hlen = int.from_bytes(hs[1:4], "big")
    body = hs[4:4 + hlen]
    if len(body) < 35:
        return out
    pos = 2 + 32  # client_version + random
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return out
    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2 + cs_len
    if pos + 1 > len(body):
        return out
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return out
    ext_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    end = min(len(body), pos + ext_len)
    while pos + 4 <= end:
        et = int.from_bytes(body[pos:pos + 2], "big")
        el = int.from_bytes(body[pos + 2:pos + 4], "big")
        pos += 4
        data = body[pos:pos + el]
        pos += el
        if et == 0 and len(data) >= 5 and data[2] == 0:
            nlen = int.from_bytes(data[3:5], "big")
            name = data[5:5 + nlen]
            if 1 <= nlen <= 253 and all(32 < c < 127 for c in name):
                out["sni"] = name.decode("ascii", "ignore")
        elif et == 16 and len(data) >= 3:
            i = 2
            protos: list[str] = []
            while i < len(data):
                n = data[i]
                i += 1
                if n <= 0 or i + n > len(data):
                    break
                protos.append(data[i:i + n].decode("ascii", "ignore"))
                i += n
            out["alpn"] = ",".join(p for p in protos if p)
    return out


def _dns_qname(payload: bytes) -> str:
    try:
        if len(payload) < 12:
            return ""
        pos = 12
        labels = []
        while pos < len(payload):
            n = payload[pos]
            if n == 0:
                break
            if n & 0xC0:
                break
            labels.append(payload[pos + 1:pos + 1 + n].decode("ascii", "ignore"))
            pos += 1 + n
        return ".".join(labels)
    except Exception:
        return ""


def match_filter(flt: str, rec: dict) -> bool:
    flt = (flt or "").strip()
    if not flt:
        return True
    text = " ".join([
        rec.get("proto", ""), rec.get("src", ""), rec.get("dst", ""),
        rec.get("info", ""), rec.get("http", ""), rec.get("host", ""),
        str(rec.get("sport", "")), str(rec.get("dport", "")),
    ]).lower()
    payload = rec.get("payload") or rec.get("raw") or b""
    if isinstance(payload, str):
        payload_b = payload.encode("utf-8", "replace")
        payload_s = payload.lower()
    else:
        payload_b = payload
        payload_s = payload.decode("latin-1", "replace").lower()

    def atom(a: str) -> bool:
        a = a.strip().lower()
        if not a:
            return True
        if a == "http":
            return rec.get("proto", "").upper() in ("HTTP", "HTTP/1.1", "HTTPS") or "http" in text
        if a == "https" or a == "tls":
            return rec.get("proto", "").upper() in ("TLS", "HTTPS")
        if a in ("tcp", "udp", "dns", "icmp"):
            return rec.get("proto", "").upper().startswith(a.upper()) or a in text
        if "contains" in a:
            # contains "foo" or contains foo
            q = a.split("contains", 1)[1].strip().strip('"').strip("'")
            return q.encode("utf-8", "replace") in payload_b or q in payload_s or q in text
        if "==" in a:
            k, v = [x.strip() for x in a.split("==", 1)]
            v = v.strip('"').strip("'")
            if k in ("ip.addr", "ip"):
                return v == rec.get("src") or v == rec.get("dst") or v in text
            if k in ("ip.src", "src"):
                return v == rec.get("src")
            if k in ("ip.dst", "dst"):
                return v == rec.get("dst")
            if k in ("tcp.port", "udp.port", "port"):
                try:
                    p = int(v)
                except ValueError:
                    return v in text
                return rec.get("sport") == p or rec.get("dport") == p
            if k in ("tcp.dstport", "dstport"):
                return str(rec.get("dport")) == v
            if k in ("tcp.srcport", "srcport"):
                return str(rec.get("sport")) == v
            if k == "http.host":
                return v.lower() in (rec.get("host") or rec.get("http_host") or "").lower()
            if k == "tcp.stream":
                try:
                    return int(rec.get("tcp_stream")) == int(v)
                except (TypeError, ValueError):
                    return False
            if k in ("tls.sni", "sni"):
                return v.lower() in (rec.get("sni") or "").lower()
            if k in ("dns.qry.name", "dns.qry", "dns.q"):
                qn = (rec.get("dns_q") or rec.get("host") or "").lower()
                return v.lower() in qn
        if a.startswith("frame.len"):
            import re
            m = re.match(r"frame\.len\s*(>=|<=|>|<|==)\s*(\d+)", a)
            if m:
                op, n = m.group(1), int(m.group(2))
                ln = int(rec.get("length") or 0)
                return {">": ln > n, "<": ln < n, ">=": ln >= n, "<=": ln <= n, "==": ln == n}[op]
        return a in text or a.encode("latin-1", "replace") in payload_b

    # split and / or (simple, left to right, and binds tighter via split or)
    or_parts = [p.strip() for p in _split_kw(flt, " or ")]
    ok_or = False
    for opart in or_parts:
        and_parts = [p.strip() for p in _split_kw(opart, " and ")]
        ok_or = ok_or or all(atom(p) for p in and_parts)
    return ok_or


def _split_kw(s: str, sep: str) -> list[str]:
    low, sep_l, out, i = s.lower(), sep.lower(), [], 0
    buf = ""
    while i < len(s):
        if low.startswith(sep_l, i):
            out.append(buf)
            buf = ""
            i += len(sep)
            continue
        buf += s[i]
        i += 1
    out.append(buf)
    return out


def wireshark_filter(rec: dict) -> str:
    src, dst = rec.get("src") or rec.get("rip") or "", rec.get("dst") or rec.get("lip") or ""
    sp, dp = rec.get("sport") or rec.get("rport") or 0, rec.get("dport") or rec.get("lport") or 0
    parts = []
    if src:
        parts.append(f"ip.addr == {src}")
    if dst and dst != src:
        parts.append(f"ip.addr == {dst}")
    proto = (rec.get("proto") or "").upper()
    if proto.startswith("TCP") or proto in ("HTTP", "TLS", "HTTPS"):
        if sp:
            parts.append(f"tcp.port == {sp}")
        if dp and dp != sp:
            parts.append(f"tcp.port == {dp}")
    elif proto.startswith("UDP") or proto == "DNS":
        if sp:
            parts.append(f"udp.port == {sp}")
        if dp and dp != sp:
            parts.append(f"udp.port == {dp}")
    return " && ".join(parts) if parts else ""
