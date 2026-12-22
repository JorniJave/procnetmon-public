"""Lab network helpers: Copy-as-curl, DNS, CA store check, URL from HTTP records.

Debug toolkit only — no exploit payloads, no auth/ban spoofing.
"""
from __future__ import annotations

import socket
from typing import Any
from urllib.parse import urlparse


def _q(s: str) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _payload_bytes(rec: dict[str, Any]) -> bytes:
    blob = rec.get("payload") or rec.get("raw") or b""
    if isinstance(blob, str):
        return blob.encode("latin-1", "replace")
    if isinstance(blob, (bytearray, memoryview)):
        return bytes(blob)
    return blob or b""


def record_url(rec: dict[str, Any] | None) -> str:
    if not rec:
        return ""
    host = (rec.get("http_host") or rec.get("host") or rec.get("sni") or "").split(":")[0]
    path = rec.get("path") or "/"
    method = (rec.get("method") or "").upper()
    port = int(rec.get("port") or rec.get("dport") or 0)
    proto = (rec.get("proto") or "").upper()
    if path.startswith("http://") or path.startswith("https://"):
        return path
    is_tls = (
        method == "CONNECT"
        or "HTTPS" in proto
        or proto == "TLS"
        or port == 443
    )
    scheme = "https" if is_tls else "http"
    if not host:
        return ""
    if path.startswith(":"):
        path = "/"
    if not path.startswith("/"):
        path = "/" + path
    if port and port not in (80, 443):
        return f"{scheme}://{host}:{port}{path}"
    return f"{scheme}://{host}{path}"


def record_to_curl(rec: dict[str, Any] | None) -> str:
    """Собрать curl из выделенной HTTP-записи (HTTPS → --insecure для Lab CA)."""
    if not rec:
        return ""
    method = (rec.get("method") or "GET").upper()
    if method == "CONNECT":
        host = rec.get("host") or ""
        port = int(rec.get("port") or 443)
        return f"curl -sS -v --proxy http://127.0.0.1:8888 --insecure {_q(f'https://{host}:{port}/')}"
    url = record_url(rec)
    if not url:
        return ""
    is_tls = url.startswith("https://")
    payload = _payload_bytes(rec)
    headers: list[tuple[str, str]] = []
    body = b""
    if b"\r\n\r\n" in payload:
        head, _, body = payload.partition(b"\r\n\r\n")
        for line in head.split(b"\r\n")[1:]:
            if b":" not in line:
                continue
            k, _, v = line.partition(b":")
            kn = k.decode("latin-1", "replace").strip()
            if kn.lower() in {
                "host", "content-length", "proxy-connection", "connection",
                "transfer-encoding", "keep-alive",
            }:
                continue
            headers.append((kn, v.decode("latin-1", "replace").strip()))
    parts = ["curl", "-sS", "-X", method]
    if is_tls:
        parts += ["--insecure"]
    for k, v in headers:
        parts += ["-H", _q(f"{k}: {v}")]
    if body and method not in ("GET", "HEAD"):
        try:
            txt = body.decode("utf-8")
            if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                parts += ["--data-binary", _q(txt)]
            else:
                parts += ["--data-binary", _q(body.decode("latin-1", "replace"))]
        except UnicodeDecodeError:
            parts += ["--data-binary", _q(body.decode("latin-1", "replace"))]
    parts.append(_q(url))
    return " ".join(parts)


def dns_lookup(host: str, timeout: float = 4.0) -> str:
    host = (host or "").strip().split(":")[0].strip("[]")
    if not host:
        return "нет hostname"
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    lines: list[str] = [f"host  {host}"]
    try:
        seen: list[str] = []
        for fam, _typ, _proto, _canon, sockaddr in socket.getaddrinfo(host, None):
            ip = sockaddr[0]
            if ip in seen:
                continue
            seen.append(ip)
            famn = "A" if fam == socket.AF_INET else "AAAA"
            lines.append(f"{famn:6} {ip}")
        if seen:
            try:
                name, aliases, addrs = socket.gethostbyaddr(seen[0])
                lines.append(f"PTR    {name}")
                if aliases:
                    lines.append("alias  " + ", ".join(aliases[:8]))
                if addrs:
                    lines.append("also   " + ", ".join(addrs[:8]))
            except (socket.herror, socket.gaierror, OSError):
                pass
        else:
            lines.append("(нет адресов)")
    except Exception as e:
        lines.append(f"fail   {e}")
    finally:
        socket.setdefaulttimeout(old)
    return "\n".join(lines)


def ca_user_root_status(cn: str = "ProcNetMon Lab CA") -> tuple[bool, str]:
    try:
        from pnm.core.util.proc import run as run_cmd
        r = run_cmd(["certutil", "-user", "-store", "Root"], timeout=30)
    except Exception as e:
        return False, str(e)
    txt = (r.stdout or "") + (r.stderr or "")
    found = cn.lower() in txt.lower()
    snippet = []
    low = txt.lower()
    idx = low.find(cn.lower())
    if idx >= 0:
        snippet.append(txt[max(0, idx - 80): idx + 200].strip())
    snippet.append(f"certutil exit={r.returncode}")
    return found, "\n".join(snippet)[:1500]


def host_from_record(rec: dict[str, Any] | None) -> str:
    if not rec:
        return ""
    h = rec.get("http_host") or rec.get("host") or rec.get("sni") or rec.get("dst") or ""
    if isinstance(h, str) and (h.startswith("http://") or h.startswith("https://")):
        h = urlparse(h).hostname or ""
    return str(h).split(":")[0].strip("[]")
