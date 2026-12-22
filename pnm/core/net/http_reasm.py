"""Сборка HTTP/1.1 из сниффа: keep-alive / chunked / несколько запросов в одном сегменте."""
from __future__ import annotations

from collections import defaultdict, deque

from pnm.app.limits import PROXY_EVENT_PAYLOAD

MAX_FLOW = 2_000_000

_REQ_PREFIX = (
    b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI", b"CONN", b"PRI ",
)


def looks_http_start(data: bytes) -> bool:
    if not data:
        return False
    if data.startswith(b"HTTP/"):
        return True
    return any(data.startswith(p) for p in _REQ_PREFIX)


def _header_map(head: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in head.split(b"\r\n")[1:]:
        if b":" not in ln:
            continue
        k, _, v = ln.partition(b":")
        out[k.decode("latin-1", "replace").strip().lower()] = v.decode("latin-1", "replace").strip()
    return out


def _chunked_end(body: bytes) -> int | None:
    """Индекс байта сразу после последнего chunk (включая 0\\r\\n\\r\\n), или None."""
    i = 0
    n = len(body)
    while i < n:
        j = body.find(b"\r\n", i)
        if j < 0:
            return None
        try:
            sz = int(body[i:j].split(b";", 1)[0].strip(), 16)
        except ValueError:
            return None
        i = j + 2
        if sz == 0:
            if i + 1 >= n:
                return None
            if body[i:i + 2] == b"\r\n":
                return i + 2
            k = body.find(b"\r\n\r\n", i)
            return None if k < 0 else k + 4
        if i + sz + 2 > n:
            return None
        i += sz
        if body[i:i + 2] != b"\r\n":
            return None
        i += 2
    return None


def extract_one(buf: bytes) -> tuple[bytes | None, bytes]:
    """Одно полное HTTP-сообщение и хвост. (None, buf) если ещё не хватает байт."""
    if not looks_http_start(buf):
        # мусор до следующего HTTP
        for i in range(1, min(len(buf), 8192)):
            if looks_http_start(buf[i:]):
                return extract_one(buf[i:])
        return None, buf
    idx = buf.find(b"\r\n\r\n")
    if idx < 0:
        return None, buf
    head = buf[:idx]
    rest = buf[idx + 4:]
    first = head.split(b"\r\n", 1)[0]
    is_req = not first.upper().startswith(b"HTTP/")
    hdrs = _header_map(head)
    te = hdrs.get("transfer-encoding", "").lower()
    cl_s = hdrs.get("content-length")
    cl: int | None
    try:
        cl = int(cl_s) if cl_s is not None and cl_s != "" else None
    except ValueError:
        cl = None
    if "chunked" in te:
        end = _chunked_end(rest)
        if end is None:
            return None, buf
        return buf[: idx + 4 + end], buf[idx + 4 + end:]
    if cl is not None:
        if len(rest) < cl:
            return None, buf
        return buf[: idx + 4 + cl], buf[idx + 4 + cl:]
    if is_req:
        return buf[: idx + 4], rest
    return None, buf


def parse_start_line(raw: bytes) -> dict:
    line = raw.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = line.split(" ", 2)
    out = {"http": line[:160], "method": "", "path": "", "dir": ""}
    if parts and parts[0].upper().startswith("HTTP/"):
        out["dir"] = "S→C"
        out["method"] = ""
    elif parts:
        out["dir"] = "C→S"
        out["method"] = parts[0].upper()
        out["path"] = parts[1] if len(parts) > 1 else ""
    hdrs = _header_map(raw.split(b"\r\n\r\n", 1)[0] if b"\r\n\r\n" in raw else raw)
    host = (hdrs.get("host") or "").split(":")[0]
    if host:
        out["host"] = host
        out["http_host"] = host
    return out


class HttpReassembler:
    def __init__(self):
        self._buf: dict[tuple, bytearray] = defaultdict(bytearray)
        self._req_q: dict[tuple, deque] = defaultdict(deque)

    def reset(self):
        self._buf.clear()
        self._req_q.clear()

    def feed(self, rec: dict) -> list[dict]:
        payload = rec.get("payload") or b""
        if isinstance(payload, str):
            payload = payload.encode("latin-1", "replace")
        if not payload:
            return []
        src, dst = rec.get("src") or "", rec.get("dst") or ""
        sport, dport = int(rec.get("sport") or 0), int(rec.get("dport") or 0)
        key = (src, sport, dst, dport)
        if not looks_http_start(payload) and key not in self._buf:
            return []
        buf = self._buf[key]
        buf.extend(payload)
        if len(buf) > MAX_FLOW:
            buf.clear()
            return []
        out: list[dict] = []
        while True:
            msg, rest = extract_one(bytes(buf))
            if msg is None:
                break
            buf[:] = rest
            meta = parse_start_line(msg)
            rev = (dst, dport, src, sport)
            if meta["dir"] == "C→S":
                self._req_q[key].append({
                    "method": meta.get("method") or "",
                    "path": meta.get("path") or "",
                    "host": meta.get("http_host") or meta.get("host") or "",
                })
            else:
                q = self._req_q.get(rev)
                if q:
                    prev = q.popleft()
                    meta["method"] = prev.get("method") or meta.get("method") or ""
                    meta["path"] = prev.get("path") or ""
                    if prev.get("host"):
                        meta["host"] = prev["host"]
                        meta["http_host"] = prev["host"]
            ev = {
                "kind": "http",
                "dir": meta.get("dir") or "",
                "method": meta.get("method") or "",
                "path": meta.get("path") or "",
                "host": meta.get("host") or rec.get("host") or dst,
                "http_host": meta.get("http_host") or rec.get("http_host") or "",
                "src": src, "sport": sport, "dst": dst, "dport": dport,
                "proto": "HTTP",
                "payload": msg[:PROXY_EVENT_PAYLOAD],
                "length": len(msg),
                "info": meta.get("http") or "",
                "http": meta.get("http") or "",
                "reassembled": True,
            }
            out.append(ev)
        if not buf:
            self._buf.pop(key, None)
        return out
