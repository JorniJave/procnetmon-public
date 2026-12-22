from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.deps import EVENT_LOCK
from pnm.app.models import FilePathRequest, ReplayRequest
from pnm.core.decode.collect import format_collect_decode
from pnm.core.decode.crypto_probe import probe_blob
from pnm.core.decode.media import format_image_report, sniff_image
from pnm.core.mitm.rules import decode_body
from pnm.core.net.dissect import hexdump
from pnm.core.net.toolkit import record_to_curl, record_url

router = APIRouter(tags=["http"])


def _http_event_status(ev: dict) -> str:
    if ev.get("status") not in (None, ""):
        return str(ev.get("status"))
    line = str(ev.get("http") or ev.get("info") or "")
    m = re.search(r"\b(\d{3})\b", line)
    return m.group(1) if m else ""


def _http_search_blob(ev: dict) -> str:
    return "\n".join(
        str(ev.get(k) or "")
        for k in ("method", "host", "http_host", "path", "info", "http", "payload_text")
    )


def filter_http_events(
    rows: list[dict],
    *,
    q: str = "",
    method: str = "",
    host: str = "",
    status: str = "",
    regex: bool = False,
) -> list[dict]:
    q = (q or "").strip()
    method = (method or "").strip()
    host = (host or "").strip()
    status = (status or "").strip()

    q_re = None
    if q and regex:
        try:
            q_re = re.compile(q, re.IGNORECASE | re.DOTALL)
        except re.error:
            q_re = None

    out: list[dict] = []
    for ev in rows:
        if method and method.upper() not in str(ev.get("method") or "").upper():
            continue
        if host:
            h = f"{ev.get('host') or ''} {ev.get('http_host') or ''}".lower()
            if host.lower() not in h:
                continue
        if status and status not in _http_event_status(ev):
            continue
        if q:
            blob = _http_search_blob(ev)
            if q_re is not None:
                if not q_re.search(blob):
                    continue
            elif q.lower() not in blob.lower():
                continue
        out.append(ev)
    return out


@router.get("/api/http/events")
def http_events(
    after: float = 0,
    limit: int = 500,
    q: str = "",
    method: str = "",
    host: str = "",
    status: str = "",
    regex: int = 0,
):
    with EVENT_LOCK:
        rows = [r for r in S.http_events if float(r.get("ts") or 0) > after]
    rows = filter_http_events(
        rows, q=q, method=method, host=host, status=status, regex=bool(regex)
    )
    return {"events": rows[-min(max(limit, 1), 2000):]}


@router.get("/api/http/ws-frames")
def http_ws_frames(after: float = 0, limit: int = 300):
    """Recent WebSocket frames from MITM history (proto WS, kind http)."""
    cap = min(max(int(limit), 1), 2000)
    with EVENT_LOCK:
        rows = [
            r for r in S.http_events
            if float(r.get("ts") or 0) > after
            and str(r.get("proto") or "").upper() == "WS"
            and str(r.get("kind") or "") == "http"
        ]
    frames = rows[-cap:]
    return {"frames": frames, "count": len(frames)}


@router.post("/api/http/clear")
def http_clear():
    with EVENT_LOCK:
        S.http_events.clear()
        S.http_raw.clear()
    return {"ok": True}


@router.get("/api/http/exchange/{exchange_id}")
def http_exchange(exchange_id: int):
    """Request + response pair for HTTP history (exchange_id from MITM/sniff)."""
    ex = int(exchange_id or 0)
    if ex <= 0:
        raise HTTPException(400, "exchange_id required")
    with EVENT_LOCK:
        rows = [r for r in S.http_events if int(r.get("exchange_id") or 0) == ex]
    req = next((r for r in rows if str(r.get("dir") or "").startswith("C")), None)
    resp = next((r for r in rows if str(r.get("dir") or "").startswith("S")), None)
    if not req and rows:
        req = rows[0]
    if not resp and len(rows) > 1:
        resp = rows[-1] if rows[-1] is not req else None
    return {"exchange_id": ex, "request": req, "response": resp, "events": rows}


@router.get("/api/http/{event_id}/tools")
def http_tools(event_id: str):
    event, raw = S.http_event(event_id)
    source = dict(event)
    source["payload"] = raw
    head, _, body = raw.partition(b"\r\n\r\n")
    headers = []
    content_type = ""
    for line in head.decode("latin-1", "replace").splitlines()[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers.append((key.strip(), value.strip()))
        if key.strip().lower() == "content-type":
            content_type = value.strip()
    decoded, encoding = decode_body(headers, body)
    img = sniff_image(decoded)
    body_b64 = ""
    if img and len(decoded) <= 4_000_000:
        body_b64 = base64.b64encode(decoded).decode("ascii")
    try:
        pretty = json.dumps(json.loads(decoded.decode("utf-8")), ensure_ascii=False, indent=2)
    except Exception:
        pretty = decoded.decode("utf-8", "replace")
    return {
        "url": record_url(source),
        "curl": record_to_curl(source),
        "headers": head.decode("latin-1", "replace"),
        "body_text": decoded.decode("utf-8", "replace"),
        "body_pretty": pretty,
        "body_hex": hexdump(decoded[:64_000]),
        "decoded_encoding": encoding,
        "content_type": content_type,
        "collect_report": format_collect_decode(decoded),
        "probe_report": probe_blob(decoded, content_type),
        "image_report": format_image_report(decoded, content_type),
        "image": img,
        "body_b64": body_b64,
        "body_len": len(decoded),
        "raw_len": len(body),
    }


@router.post("/api/http/replay")
def http_replay(req: ReplayRequest):
    if not S.proxy:
        raise HTTPException(409, "proxy is not running")
    event, raw = S.http_event(req.event_id)
    if event.get("dir") != "C→S":
        raise HTTPException(400, "select a C→S request")
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").splitlines()
    headers = []
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers.append((key.strip(), value.strip()))
    sent = S.proxy.replay_request(
        host=str(event.get("host") or event.get("http_host") or ""),
        port=int(event.get("port") or 80),
        is_tls=event.get("proto") == "HTTPS",
        method=str(event.get("method") or "GET"),
        path=str(event.get("path") or "/"),
        headers=headers,
        body=body,
        count=req.count,
    )
    return {"ok": sent > 0, "sent": sent}


@router.post("/api/http/{event_id}/save")
def http_save(event_id: str, req: FilePathRequest):
    _event, raw = S.http_event(event_id)
    path = Path(req.path).expanduser()
    path.write_bytes(raw.partition(b"\r\n\r\n")[2])
    return {"ok": True, "path": str(path), "bytes": path.stat().st_size}


