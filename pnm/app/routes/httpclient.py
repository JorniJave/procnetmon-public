"""Built-in HTTP client (Postman-like) API routes."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from pnm.app.deps import OUT_DIR

router = APIRouter(prefix="/api/httpclient", tags=["httpclient"])

COLLECTIONS_PATH = OUT_DIR / "collections.json"


class HttpClientSendRequest(BaseModel):
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    via_mitm: bool = False
    timeout: float = 30.0
    follow_redirects: bool = True


class CollectionsPut(BaseModel):
    collections: list[dict[str, Any]] = Field(default_factory=list)
    environments: list[dict[str, Any]] = Field(default_factory=list)


def _load_store() -> dict:
    if not COLLECTIONS_PATH.is_file():
        return {"collections": [], "environments": []}
    try:
        return json.loads(COLLECTIONS_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {"collections": [], "environments": []}


def _save_store(data: dict) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    COLLECTIONS_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _proxy_handler(via_mitm: bool):
    if not via_mitm:
        return None
    port = os.environ.get("PNM_PROXY_PORT", "8888")
    proxy = f"http://127.0.0.1:{port}"
    return urllib.request.ProxyHandler({"http": proxy, "https": proxy})


@router.post("/send")
def httpclient_send(req: HttpClientSendRequest):
    url = (req.url or "").strip()
    if not url:
        raise HTTPException(400, "url required")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    method = (req.method or "GET").upper()
    headers = {str(k): str(v) for k, v in (req.headers or {}).items()}
    data = None
    if method not in ("GET", "HEAD", "OPTIONS") and req.body is not None:
        data = req.body.encode("utf-8")
        headers.setdefault("Content-Type", "application/json")

    handlers = []
    ph = _proxy_handler(req.via_mitm)
    if ph:
        handlers.append(ph)
    # Lab mode: don't verify MITM CA chain in stdlib by default when via mitm —
    # urllib still verifies; for MITM we open via http proxy CONNECT and may fail
    # without custom SSL. Prefer httpx if available.
    t0 = time.perf_counter()
    try:
        return _send_httpx(method, url, headers, data, req.via_mitm, req.timeout, req.follow_redirects, t0)
    except ImportError:
        pass
    except Exception as ex:
        # fall through to urllib
        last_err = ex
    else:
        last_err = None

    try:
        opener = urllib.request.build_opener(*handlers) if handlers else urllib.request.build_opener()
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        with opener.open(request, timeout=req.timeout) as resp:
            raw = resp.read(2_000_000)
            elapsed = (time.perf_counter() - t0) * 1000
            return {
                "ok": True,
                "status": getattr(resp, "status", 0),
                "reason": getattr(resp, "reason", ""),
                "headers": dict(resp.headers.items()),
                "body": raw.decode("utf-8", "replace"),
                "body_hex_preview": raw[:512].hex(),
                "elapsed_ms": round(elapsed, 1),
                "url": resp.geturl(),
                "via_mitm": req.via_mitm,
                "engine": "urllib",
            }
    except urllib.error.HTTPError as e:
        raw = e.read(2_000_000) if hasattr(e, "read") else b""
        elapsed = (time.perf_counter() - t0) * 1000
        return {
            "ok": False,
            "status": e.code,
            "reason": e.reason,
            "headers": dict(e.headers.items()) if e.headers else {},
            "body": raw.decode("utf-8", "replace"),
            "elapsed_ms": round(elapsed, 1),
            "url": url,
            "via_mitm": req.via_mitm,
            "engine": "urllib",
            "error": str(e),
        }
    except Exception as e:
        raise HTTPException(502, f"request failed: {e}" + (f" / {last_err}" if last_err else "")) from e


def _send_httpx(method, url, headers, data, via_mitm, timeout, follow, t0):
    import httpx

    proxies = None
    if via_mitm:
        port = os.environ.get("PNM_PROXY_PORT", "8888")
        proxies = f"http://127.0.0.1:{port}"
    with httpx.Client(
        proxies=proxies,
        verify=False,
        follow_redirects=follow,
        timeout=timeout,
    ) as client:
        resp = client.request(method, url, headers=headers, content=data)
        elapsed = (time.perf_counter() - t0) * 1000
        raw = resp.content[:2_000_000]
        return {
            "ok": 200 <= resp.status_code < 400,
            "status": resp.status_code,
            "reason": resp.reason_phrase,
            "headers": dict(resp.headers),
            "body": raw.decode("utf-8", "replace"),
            "body_hex_preview": raw[:512].hex(),
            "elapsed_ms": round(elapsed, 1),
            "url": str(resp.url),
            "via_mitm": via_mitm,
            "engine": "httpx",
        }


@router.get("/collections")
def httpclient_collections_get():
    store = _load_store()
    return {"ok": True, **store, "path": str(COLLECTIONS_PATH)}


@router.put("/collections")
def httpclient_collections_put(req: CollectionsPut):
    data = {"collections": req.collections, "environments": req.environments}
    _save_store(data)
    return {"ok": True, "path": str(COLLECTIONS_PATH)}


class FromEventRequest(BaseModel):
    event_id: str = ""
    payload_text: str = ""
    host: str = ""
    path: str = ""
    method: str = "GET"
    scheme: str = ""
    port: int = 0
    proto: str = ""


def _guess_scheme(host: str, port: int, proto: str, explicit: str) -> str:
    if explicit in ("http", "https"):
        return explicit
    p = (proto or "").upper()
    if "HTTPS" in p or "TLS" in p:
        return "https"
    if port in (443, 8443):
        return "https"
    if port in (80, 8080, 8000, 3000) or (host or "").startswith("127."):
        return "http"
    return "http" if port and port != 443 else "https"


def _parse_raw_http(text: str) -> tuple[str, str, dict[str, str], str]:
    """→ method, path, headers, body"""
    method, path, headers, body = "GET", "/", {}, ""
    if not text:
        return method, path, headers, body
    parts = text.split("\r\n\r\n", 1)
    if len(parts) == 1:
        parts = text.split("\n\n", 1)
    head = parts[0]
    body = parts[1] if len(parts) > 1 else ""
    lines = head.replace("\r\n", "\n").split("\n")
    if lines:
        first = lines[0].split()
        if len(first) >= 2 and first[0].isalpha():
            method = first[0].upper()
            path = first[1]
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip()] = v.strip()
    return method, path, headers, body


def build_draft(
    *,
    event_id: str = "",
    host: str = "",
    path: str = "/",
    method: str = "GET",
    payload_text: str = "",
    scheme: str = "",
    port: int = 0,
    proto: str = "",
) -> dict:
    method = (method or "GET").upper()
    host = (host or "").strip()
    path = path or "/"
    headers: dict[str, str] = {}
    body = ""
    if payload_text:
        method, path, headers, body = _parse_raw_http(payload_text)
    if not path.startswith("/") and not path.startswith("http"):
        path = "/" + path
    sch = _guess_scheme(host, int(port or 0), proto, scheme)
    if path.startswith("http"):
        url = path
    elif host:
        port_i = int(port or 0)
        default = 443 if sch == "https" else 80
        hostpart = f"{host}:{port_i}" if port_i and port_i != default else host
        url = f"{sch}://{hostpart}{path}"
    else:
        url = path
    # strip hop-by-hop / length for editable draft
    for drop in ("Content-Length", "content-length", "Transfer-Encoding", "Host", "host"):
        headers.pop(drop, None)
    return {
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "event_id": event_id,
    }


@router.post("/from-event")
def httpclient_from_event(req: FromEventRequest):
    """Build draft from client fields and/or stored MITM event_id."""
    payload_text = req.payload_text or ""
    host = req.host
    path = req.path
    method = req.method
    port = req.port
    proto = req.proto
    if req.event_id:
        try:
            from pnm.app import server as srv

            event, raw = srv._http_event(req.event_id)
            host = host or str(event.get("host") or event.get("http_host") or "")
            path = path or str(event.get("path") or "/")
            method = method or str(event.get("method") or "GET")
            port = port or int(event.get("port") or 0)
            proto = proto or str(event.get("proto") or "")
            # Prefer full raw from store over truncated list payload
            if raw:
                payload_text = raw.decode("latin-1", "replace")
            elif not payload_text and event.get("payload_text"):
                payload_text = str(event.get("payload_text"))
        except Exception:
            pass
    draft = build_draft(
        event_id=req.event_id,
        host=host,
        path=path,
        method=method,
        payload_text=payload_text,
        scheme=req.scheme,
        port=port,
        proto=proto,
    )
    return {"ok": True, "draft": draft}
