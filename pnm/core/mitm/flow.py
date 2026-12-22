"""HTTP flow snapshot for MITM intercept hold."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Flow:
    id: str
    direction: str  # C→S | S→C
    host: str
    port: int
    method: str
    path: str
    headers: list[tuple[str, str]]
    body: bytes
    status: int
    raw: bytes
    meta: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def to_queue_item(self, *, raw_limit: int = 131072) -> dict:
        raw = self.raw or b""
        clipped = raw[:raw_limit]
        try:
            raw_text = clipped.decode("utf-8")
        except UnicodeDecodeError:
            raw_text = clipped.decode("latin-1", "replace")
        item = {
            "id": self.id,
            "ts": self.ts,
            "direction": self.direction,
            "dir": self.direction,
            "host": self.host,
            "port": self.port,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "headers": [[k, v] for k, v in self.headers],
            "body_len": len(self.body or b""),
            "raw_len": len(raw),
            "raw_text": raw_text,
            "raw_truncated": len(raw) > raw_limit,
        }
        if self.meta:
            item["meta"] = dict(self.meta)
        return item


def new_flow_id() -> str:
    return uuid.uuid4().hex[:16]


def flow_from_message(
    *,
    direction: str,
    host: str,
    port: int,
    msg,
    raw: bytes,
    ctx: dict | None = None,
) -> Flow:
    """Build Flow from MitmProxy HttpMessage + serialized bytes."""
    ctx = ctx or {}
    http_host = (ctx.get("http_host") or host or "").strip()
    path = msg.path if msg.is_request else (ctx.get("path") or msg.path or "")
    method = msg.method if msg.is_request else (ctx.get("method") or "")
    status = int(msg.status_code or 0) if not msg.is_request else 0
    return Flow(
        id=new_flow_id(),
        direction=direction,
        host=host,
        port=int(port or 0),
        method=method,
        path=path,
        headers=list(msg.headers),
        body=bytes(msg.body or b""),
        status=status,
        raw=bytes(raw),
        meta={
            "http_host": http_host,
            "exchange_id": ctx.get("exchange_id") or 0,
            "is_tls": bool(ctx.get("is_tls")),
        },
    )