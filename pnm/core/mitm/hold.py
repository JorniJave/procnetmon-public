"""Blocking intercept queue for MITM hold (thread-per-connection)."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from pnm.core.mitm.flow import Flow

DEFAULT_HOLD_TIMEOUT = 600.0


@dataclass
class _HoldEntry:
    flow: Flow
    event: threading.Event = field(default_factory=threading.Event)
    slot: list = field(default_factory=lambda: ["forward", None])


class HoldQueue:
    """Shared queue: relay threads block until UI/API release()."""

    def __init__(self):
        self._lock = threading.Lock()
        self._pending: dict[str, _HoldEntry] = {}
        self.paused: bool = False
        self.intercept_request: bool = True
        self.intercept_response: bool = False
        self.host_filter: str = ""
        self.path_filter: str = ""

    def set_config(
        self,
        *,
        paused: bool | None = None,
        intercept_request: bool | None = None,
        intercept_response: bool | None = None,
        host_filter: str | None = None,
        path_filter: str | None = None,
    ) -> dict:
        with self._lock:
            if paused is not None:
                self.paused = bool(paused)
            if intercept_request is not None:
                self.intercept_request = bool(intercept_request)
            if intercept_response is not None:
                self.intercept_response = bool(intercept_response)
            if host_filter is not None:
                self.host_filter = host_filter or ""
            if path_filter is not None:
                self.path_filter = path_filter or ""
        return self.status_dict()

    def status_dict(self) -> dict:
        with self._lock:
            return {
                "paused": self.paused,
                "intercept_request": self.intercept_request,
                "intercept_response": self.intercept_response,
                "host_filter": self.host_filter,
                "path_filter": self.path_filter,
                "pending": len(self._pending),
            }

    def _scope_ok(self, flow: Flow) -> bool:
        hf = (self.host_filter or "").strip().lower()
        pf = (self.path_filter or "").strip().lower()
        hosts = [
            (flow.host or "").lower(),
            (flow.meta.get("http_host") or "").lower(),
        ]
        if hf and not any(hf in h for h in hosts if h):
            return False
        if pf and pf not in (flow.path or "").lower():
            return False
        return True

    def should_hold(self, flow: Flow) -> bool:
        if not self.paused:
            return False
        if flow.direction == "C→S" and not self.intercept_request:
            return False
        if flow.direction == "S→C" and not self.intercept_response:
            return False
        return self._scope_ok(flow)

    def enqueue_and_wait(
        self,
        flow: Flow,
        timeout: float | None = DEFAULT_HOLD_TIMEOUT,
    ) -> tuple[str, bytes | None]:
        """Block until release(); on timeout → forward original."""
        entry = _HoldEntry(flow=flow)
        with self._lock:
            self._pending[flow.id] = entry
        try:
            ok = entry.event.wait(timeout if timeout is not None else DEFAULT_HOLD_TIMEOUT)
            if not ok:
                with self._lock:
                    self._pending.pop(flow.id, None)
                return "forward", None
            action = str(entry.slot[0] or "forward").lower()
            edited = entry.slot[1]
            if action == "drop":
                return "drop", None
            if action == "forward" and isinstance(edited, (bytes, bytearray)):
                return "forward", bytes(edited)
            return "forward", None
        finally:
            with self._lock:
                self._pending.pop(flow.id, None)

    def release(self, flow_id: str, action: str, edited_bytes: bytes | None = None) -> bool:
        fid = (flow_id or "").strip()
        if not fid:
            return False
        action = (action or "forward").strip().lower()
        with self._lock:
            entry = self._pending.get(fid)
        if not entry:
            return False
        entry.slot[0] = action
        entry.slot[1] = edited_bytes if action == "forward" else None
        entry.event.set()
        return True

    def list_pending(self, *, raw_limit: int = 131072) -> list[dict]:
        with self._lock:
            items = [e.flow.to_queue_item(raw_limit=raw_limit) for e in self._pending.values()]
        items.sort(key=lambda x: float(x.get("ts") or 0))
        return items[-200:]

    def clear(self) -> int:
        """Drop all waiting flows."""
        return self._release_all("drop")

    def forward_all(self, *, edited_bytes: bytes | None = None) -> int:
        return self._release_all("forward", edited_bytes=edited_bytes)

    def _release_all(self, action: str, *, edited_bytes: bytes | None = None) -> int:
        with self._lock:
            entries = list(self._pending.values())
        n = 0
        for entry in entries:
            entry.slot[0] = action
            entry.slot[1] = edited_bytes if action == "forward" else None
            entry.event.set()
            n += 1
        return n

    def pending_ids(self) -> list[str]:
        with self._lock:
            return list(self._pending.keys())