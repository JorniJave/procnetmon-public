"""Site map tree from MITM HTTP events (host → path segments)."""
from __future__ import annotations

import threading
import time
from typing import Any


def _norm_host(host: str) -> str:
    h = (host or "").strip().lower()
    if h.startswith("http://") or h.startswith("https://"):
        from urllib.parse import urlparse
        h = (urlparse(h).hostname or h).lower()
    return h


def _split_path(path: str) -> list[str]:
    p = (path or "/").split("?", 1)[0].strip() or "/"
    if not p.startswith("/"):
        p = "/" + p
    parts = [x for x in p.split("/") if x]
    return parts or ["/"]


class SiteMapStore:
    """Thread-safe host → URL path index with segment tree export."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # host -> path_key -> entry
        self._entries: dict[str, dict[str, dict[str, Any]]] = {}

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def add(self, host: str, path: str, method: str = "GET", proto: str = "HTTP") -> dict:
        host_n = _norm_host(host)
        if not host_n:
            raise ValueError("host required")
        path_n = (path or "/").split("?", 1)[0] or "/"
        method_u = (method or "GET").upper()
        now = time.time()
        with self._lock:
            bucket = self._entries.setdefault(host_n, {})
            ent = bucket.get(path_n)
            if ent:
                ent["count"] = int(ent.get("count") or 0) + 1
                ent["last_ts"] = now
                if method_u not in ent.get("methods", []):
                    ent.setdefault("methods", []).append(method_u)
            else:
                ent = {
                    "path": path_n,
                    "methods": [method_u],
                    "proto": proto or "HTTP",
                    "count": 1,
                    "first_ts": now,
                    "last_ts": now,
                }
                bucket[path_n] = ent
            return dict(ent, host=host_n)

    def ingest_event(self, event: dict) -> bool:
        if event.get("kind") != "http":
            return False
        direction = str(event.get("dir") or "")
        if not direction.startswith("C"):
            return False
        method = (event.get("method") or "").upper()
        if method in ("", "CONNECT"):
            return False
        host = _norm_host(str(event.get("http_host") or event.get("host") or ""))
        if not host:
            return False
        path = str(event.get("path") or "/")
        proto = str(event.get("proto") or "HTTP")
        try:
            self.add(host, path, method, proto)
        except ValueError:
            return False
        return True

    def list_hosts(self) -> list[str]:
        with self._lock:
            return sorted(self._entries.keys())

    def list_flat(self, host: str = "") -> list[dict]:
        host_n = _norm_host(host) if host else ""
        out: list[dict] = []
        with self._lock:
            hosts = [host_n] if host_n else sorted(self._entries.keys())
            for h in hosts:
                for ent in sorted((self._entries.get(h) or {}).values(), key=lambda x: x.get("path") or ""):
                    out.append({**ent, "host": h})
        return out

    def _seg_node(self, label: str, ent: dict | None = None) -> dict:
        node: dict[str, Any] = {"name": label, "children": []}
        if ent:
            node["path"] = ent.get("path")
            node["methods"] = list(ent.get("methods") or [])
            node["proto"] = ent.get("proto") or "HTTP"
            node["count"] = int(ent.get("count") or 1)
            node["leaf"] = True
        return node

    def tree_for_host(self, host: str) -> dict:
        host_n = _norm_host(host)
        root: dict[str, Any] = {"host": host_n, "children": []}
        with self._lock:
            paths = list((self._entries.get(host_n) or {}).values())
        paths.sort(key=lambda x: x.get("path") or "")
        for ent in paths:
            parts = _split_path(str(ent.get("path") or "/"))
            cur = root["children"]
            for i, seg in enumerate(parts):
                is_leaf = i == len(parts) - 1
                found = next((n for n in cur if n.get("name") == seg and not n.get("leaf")), None)
                if not found:
                    found = self._seg_node(seg, ent if is_leaf else None)
                    cur.append(found)
                elif is_leaf:
                    found.update({
                        "path": ent.get("path"),
                        "methods": list(ent.get("methods") or []),
                        "proto": ent.get("proto"),
                        "count": int(ent.get("count") or 1),
                        "leaf": True,
                    })
                cur = found.setdefault("children", [])
        return root

    def to_tree(self) -> list[dict]:
        return [self.tree_for_host(h) for h in self.list_hosts()]

    def snapshot(self) -> dict:
        with self._lock:
            hosts = len(self._entries)
            paths = sum(len(v) for v in self._entries.values())
        return {
            "hosts": hosts,
            "paths": paths,
            "tree": self.to_tree(),
            "flat": self.list_flat(),
        }


# Shared store for API + MITM hook
site_map = SiteMapStore()