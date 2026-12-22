"""Local HTTP OAST callback server (lab-only, loopback)."""
from __future__ import annotations

import os
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse


def _default_port() -> int:
    try:
        return int(os.environ.get("PNM_OAST_PORT", "18900"))
    except ValueError:
        return 18900


class _OastHandler(BaseHTTPRequestHandler):
    service: "OastService | None" = None

    def log_message(self, fmt: str, *args) -> None:  # noqa: ARG002
        pass

    def _record(self, token: str) -> None:
        svc = self.service
        if not svc:
            return
        svc._record_hit(
            token=token,
            method=self.command,
            path=self.path,
            headers={k: v for k, v in self.headers.items()},
            client=self.client_address[0] if self.client_address else "",
        )

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle(head_only=True)

    def _handle(self, head_only: bool = False) -> None:
        parsed = urlparse(self.path)
        token = parsed.path.lstrip("/").split("/", 1)[0] or "root"
        self._record(token)
        body = b"OK"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(body)


class OastService:
    def __init__(self, host: str = "127.0.0.1", port: int | None = None) -> None:
        self.host = host
        self.port = port if port is not None else _default_port()
        self._lock = threading.Lock()
        self._hits: list[dict[str, Any]] = []
        self._tokens: set[str] = set()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> dict:
        if self.running:
            return {"ok": True, "running": True, "port": self.port, "host": self.host}
        handler = type("BoundOastHandler", (_OastHandler,), {})
        handler.service = self
        try:
            self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
            self._httpd.daemon_threads = True
            self._thread = threading.Thread(
                target=self._httpd.serve_forever,
                daemon=True,
                name=f"oast-{self.port}",
            )
            self._thread.start()
        except OSError as ex:
            self._httpd = None
            self._thread = None
            return {"ok": False, "running": False, "error": str(ex)}
        return {"ok": True, "running": True, "port": self.port, "host": self.host}

    def stop(self) -> dict:
        if self._httpd:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
            try:
                self._httpd.server_close()
            except Exception:
                pass
        self._httpd = None
        self._thread = None
        return {"ok": True, "running": False}

    def status(self) -> dict:
        return {
            "running": self.running,
            "host": self.host,
            "port": self.port,
            "hits": len(self._hits),
            "tokens": len(self._tokens),
            "base_url": f"http://{self.host}:{self.port}",
        }

    def new_id(self, prefix: str = "") -> dict:
        token = (prefix.strip() or uuid.uuid4().hex[:12])
        token = token.replace("/", "")[:64] or uuid.uuid4().hex[:12]
        with self._lock:
            self._tokens.add(token)
        url = f"http://{self.host}:{self.port}/{token}"
        if self.port == 80:
            url = f"http://{self.host}/{token}"
        return {"token": token, "url": url}

    def register_url(self, url: str) -> dict:
        parsed = urlparse(url)
        token = parsed.path.lstrip("/").split("/", 1)[0]
        if not token:
            raise ValueError("token missing in path")
        with self._lock:
            self._tokens.add(token)
        return {"token": token, "url": url}

    def _record_hit(
        self,
        *,
        token: str,
        method: str,
        path: str,
        headers: dict[str, str],
        client: str,
    ) -> None:
        parsed = urlparse(path)
        qs = {k: v[-1] if len(v) == 1 else v for k, v in parse_qs(parsed.query).items()}
        hit = {
            "id": uuid.uuid4().hex[:12],
            "token": token,
            "method": method,
            "path": path,
            "query": qs,
            "headers": headers,
            "client": client,
            "ts": time.time(),
        }
        with self._lock:
            self._hits.append(hit)
            if len(self._hits) > 2000:
                del self._hits[:-2000]

    def hits(self, limit: int = 200) -> list[dict]:
        lim = max(1, min(int(limit), 2000))
        with self._lock:
            return list(self._hits[-lim:])

    def clear_hits(self) -> int:
        with self._lock:
            n = len(self._hits)
            self._hits.clear()
            return n


oast_service = OastService()