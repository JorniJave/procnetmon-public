"""Simple query-param API stand for Intruder-style testing — 127.0.0.1:18081."""
from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18081


class FuzzHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[fuzz] {fmt % args}\n")

    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def _json(self, obj: dict, status: int = 200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query, keep_blank_values=True)

        if path == "/echo":
            body = self._read_body()
            self._json({
                "endpoint": "echo",
                "method": self.command,
                "path": self.path,
                "query": qs,
                "body": body.decode("utf-8", "replace"),
            })
            return
        if path == "/user":
            uid = (qs.get("id") or ["0"])[0]
            self._json({"endpoint": "user", "id": uid})
            return
        if path == "/search":
            q = (qs.get("q") or [""])[0]
            self._json({"endpoint": "search", "q": q})
            return
        self._json({"error": "not_found", "path": path}, status=404)


def main():
    ap = argparse.ArgumentParser(description="ProcNetMon API fuzz stand")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), FuzzHandler)
    print(
        f"API fuzz stand http://{args.host}:{args.port}/  "
        f"(/echo, /user?id=, /search?q=)",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()