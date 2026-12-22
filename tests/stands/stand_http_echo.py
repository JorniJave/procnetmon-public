"""HTTP/1.1 echo stand — 127.0.0.1:18080 JSON echo of request."""
from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 18080


class EchoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[echo] {self.address_string()} {fmt % args}\n")

    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n <= 0:
            return b""
        return self.rfile.read(n)

    def _reply_json(self, data: dict, status: int = 200):
        body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def _handle(self):
        body = self._read_body()
        headers = {k: v for k, v in self.headers.items()}
        payload = {
            "method": self.command,
            "path": self.path,
            "headers": headers,
            "body_b64": body.hex() if body else "",
            "body_text": body.decode("utf-8", "replace") if body else "",
        }
        self._reply_json(payload)


def main():
    ap = argparse.ArgumentParser(description="ProcNetMon HTTP echo stand")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), EchoHandler)
    print(f"HTTP echo stand http://{args.host}:{args.port}/  (Ctrl+C to stop)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()