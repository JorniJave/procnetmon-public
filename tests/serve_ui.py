"""Static server for electron/renderer + mock bridge for Playwright."""
from __future__ import annotations

import os
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RENDERER = ROOT / "electron" / "renderer"
BRIDGE = (ROOT / "tests" / "ui_mock_bridge.js").read_text(encoding="utf-8")
PORT = int(os.environ.get("PNM_UI_PORT", "5177"))


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(RENDERER), **kwargs)

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_GET(self):
        if self.path.split("?", 1)[0] in ("/", "/index.html"):
            html = (RENDERER / "index.html").read_text(encoding="utf-8")
            # Relax CSP for fetch to API during UI tests; inject mock bridge
            html = html.replace(
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'",
                "default-src 'self' http://127.0.0.1:* http://localhost:*; "
                "connect-src 'self' http://127.0.0.1:* http://localhost:*; "
                "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'",
            )
            inject = f"<script>{BRIDGE}</script>\n  <script>"
            # stub webview so layout code doesn't explode
            html = html.replace("<webview ", "<div data-stub-webview ")
            html = html.replace("</webview>", "</div>")
            html = html.replace('<script src="i18n.js"></script>', inject + '\n  <script src="i18n.js"></script>')
            data = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        return super().do_GET()

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    httpd = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"UI http://127.0.0.1:{PORT}", flush=True)
    httpd.serve_forever()
