"""Addon loader + MITM hook smoke (no pytest required)."""
from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.core.mitm import addons as am  # noqa: E402
from pnm.core.mitm.addons import AddonManager  # noqa: E402
from pnm.core.mitm.proxy import CertStore, HttpMessage, MitmProxy  # noqa: E402
from pnm.core.mitm.rules import RuleEngine  # noqa: E402


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_addon_manager_loads_header_flag(tmp_path=None):
    base = Path(tmp_path) if tmp_path else Path(tempfile.mkdtemp(prefix="pnm-addon-"))
    addon_dir = base / "addons"
    addon_dir.mkdir(parents=True, exist_ok=True)
    (addon_dir / "flag.py").write_text(
        'def request(flow):\n    flow.set_header("X-Pnm-Addon", "1")\n',
        encoding="utf-8",
    )
    mgr = AddonManager(addon_dir)
    st = mgr.reload()
    assert st["count"] == 1
    msg = HttpMessage(is_request=True)
    msg.method = "GET"
    msg.path = "/"
    msg.headers = [("Host", "lab.local")]
    act, msg2 = mgr.apply(msg, "C→S", "lab.local", 80, {"path": "/"})
    assert act == "forward"
    assert msg2.get_header("X-Pnm-Addon") == "1"


def test_addon_through_mitm_proxy(tmp_path=None):
    echo_port = _free_port()
    seen: dict = {}

    def echo_srv():
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", echo_port))
        srv.listen(5)
        srv.settimeout(12)
        try:
            c, _ = srv.accept()
            data = b""
            c.settimeout(3)
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk:
                    break
                data += chunk
            seen["raw"] = data
            body = b"ok"
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n".encode()
                + b"Connection: close\r\n\r\n"
                + body
            )
            c.sendall(resp)
            c.close()
        finally:
            srv.close()

    threading.Thread(target=echo_srv, daemon=True).start()
    time.sleep(0.05)

    base = Path(tmp_path) if tmp_path else Path(tempfile.mkdtemp(prefix="pnm-addon-"))
    addon_dir = base / "addons"
    addon_dir.mkdir(parents=True, exist_ok=True)
    (addon_dir / "flag.py").write_text(
        'def request(flow):\n    flow.set_header("X-Pnm-Addon", "1")\n',
        encoding="utf-8",
    )
    am._shared = AddonManager(addon_dir)
    am._shared.reload()

    proxy_port = _free_port()
    cert_dir = Path(tempfile.mkdtemp(prefix="pnm-addon-test-"))
    proxy = MitmProxy(
        "127.0.0.1",
        proxy_port,
        CertStore(cert_dir),
        on_event=lambda _e: None,
        rules=RuleEngine(None),
    )
    proxy.start()
    time.sleep(0.15)
    try:
        c = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        req = (
            f"GET http://127.0.0.1:{echo_port}/ HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{echo_port}\r\n"
            "Connection: close\r\n\r\n"
        )
        c.sendall(req.encode())
        c.recv(4096)
        c.close()
    finally:
        proxy.stop()

    assert b"X-Pnm-Addon: 1" in seen.get("raw", b"")


if __name__ == "__main__":
    test_addon_manager_loads_header_flag()
    test_addon_through_mitm_proxy()
    print("test_addons_load OK")
