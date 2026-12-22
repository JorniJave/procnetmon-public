"""Integration: MITM hold blocks client until forward (local echo)."""
from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pnm.core.mitm.hold import HoldQueue
from pnm.core.mitm.proxy import CertStore, MitmProxy
from pnm.core.mitm.rules import RuleEngine


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_intercept_hold_blocks_then_forward():
    echo_port = _free_port()

    def echo_srv():
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", echo_port))
        srv.listen(5)
        srv.settimeout(10)
        try:
            c, _ = srv.accept()
            data = b""
            c.settimeout(3)
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk:
                    break
                data += chunk
            body = b'{"ok":true,"stand":"inline"}'
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n".encode()
                + b"Connection: close\r\n\r\n"
                + body
            )
            c.sendall(resp)
            c.close()
        except Exception:
            pass
        finally:
            srv.close()

    threading.Thread(target=echo_srv, daemon=True).start()
    time.sleep(0.05)

    hold = HoldQueue()
    hold.set_config(paused=True, intercept_request=True, intercept_response=False)
    proxy_port = _free_port()
    cert_dir = Path(tempfile.mkdtemp(prefix="pnm-mitm-test-"))
    proxy = MitmProxy(
        host="127.0.0.1",
        port=proxy_port,
        certs=CertStore(cert_dir),
        on_event=lambda _e: None,
        rules=RuleEngine([]),
    )
    proxy.hold_queue = hold
    proxy.start()
    time.sleep(0.15)

    result = {"raw": b"", "err": ""}

    def client():
        try:
            s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
            req = (
                f"GET http://127.0.0.1:{echo_port}/hold-test HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{echo_port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode()
            s.sendall(req)
            s.settimeout(10)
            buf = b""
            while True:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
            result["raw"] = buf
            s.close()
        except Exception as e:
            result["err"] = str(e)

    ct = threading.Thread(target=client, daemon=True)
    ct.start()
    iid = None
    for _ in range(80):
        pending = hold.list_pending()
        if pending:
            iid = pending[0]["id"]
            break
        time.sleep(0.1)
    assert iid, "request was not held by Intercept"
    assert hold.release(iid, "forward")
    ct.join(timeout=10)
    try:
        proxy.stop()
    except Exception:
        pass
    assert not result["err"], result["err"]
    assert b"200" in result["raw"] and b"ok" in result["raw"].lower(), result["raw"][:300]
    print("ok mitm intercept hold→forward")


if __name__ == "__main__":
    test_intercept_hold_blocks_then_forward()
    print("ALL OK")
