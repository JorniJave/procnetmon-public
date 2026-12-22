"""MITM proxy throughput smoke: 50 sequential (and optional concurrent) HTTP via proxy."""
from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.core.mitm.proxy import CertStore, MitmProxy
from pnm.core.mitm.rules import RuleEngine


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _start_echo_server(port: int) -> threading.Thread:
    def echo_srv():
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(64)
        srv.settimeout(30)
        try:
            while True:
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    break
                data = b""
                c.settimeout(3)
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                body = b'{"ok":true}'
                resp = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode()
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                c.sendall(resp)
                c.close()
        finally:
            srv.close()

    t = threading.Thread(target=echo_srv, daemon=True)
    t.start()
    return t


def _request_via_proxy(proxy_port: int, echo_port: int, seq: int) -> tuple[int, bytes]:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    try:
        req = (
            f"GET http://127.0.0.1:{echo_port}/perf/{seq} HTTP/1.1\r\n"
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
    finally:
        s.close()
    status = 0
    if buf.startswith(b"HTTP/"):
        try:
            status = int(buf.split(b" ", 2)[1])
        except (IndexError, ValueError):
            status = 0
    return status, buf


def test_mitm_perf_sequential_50():
    echo_port = _free_port()
    _start_echo_server(echo_port)
    time.sleep(0.05)

    proxy_port = _free_port()
    cert_dir = Path(tempfile.mkdtemp(prefix="pnm-mitm-perf-"))
    proxy = MitmProxy(
        "127.0.0.1",
        proxy_port,
        CertStore(cert_dir),
        on_event=lambda _e: None,
        rules=RuleEngine([]),
    )
    proxy.start()
    time.sleep(0.15)
    t0 = time.perf_counter()
    try:
        for i in range(50):
            status, raw = _request_via_proxy(proxy_port, echo_port, i)
            assert status == 200, f"request {i}: status={status} raw={raw[:120]!r}"
    finally:
        proxy.stop()
    elapsed = time.perf_counter() - t0
    assert elapsed < 30.0, f"50 sequential requests took {elapsed:.2f}s (limit 30s)"
    print(f"mitm perf sequential: 50 OK in {elapsed:.2f}s", flush=True)


def test_mitm_perf_concurrent_20x5():
    echo_port = _free_port()
    _start_echo_server(echo_port)
    time.sleep(0.05)

    proxy_port = _free_port()
    cert_dir = Path(tempfile.mkdtemp(prefix="pnm-mitm-perf-c-"))
    proxy = MitmProxy(
        "127.0.0.1",
        proxy_port,
        CertStore(cert_dir),
        on_event=lambda _e: None,
        rules=RuleEngine([]),
    )
    proxy.start()
    time.sleep(0.15)
    t0 = time.perf_counter()
    errors: list[str] = []
    try:
        with ThreadPoolExecutor(max_workers=20) as pool:
            futs = [
                pool.submit(_request_via_proxy, proxy_port, echo_port, t * 5 + r)
                for t in range(20)
                for r in range(5)
            ]
            for fut in as_completed(futs):
                status, raw = fut.result()
                if status != 200:
                    errors.append(f"status={status} raw={raw[:80]!r}")
    finally:
        proxy.stop()
    elapsed = time.perf_counter() - t0
    assert not errors, "concurrent failures: " + "; ".join(errors[:5])
    assert elapsed < 30.0, f"100 concurrent requests took {elapsed:.2f}s (limit 30s)"
    print(f"mitm perf concurrent: 20x5 OK in {elapsed:.2f}s", flush=True)


if __name__ == "__main__":
    test_mitm_perf_sequential_50()
    test_mitm_perf_concurrent_20x5()
    print("test_mitm_perf_smoke OK")