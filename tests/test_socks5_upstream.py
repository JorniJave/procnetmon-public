"""SOCKS5 upstream handshake (mock server, no external network)."""
import socket
import struct
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pnm.core.mitm.proxy import connect_remote  # noqa: E402


def _recv_bytes(conn: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise OSError("mock peer closed")
        buf += chunk
    return buf


def _run_mock_socks5(
    bind_host: str,
    bind_port: int,
    *,
    expect_domain: str,
    expect_port: int,
    user: str = "",
    password: str = "",
    errors: list[str],
):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, bind_port))
    srv.listen(1)
    srv.settimeout(8.0)
    conn, _ = srv.accept()
    conn.settimeout(8.0)
    try:
        ver, nmeth = _recv_bytes(conn, 2)
        methods = _recv_bytes(conn, nmeth) if nmeth else b""
        if user or password:
            if b"\x02" not in methods:
                conn.sendall(b"\x05\xff")
                errors.append("no userpass offered")
                return
            conn.sendall(b"\x05\x02")
            auth_ver = _recv_bytes(conn, 1)[0]
            if auth_ver != 1:
                errors.append("bad auth ver")
                return
            ulen = _recv_bytes(conn, 1)[0]
            uname = _recv_bytes(conn, ulen)
            plen = _recv_bytes(conn, 1)[0]
            pword = _recv_bytes(conn, plen)
            if uname.decode() != user or pword.decode() != password:
                conn.sendall(b"\x01\x01")
                errors.append("bad credentials")
                return
            conn.sendall(b"\x01\x00")
        else:
            conn.sendall(b"\x05\x00")

        hdr = _recv_bytes(conn, 4)
        if len(hdr) < 4 or hdr[1] != 1:
            errors.append("bad CONNECT cmd")
            return
        atyp = hdr[3]
        dest_host = ""
        if atyp == 3:
            ln = _recv_bytes(conn, 1)[0]
            dest_host = _recv_bytes(conn, ln).decode("ascii")
            _recv_bytes(conn, 2)
        elif atyp == 1:
            _recv_bytes(conn, 4 + 2)
        else:
            errors.append(f"unexpected atyp {atyp}")
            return
        if atyp == 3 and dest_host != expect_domain:
            errors.append(f"domain {dest_host!r} != {expect_domain!r}")
        # success reply: domain echo
        hb = expect_domain.encode("ascii")
        reply = b"\x05\x00\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", expect_port)
        conn.sendall(reply)
    finally:
        conn.close()
        srv.close()


def test_socks5h_no_auth():
    errors: list[str] = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.close()
    th = threading.Thread(
        target=_run_mock_socks5,
        args=("127.0.0.1", port),
        kwargs={"expect_domain": "target.example", "expect_port": 443, "errors": errors},
        daemon=True,
    )
    th.start()
    sock = connect_remote("target.example", 443, upstream_proxy=f"socks5h://127.0.0.1:{port}", timeout=5)
    try:
        assert sock
    finally:
        sock.close()
    th.join(timeout=3)
    assert not errors, errors


def test_socks5_userpass():
    errors: list[str] = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.close()
    th = threading.Thread(
        target=_run_mock_socks5,
        args=("127.0.0.1", port),
        kwargs={
            "expect_domain": "lab.local",
            "expect_port": 80,
            "user": "alice",
            "password": "secret",
            "errors": errors,
        },
        daemon=True,
    )
    th.start()
    up = f"socks5h://alice:secret@127.0.0.1:{port}"
    sock = connect_remote("lab.local", 80, upstream_proxy=up, timeout=5)
    try:
        assert sock
    finally:
        sock.close()
    th.join(timeout=3)
    assert not errors, errors


if __name__ == "__main__":
    test_socks5h_no_auth()
    test_socks5_userpass()
    print("test_socks5_upstream OK")