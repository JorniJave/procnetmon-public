"""Local HTTP(S) MITM proxy for lab debugging. Explicit CA install required.

Сообщения HTTP/1.1 буферизуются целиком (headers+body, gzip/br распаковывается),
проходят через правила перезаписи (rules.RuleEngine) и уходят дальше.
TLS ALPN: ``h2`` + ``http/1.1`` когда ``PNM_HTTP2`` включён; иначе только ``http/1.1``.
При ALPN ``h2`` с обеих сторон — HTTP/2 relay (``mitm.http2``); иначе HTTP/1.1 rewrite или raw fallback.
После Upgrade: websocket — покадровый rewrite текстовых фреймов.
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import ipaddress
import os
import socket
import ssl
import struct
import threading
import time
from pathlib import Path
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pnm.core.mitm.addons import get_addon_manager
from pnm.core.mitm.flow import flow_from_message
from pnm.core.mitm.hold import HoldQueue
from pnm.core.mitm.rules import header_value  # noqa: E402
from pnm.app.limits import PROXY_EVENT_PAYLOAD
from pnm.core.mitm import http2 as h2mitm

EventCb = Callable[[dict], None]

MAX_HEAD = 1 << 20          # 1 MB на заголовки
MAX_BODY = 128 << 20        # 128 MB буфер тела сообщения


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("upstream proxy connection closed")
        buf += chunk
    return buf


def _socks5_upstream_connect(
    sock: socket.socket,
    dest_host: str,
    dest_port: int,
    *,
    remote_dns: bool,
    username: str = "",
    password: str = "",
) -> None:
    """SOCKS5 CONNECT on a socket already tied to the proxy (RFC 1928)."""
    want_auth = bool(username or password)
    if want_auth:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    sel = _recv_exact(sock, 2)
    if sel[0] != 5:
        raise OSError(f"SOCKS5 bad version: {sel[0]}")
    method = sel[1]
    if method == 0xFF:
        raise OSError("SOCKS5: no acceptable auth method")
    if method == 0x02:
        u = (username or "").encode("utf-8")
        p = (password or "").encode("utf-8")
        if len(u) > 255 or len(p) > 255:
            raise OSError("SOCKS5 credentials too long")
        sock.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
        auth = _recv_exact(sock, 2)
        if auth[0] != 1 or auth[1] != 0:
            raise OSError("SOCKS5 username/password rejected")
    elif method != 0:
        raise OSError(f"SOCKS5 unsupported auth method {method}")

    port_b = struct.pack("!H", int(dest_port))
    if remote_dns:
        host_b = dest_host.encode("idna")
        if len(host_b) > 255:
            raise OSError("SOCKS5 hostname too long")
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + port_b
    else:
        packed = None
        atyp = 0x01
        try:
            for fam, _, _, _, sa in socket.getaddrinfo(
                dest_host, dest_port, type=socket.SOCK_STREAM
            ):
                if fam == socket.AF_INET:
                    packed = socket.inet_aton(sa[0])
                    atyp = 0x01
                    break
                if fam == socket.AF_INET6 and packed is None:
                    packed = socket.inet_pton(socket.AF_INET6, sa[0])
                    atyp = 0x04
        except OSError:
            packed = None
        if packed is None:
            host_b = dest_host.encode("idna")
            if len(host_b) > 255:
                raise OSError("SOCKS5 hostname too long")
            req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + port_b
        else:
            req = bytes([5, 1, 0, atyp]) + packed + port_b

    sock.sendall(req)
    rep = _recv_exact(sock, 4)
    if rep[0] != 5:
        raise OSError(f"SOCKS5 bad reply version: {rep[0]}")
    if rep[1] != 0:
        raise OSError(f"SOCKS5 CONNECT failed, rep={rep[1]}")
    atyp = rep[3]
    if atyp == 1:
        _recv_exact(sock, 4 + 2)
    elif atyp == 3:
        ln = _recv_exact(sock, 1)[0]
        _recv_exact(sock, ln + 2)
    elif atyp == 4:
        _recv_exact(sock, 16 + 2)
    else:
        raise OSError(f"SOCKS5 unknown address type {atyp}")


def connect_remote(host: str, port: int, *, upstream_proxy: str = "", timeout: float = 15) -> socket.socket:
    """TCP to origin, via direct connect, HTTP CONNECT, or SOCKS5 upstream."""
    up = (upstream_proxy or os.environ.get("PNM_UPSTREAM_PROXY", "")).strip()
    if not up:
        return socket.create_connection((host, port), timeout=timeout)
    from urllib.parse import urlparse, unquote

    parsed = urlparse(up if "://" in up else f"http://{up}")
    scheme = (parsed.scheme or "http").lower()
    proxy_host = parsed.hostname
    proxy_port = parsed.port or (1080 if scheme.startswith("socks5") else 8080)
    if not proxy_host:
        raise OSError(f"invalid upstream proxy: {up}")
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        if scheme in ("socks5", "socks5h"):
            user = unquote(parsed.username or "") if parsed.username else ""
            pwd = unquote(parsed.password or "") if parsed.password else ""
            _socks5_upstream_connect(
                sock,
                host,
                port,
                remote_dns=(scheme == "socks5h"),
                username=user,
                password=pwd,
            )
            return sock

        target = f"{host}:{port}"
        req = (
            f"CONNECT {target} HTTP/1.1\r\n"
            f"Host: {target}\r\n"
            f"Proxy-Connection: keep-alive\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode("latin-1")
        sock.sendall(req)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        status = buf.split(b"\r\n", 1)[0] if buf else b""
        if b" 200" not in status:
            raise OSError(f"upstream CONNECT failed ({up}): {status.decode('latin-1', 'replace')[:200]}")
        return sock
    except Exception:
        sock.close()
        raise
SESSION_TIMEOUT = 120       # idle секунд на сообщение
WS_MAX_FRAME = 16 << 20     # 16 MB на WS-фрейм


def sslkeylog_path() -> Path:
    p = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "ProcNetMon" / "sslkeys.log"
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return p


def attach_keylog(ctx: ssl.SSLContext) -> None:
    """Писать NSS key log с MITM-сокетов (Wireshark TLS decrypt без SSLKEYLOGFILE у игры)."""
    try:
        from pnm.core.mitm.tls_capture import ensure_keylog_header
        path = ensure_keylog_header()
        ctx.keylog_filename = str(path)
    except Exception:
        try:
            ctx.keylog_filename = str(sslkeylog_path())
        except Exception:
            pass


def tls_sock_summary(sock) -> dict:
    out = {"version": "", "cipher": "", "alpn": "", "peer_cn": "", "peer_san": "", "peer_fp": ""}
    try:
        out["version"] = sock.version() or ""
    except Exception:
        pass
    try:
        c = sock.cipher()
        if c:
            out["cipher"] = str(c[0] or "")
    except Exception:
        pass
    try:
        out["alpn"] = sock.selected_alpn_protocol() or ""
    except Exception:
        pass
    try:
        cert = sock.getpeercert() or {}
        for rdn in cert.get("subject") or ():
            for k, v in rdn:
                if k == "commonName":
                    out["peer_cn"] = v
        sans = [f"{t}:{v}" for t, v in (cert.get("subjectAltName") or ())[:8]]
        out["peer_san"] = ", ".join(sans)
    except Exception:
        pass
    try:
        der = sock.getpeercert(binary_form=True)
        if der:
            out["peer_fp"] = hashlib.sha256(der).hexdigest()[:16]
    except Exception:
        pass
    return out


class CertStore:
    CERT_VERSION = "v3"

    def __init__(self, folder: Path):
        self.folder = folder
        self.folder.mkdir(parents=True, exist_ok=True)
        self.ca_key_path = folder / "ca.key.pem"
        self.ca_cert_path = folder / "ca.cer.pem"
        self.ca_der_path = folder / "ca.cer"
        self._lock = threading.Lock()
        self._leaf: dict[str, tuple[bytes, bytes]] = {}
        ver_file = folder / "certver"
        if ver_file.exists():
            try:
                if ver_file.read_text().strip() != self.CERT_VERSION:
                    self._wipe()
            except OSError:
                self._wipe()
        else:
            self._wipe()
        self._ensure_ca()
        try:
            ver_file.write_text(self.CERT_VERSION)
        except OSError:
            pass

    def _wipe(self):
        for p in self.folder.iterdir():
            if p.is_file():
                try:
                    p.unlink()
                except OSError:
                    pass

    def _ensure_ca(self):
        if self.ca_key_path.exists() and self.ca_cert_path.exists():
            self.ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
            self.ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            return
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "ProcNetMon Lab CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ProcNetMon"),
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(dt.datetime.utcnow() - dt.timedelta(days=1))
            .not_valid_after(dt.datetime.utcnow() + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        self.ca_key, self.ca_cert = key, cert
        self.ca_key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
        pem = cert.public_bytes(serialization.Encoding.PEM)
        der = cert.public_bytes(serialization.Encoding.DER)
        self.ca_cert_path.write_bytes(pem)
        self.ca_der_path.write_bytes(der)

    def leaf_files(self, host: str) -> tuple[Path, Path]:
        with self._lock:
            safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in host)[:80]
            key_p = self.folder / f"leaf_{safe}.key.pem"
            crt_p = self.folder / f"leaf_{safe}.crt.pem"
            if key_p.exists() and crt_p.exists():
                return key_p, crt_p
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            san: list = []
            try:
                san.append(x509.IPAddress(ipaddress.ip_address(host)))
            except ValueError:
                san.append(x509.DNSName(host))
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])])
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(self.ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(dt.datetime.utcnow() - dt.timedelta(minutes=5))
                .not_valid_after(dt.datetime.utcnow() + dt.timedelta(days=825))
                .add_extension(x509.SubjectAlternativeName(san), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()),
                               critical=False)
                .sign(self.ca_key, hashes.SHA256())
            )
            key_p.write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ))
            crt_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            return key_p, crt_p


class HttpMessage:
    __slots__ = ("is_request", "method", "path", "version", "status_code", "reason",
                 "headers", "body", "upgrade")

    def __init__(self, is_request: bool = True):
        self.is_request = is_request
        self.method = ""
        self.path = ""
        self.version = "HTTP/1.1"
        self.status_code = 0
        self.reason = ""
        self.headers: list[tuple[str, str]] = []
        self.body = b""
        self.upgrade = False

    def get_header(self, name: str) -> str:
        return header_value(self.headers, name)

    def set_header(self, name: str, value: str):
        n = name.lower()
        for i, (k, v) in enumerate(self.headers):
            if k.lower() == n:
                self.headers[i] = (k, value)
                return
        self.headers.append((name, value))

    def remove_header(self, name: str):
        n = name.lower()
        self.headers = [(k, v) for k, v in self.headers if k.lower() != n]


# ── HTTP/1.1 framing ───────────────────────────────────────────────────

def _parse_head(buf: bytes) -> tuple[str, list[tuple[str, str]], bytes]:
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    first = lines[0].decode("latin-1", "replace")
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if not ln:
            continue
        if ln[:1] in (b" ", b"\t"):
            if headers:
                headers[-1] = (headers[-1][0], headers[-1][1] + " " + ln.strip().decode("latin-1", "replace"))
            continue
        if b":" in ln:
            k, _, v = ln.partition(b":")
            headers.append((k.decode("latin-1", "replace").strip(),
                            v.decode("latin-1", "replace").strip()))
    return first, headers, rest


def _header_int(headers, name: str) -> int | None:
    v = header_value(headers, name)
    if not v:
        return None
    try:
        return int(v.strip())
    except ValueError:
        return None


def _sock_recv(sock, n: int = 65536) -> bytes:
    """recv; timeout пробрасывается, пустой = EOF."""
    try:
        return sock.recv(n)
    except (TimeoutError, socket.timeout):
        raise
    except OSError:
        return b""


def _read_exact(rest: bytes, sock, n: int) -> tuple[bytes, bytes]:
    while len(rest) < n:
        chunk = _sock_recv(sock)
        if not chunk:
            break
        rest += chunk
    return rest[:n], rest[n:]


def _decode_chunked(rest: bytes, sock) -> tuple[bytes, bytes]:
    body = bytearray()

    def read_line():
        nonlocal rest
        idx = rest.find(b"\r\n")
        while idx == -1:
            chunk = _sock_recv(sock)
            if not chunk:
                return None
            rest += chunk
            idx = rest.find(b"\r\n")
        line, rest = rest[:idx], rest[idx + 2:]
        return line

    while True:
        line = read_line()
        if line is None:
            return bytes(body), rest
        try:
            size = int(line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            return bytes(body), rest
        if size == 0:
            while True:
                line = read_line()
                if line is None:
                    return bytes(body), rest
                if line == b"":
                    return bytes(body), rest
        while len(rest) < size + 2:
            chunk = _sock_recv(sock)
            if not chunk:
                return bytes(body), rest
            rest += chunk
        body += rest[:size]
        rest = rest[size + 2:]


def _read_to_close(rest: bytes, sock) -> tuple[bytes, bytes]:
    buf = bytearray(rest)
    while len(buf) <= MAX_BODY:
        try:
            chunk = _sock_recv(sock)
        except (TimeoutError, socket.timeout):
            continue
        if not chunk:
            break
        buf += chunk
    return bytes(buf), b""


def _read_message(sock, buf: bytes, req_method: str = ""):
    """Собрать одно полное HTTP/1.1 сообщение. Возвращает (msg, leftover) или (None, buf).
    socket.timeout / TimeoutError пробрасываются наружу (idle poll)."""
    while True:
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            break
        if len(buf) > MAX_HEAD:
            return None, buf
        chunk = _sock_recv(sock)
        if not chunk:
            return None, buf
        buf += chunk
    first, headers, rest = _parse_head(buf)
    parts = first.split(" ", 2)
    msg = HttpMessage(is_request=True)
    if parts[0].upper().startswith("HTTP/"):
        msg.is_request = False
        msg.version = parts[0]
        try:
            msg.status_code = int(parts[1])
        except (IndexError, ValueError):
            msg.status_code = 0
        msg.reason = parts[2] if len(parts) > 2 else ""
    else:
        msg.is_request = True
        msg.method = parts[0].upper() if parts else ""
        msg.path = parts[1] if len(parts) > 1 else ""
        msg.version = parts[2] if len(parts) > 2 else "HTTP/1.1"
    msg.headers = headers

    if not msg.is_request and msg.status_code == 101:
        msg.upgrade = True
        msg.body = rest
        return msg, b""
    if msg.is_request and msg.method == "PRI":
        # HTTP/2 preface — не парсим, дальше сырой релей
        msg.upgrade = True
        msg.body = buf[idx + 4:]
        return msg, b""

    te = header_value(headers, "transfer-encoding").lower()
    cl = _header_int(headers, "content-length")

    if msg.is_request:
        if "chunked" in te:
            msg.body, rest = _decode_chunked(rest, sock)
        elif cl is not None:
            msg.body, rest = _read_exact(rest, sock, cl)
        else:
            msg.body = b""
    else:
        no_body = (msg.status_code in (204, 304) or (100 <= msg.status_code < 200)
                   or req_method == "HEAD")
        if no_body or (cl == 0 and not te):
            msg.body = b""
        elif "chunked" in te:
            msg.body, rest = _decode_chunked(rest, sock)
        elif cl is not None:
            msg.body, rest = _read_exact(rest, sock, cl)
        else:
            msg.body, rest = _read_to_close(rest, sock)
    return msg, rest


def _message_from_bytes(raw: bytes) -> HttpMessage | None:
    """Rebuild HttpMessage from serialized HTTP/1.1 (post-rules / addon edits)."""
    if not raw or b"\r\n\r\n" not in raw:
        return None
    first, headers, rest = _parse_head(raw)
    parts = first.split(" ", 2)
    msg = HttpMessage(is_request=True)
    if parts and parts[0].upper().startswith("HTTP/"):
        msg.is_request = False
        msg.version = parts[0]
        try:
            msg.status_code = int(parts[1])
        except (IndexError, ValueError):
            msg.status_code = 0
        msg.reason = parts[2] if len(parts) > 2 else ""
    else:
        msg.is_request = True
        msg.method = parts[0].upper() if parts else ""
        msg.path = parts[1] if len(parts) > 1 else ""
        msg.version = parts[2] if len(parts) > 2 else "HTTP/1.1"
    msg.headers = list(headers)
    msg.body = rest
    if not msg.is_request and msg.status_code == 101:
        msg.upgrade = True
    if msg.is_request and msg.method == "PRI":
        msg.upgrade = True
    return msg


def _serialize(msg: HttpMessage) -> bytes:
    if msg.is_request:
        first = f"{msg.method} {msg.path} {msg.version or 'HTTP/1.1'}"
    else:
        first = f"{msg.version or 'HTTP/1.1'} {msg.status_code} {msg.reason}"
    hdrs = []
    for k, v in msg.headers:
        if k.lower() in ("transfer-encoding", "content-length"):
            continue
        hdrs.append(f"{k}: {v}")
    hdrs.append(f"Content-Length: {len(msg.body)}")
    raw = (first.encode("latin-1", "replace") + b"\r\n"
           + "\r\n".join(hdrs).encode("latin-1", "replace") + b"\r\n\r\n" + msg.body)
    return raw


def _http_status_line(resp: bytes) -> str:
    return resp.split(b"\r\n", 1)[0].decode("latin-1", "replace")[:100] if resp else "(empty)"


def _build_raw_response(
    status: int = 200,
    reason: str = "OK",
    body: bytes = b"",
    content_type: str = "text/plain; charset=utf-8",
    extra_headers: list[tuple[str, str]] | None = None,
) -> bytes:
    hdrs = [
        f"HTTP/1.1 {int(status)} {reason or 'OK'}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Connection: keep-alive",
    ]
    for k, v in (extra_headers or []):
        if k.lower() in ("content-length", "transfer-encoding"):
            continue
        hdrs.append(f"{k}: {v}")
    return ("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1", "replace") + body


def _gzip_safe(headers, body: bytes) -> bytes:
    ce = header_value(headers, "content-encoding").lower()
    if "gzip" in ce:
        try:
            return gzip.decompress(body)
        except Exception:
            pass
    return body


# ── WebSocket framing ─────────────────────────────────────────────────

def _ws_read_frame(sock, buf: bytes):
    """Прочитать один WS-фрейм. Возвращает (frame_dict|None, leftover)."""
    while len(buf) < 2:
        chunk = sock.recv(65536)
        if not chunk:
            return None, buf
        buf += chunk
    b0, b1 = buf[0], buf[1]
    fin = (b0 & 0x80) != 0
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    ln = b1 & 0x7F
    idx = 2
    if ln == 126:
        while len(buf) < idx + 2:
            chunk = sock.recv(65536)
            if not chunk:
                return None, buf
            buf += chunk
        ln = struct.unpack("!H", buf[idx:idx + 2])[0]
        idx += 2
    elif ln == 127:
        while len(buf) < idx + 8:
            chunk = sock.recv(65536)
            if not chunk:
                return None, buf
            buf += chunk
        ln = struct.unpack("!Q", buf[idx:idx + 8])[0]
        idx += 8
    if ln > WS_MAX_FRAME:
        return None, buf
    mask = b""
    if masked:
        while len(buf) < idx + 4:
            chunk = sock.recv(65536)
            if not chunk:
                return None, buf
            buf += chunk
        mask = buf[idx:idx + 4]
        idx += 4
    while len(buf) < idx + ln:
        chunk = sock.recv(65536)
        if not chunk:
            return None, buf
        buf += chunk
    payload = bytearray(buf[idx:idx + ln])
    rest = buf[idx + ln:]
    if masked and mask:
        for i in range(len(payload)):
            payload[i] ^= mask[i % 4]
    return {
        "fin": fin,
        "opcode": opcode,
        "masked": masked,
        "mask": mask,
        "payload": bytes(payload),
    }, rest


def _ws_build_frame(opcode: int, payload: bytes, masked: bool) -> bytes:
    fin_op = 0x80 | (opcode & 0x0F)
    ln = len(payload)
    hdr = bytes([fin_op])
    if ln < 126:
        hdr += bytes([(0x80 if masked else 0) | ln])
    elif ln < 65536:
        hdr += bytes([(0x80 if masked else 0) | 126]) + struct.pack("!H", ln)
    else:
        hdr += bytes([(0x80 if masked else 0) | 127]) + struct.pack("!Q", ln)
    if masked:
        # lab: фиксированная маска — клиент→сервер требует mask
        mask = b"\x12\x34\x56\x78"
        hdr += mask
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return hdr + payload


# ── proxy ──────────────────────────────────────────────────────────────

class MitmProxy:
    def __init__(
        self, host: str, port: int, certs: CertStore, on_event: EventCb, rules=None,
        upstream_proxy: str = "",
    ):
        self.host, self.port, self.certs, self.on_event = host, port, certs, on_event
        self.rules = rules  # rules.RuleEngine или None
        self.upstream_proxy = (upstream_proxy or os.environ.get("PNM_UPSTREAM_PROXY", "")).strip()
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self.thread: threading.Thread | None = None
        self.active = 0
        self._ex_lock = threading.Lock()
        self._ex_counter = 0
        # ручная отправка / очередь фейковых ответов
        self._inj_lock = threading.Lock()
        self._inject_queue: list[dict] = []  # {host,path,query,method,status,reason,body,count,name}
        self._live_lock = threading.Lock()
        self._live: list[dict] = []  # {client, host, port, is_tls, ctx}
        self.hold_queue: HoldQueue | None = None
        self.addons = get_addon_manager()

    def _connect(self, host: str, port: int, timeout: float = 15) -> socket.socket:
        return connect_remote(host, port, upstream_proxy=self.upstream_proxy, timeout=timeout)

    def _next_exchange_id(self) -> int:
        with self._ex_lock:
            self._ex_counter += 1
            return self._ex_counter

    def queue_fake_responses(
        self,
        *,
        host: str = "",
        path: str = "",
        query: str = "",
        method: str = "",
        body: bytes | str = b"",
        status: int = 200,
        reason: str = "OK",
        count: int = 1,
        name: str = "manual",
        content_type: str = "text/plain; charset=utf-8",
    ) -> int:
        """Следующие count совпадающих запросов получат этот ответ без похода на origin."""
        if isinstance(body, str):
            body = body.encode("utf-8")
        count = max(1, int(count))
        item = {
            "host": host or "",
            "path": path or "",
            "query": query or "",
            "method": (method or "").upper(),
            "status": int(status),
            "reason": reason or "OK",
            "body": body,
            "content_type": content_type,
            "count": count,
            "name": name or "manual",
        }
        with self._inj_lock:
            self._inject_queue.append(item)
        self.on_event({
            "kind": "proxy",
            "info": f"очередь ответов ×{count}: {method} {host}{path}"
                    + (f"?{query}" if query else "") + f" «{name}»",
        })
        return count

    def inject_response_now(
        self,
        *,
        body: bytes | str = b"",
        status: int = 200,
        reason: str = "OK",
        count: int = 1,
        host_filter: str = "",
        content_type: str = "text/plain; charset=utf-8",
        name: str = "inject-now",
    ) -> int:
        """Записать ответ сразу во все живые клиентские сокеты (если клиент читает)."""
        if isinstance(body, str):
            body = body.encode("utf-8")
        raw = _build_raw_response(status, reason, body, content_type)
        count = max(1, int(count))
        sent = 0
        with self._live_lock:
            clients = list(self._live)
        for ent in clients:
            if host_filter and host_filter.lower() not in (ent.get("host") or "").lower():
                continue
            cli = ent.get("client")
            if not cli:
                continue
            try:
                for _ in range(count):
                    cli.sendall(raw)
                    sent += 1
                    self.on_event({
                        "kind": "http", "dir": "S→C", "host": ent.get("host") or "",
                        "port": ent.get("port") or 0, "method": "", "path": "",
                        "proto": "HTTPS" if ent.get("is_tls") else "HTTP",
                        "payload": raw[:PROXY_EVENT_PAYLOAD], "length": len(raw),
                        "info": f"HTTP/1.1 {status} {reason}  ⚡INJECT «{name}»",
                        "http": f"HTTP/1.1 {status} {reason}",
                        "modified": True, "rule": name,
                    })
            except OSError:
                continue
        self.on_event({"kind": "proxy", "info": f"inject-now отправлено кадров: {sent}"})
        return sent

    def replay_request(
        self,
        *,
        host: str,
        port: int = 80,
        is_tls: bool = False,
        method: str = "GET",
        path: str = "/",
        headers: list[tuple[str, str]] | None = None,
        body: bytes | str = b"",
        count: int = 1,
    ) -> int:
        """Повторить запрос на origin count раз (мимо текущего клиента)."""
        if isinstance(body, str):
            body = body.encode("utf-8")
        count = max(1, int(count))
        ok = 0
        hdrs = list(headers or [])
        if not any(k.lower() == "host" for k, _ in hdrs):
            hdrs.insert(0, ("Host", host if port in (80, 443) else f"{host}:{port}"))
        # убрать hop-by-hop
        hop = {"proxy-connection", "connection", "transfer-encoding", "content-length", "keep-alive"}
        hdrs = [(k, v) for k, v in hdrs if k.lower() not in hop]
        hdrs.append(("Content-Length", str(len(body))))
        hdrs.append(("Connection", "close"))
        first = f"{method.upper()} {path or '/'} HTTP/1.1"
        raw_req = (first.encode("latin-1") + b"\r\n"
                   + "\r\n".join(f"{k}: {v}" for k, v in hdrs).encode("latin-1")
                   + b"\r\n\r\n" + body)
        for i in range(count):
            try:
                sock = self._connect(host, port, timeout=15)
                if is_tls:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock, server_hostname=host)
                sock.sendall(raw_req)
                resp = b""
                sock.settimeout(20)
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    resp += chunk
                    if len(resp) > MAX_BODY:
                        break
                sock.close()
                ok += 1
                self.on_event({
                    "kind": "http", "dir": "C→S", "host": host, "port": port,
                    "method": method.upper(), "path": path, "http_host": host,
                    "proto": "HTTPS" if is_tls else "HTTP",
                    "payload": raw_req[:PROXY_EVENT_PAYLOAD], "length": len(raw_req),
                    "info": f"{method.upper()} {path}  ⚡REPLAY #{i+1}/{count}",
                    "http": first, "modified": True, "rule": "replay",
                })
                if resp:
                    self.on_event({
                        "kind": "http", "dir": "S→C", "host": host, "port": port,
                        "method": method.upper(), "path": path, "http_host": host,
                        "proto": "HTTPS" if is_tls else "HTTP",
                        "payload": resp[:PROXY_EVENT_PAYLOAD], "length": len(resp),
                        "info": _http_status_line(resp) + f"  (replay #{i+1})",
                        "http": _http_status_line(resp),
                    })
            except Exception as e:
                self.on_event({"kind": "proxy_err", "info": f"replay fail: {e}"})
        return ok

    def _take_inject(self, host: str, path: str, method: str) -> dict | None:
        path_only, _, query = (path or "").partition("?")
        method_u = (method or "").upper()
        with self._inj_lock:
            for i, it in enumerate(self._inject_queue):
                if it.get("method") and it["method"] != method_u:
                    continue
                if it.get("host") and it["host"].lower() not in (host or "").lower():
                    continue
                if it.get("path") and it["path"].lower() not in (path_only or "").lower():
                    continue
                if it.get("query") and it["query"].lower() not in (query or "").lower():
                    continue
                it["count"] = int(it.get("count") or 1) - 1
                taken = dict(it)
                if it["count"] <= 0:
                    self._inject_queue.pop(i)
                return taken
        return None

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def start(self):
        if self.running:
            return
        try:
            self.addons.reload()
        except Exception:
            pass
        self._stop.clear()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        if self.port == 0:
            self.port = self._sock.getsockname()[1]
        self._sock.listen(128)
        self._sock.settimeout(0.5)
        self.thread = threading.Thread(target=self._accept, daemon=True, name="mitm-accept")
        self.thread.start()
        self.on_event({"kind": "proxy", "info": f"MITM listen {self.host}:{self.port}"})

    def stop(self):
        self._stop.set()
        try:
            if self._sock:
                self._sock.close()
        except OSError:
            pass
        self._sock = None

    def _accept(self):
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except (TimeoutError, socket.timeout, OSError):
                continue
            threading.Thread(target=self._client, args=(conn, addr), daemon=True).start()

    # ── client connect ─────────────────────────────────────────────────
    def _client(self, conn: socket.socket, addr):
        self.active += 1
        try:
            conn.settimeout(15)
            buf = b""
            while b"\r\n" not in buf and len(buf) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            line = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = line.split()
            if len(parts) < 2:
                return
            method = parts[0].upper()
            target = parts[1]
            if method == "CONNECT":
                hostport = target
                if hostport.startswith("["):
                    host, _, ps = hostport[1:].partition("]")
                    ps = ps.lstrip(":")
                    try:
                        port = int(ps)
                    except ValueError:
                        port = 443
                elif ":" in hostport:
                    host, ps = hostport.rsplit(":", 1)
                    try:
                        port = int(ps)
                    except ValueError:
                        port = 443
                else:
                    host, port = hostport, 443
                while b"\r\n\r\n" not in buf and len(buf) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.on_event({
                    "kind": "http", "dir": "C→S", "method": "CONNECT",
                    "host": host, "http_host": host, "path": f":{port}",
                    "port": port, "proto": "HTTPS",
                    "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
                    "info": f"CONNECT {host}:{port}",
                    "payload": buf[:65536], "length": len(buf),
                    "sni": host,
                })
                self._https(conn, host, port, addr)
            else:
                while b"\r\n\r\n" not in buf and len(buf) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                head, _, rest = buf.partition(b"\r\n\r\n")
                hdr = head.decode("latin-1", "replace")
                host = ""
                for ln in hdr.split("\r\n")[1:]:
                    if ln.lower().startswith("host:"):
                        host = ln.split(":", 1)[1].strip()
                        break
                port = 80
                path = target
                if target.startswith("http://"):
                    from urllib.parse import urlparse
                    u = urlparse(target)
                    host = u.hostname or ""
                    port = u.port or 80
                    path = u.path or "/"
                    if u.query:
                        path += "?" + u.query
                elif ":" in host:
                    h2, ps = host.rsplit(":", 1)
                    try:
                        port = int(ps)
                        host = h2
                    except ValueError:
                        pass
                try:
                    remote = self._connect(host, port, timeout=15)
                except OSError as e:
                    conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    self.on_event({"kind": "http", "dir": "err", "host": host,
                                   "port": port, "info": f"{host}:{port}  {e}"})
                    return
                self._session(conn, remote, host, port, addr, client_initial=buf, is_tls=False)
        except Exception as e:
            self.on_event({"kind": "proxy_err", "info": str(e)})
        finally:
            self.active = max(0, self.active - 1)
            try:
                conn.close()
            except OSError:
                pass

    # ── session: message-aware relay ───────────────────────────────────
    def _session(self, client, server, host, port, addr, client_initial=b"", is_tls=False):
        try:
            client.settimeout(SESSION_TIMEOUT)
            server.settimeout(0.35)  # S→C: poll canned inject queue
        except OSError:
            pass
        ctx = {
            "path": "", "method": "", "host": host, "http_host": host,
            "canned_q": [], "canned_lock": threading.Lock(),
        }
        live = {"client": client, "host": host, "port": port, "is_tls": is_tls, "ctx": ctx}
        with self._live_lock:
            self._live.append(live)
        t1 = threading.Thread(
            target=self._relay_side,
            args=(client, server, "C→S", host, port, addr, client_initial, ctx, is_tls),
            daemon=True, name="c2s",
        )
        t2 = threading.Thread(
            target=self._relay_side,
            args=(server, client, "S→C", host, port, addr, b"", ctx, is_tls),
            daemon=True, name="s2c",
        )
        t1.start()
        t2.start()
        t1.join(timeout=900)
        t2.join(timeout=900)
        with self._live_lock:
            self._live = [x for x in self._live if x is not live]
        for s in (client, server):
            try:
                s.close()
            except OSError:
                pass

    def _h2_session(self, client, server, host, port, addr):
        """Single-loop HTTP/2 MITM (both ALPN legs ``h2``)."""
        try:
            client.settimeout(SESSION_TIMEOUT)
            server.settimeout(SESSION_TIMEOUT)
        except OSError:
            pass
        ctx = {
            "path": "", "method": "", "host": host, "http_host": host,
            "canned_q": [], "canned_lock": threading.Lock(),
            "h2_mitm": True,
        }
        live = {"client": client, "host": host, "port": port, "is_tls": True, "ctx": ctx}
        with self._live_lock:
            self._live.append(live)
        try:
            relay = h2mitm.H2MitmRelay(
                client, server,
                host=host, port=port, addr=addr, ctx=ctx, is_tls=True,
                apply_rules=self._apply_rules,
                emit_msg=self._emit_msg,
                on_event=self.on_event,
                next_exchange_id=self._next_exchange_id,
                session_timeout=float(SESSION_TIMEOUT),
            )
            relay.run()
        except Exception as e:
            self.on_event({"kind": "proxy_err", "info": f"H2 session: {e}"})
        finally:
            with self._live_lock:
                self._live = [x for x in self._live if x is not live]
            for s in (client, server):
                try:
                    s.close()
                except OSError:
                    pass

    @staticmethod
    def _half_close_write(sock):
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    @staticmethod
    def _normalize_request_target(msg: HttpMessage):
        """absolute-form → origin-form; path для матчинга правил без схемы/хоста."""
        if not msg.is_request or not msg.path:
            return
        p = msg.path
        if p.startswith("http://") or p.startswith("https://"):
            from urllib.parse import urlparse
            u = urlparse(p)
            path = u.path or "/"
            if u.query:
                path += "?" + u.query
            msg.path = path
            if u.hostname and not msg.get_header("Host"):
                host = u.hostname
                if u.port:
                    host = f"{host}:{u.port}"
                msg.set_header("Host", host)

    def _try_hold(
        self,
        out: bytes,
        msg: HttpMessage,
        direction: str,
        host: str,
        port: int,
        ctx: dict,
        is_tls: bool,
    ) -> tuple[str, bytes | None]:
        """Returns (action, bytes_to_send). action drop → do not send."""
        hq = self.hold_queue
        if not hq:
            return "forward", out
        hold_ctx = {**ctx, "is_tls": is_tls}
        flow = flow_from_message(
            direction=direction,
            host=host,
            port=port,
            msg=msg,
            raw=out,
            ctx=hold_ctx,
        )
        if not hq.should_hold(flow):
            return "forward", out
        action, edited = hq.enqueue_and_wait(flow)
        if action == "drop":
            return "drop", None
        if edited is not None:
            return "forward", edited
        return "forward", out

    def _relay_side(self, src, dst, direction, host, port, addr, initial, ctx, is_tls):
        buf = initial
        try:
            while True:
                if ctx.get("ws"):
                    self._ws_relay(src, dst, direction, host, port, addr, buf, ctx, is_tls)
                    return

                # Фейковые ответы (ручная очередь): отдать клиенту, не читая origin
                if direction == "S→C":
                    canned = None
                    lock = ctx.get("canned_lock")
                    if lock is not None:
                        with lock:
                            q = ctx.get("canned_q") or []
                            if q:
                                canned = q.pop(0)
                    if canned is not None:
                        try:
                            dst.sendall(canned)
                        except OSError:
                            return
                        self.on_event({
                            "kind": "http", "dir": "S→C", "host": host, "port": port,
                            "method": ctx.get("method", ""), "path": ctx.get("path", ""),
                            "http_host": ctx.get("http_host") or host,
                            "exchange_id": ctx.get("exchange_id") or 0,
                            "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
                            "proto": "HTTPS" if is_tls else "HTTP",
                            "payload": canned[:PROXY_EVENT_PAYLOAD], "length": len(canned),
                            "info": _http_status_line(canned) + "  ⚡FAKE/QUEUE",
                            "http": _http_status_line(canned),
                            "modified": True, "rule": "queue",
                        })
                        continue
                    # короткое ожидание origin, чтобы не проспать canned
                    try:
                        src.settimeout(0.35)
                    except OSError:
                        pass

                try:
                    msg, buf = _read_message(src, buf, ctx.get("method", ""))
                except (TimeoutError, socket.timeout):
                    continue
                if msg is None:
                    return

                if msg.upgrade and msg.method == "PRI":
                    self._emit_app_open(direction, host, port, addr, msg, is_tls)
                    if (
                        direction == "C→S"
                        and ctx.get("h2_mitm")
                        and h2mitm.h2_available()
                    ):
                        self.on_event({
                            "kind": "proxy", "info":
                            f"HTTP/2 preface на {host}:{port} — H2 relay (RuleEngine)",
                        })
                        relay = h2mitm.H2MitmRelay(
                            src, dst,
                            host=host, port=port, addr=addr, ctx=ctx, is_tls=is_tls,
                            apply_rules=self._apply_rules,
                            emit_msg=self._emit_msg,
                            on_event=self.on_event,
                            next_exchange_id=self._next_exchange_id,
                        )
                        try:
                            relay.run()
                        except Exception as e:
                            self.on_event({"kind": "proxy_err", "info": f"H2 relay: {e}"})
                        return
                    self.on_event({
                        "kind": "proxy", "info":
                        f"HTTP/2 preface на {host}:{port} — raw relay "
                        f"(ALPN не h2/h2 или h2 недоступен)",
                    })
                    self._raw_relay(src, dst, direction, host, port, addr, buf)
                    return
                if msg.upgrade and (not msg.is_request) and msg.status_code == 101:
                    result = self._apply_rules(msg, direction, host, port, addr, ctx, is_tls)
                    if result is None:
                        return
                    out, orig, matched = result
                    try:
                        dst.sendall(out)
                    except OSError:
                        return
                    self._emit_msg(direction, host, port, addr, ctx, orig, out, is_tls, matched)
                    ctx["ws"] = True
                    self.on_event({
                        "kind": "http", "dir": direction, "host": host, "port": port,
                        "method": ctx.get("method", ""), "path": ctx.get("path", ""),
                        "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
                        "proto": "WS", "payload": out[:12000], "length": len(out),
                        "info": f"WebSocket open  {host}{ctx.get('path','')}",
                        "http": "101 Switching Protocols",
                    })
                    self._ws_relay(src, dst, direction, host, port, addr, buf, ctx, is_tls)
                    return
                if msg.is_request:
                    self._normalize_request_target(msg)
                    ctx["path"] = msg.path
                    ctx["method"] = msg.method
                    ctx["exchange_id"] = self._next_exchange_id()
                    hh = (msg.get_header("Host") or "").strip()
                    if hh:
                        ctx["http_host"] = hh.split(":")[0] if not hh.startswith("[") else hh
                    up = msg.get_header("Upgrade").lower()
                    if "websocket" in up:
                        ctx["ws_upgrade_req"] = True

                    # Очередь ручных ответов: не шлём на origin, сразу отвечаем клиенту
                    inj = self._take_inject(
                        ctx.get("http_host") or host, msg.path, msg.method,
                    )
                    if inj is not None:
                        result = self._apply_rules(msg, direction, host, port, addr, ctx, is_tls)
                        if result is None:
                            return
                        out_req, orig_req, matched_req = result
                        self._emit_msg(direction, host, port, addr, ctx, orig_req, out_req, is_tls, matched_req)
                        fake = _build_raw_response(
                            inj.get("status", 200),
                            inj.get("reason", "OK"),
                            inj.get("body") or b"",
                            inj.get("content_type") or "text/plain; charset=utf-8",
                        )
                        try:
                            src.sendall(fake)  # клиент = src на C→S
                        except OSError:
                            return
                        left = 0
                        with self._inj_lock:
                            left = sum(int(x.get("count") or 0) for x in self._inject_queue)
                        self.on_event({
                            "kind": "http", "dir": "S→C", "host": host, "port": port,
                            "method": ctx.get("method", ""), "path": ctx.get("path", ""),
                            "http_host": ctx.get("http_host") or host,
                            "exchange_id": ctx.get("exchange_id") or 0,
                            "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
                            "proto": "HTTPS" if is_tls else "HTTP",
                            "payload": fake[:PROXY_EVENT_PAYLOAD], "length": len(fake),
                            "info": _http_status_line(fake) + f"  ⚡FAKE «{inj.get('name')}»",
                            "http": _http_status_line(fake),
                            "modified": True, "rule": inj.get("name") or "queue",
                        })
                        self.on_event({
                            "kind": "proxy",
                            "info": f"FAKE ответ «{inj.get('name')}» на {msg.method} {msg.path}  (ещё ~{left})",
                        })
                        continue

                result = self._apply_rules(msg, direction, host, port, addr, ctx, is_tls)
                if result is None:
                    if direction == "C→S":
                        try:
                            src.sendall(b"HTTP/1.1 403 Forbidden (drop rule)\r\n"
                                        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                        except OSError:
                            pass
                    return
                out, orig, matched = result
                msg_eff = _message_from_bytes(out) or msg
                addon_act, msg_eff = self.addons.apply(msg_eff, direction, host, port, ctx)
                if addon_act == "drop":
                    if direction == "C→S":
                        try:
                            src.sendall(
                                b"HTTP/1.1 403 Forbidden (addon drop)\r\n"
                                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                        except OSError:
                            pass
                    return
                out = _serialize(msg_eff)
                hold_action, hold_out = self._try_hold(
                    out, msg_eff, direction, host, port, ctx, is_tls,
                )
                if hold_action == "drop":
                    if direction == "C→S":
                        return
                    continue
                out = hold_out if hold_out is not None else out
                try:
                    dst.sendall(out)
                except OSError:
                    return
                self._emit_msg(direction, host, port, addr, ctx, orig, out, is_tls, matched)
                if direction == "C→S" and ctx.get("ws_upgrade_req"):
                    for _ in range(300):
                        if ctx.get("ws"):
                            self._ws_relay(src, dst, direction, host, port, addr, b"", ctx, is_tls)
                            return
                        time.sleep(0.05)
                    return
        except OSError:
            pass
        finally:
            self._half_close_write(dst)

    def _apply_rules(self, msg, direction, host, port, addr, ctx, is_tls):
        orig = _serialize(msg)
        matched = None
        for rule in (self.rules.enabled() if self.rules else []):
            d = "request" if msg.is_request else "response"
            alts = [ctx.get("http_host") or "", ctx.get("host") or ""]
            if not rule.matches(d, host, ctx.get("path", ""), ctx.get("method", ""),
                                alt_hosts=alts):
                continue
            res = rule.apply(msg)
            preview = ""
            if res == "changed" and getattr(msg, "body", None):
                try:
                    preview = msg.body[:120].decode("utf-8", "replace")
                except Exception:
                    preview = ""
            if res == "drop":
                rule.record_hit("drop", preview)
                proto = "HTTPS" if is_tls else "HTTP"
                self.on_event({
                    "kind": "http", "dir": direction, "host": host, "port": port,
                    "method": ctx.get("method", ""), "path": ctx.get("path", ""),
                    "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
                    "proto": proto, "payload": orig, "length": len(orig),
                    "info": f"DROP «{rule.label()}»  {host}{ctx.get('path','')}",
                    "modified": True, "orig_payload": orig, "rule": rule.label(),
                })
                return None
            if res == "pass" and rule.action in ("delay", "pass"):
                rule.record_hit("pass")
                continue
            rule.record_hit(res, preview)
            matched = rule
            break
        return _serialize(msg), orig, matched

    def _apply_ws_rules(self, payload: bytes, direction, host, ctx):
        d = "request" if direction == "C→S" else "response"
        for rule in (self.rules.enabled() if self.rules else []):
            alts = [ctx.get("http_host") or "", ctx.get("host") or ""]
            if not rule.matches(d, host, ctx.get("path", ""), ctx.get("method", "") or "GET",
                                alt_hosts=alts):
                continue
            res, new = rule.apply_text_bytes(payload)
            if res == "drop":
                rule.record_hit("drop")
                return None
            if res == "pass" and rule.action in ("delay", "pass"):
                rule.record_hit("pass")
                continue
            if res == "changed":
                rule.record_hit(res, new[:80].decode("utf-8", "replace"))
                return new, rule
            rule.record_hit(res)
            break
        return payload, None

    def _emit_msg(self, direction, host, port, addr, ctx, orig, out, is_tls, matched=None):
        changed = out != orig
        payload = out if changed else orig
        proto = "HTTPS" if is_tls else "HTTP"
        first = _http_status_line(payload)
        info = first
        if changed:
            rname = matched.label() if matched else "?"
            info += f"  ⚡MODIFIED «{rname}»"
        ev = {
            "kind": "http", "dir": direction, "host": host, "port": port,
            "method": ctx.get("method", ""), "path": ctx.get("path", ""),
            "http_host": ctx.get("http_host") or host,
            "exchange_id": ctx.get("exchange_id") or 0,
            "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
            "proto": proto, "payload": payload[:PROXY_EVENT_PAYLOAD], "length": len(payload),
            "info": info, "http": first,
        }
        if changed:
            ev["modified"] = True
            ev["orig_payload"] = orig[:PROXY_EVENT_PAYLOAD]
            if matched:
                ev["rule"] = matched.label()
        if ctx.get("h2_mitm"):
            ev["http_version"] = "2"
        self.on_event(ev)

    def _emit_app_open(self, direction, host, port, addr, msg, is_tls):
        head = msg.body[:12000] if msg.body else b""
        if msg.method == "PRI":
            info = f"HTTP/2 {direction} {host}:{port}"
            proto = "HTTP2"
        elif msg.status_code == 101:
            info = f"Upgrade/101 {direction} {host}:{port}"
            proto = "WS"
        else:
            info = f"app-data {direction} {host}:{port}"
            proto = "HTTPS" if is_tls else "HTTP"
        self.on_event({
            "kind": "http", "dir": direction, "host": host, "port": port,
            "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
            "proto": proto, "payload": head, "length": len(head or b""), "info": info,
            "http": info,
        })

    def _ws_relay(self, src, dst, direction, host, port, addr, initial, ctx, is_tls):
        buf = initial or b""
        out_masked = direction == "C→S"
        try:
            while True:
                frame, buf = _ws_read_frame(src, buf)
                if frame is None:
                    return
                opcode = frame["opcode"]
                payload = frame["payload"]
                matched = None
                orig_payload = payload
                rewritable = opcode == 1 or (
                    opcode == 2 and payload[:1] in (b"{", b"[") and _looks_utf8(payload)
                )
                if rewritable and payload:
                    applied = self._apply_ws_rules(payload, direction, host, ctx)
                    if applied is None:
                        try:
                            dst.sendall(_ws_build_frame(0x8, b"", masked=out_masked))
                        except OSError:
                            pass
                        return
                    payload, matched = applied
                out = _ws_build_frame(opcode, payload, masked=out_masked)
                try:
                    dst.sendall(out)
                except OSError:
                    return
                if opcode == 0x8:
                    return
                if matched is not None or (rewritable and payload != orig_payload):
                    self.on_event({
                        "kind": "http", "dir": direction, "host": host, "port": port,
                        "method": ctx.get("method", ""), "path": ctx.get("path", ""),
                        "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
                        "proto": "WS", "payload": payload[:PROXY_EVENT_PAYLOAD], "length": len(payload),
                        "info": f"WS frame op={opcode}  ⚡MODIFIED «{matched.label() if matched else '?'}»",
                        "http": f"WS op={opcode}",
                        "modified": True,
                        "orig_payload": orig_payload[:PROXY_EVENT_PAYLOAD],
                        "rule": matched.label() if matched else "",
                    })
                elif opcode in (1, 2) and payload:
                    self.on_event({
                        "kind": "http", "dir": direction, "host": host, "port": port,
                        "method": ctx.get("method", ""), "path": ctx.get("path", ""),
                        "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
                        "proto": "WS", "payload": payload[:PROXY_EVENT_PAYLOAD], "length": len(payload),
                        "info": f"WS frame op={opcode}  {host}{ctx.get('path','')}",
                        "http": f"WS op={opcode}",
                    })
        except OSError:
            pass

    def _raw_relay(self, src, dst, direction, host, port, addr, start=b""):
        try:
            if start:
                dst.sendall(start)
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    return
                try:
                    dst.sendall(chunk)
                except OSError:
                    return
        except OSError:
            pass

    # ── TLS path ───────────────────────────────────────────────────────
    def _https(self, client: socket.socket, host: str, port: int, addr):
        remote = None
        remote_ssl = None
        client_ssl = None
        try:
            key_p, crt_p = self.certs.leaf_files(host)
            ctx_srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx_srv.load_cert_chain(str(crt_p), str(key_p))
            attach_keylog(ctx_srv)
            ctx_cli = ssl.create_default_context()
            ctx_cli.check_hostname = False
            ctx_cli.verify_mode = ssl.CERT_NONE
            attach_keylog(ctx_cli)
            try:
                ctx_cli.set_alpn_protocols(h2mitm.alpn_protocol_list())
            except NotImplementedError:
                pass
            remote = self._connect(host, port, timeout=15)
            remote_ssl = ctx_cli.wrap_socket(remote, server_hostname=host)
            srv_alpn = ""
            try:
                srv_alpn = remote_ssl.selected_alpn_protocol() or ""
            except Exception:
                pass
            try:
                ctx_srv.set_alpn_protocols(h2mitm.client_alpn_for_server(srv_alpn))
            except NotImplementedError:
                pass
            client_ssl = ctx_srv.wrap_socket(client, server_side=True)
        except Exception as e:
            self.on_event({"kind": "tls_err", "host": host, "port": port, "info": str(e)})
            for s in (client_ssl, remote_ssl, remote):
                try:
                    if s is not None:
                        s.close()
                except OSError:
                    pass
            return
        cli_i = tls_sock_summary(client_ssl)
        srv_i = tls_sock_summary(remote_ssl)
        peer_saved = None
        try:
            from pnm.core.mitm.tls_capture import ensure_keylog_header, save_peer_from_ssl_sock
            ensure_keylog_header()
            peer_saved = save_peer_from_ssl_sock(remote_ssl, host=host, sni=host)
        except Exception:
            peer_saved = None
        info = (
            f"MITM {host}:{port}  "
            f"cli={cli_i.get('version') or '?'} {cli_i.get('cipher') or ''} "
            f"ALPN={cli_i.get('alpn') or 'http/1.1'}  "
            f"srv={srv_i.get('version') or '?'} {srv_i.get('cipher') or ''} "
            f"CN={srv_i.get('peer_cn') or (peer_saved or {}).get('cn') or ''} "
            f"fp={srv_i.get('peer_fp') or (peer_saved or {}).get('fp_short') or ''}"
        )
        use_h2 = h2mitm.both_sides_h2(cli_i.get("alpn"), srv_i.get("alpn")) and h2mitm.h2_available()
        tls_ev = {
            "kind": "tls", "dir": "open", "host": host, "port": port,
            "src": addr[0], "sport": addr[1], "dst": host, "dport": port,
            "proto": "TLS",
            "info": info.strip() + ("  HTTP/2" if use_h2 else ""),
            "payload": b"", "length": 0,
            "tls": {"client": cli_i, "server": srv_i, "peer_cert": peer_saved or {}},
            "sni": host,
            "cert_cn": (peer_saved or {}).get("cn") or srv_i.get("peer_cn") or "",
            "cert_fp": (peer_saved or {}).get("fp") or "",
            "cert_pem": (peer_saved or {}).get("pem_path") or "",
        }
        if use_h2:
            tls_ev["http_version"] = "2"
        self.on_event(tls_ev)
        try:
            if use_h2:
                self._h2_session(client_ssl, remote_ssl, host, port, addr)
            else:
                self._session(client_ssl, remote_ssl, host, port, addr, is_tls=True)
        finally:
            for s in (client_ssl, remote_ssl):
                try:
                    s.close()
                except OSError:
                    pass


def _looks_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False
