"""HTTP/2 MITM helpers (hyper-h2) — pragmatic MVP.

Negotiates ALPN ``h2`` when enabled (``PNM_HTTP2`` not ``0``/``false``). When both TLS
legs select ``h2``, frames are demuxed per stream, headers+DATA are aggregated into
logical HTTP messages for :class:`~pnm.core.mitm.proxy.HttpMessage` / RuleEngine, then
re-serialized toward the peer.

**Limits (MVP):**
- No full connection coalescing, server push, or extended CONNECT.
- Request/response rewrite: GET/HEAD/small bodies; large or chunked H2 DATA is streamed
  but body rules need full buffer (same as HTTP/1 cap).
- If origin ALPN is not ``h2``, client is offered ``http/1.1`` only (no broken downgrade).
- Multiplexed streams are forwarded; rule context uses the latest request on a stream.
- Otherwise falls back to documented raw relay in ``proxy.MitmProxy``.
"""
from __future__ import annotations

import logging
import os
import select
import socket
from typing import Any, Callable

try:
    import h2.config
    import h2.connection
    import h2.events
    from h2.exceptions import ProtocolError

    _H2_AVAILABLE = True
except ImportError:  # pragma: no cover
    _H2_AVAILABLE = False
    h2 = None  # type: ignore

log = logging.getLogger(__name__)

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

ApplyRulesFn = Callable[..., tuple | None]
EmitMsgFn = Callable[..., None]
EventFn = Callable[[dict], None]
NextExchangeFn = Callable[[], int]


def h2_available() -> bool:
    return _H2_AVAILABLE


def http2_negotiation_enabled() -> bool:
    """True unless PNM_HTTP2 explicitly disables h2 ALPN."""
    v = (os.environ.get("PNM_HTTP2") or "1").strip().lower()
    return v not in ("0", "false", "no", "off")


def alpn_protocol_list(*, toward_server: bool = True) -> list[str]:
    if http2_negotiation_enabled():
        return ["h2", "http/1.1"]
    return ["http/1.1"]


def client_alpn_for_server(server_alpn: str | None) -> list[str]:
    """Pick client-facing ALPN to match what origin negotiated."""
    s = (server_alpn or "").strip().lower()
    if s == "h2" and http2_negotiation_enabled():
        return ["h2", "http/1.1"]
    return ["http/1.1"]


def both_sides_h2(client_alpn: str | None, server_alpn: str | None) -> bool:
    return (client_alpn or "").lower() == "h2" and (server_alpn or "").lower() == "h2"


def _hdr_list(headers) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for item in headers:
        try:
            k, v = item
        except (TypeError, ValueError):
            continue
        if isinstance(k, bytes):
            k = k.decode("latin-1", "replace")
        if isinstance(v, bytes):
            v = v.decode("latin-1", "replace")
        out.append((k, v))
    return out


def h2_headers_to_http_message(headers, *, is_request: bool) -> Any:
    """Build HttpMessage from H2 HEADERS block (pseudo + regular headers)."""
    from pnm.core.mitm.proxy import HttpMessage

    msg = HttpMessage(is_request=is_request)
    msg.version = "HTTP/2"
    flat = _hdr_list(headers)
    pseudo: dict[str, str] = {}
    regular: list[tuple[str, str]] = []
    for k, v in flat:
        if k.startswith(":"):
            pseudo[k] = v
        else:
            regular.append((k, v))
    msg.headers = regular
    if is_request:
        msg.method = (pseudo.get(":method") or "GET").upper()
        msg.path = pseudo.get(":path") or "/"
        auth = pseudo.get(":authority") or ""
        if auth:
            msg.set_header("Host", auth)
    else:
        status = pseudo.get(":status") or "200"
        try:
            msg.status_code = int(status.split()[0])
        except (TypeError, ValueError):
            msg.status_code = 200
        msg.reason = " ".join(status.split()[1:]) if " " in status else "OK"
    return msg


def http_message_to_h2_headers(msg, *, is_request: bool) -> list[tuple[bytes, bytes]]:
    """Serialize HttpMessage headers to hyper-h2 header list (bytes)."""
    out: list[tuple[bytes, bytes]] = []
    if is_request:
        method = (msg.method or "GET").upper()
        path = msg.path or "/"
        host = msg.get_header("Host") or msg.get_header(":authority") or ""
        scheme = "https"
        if path.startswith("http://"):
            scheme = "http"
        out.append((b":method", method.encode("latin-1", "replace")))
        out.append((b":path", path.encode("latin-1", "replace")))
        out.append((b":scheme", scheme.encode("latin-1")))
        if host:
            out.append((b":authority", host.encode("latin-1", "replace")))
    else:
        code = int(getattr(msg, "status_code", 200) or 200)
        reason = (getattr(msg, "reason", "") or "").strip()
        line = f"{code} {reason}".strip() if reason else str(code)
        out.append((b":status", line.encode("latin-1", "replace")))
    skip = {":method", ":path", ":scheme", ":authority", ":status", "host"}
    for k, v in msg.headers:
        lk = (k or "").lower()
        if lk in skip:
            continue
        out.append((lk.encode("latin-1", "replace"), (v or "").encode("latin-1", "replace")))
    return out


def logical_summary(msg, *, direction: str) -> str:
    if msg.is_request:
        return f"{msg.method} {msg.path}"
    return f"HTTP/2 {msg.status_code} {msg.reason or ''}".strip()


class StreamAggregator:
    __slots__ = ("stream_id", "is_request", "headers", "body", "ended", "host", "method", "path")

    def __init__(self, stream_id: int, is_request: bool):
        self.stream_id = stream_id
        self.is_request = is_request
        self.headers = None
        self.body = bytearray()
        self.ended = False
        self.host = ""
        self.method = ""
        self.path = ""


class H2MitmRelay:
    """Bidirectional H2 frame relay with logical message hooks."""

    def __init__(
        self,
        client_sock: socket.socket,
        server_sock: socket.socket,
        *,
        host: str,
        port: int,
        addr: tuple,
        ctx: dict,
        is_tls: bool,
        apply_rules: ApplyRulesFn,
        emit_msg: EmitMsgFn,
        on_event: EventFn,
        next_exchange_id: NextExchangeFn | None = None,
        session_timeout: float = 120.0,
    ):
        if not _H2_AVAILABLE:
            raise RuntimeError("hyper-h2 is not installed (pip install h2)")
        self.client = client_sock
        self.server = server_sock
        self.host = host
        self.port = port
        self.addr = addr
        self.ctx = ctx
        self.is_tls = is_tls
        self.apply_rules = apply_rules
        self.emit_msg = emit_msg
        self.on_event = on_event
        self.next_exchange_id = next_exchange_id or (lambda: 0)
        self.session_timeout = session_timeout
        cfg_cli = h2.config.H2Configuration(client_side=False)
        cfg_srv = h2.config.H2Configuration(client_side=True)
        self._h2_client = h2.connection.H2Connection(config=cfg_cli)
        self._h2_server = h2.connection.H2Connection(config=cfg_srv)
        self._h2_server.initiate_connection()
        self._cli_streams: dict[int, StreamAggregator] = {}
        self._srv_streams: dict[int, StreamAggregator] = {}
        self._map_c2s: dict[int, int] = {}
        self._map_s2c: dict[int, int] = {}

    def _flush(self, conn: h2.connection.H2Connection, sock: socket.socket) -> None:
        out = conn.data_to_send()
        if out:
            sock.sendall(out)

    def _recv_some(self, sock: socket.socket) -> bytes:
        try:
            return sock.recv(65536)
        except (TimeoutError, socket.timeout):
            return b""
        except OSError:
            return b""

    def _on_complete_client_request(self, agg: StreamAggregator) -> bool:
        if not agg.headers:
            return True
        from pnm.core.mitm.proxy import _normalize_request_target

        msg = h2_headers_to_http_message(agg.headers, is_request=True)
        msg.body = bytes(agg.body)
        _normalize_request_target(msg)
        self.ctx["path"] = msg.path
        self.ctx["method"] = msg.method
        self.ctx["exchange_id"] = self.next_exchange_id()
        hh = (msg.get_header("Host") or "").strip()
        if hh:
            self.ctx["http_host"] = hh.split(":")[0] if not hh.startswith("[") else hh
        direction = "C→S"
        result = self.apply_rules(msg, direction, self.host, self.port, self.addr, self.ctx, self.is_tls)
        if result is None:
            return False
        out, orig, matched = result
        headers = http_message_to_h2_headers(msg, is_request=True)
        body = msg.body or b""
        srv_sid = self._h2_server.get_next_available_stream_id()
        self._map_c2s[agg.stream_id] = srv_sid
        self._map_s2c[srv_sid] = agg.stream_id
        end = not body
        self._h2_server.send_headers(srv_sid, headers, end_stream=end)
        if body:
            self._h2_server.send_data(srv_sid, body, end_stream=True)
        self._flush(self._h2_server, self.server)
        info = logical_summary(msg, direction=direction)
        self.emit_msg(direction, self.host, self.port, self.addr, self.ctx, orig, out, self.is_tls, matched)
        self.on_event({
            "kind": "proxy",
            "info": f"H2 C→S stream {agg.stream_id}  {info}",
            "http_version": "2",
        })
        return True

    def _on_complete_server_response(self, agg: StreamAggregator) -> bool:
        client_sid = self._map_s2c.get(agg.stream_id)
        if client_sid is None:
            return True
        if not agg.headers:
            return True
        msg = h2_headers_to_http_message(agg.headers, is_request=False)
        msg.body = bytes(agg.body)
        direction = "S→C"
        from pnm.core.mitm.proxy import _serialize

        orig = _serialize(h2_headers_to_http_message(agg.headers, is_request=False))
        result = self.apply_rules(msg, direction, self.host, self.port, self.addr, self.ctx, self.is_tls)
        if result is None:
            return False
        _, _, matched = result
        headers = http_message_to_h2_headers(msg, is_request=False)
        body = msg.body or b""
        end = not body
        self._h2_client.send_headers(client_sid, headers, end_stream=end)
        if body:
            self._h2_client.send_data(client_sid, body, end_stream=True)
        self._flush(self._h2_client, self.client)
        from pnm.core.mitm.proxy import _serialize as ser

        out = ser(msg)
        self.emit_msg(direction, self.host, self.port, self.addr, self.ctx, orig, out, self.is_tls, matched)
        info = logical_summary(msg, direction=direction)
        self.on_event({
            "kind": "proxy",
            "info": f"H2 S→C stream {agg.stream_id}  {info}",
            "http_version": "2",
        })
        return True

    def _handle_events(self, events, *, from_client: bool) -> bool:
        h2conn = self._h2_client if from_client else self._h2_server
        streams = self._cli_streams if from_client else self._srv_streams
        for ev in events:
            if isinstance(ev, h2.events.RequestReceived):
                streams[ev.stream_id] = StreamAggregator(ev.stream_id, is_request=True)
                streams[ev.stream_id].headers = ev.headers
            elif isinstance(ev, h2.events.ResponseReceived):
                streams[ev.stream_id] = StreamAggregator(ev.stream_id, is_request=False)
                streams[ev.stream_id].headers = ev.headers
            elif isinstance(ev, h2.events.DataReceived):
                agg = streams.get(ev.stream_id)
                if agg is not None:
                    agg.body += ev.data
                flow = ev.flow_controlled_length
                if flow:
                    h2conn.acknowledge_received_data(flow, ev.stream_id)
            elif isinstance(ev, h2.events.StreamEnded):
                agg = streams.pop(ev.stream_id, None)
                if agg is None:
                    continue
                agg.ended = True
                if from_client and agg.is_request:
                    if not self._on_complete_client_request(agg):
                        return False
                elif not from_client and not agg.is_request:
                    if not self._on_complete_server_response(agg):
                        return False
            elif isinstance(ev, h2.events.ConnectionTerminated):
                return False
        return True

    def run(self) -> None:
        """Run until one side closes or error. Sends server preface first."""
        try:
            self._flush(self._h2_server, self.server)
        except OSError:
            return
        self.on_event({
            "kind": "proxy",
            "info": f"HTTP/2 MITM relay {self.host}:{self.port}  (ALPN h2; RuleEngine on streams)",
        })
        socks = [self.client, self.server]
        try:
            self.client.settimeout(self.session_timeout)
            self.server.settimeout(self.session_timeout)
        except OSError:
            pass
        while True:
            try:
                r, _, _ = select.select(socks, [], [], 1.0)
            except (ValueError, OSError):
                break
            if not r:
                continue
            for sock in r:
                data = self._recv_some(sock)
                if not data:
                    return
                try:
                    if sock is self.client:
                        events = self._h2_client.receive_data(data)
                        if not self._handle_events(events, from_client=True):
                            return
                        self._flush(self._h2_client, self.client)
                    else:
                        events = self._h2_server.receive_data(data)
                        if not self._handle_events(events, from_client=False):
                            return
                        self._flush(self._h2_server, self.server)
                except ProtocolError as e:
                    log.warning("HTTP/2 protocol error: %s", e)
                    self.on_event({
                        "kind": "proxy",
                        "info": f"HTTP/2 protocol error on {self.host}:{self.port} — {e}",
                    })
                    return


def is_h2_preface(buf: bytes) -> bool:
    return buf.startswith(H2_PREFACE) or buf.startswith(b"PRI ")