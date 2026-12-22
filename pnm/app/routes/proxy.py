from __future__ import annotations

import os
import subprocess

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.deps import CERT_DIR, EVENT_LOCK, PROXY_LOCK
from pnm.app.models import HostRequest, InjectRequest, InterceptorActionRequest, ProxyConfigRequest, ProxyRequest
from pnm.core.mitm.addons import get_addon_manager
from pnm.core.mitm.proxy import CertStore, MitmProxy
from pnm.core.net.toolkit import ca_user_root_status

router = APIRouter(tags=["proxy"])


def _sync_interceptor_flags():
    S.interceptor_paused = S.hold_queue.paused


def _interceptor_payload() -> dict:
    hq = S.hold_queue
    _sync_interceptor_flags()
    return {
        "paused": hq.paused,
        "intercept_request": hq.intercept_request,
        "intercept_response": hq.intercept_response,
        "host_filter": hq.host_filter,
        "path_filter": hq.path_filter,
        "queue": hq.list_pending(),
        "pending": hq.pending_ids(),
    }


def _edited_bytes(text: str | None) -> bytes | None:
    if text is None:
        return None
    if text == "":
        return b""
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


@router.post("/api/proxy/start")
def proxy_start(req: ProxyRequest):
    with PROXY_LOCK:
        if S.proxy and getattr(S.proxy, "running", False):
            live = int(getattr(S.proxy, "port", None) or os.environ.get("PNM_PROXY_PORT", req.port))
            return {"ok": True, "port": live, "message": "already running"}
        certs = CertStore(CERT_DIR)
        upstream = (req.upstream_proxy or os.environ.get("PNM_UPSTREAM_PROXY", "")).strip()
        if upstream:
            os.environ["PNM_UPSTREAM_PROXY"] = upstream
        S.proxy = MitmProxy(
            "127.0.0.1", req.port, certs, S.on_proxy_event, S.rules,
            upstream_proxy=upstream,
        )
        S.proxy.hold_queue = S.hold_queue
        S.proxy.start()
        live_port = int(getattr(S.proxy, "port", req.port) or req.port)
        os.environ["PNM_PROXY_PORT"] = str(live_port)
        S.log(f"MITM proxy started on 127.0.0.1:{live_port}")
    return {"ok": True, "port": int(getattr(S.proxy, "port", req.port) or req.port)}


@router.post("/api/proxy/stop")
def proxy_stop():
    with PROXY_LOCK:
        if S.proxy:
            try:
                S.proxy.stop()
            except Exception:
                pass
            S.proxy = None
            S.log("MITM proxy stopped")
    return {"ok": True}


@router.post("/api/proxy/inject")
def proxy_inject(req: InjectRequest):
    if not S.proxy:
        raise HTTPException(409, "proxy is not running")
    if req.immediate:
        sent = S.proxy.inject_response_now(
            body=req.body, status=req.status, reason=req.reason, count=req.count,
            host_filter=req.host, name="unified-manual",
        )
        return {"ok": sent > 0, "sent": sent, "mode": "immediate"}
    queued = S.proxy.queue_fake_responses(
        host=req.host, path=req.path, method=req.method, body=req.body,
        status=req.status, reason=req.reason, count=req.count, name="unified-manual",
    )
    return {"ok": True, "queued": queued, "mode": "next-match"}


@router.get("/api/proxy/events")
def proxy_events(after: float = 0, limit: int = 500):
    with EVENT_LOCK:
        rows = [r for r in S.proxy_events if float(r.get("ts") or 0) > after]
    return {"events": rows[-min(max(limit, 1), 2000):]}


@router.post("/api/proxy/install-ca")
def install_ca():
    certs = CertStore(CERT_DIR)
    proc = subprocess.run(
        ["certutil", "-user", "-addstore", "Root", str(certs.ca_der_path)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
    )
    text = (proc.stdout or "") + (proc.stderr or "")
    S.log(f"CA install exit={proc.returncode}")
    return {"ok": proc.returncode == 0, "message": text[-2000:]}


@router.get("/api/proxy/ca-status")
def ca_status():
    found, message = ca_user_root_status()
    return {"ok": found, "installed": found, "message": message}


@router.post("/api/proxy/uninstall-ca")
def uninstall_ca():
    proc = subprocess.run(
        ["certutil", "-user", "-delstore", "Root", "ProcNetMon Lab CA"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
    )
    return {"ok": proc.returncode == 0, "message": (proc.stdout or "") + (proc.stderr or "")}


@router.post("/api/proxy/leaf")
def proxy_leaf(req: HostRequest):
    host = req.host.strip()
    if not host:
        raise HTTPException(400, "host required")
    key, cert = CertStore(CERT_DIR).leaf_files(host)
    return {"ok": True, "cert": str(cert), "key": str(key)}


@router.get("/api/proxy/tls-secrets")
def tls_secrets():
    """SSLKEYLOG + peer certs captured at handshake (for Wireshark decrypt / inspection)."""
    from pnm.core.mitm.tls_capture import ensure_keylog_header, keylog_status, list_peer_certs, peers_dir
    ensure_keylog_header()
    kl = keylog_status()
    peers = list_peer_certs(80)
    return {
        "ok": True,
        "keylog": kl,
        "peers": peers,
        "peers_dir": str(peers_dir()),
        "note": (
            "Сертификат рукопожатия нужен для идентификации сервера; "
            "дешифровка HTTPS в Wireshark — через sslkeys.log (NSS key log), "
            "не через сам сертификат. MITM пишет ключи автоматически; "
            "нативный TLS — галка SSLKEYLOGFILE при запуске (Chrome/OpenSSL)."
        ),
    }


@router.post("/api/proxy/tls-secrets/open-dir")
def tls_secrets_open_dir():
    from pnm.core.mitm.tls_capture import peers_dir
    path = peers_dir()
    return {"ok": True, "path": str(path)}


@router.get("/api/proxy/interceptor")
def interceptor_status():
    return _interceptor_payload()


@router.post("/api/proxy/interceptor")
def interceptor_action(req: InterceptorActionRequest):
    """Pause / resume / forward / drop / clear / config — releases MitmProxy hold threads."""
    action = (req.action or "").strip().lower()
    hq = S.hold_queue
    if action == "pause":
        hq.set_config(paused=True)
        _sync_interceptor_flags()
        S.log("Interceptor: paused (hold ON)")
        return _interceptor_payload()
    if action == "resume":
        hq.set_config(paused=False)
        _sync_interceptor_flags()
        S.log("Interceptor: resumed (hold OFF)")
        return _interceptor_payload()
    if action == "config":
        hq.set_config(
            intercept_request=req.intercept_request,
            intercept_response=req.intercept_response,
            host_filter=req.host_filter,
            path_filter=req.path_filter,
        )
        _sync_interceptor_flags()
        S.log("Interceptor: config updated")
        return _interceptor_payload()
    if action == "clear":
        dropped = hq.clear()
        S.log(f"Interceptor: clear dropped={dropped}")
        return {"ok": True, "dropped": dropped, **_interceptor_payload()}
    if action == "forward_all":
        edited = _edited_bytes(req.edited)
        n = hq.forward_all(edited_bytes=edited)
        S.log(f"Interceptor: forward_all n={n}")
        return {"ok": True, "released": n, **_interceptor_payload()}
    if action in ("forward", "drop"):
        iid = (req.item_id or "").strip()
        if not iid:
            n = hq.forward_all(edited_bytes=_edited_bytes(req.edited)) if action == "forward" else hq.clear()
            S.log(f"Interceptor: {action} all n={n}")
            return {"ok": True, "action": action, "released": n, **_interceptor_payload()}
        edited = _edited_bytes(req.edited) if action == "forward" else None
        ok = hq.release(iid, action, edited)
        if not ok:
            raise HTTPException(404, f"intercept item not found: {iid}")
        S.log(f"Interceptor: {action} id={iid}")
        return {"ok": True, "action": action, "item_id": iid, **_interceptor_payload()}
    raise HTTPException(400, "action must be pause|resume|forward|drop|clear|config|forward_all")


@router.get("/api/proxy/config")
def proxy_config():
    upstream = os.environ.get("PNM_UPSTREAM_PROXY", "").strip()
    live = upstream
    if S.proxy:
        live = getattr(S.proxy, "upstream_proxy", "") or upstream
    return {
        "upstream_proxy": live,
        "upstream_active": bool(live),
        "note": "SOCKS upstream not implemented; HTTP CONNECT only.",
    }


@router.post("/api/proxy/config")
def proxy_config_set(req: ProxyConfigRequest):
    url = (req.upstream_proxy or "").strip()
    if url:
        os.environ["PNM_UPSTREAM_PROXY"] = url
    else:
        os.environ.pop("PNM_UPSTREAM_PROXY", None)
    with PROXY_LOCK:
        if S.proxy:
            S.proxy.upstream_proxy = url
    S.log(f"MITM upstream proxy: {url or '(disabled)'}")
    return {"ok": True, "upstream_proxy": url, "upstream_active": bool(url)}


@router.get("/api/addons")
def addons_status():
    mgr = get_addon_manager()
    if S.proxy:
        try:
            mgr = S.proxy.addons
        except AttributeError:
            pass
    return {"ok": True, **mgr.status()}


@router.post("/api/addons/reload")
def addons_reload():
    mgr = get_addon_manager()
    if S.proxy:
        mgr = S.proxy.addons
    else:
        mgr = get_addon_manager()
    st = mgr.reload()
    S.log(f"Addons reloaded: {st.get('count', 0)} from {st.get('dir', '')}")
    return {"ok": True, **st}