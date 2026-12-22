from __future__ import annotations

import ipaddress
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.deps import EVENT_LOCK, OUT_DIR, PACKETS_LOCK
from pnm.app.models import (
    AttachNameRequest,
    LaunchRequest,
    MonitorOptionsRequest,
    MonitorRequest,
    SystemNetCloseRequest,
)
from pnm.core.net.evasion import EVASION_HONESTY
from pnm.core.net.win import (
    close_tcp_ipv4,
    enum_processes,
    proc_name,
    proc_path,
    resolve_launch_target,
    snapshot_system_net,
)

router = APIRouter(tags=["monitor"])


def _stand_python() -> str:
    """Real CPython for game_lab bats — not frozen pnm-api.exe."""
    env = (os.environ.get("PNM_PYTHON") or "").strip().strip('"')
    if env and Path(env).is_file():
        return str(Path(env))
    if not getattr(sys, "frozen", False):
        exe = Path(sys.executable)
        if exe.is_file() and exe.suffix.lower() == ".exe" and "pnm-api" not in exe.name.lower():
            return str(exe)
    for name in ("python", "python3"):
        found = shutil.which(name)
        if found and "WindowsApps" not in found:
            return found
    local = os.environ.get("LOCALAPPDATA") or ""
    for rel in (
        r"Programs\Python\Python312\python.exe",
        r"Programs\Python\Python311\python.exe",
        r"Programs\Python\Python310\python.exe",
        r"Python\pythoncore-3.13-64\python.exe",
        r"Python\pythoncore-3.12-64\python.exe",
    ):
        cand = Path(local) / rel
        if cand.is_file():
            return str(cand)
    return ""


@router.get("/api/processes")
def processes(q: str = ""):
    needle = (q or "").lower().strip()
    rows = []
    for pid, name, ppid in enum_processes():
        if needle and needle not in name.lower() and needle not in str(pid):
            continue
        rows.append({"pid": pid, "name": name, "ppid": ppid})
    return {"processes": rows[:2000]}


@router.post("/api/monitor/select")
def monitor_select(req: MonitorRequest):
    S.set_watch(req.pid)
    S.log(f"Selected PID {S.selected_pid}")
    path = proc_path(S.selected_pid)
    conns = S.target_connections(S.selected_pid)
    evasion = _evasion_snapshot(pid=S.selected_pid, path=path, connections=conns)
    return {
        "ok": True,
        "pid": S.selected_pid,
        "path": path,
        "connections": conns,
        "evasion": evasion,
        "watch_pids": sorted(S.watch_pids),
    }


@router.get("/api/monitor/evasion")
def monitor_evasion(adapt: bool = False):
    """Detect proxy/MITM bypass mode and optionally auto-adapt capture strategy."""
    pid = S.selected_pid
    path = proc_path(pid) if pid else ""
    conns = S.target_connections(pid) if pid else []
    report = _evasion_snapshot(pid=pid, path=path, connections=conns)
    report["honesty"] = EVASION_HONESTY
    applied = None
    if adapt and pid:
        from pnm.core.net.evasion import apply_strategy
        applied = apply_strategy(report.get("strategy") or {}, S)
        S.log(f"Evasion adapt mode={report.get('mode')} done={applied.get('done')}")
        report = _evasion_snapshot(pid=pid, path=path, connections=S.target_connections(pid))
        report["applied"] = applied
    return report


@router.get("/api/monitor/launch-profile")
def launch_profile(exe: str = ""):
    from pnm.core.net.evasion import classify_exe
    raw = (exe or "").strip().strip('"')
    if not raw:
        raise HTTPException(400, "exe required")
    source = Path(raw).expanduser()
    target = resolve_launch_target(source)
    out = classify_exe(str(target))
    out["path"] = str(target)
    out["source"] = str(source)
    return out


def _evasion_snapshot(*, pid: int, path: str, connections: list) -> dict:
    from pnm.core.net.evasion import analyze
    from pnm.core.net.toolkit import ca_user_root_status
    ca_ok = False
    try:
        ca_ok, _ = ca_user_root_status()
    except Exception:
        ca_ok = False
    with PACKETS_LOCK:
        packet_rows = list(S.packets[-300:])
    with EVENT_LOCK:
        http_events = list(S.http_events[-400:])
        proxy_events = list(S.proxy_events[-400:])
    report = analyze(
        pid=pid or 0,
        connections=connections or [],
        http_events=http_events,
        proxy_events=proxy_events,
        packet_rows=packet_rows,
        proxy_running=bool(S.proxy and getattr(S.proxy, "running", False)),
        ca_installed=ca_ok,
        exe_path=path or "",
    )
    S.last_evasion_mode = str(report.get("mode") or "")
    return report


@router.post("/api/monitor/launch")
def monitor_launch(req: LaunchRequest):
    from pnm.core.net.win import resolve_shortcut_info
    raw_path = Path(req.exe.strip().strip('"')).expanduser()
    if not raw_path.is_file():
        raise HTTPException(400, f"file not found: {raw_path}")
    lnk_cwd = ""
    lnk_args = ""
    if raw_path.suffix.lower() == ".lnk":
        info = resolve_shortcut_info(raw_path)
        exe = Path(info["target"]) if info.get("target") else resolve_launch_target(raw_path)
        lnk_cwd = (info.get("cwd") or "").strip()
        lnk_args = (info.get("args") or "").strip()
        S.log(f"Shortcut resolved: {raw_path.name} → {exe}")
    else:
        exe = resolve_launch_target(raw_path)
    if not exe.is_file():
        raise HTTPException(400, f"target not found: {exe} (from {raw_path})")
    cwd_raw = (req.cwd or "").strip() or lnk_cwd
    cwd = Path(cwd_raw).expanduser() if cwd_raw else exe.parent
    if not cwd.is_dir():
        raise HTTPException(400, f"cwd not found: {cwd}")
    launch_args = req.args if (req.args or "").strip() else lnk_args

    from pnm.core.net.evasion import classify_exe
    profile = classify_exe(exe)
    # Auto-tune unset-ish defaults for games (proxy off) while respecting explicit request fields
    use_proxy = req.use_proxy
    ssl_keylog = req.ssl_keylog
    follow_children = req.follow_children
    auto_capture = req.auto_capture
    if profile["kind"] == "game" and not use_proxy:
        # games: keep proxy off (ignored anyway), force keylog+capture
        ssl_keylog = True
        follow_children = True
        auto_capture = True
    elif profile["kind"] in ("browser", "electron"):
        # browsers/Electron Chromium stack: proxy + keylog is the reliable path
        use_proxy = True
        ssl_keylog = True
        follow_children = True

    env = os.environ.copy()
    py = _stand_python()
    if py:
        env["PNM_PYTHON"] = py
    if use_proxy:
        port = os.environ.get("PNM_PROXY_PORT", "8888")
        env["HTTP_PROXY"] = f"http://127.0.0.1:{port}"
        env["HTTPS_PROXY"] = f"http://127.0.0.1:{port}"
        env["http_proxy"] = env["HTTP_PROXY"]
        env["https_proxy"] = env["HTTPS_PROXY"]
        # Ensure MITM is up when launching with proxy
        try:
            if not (S.proxy and getattr(S.proxy, "running", False)):
                from pnm.app.models import ProxyRequest
                from pnm.app.routes.proxy import proxy_start
                proxy_start(ProxyRequest(port=int(port)))
        except Exception as ex:
            S.log(f"proxy autostart: {ex}")
    if ssl_keylog:
        from pnm.core.mitm.tls_capture import ensure_keylog_header
        env["SSLKEYLOGFILE"] = str(ensure_keylog_header())
    # Electron/Chromium often ignore HTTP_PROXY env for renderer sockets; force CLI flags.
    extra_flags: list[str] = []
    if use_proxy and profile["kind"] in ("browser", "electron"):
        port = os.environ.get("PNM_PROXY_PORT", "8888")
        extra_flags += [
            f"--proxy-server=http://127.0.0.1:{port}",
            "--disable-quic",
        ]
        try:
            from pnm.app.deps import CERT_DIR
            from pnm.core.mitm.proxy import CertStore
            ca = CertStore(CERT_DIR).ca_cert_path
            if ca.is_file():
                env["NODE_EXTRA_CA_CERTS"] = str(ca)
                env["SSL_CERT_FILE"] = str(ca)
        except Exception:
            pass
    arg_tail = shlex.split(launch_args or "", posix=False) + extra_flags
    # .bat/.cmd are not PE images — Popen([bat]) → WinError 193 without cmd.exe
    if exe.suffix.lower() in (".bat", ".cmd"):
        command = ["cmd.exe", "/c", "call", str(exe), *arg_tail]
    else:
        command = [str(exe), *arg_tail]
    try:
        process = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=env,
            close_fds=False,
        )
    except OSError as ex:
        # WinError 740 = needs elevation; 193 = not a valid Win32 app
        raise HTTPException(400, f"не удалось запустить: {ex}") from ex
    except Exception as ex:
        raise HTTPException(500, f"launch error: {ex}") from ex
    S.follow_children = follow_children
    S.set_watch(int(process.pid))
    S.log(f"Launched {exe.name}, PID {S.selected_pid} kind={profile['kind']} watch={sorted(S.watch_pids)}")
    capture_note = ""
    if auto_capture:
        try:
            from pnm.app.routes.capture import capture_start
            capture_start(MonitorRequest(pid=S.selected_pid))
        except Exception as ex:
            capture_note = str(ex)
            S.log(f"Auto capture: {ex}")
    if profile["kind"] == "game" and profile["profile"].get("prefer_pktmon"):
        try:
            from pnm.app.routes.capture import pktmon_start
            pktmon_start(MonitorRequest(pid=S.selected_pid))
        except Exception as ex:
            capture_note = (capture_note + f"; pktmon: {ex}").strip("; ")
    return {
        "ok": True,
        "pid": S.selected_pid,
        "path": str(exe),
        "source": str(raw_path),
        "capture_warning": capture_note,
        "watch_pids": sorted(S.watch_pids),
        "profile": profile,
        "effective": {
            "use_proxy": use_proxy,
            "ssl_keylog": ssl_keylog,
            "follow_children": follow_children,
            "auto_capture": auto_capture,
        },
    }

@router.post("/api/monitor/options")
def monitor_options(req: MonitorOptionsRequest):
    S.follow_children = req.follow_children
    return {"ok": True, "follow_children": S.follow_children}


@router.post("/api/monitor/attach-name")
def monitor_attach_name(req: AttachNameRequest):
    needle = req.name.lower().strip()
    matches = [(pid, name) for pid, name, _ppid in enum_processes()
               if needle and (needle in name.lower() or needle == str(pid))]
    if not matches:
        raise HTTPException(404, "process not found")
    S.follow_children = req.follow_children
    S.set_watch(matches[0][0])
    if req.auto_capture:
        from pnm.app.routes.capture import capture_start
        capture_start(MonitorRequest(pid=S.selected_pid))
    return {"ok": True, "pid": S.selected_pid, "name": matches[0][1], "watch_pids": sorted(S.watch_pids)}


@router.post("/api/monitor/detach")
def monitor_detach():
    from pnm.app.routes.capture import capture_stop
    capture_stop()
    S.clear_watch()
    S.udp_peers.clear()
    S.log("Detached process")
    return {"ok": True}


@router.get("/api/monitor/system-net")
def monitor_system_net(q: str = "", limit: int = 4000, mark_new: bool = True):
    """TCPView-like table of all local endpoints (no MITM)."""
    rows = snapshot_system_net(q=q, limit=limit)
    current = {str(r.get("key") or "") for r in rows}
    new_keys = current - S.system_net_last_keys if mark_new else set()
    if mark_new:
        S.system_net_last_keys = current
        for row in rows:
            row["is_new"] = str(row.get("key") or "") in new_keys
    else:
        for row in rows:
            row["is_new"] = False
    return {
        "count": len(rows),
        "endpoints": rows,
        "new_count": len(new_keys),
        "note": "Owner-PID tables (GetExtendedTcpTable). Close — best-effort SetTcpEntry, нужен Admin.",
    }


@router.post("/api/monitor/system-net/close")
def monitor_system_net_close(req: SystemNetCloseRequest):
    proto = (req.proto or "TCP").upper()
    if proto not in ("TCP", "TCP4"):
        raise HTTPException(400, "only IPv4 TCP close supported")
    ok, message = close_tcp_ipv4(lip=req.lip, lport=req.lport, rip=req.rip, rport=req.rport)
    if ok:
        S.log(f"SystemNet close {req.lip}:{req.lport} → {req.rip}:{req.rport}")
    return {"ok": ok, "message": message}


@router.get("/api/connections")
def connections(pid: int = 0):
    target = pid or S.selected_pid
    if not target:
        return {"pid": 0, "connections": []}
    rows = S.target_connections(target)
    current = {f"{row.get('pid')}|{row.get('key')}" for row in rows}
    for key in sorted(current - S.last_conn_keys):
        row = next((item for item in rows if f"{item.get('pid')}|{item.get('key')}" == key), None)
        if row:
            S.log(f"NEW {row.get('proc')}[{row.get('pid')}] {row.get('proto')} {row.get('local')} -> {row.get('remote')}")
    for key in sorted(S.last_conn_keys - current):
        S.log(f"CLOSE {key}")
        S.conn_seen.pop(key, None)
    S.last_conn_keys = current
    alive = {item[0] for item in enum_processes()}
    exited = target not in alive
    return {"pid": target, "connections": rows, "exited": exited, "pids": sorted(S.target_pids(target))}


@router.get("/api/sites")
def sites(pid: int = 0):
    target = pid or S.selected_pid
    found: dict[str, dict] = {}
    for row in S.target_connections(target):
        address = str(row.get("rip") or "")
        port = int(row.get("rport") or 0)
        if not address or address in ("0.0.0.0", "::"):
            continue
        key = f"{address}:{port}"
        scheme = "https" if port in (443, 8443) else "http"
        found[key] = {
            "host": S.dns_cache.get(address, ""),
            "ip": address,
            "port": port,
            "proto": row.get("proto", ""),
            "service": row.get("svc", ""),
            "state": row.get("state", ""),
            "url": f"{scheme}://{address}" + (f":{port}" if port not in (80, 443) else ""),
            "pid": row.get("pid", target),
        }
    with PACKETS_LOCK:
        packet_rows = list(S.packets)
    for packet in packet_rows:
        host = str(packet.get("host") or packet.get("sni") or packet.get("http_host") or packet.get("dns_q") or "")
        if not host:
            continue
        address = str(packet.get("dst") or "")
        port = int(packet.get("dport") or 0)
        key = host.lower()
        scheme = "https" if port in (443, 8443) or packet.get("proto") in ("TLS", "HTTPS") else "http"
        found[key] = {
            "host": host, "ip": address, "port": port, "proto": packet.get("proto", ""),
            "service": "", "state": "observed", "url": f"{scheme}://{host}", "pid": target,
        }
    return {"sites": list(found.values())}


@router.get("/api/ip/info")
def ip_info(value: str):
    target = (value or "").strip().strip("[]")
    if not target:
        raise HTTPException(400, "IP or hostname required")
    addresses = []
    try:
        for item in socket.getaddrinfo(target, None):
            address = item[4][0]
            if address not in addresses:
                addresses.append(address)
    except OSError as ex:
        return {"target": target, "error": str(ex), "addresses": []}
    details = []
    for address in addresses[:16]:
        try:
            ip = ipaddress.ip_address(address)
            flags = {
                "version": ip.version, "private": ip.is_private, "global": ip.is_global,
                "loopback": ip.is_loopback, "link_local": ip.is_link_local,
                "multicast": ip.is_multicast, "reserved": ip.is_reserved,
                "unspecified": ip.is_unspecified,
            }
        except ValueError:
            flags = {}
        details.append({"ip": address, "reverse_dns": S.reverse_dns(address), **flags})
    geo = {}
    public = next((d["ip"] for d in details if d.get("global")), "")
    if public:
        try:
            request = urllib.request.Request(
                f"https://ipwho.is/{urllib.parse.quote(public)}",
                headers={"User-Agent": "ProcNetMon/2.0"},
            )
            with urllib.request.urlopen(request, timeout=6) as response:
                payload = json.loads(response.read(256_000).decode("utf-8", "replace"))
            if payload.get("success", True):
                geo = {
                    "country": payload.get("country"), "region": payload.get("region"),
                    "city": payload.get("city"), "latitude": payload.get("latitude"),
                    "longitude": payload.get("longitude"), "connection": payload.get("connection"),
                    "timezone": payload.get("timezone"),
                }
        except Exception as ex:
            geo = {"error": str(ex)}
    return {"target": target, "canonical": socket.getfqdn(target), "addresses": details, "geo": geo}


