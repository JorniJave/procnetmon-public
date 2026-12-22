from __future__ import annotations

import json
import os
import socket
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.deps import CERT_DIR, JOBS_LOCK, OUT_DIR
from pnm.app.limits import UI_TABLE_LIMIT
from pnm.app.models import FilePathRequest, UiSnapshotRequest
from pnm.core.mitm.proxy import sslkeylog_path
from pnm.core.net.sniff import npcap_installed
from pnm.core.util.wireshark import find_wireshark
from pnm.weblab.help import WEB_LAB_HELP
from pnm.weblab.nmap import active_nmap_job, nmap_available, nmap_path, nmap_source

router = APIRouter(tags=["health"])


def _resolve_tool_root() -> Path:
    """Prefer PNM_RESOURCES (Electron packaged / spawned API), else repo root from this file."""
    env = (os.environ.get("PNM_RESOURCES") or "").strip()
    if env:
        p = Path(env).expanduser()
        if p.is_dir():
            return p.resolve()
    return Path(__file__).resolve().parents[3]


def _resolve_game_lab_dir() -> str:
    """Directory with run_open.bat / mini_game.py — packaged under stands/game_lab, else tests/stands."""
    root = _resolve_tool_root()
    candidates = [
        root / "stands" / "game_lab",
        root / "tests" / "stands" / "game_lab",
        Path(__file__).resolve().parents[3] / "tests" / "stands" / "game_lab",
    ]
    for c in candidates:
        try:
            if (c / "run_open.bat").is_file():
                return str(c.resolve())
        except OSError:
            continue
    return ""


@router.get("/api/health")
def health():
    conn_rows = S.target_connections(S.selected_pid) if S.selected_pid else []
    game_lab = _resolve_game_lab_dir()
    return {
        "service": "procnetmon",
        "version": "2.1.1",
        "ok": True,
        "ui_table_limit": UI_TABLE_LIMIT,
        "proxy": bool(S.proxy and getattr(S.proxy, "running", False)),
        "proxy_active": int(getattr(S.proxy, "active", 0) or 0) if S.proxy else 0,
        "capture": bool(S.sniffer and S.sniffer.running),
        "pktmon": S.pktmon_running,
        "watch": S.watch.running,
        "selected_pid": S.selected_pid,
        "watched_pids": sorted(S.target_pids(S.selected_pid)),
        "sockets": len(conn_rows),
        "established": sum(1 for row in conn_rows if row.get("state") == "ESTABLISHED"),
        "packets": len(S.packets),
        "http_events": len(S.http_events),
        "nmap": nmap_available(),
        "port_scanner": "nmap" if nmap_available() else "built-in TCP",
        "nmap_path": nmap_path(),
        "nmap_source": nmap_source(),
        "npcap": npcap_installed()[0],
        "wireshark": str(find_wireshark() or ""),
        "ca_path": str(CERT_DIR / "ca.cer"),
        "sslkeylog": str(sslkeylog_path()),
        "out_dir": str(OUT_DIR),
        # Repo / install root for monitor presets (game stands paths)
        "tool_root": str(_resolve_tool_root()),
        # Empty when stands not shipped / not found — Monitor must not prefill missing bats
        "game_lab_dir": game_lab,
        "ui_snapshot": str(S.ui_snapshot_path),
        "agent_state": str(S.agent_state_path),
        "evasion_mode": getattr(S, "last_evasion_mode", "") or "",
        "upstream_proxy": os.environ.get("PNM_UPSTREAM_PROXY", "").strip(),
        "oast": __import__("pnm.weblab.oast", fromlist=["oast_service"]).oast_service.status(),
    }


@router.get("/api/help")
def help_text():
    return {"text": WEB_LAB_HELP}


@router.get("/api/dns/resolve")
def dns_resolve(host: str = ""):
    host = (host or "").strip().lower()
    if not host:
        raise HTTPException(400, "host required")
    if host.startswith("http"):
        from urllib.parse import urlparse
        host = (urlparse(host).hostname or host).lower()
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in infos if item[4]})
    except OSError as ex:
        return {"host": host, "ips": [], "error": str(ex), "fake_ip_warning": False}
    fake = [ip for ip in ips if ip.startswith("198.18.") or ip.startswith("198.19.")]
    return {
        "host": host,
        "ips": ips,
        "fake_ip_warning": bool(fake),
        "fake_ips": fake,
        "hint": (
            "198.18.x.x — fake-IP от VPN/прокси (Clash, sing-box). TLS до сервера не дойдёт. "
            "Отключите VPN/fake-ip или добавьте домен в DIRECT."
            if fake else ""
        ),
    }


@router.post("/api/ui/snapshot")
def ui_snapshot(req: UiSnapshotRequest):
    data = req.model_dump()
    S.ui_snapshot = data
    text = S.format_ui_snapshot(req)
    try:
        S.ui_snapshot_path.write_text(text, encoding="utf-8")
        S.ui_snapshot_json.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception as ex:
        S.log(f"ui snapshot write failed: {ex}")
    state = S.write_agent_state()
    return {
        "ok": True,
        "path": str(S.ui_snapshot_path),
        "json": str(S.ui_snapshot_json),
        "agent_state": str(S.agent_state_path),
        "text": text,
        "hint": "Cursor: прочитай ui_snapshot.txt или POST /api/agent/action",
    }


@router.get("/api/ui/context")
def ui_context():
    snap = dict(S.ui_snapshot)
    active_scan = None
    with JOBS_LOCK:
        for job_id, job in S.jobs.items():
            if job.get("status") in ("running", "stopping"):
                active_scan = {"job_id": job_id, "url": job.get("url"), "progress": job.get("progress"), "findings": len(job.get("findings", []))}
                break
    return {
        "snapshot": snap,
        "snapshot_path": str(S.ui_snapshot_path),
        "agent_state_path": str(S.agent_state_path),
        "active_scan": active_scan,
        "active_nmap": active_nmap_job(),
        "http_events": len(S.http_events),
        "packets": len(S.packets),
        "logs_tail": S.app_logs[-80:],
        "action_log": S.agent_log[-40:],
    }


@router.get("/api/logs")
def app_logs():
    return {"logs": list(S.app_logs)}


@router.post("/api/logs/export")
def logs_export(req: FilePathRequest):
    path = Path(req.path).expanduser()
    path.write_text("\n".join(S.app_logs), encoding="utf-8")
    return {"ok": True, "path": str(path), "lines": len(S.app_logs)}


