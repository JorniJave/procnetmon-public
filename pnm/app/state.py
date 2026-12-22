"""Shared runtime state for ProcNetMon API."""
from __future__ import annotations

import json
import os
import queue
import socket
import threading
import time
import uuid
from pathlib import Path

from fastapi import HTTPException

from pnm.app.deps import CERT_DIR, EVENT_LOCK, JOBS_LOCK, OUT_DIR, PACKETS_LOCK, PROXY_LOCK
from pnm.app.limits import (
    MAX_AGENT_LOG, MAX_APP_LOGS, MAX_HTTP_EVENTS, MAX_PACKETS,
    MAX_PAYLOAD_TEXT, MAX_PROXY_EVENTS, MAX_RAW_STORE, MAX_WATCH_EVENTS,
)
from pnm.app.models import ScanRequest, UiSnapshotRequest
from pnm.agent.state import write_agent_state as _write_agent_state_file
from pnm.core.decode.collect import format_collect_decode  # noqa: F401 — re-export for routes
from pnm.core.decode.crypto_probe import probe_blob  # noqa: F401
from pnm.core.decode.media import format_image_report  # noqa: F401
from pnm.core.mitm.hold import HoldQueue
from pnm.core.mitm.proxy import CertStore, MitmProxy, sslkeylog_path
from pnm.core.mitm.rules import Rule, RuleEngine, decode_body  # noqa: F401
from pnm.core.net.dissect import dissect_ip, hexdump
from pnm.core.net.follow_stream import stream_id_for_packet
from pnm.core.net.sniff import LiveSniff, npcap_installed
from pnm.core.net.toolkit import ca_user_root_status, record_to_curl, record_url  # noqa: F401
from pnm.core.net.win import descendant_pids, enum_processes, port_tuple_set, proc_name, proc_path, snapshot_pid
from pnm.core.pcap.io import LINKTYPE_RAW, PcapWriter, read_pcap, to_ip_bytes
from pnm.core.util.wireshark import find_wireshark, open_file as wireshark_open
from pnm.core.watch.exe import ExeActionWatch
from pnm.core.watch.files import FileWatchHub, format_file_preview
from pnm.weblab.fingerprint import fingerprint_site  # noqa: F401
from pnm.weblab.help import WEB_LAB_HELP  # noqa: F401
from pnm.weblab.nmap import (
    active_nmap_job, get_nmap_job, nmap_available, nmap_path, nmap_source,
    run_nmap, start_nmap_job, stop_nmap_job,
)
from pnm.weblab.pentest import ScanProfile, WebPentestEngine, export_report_html, export_report_json  # noqa: F401
from pnm.weblab.sitemap import site_map

# Compat alias used by older call sites
npc_ap_installed = npcap_installed

proxy: MitmProxy | None = None
rules = RuleEngine(OUT_DIR / "rules.json")
jobs: dict[str, dict] = {}
scan_engines: dict[str, WebPentestEngine] = {}
selected_pid = 0
# Persistent process-tree watch: survives loader→detector→main reparent
watch_root_pid = 0
watch_pids: set[int] = set()
packets: list[dict] = []
packet_raw: dict[str, bytes] = {}
http_events: list[dict] = []
http_raw: dict[str, bytes] = {}
proxy_events: list[dict] = []
# MITM intercept hold (shared with MitmProxy.hold_queue)
hold_queue = HoldQueue()
interceptor_paused: bool = False  # mirrors hold_queue.paused for legacy reads
interceptor_queue: list[dict] = []  # unused; queue via hold_queue.list_pending()
sniffer: LiveSniff | None = None
watch_q: queue.Queue = queue.Queue()


def _exe_watch_pids() -> set[int]:
    return target_pids(selected_pid) if selected_pid else set()


def exe_etw_disabled() -> bool:
    return os.environ.get("PNM_DISABLE_EXE_ETW", "").strip().lower() in ("1", "true", "yes", "on")


watch = FileWatchHub(watch_q, pid_fn=lambda: selected_pid or None)
exe_watch = ExeActionWatch(watch_q, _exe_watch_pids)
watch_events: list[dict] = []
app_logs: list[str] = []
follow_children = True
last_evasion_mode = ""
dns_cache: dict[str, str] = {}
dns_pending: set[str] = set()
conn_seen: dict[str, float] = {}
last_conn_keys: set[str] = set()
system_net_last_keys: set[str] = set()
udp_peers: dict[int, dict[tuple[str, int], dict]] = {}
pktmon_running = False
pktmon_etl = OUT_DIR / "capture.etl"
pktmon_pcap = OUT_DIR / "capture.pcapng"
ui_snapshot: dict = {}
ui_snapshot_path = OUT_DIR / "ui_snapshot.txt"
ui_snapshot_json = OUT_DIR / "ui_snapshot.json"
agent_state_path = OUT_DIR / "agent_state.json"
agent_log: list[dict] = []


def log(message: str):
    line = f"{time.strftime('%H:%M:%S')}  {message}"
    app_logs.append(line)
    del app_logs[:-MAX_APP_LOGS]
    print(line, flush=True)


def _display_http_payload(raw: bytes) -> tuple[str, str, str]:
    """Decode Content-Encoding for UI text; return (text, hex, note)."""
    if not raw:
        return "", "", ""
    head, sep, body = raw.partition(b"\r\n\r\n")
    headers = []
    for line in head.decode("latin-1", "replace").splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    decoded, enc = decode_body(headers, body)
    note = enc or ""
    head_txt = head.decode("latin-1", "replace")
    try:
        body_txt = decoded.decode("utf-8")
    except UnicodeDecodeError:
        body_txt = decoded.decode("utf-8", "replace")
    text = head_txt + ("\r\n\r\n" if sep else "") + body_txt
    return text[:MAX_PAYLOAD_TEXT], hexdump(decoded[:4096]), note


def json_event(event: dict) -> dict:
    """Convert proxy/packet events to bounded JSON-safe records."""
    out = {}
    for key, value in event.items():
        if isinstance(value, bytes):
            if key in ("payload", "orig_payload"):
                if event.get("kind") == "http" and key == "payload":
                    text, hx, note = _display_http_payload(value)
                    out["payload_text"] = text
                    out["payload_hex"] = hx
                    if note:
                        out["decoded_encoding"] = note
                else:
                    out[f"{key}_text"] = value[:MAX_PAYLOAD_TEXT].decode("utf-8", "replace")
                    out[f"{key}_hex"] = hexdump(value[:4096])
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[key] = value
        elif isinstance(value, (list, dict)):
            out[key] = value
        else:
            out[key] = str(value)
    out["event_id"] = uuid.uuid4().hex[:12]
    out["ts"] = time.time()
    return out


def on_proxy_event(event: dict):
    record = json_event(event)
    try:
        site_map.ingest_event(record)
    except Exception:
        pass
    with EVENT_LOCK:
        target = http_events if record.get("kind") == "http" else proxy_events
        target.append(record)
        if target is http_events and isinstance(event.get("payload"), bytes):
            http_raw[record["event_id"]] = event["payload"]
        cap = MAX_HTTP_EVENTS if target is http_events else MAX_PROXY_EVENTS
        removed = target[:-cap]
        del target[:-cap]
        for old in removed:
            http_raw.pop(old.get("event_id", ""), None)
            if len(str(record.get("payload_text") or "")) > MAX_PAYLOAD_TEXT:
                record["payload_text"] = (record.get("payload_text") or "")[:MAX_PAYLOAD_TEXT]
        if target is http_events and record["event_id"] in http_raw:
            raw = http_raw[record["event_id"]]
            if len(raw) > MAX_RAW_STORE:
                http_raw[record["event_id"]] = raw[:MAX_RAW_STORE]


def on_ip_packet(raw: bytes):
    rec = dissect_ip(raw)
    rec["raw_hex"] = hexdump(raw[:4096])
    rec["payload_text"] = bytes(rec.pop("payload", b""))[:100_000].decode("utf-8", "replace")
    rec["packet_id"] = uuid.uuid4().hex[:12]
    rec["ts"] = time.time()
    if rec.get("cert_der_hex"):
        try:
            from pnm.core.mitm.tls_capture import note_from_dissect
            saved = note_from_dissect(rec)
            if saved:
                rec["cert_pem"] = saved.get("pem_path") or ""
                rec["cert_saved"] = True
            # drop bulky hex from JSON list (DER already on disk)
            rec.pop("cert_der_hex", None)
        except Exception:
            rec.pop("cert_der_hex", None)
    try:
        connections = target_connections(selected_pid) if selected_pid else []
        local_ports = {int(row.get("lport") or 0) for row in connections}
        sport, dport = int(rec.get("sport") or 0), int(rec.get("dport") or 0)
        if sport in local_ports and rec.get("dst"):
            local_port, peer_ip, peer_port, outbound = sport, str(rec["dst"]), dport, True
        elif dport in local_ports and rec.get("src"):
            local_port, peer_ip, peer_port, outbound = dport, str(rec["src"]), sport, False
        else:
            local_port = 0
        if local_port and str(rec.get("proto") or "").startswith(("UDP", "DNS")):
            peers = udp_peers.setdefault(local_port, {})
            peer = peers.setdefault((peer_ip, peer_port), {"ip": peer_ip, "port": peer_port, "packets": 0, "bytes": 0, "out": 0, "in": 0, "last": 0.0})
            peer["packets"] += 1
            peer["bytes"] += len(raw)
            peer["out" if outbound else "in"] += 1
            peer["last"] = time.time()
    except Exception:
        pass
    with PACKETS_LOCK:
        sid = stream_id_for_packet(packets, rec)
        if sid is not None:
            rec["tcp_stream"] = sid
        packets.append(rec)
        packet_raw[rec["packet_id"]] = raw
        removed = packets[:-MAX_PACKETS]
        del packets[:-MAX_PACKETS]
        for old in removed:
            packet_raw.pop(old.get("packet_id", ""), None)
        raw_keep = packet_raw.get(rec["packet_id"])
        if raw_keep and len(raw_keep) > MAX_RAW_STORE:
            packet_raw[rec["packet_id"]] = raw_keep[:MAX_RAW_STORE]


def agent_note(action: str, detail: str = ""):
    entry = {"ts": time.time(), "action": action, "detail": detail}
    agent_log.append(entry)
    del agent_log[:-MAX_AGENT_LOG]
    log(f"[agent] {action} {detail}".strip())


def write_agent_state(extra: dict | None = None):
    payload = {
        "updated": time.time(),
        "health": __import__("pnm.app.routes.health", fromlist=["health"]).health(),
        "ui_snapshot": ui_snapshot,
        "active_nmap": active_nmap_job(),
        "active_scan": None,
        "connections": target_connections(selected_pid) if selected_pid else [],
        "sites": __import__("pnm.app.routes.monitor", fromlist=["sites"]).sites().get("sites", []) if selected_pid else [],
        "action_log": agent_log[-80:],
        "capabilities": [
            "analyze", "scan_start", "scan_stop", "nmap_start", "nmap_stop",
            "attach_pid", "capture_start", "capture_stop", "get_state",
            "http_list", "rules_get", "proxy_start", "proxy_stop", "httpclient_send",
            "browser_open", "browser_clear",
        ],
        "summary": "",
        "mcp": "python -m pnm.mcp",
    }
    with JOBS_LOCK:
        for job_id, job in jobs.items():
            if job.get("status") in ("running", "stopping"):
                payload["active_scan"] = {
                    "job_id": job_id,
                    "url": job.get("url"),
                    "status": job.get("status"),
                    "progress": job.get("progress"),
                    "findings": len(job.get("findings", [])),
                }
                break
    if extra:
        payload.update(extra)
    h = payload.get("health") or {}
    payload["summary"] = (
        f"pid={h.get('selected_pid')} proxy={h.get('proxy')} "
        f"http={h.get('http_events')} packets={h.get('packets')}"
    )
    try:
        agent_state_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        _write_agent_state_file(lambda: payload, force=False)
    except Exception as ex:
        log(f"agent state write failed: {ex}")
    return payload


def profile(req: ScanRequest) -> ScanProfile:
    port = os.environ.get("PNM_PROXY_PORT", "8888")
    return ScanProfile(
        crawl=req.crawl,
        passive=req.passive,
        sqli=req.sqli,
        xss=req.xss,
        lfi=req.lfi,
        dir_bust=req.dir_bust,
        cors=req.cors,
        redirect=req.redirect,
        sensitive=req.sensitive,
        headers=req.headers,
        ssl=req.ssl,
        secrets=req.secrets,
        jwt=req.jwt,
        methods=req.methods,
        graphql=req.graphql,
        max_depth=min(max(req.max_depth, 0), 8),
        max_urls=min(max(req.max_urls, 5), 500),
        max_params=min(max(req.max_params, 1), 100),
        timeout=max(2.0, min(req.timeout, 120.0)),
        delay=max(0.0, min(req.delay, 2.0)),
        proxy=f"127.0.0.1:{port}" if req.use_proxy else "",
        verify_ssl=req.verify_ssl,
        user_agent=req.user_agent,
    )


def format_ui_snapshot(req: UiSnapshotRequest) -> str:
    lines = [
        "=== ProcNetMon UI snapshot ===",
        f"Время: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(req.ts or time.time()))}",
        f"Страница: {req.page} / Web Lab: {req.web_tab}",
        f"URL: {req.url}",
        f"Browser: {req.browser_url}",
        f"Статус: {req.global_status} | scan: {req.scan_status} | {req.scan_summary}",
        f"Находок: {req.findings_count}",
        "",
        "=== Анализ сайта ===",
        req.info_text or "(пусто)",
        "",
        f"=== Пентест — находки ({req.findings_count}) ===",
        req.findings_text or "(пусто)",
        "",
        "=== Nmap ===",
        req.nmap_text or "(пусто)",
        "",
        "=== Browser console ===",
        req.guest_console or "(пусто)",
        "",
        "=== Web Lab logs ===",
        req.web_logs or "(пусто)",
        "",
        "=== App logs (client) ===",
        req.app_logs or "(пусто)",
    ]
    if req.user_actions:
        lines.extend(["", "=== Действия пользователя ===", "\n".join(req.user_actions[-40:])])
    if req.web_tab == "help" and req.help_text:
        lines.extend(["", "=== Справка (видимая) ===", req.help_text[:12000]])
    return "\n".join(lines)


def set_watch(pid: int):
    """Start (or reset) process-tree watch for launch/attach."""
    global selected_pid, watch_root_pid, watch_pids
    selected_pid = int(pid or 0)
    watch_root_pid = selected_pid
    watch_pids = {selected_pid} if selected_pid else set()
    if selected_pid and follow_children:
        refresh_watch_pids()
    if selected_pid and not exe_etw_disabled():
        try:
            exe_watch.start()
        except Exception as ex:
            log(f"exe ETW start: {ex}")


def clear_watch():
    global selected_pid, watch_root_pid, watch_pids
    try:
        exe_watch.stop()
    except Exception:
        pass
    selected_pid = 0
    watch_root_pid = 0
    watch_pids = set()


def refresh_watch_pids() -> set[int]:
    """Expand watch set with descendants; if root died, retarget to surviving child."""
    global selected_pid, watch_root_pid, watch_pids
    if not watch_root_pid and not selected_pid:
        return set()
    root = watch_root_pid or selected_pid
    procs = enum_processes()
    alive = {p for p, _n, _pp in procs}
    if follow_children:
        # Keep previously seen PIDs that still live (reparented after loader exit)
        survivors = (watch_pids | {root}) & alive
        expanded = set(survivors)
        for pid in list(survivors):
            expanded |= descendant_pids(pid, procs)
        watch_pids = expanded & alive if expanded else ({root} & alive)
        if root not in alive and watch_pids:
            # Prefer child with most network activity later; pick lowest PID as stable default
            new_root = min(watch_pids)
            if new_root != selected_pid:
                log(f"Watch retarget {selected_pid} → {new_root} (loader/parent exited)")
            selected_pid = new_root
            watch_root_pid = new_root
        elif root in alive:
            selected_pid = root
            watch_root_pid = root
            watch_pids |= descendant_pids(root, procs)
    else:
        watch_pids = {root} & alive
        selected_pid = root if root in alive else 0
        watch_root_pid = selected_pid
    return set(watch_pids)


def target_pids(pid: int) -> set[int]:
    if not pid:
        return set()
    # Prefer persistent watch set when it matches the selected/monitor root
    if watch_pids and (pid == selected_pid or pid == watch_root_pid or pid in watch_pids):
        return refresh_watch_pids() or ({pid} if not follow_children else set())
    if follow_children:
        return descendant_pids(pid, enum_processes())
    return {pid}


def schedule_dns(address: str):
    if not address or address in dns_cache or address in dns_pending:
        return
    dns_pending.add(address)

    def worker():
        try:
            reverse_dns(address)
        finally:
            dns_pending.discard(address)

    threading.Thread(target=worker, daemon=True, name=f"dns-{address}").start()


def target_connections(pid: int) -> list[dict]:
    rows = []
    now = time.time()
    for owner_pid in target_pids(pid):
        for row in snapshot_pid(owner_pid):
            row["pid"] = owner_pid
            row["proc"] = proc_name(owner_pid)
            key = f"{owner_pid}|{row.get('key', '')}"
            conn_seen.setdefault(key, now)
            row["age"] = max(0, int(now - conn_seen[key]))
            address = str(row.get("rip") or "")
            if address:
                schedule_dns(address)
                row["host"] = dns_cache.get(address, "")
            if str(row.get("proto") or "").startswith("UDP") and not address:
                peers = udp_peers.get(int(row.get("lport") or 0), {})
                if peers:
                    best = max(peers.values(), key=lambda item: (item.get("last", 0), item.get("packets", 0)))
                    row.update(
                        rip=best["ip"], rport=best["port"],
                        remote=f"{best['ip']}:{best['port']}", state="UDP-PEER",
                        host=dns_cache.get(best["ip"], ""), udp_peer=best,
                    )
                    schedule_dns(best["ip"])
            rows.append(row)
    return rows


def reverse_dns(address: str) -> str:
    if not address:
        return ""
    if address in dns_cache:
        return dns_cache[address]
    try:
        name = socket.gethostbyaddr(address)[0]
    except OSError:
        name = ""
    dns_cache[address] = name
    return name


def import_capture(path: Path) -> tuple[int, int]:
    try:
        linktype, rows = read_pcap(path)
    except Exception:
        try:
            from scapy.all import IP, IPv6, rdpcap
            packets = rdpcap(str(path))
        except Exception as ex:
            raise ValueError(f"capture import failed: {ex}") from ex
        rows = []
        for packet in packets:
            if IP in packet:
                rows.append((float(getattr(packet, "time", time.time())), bytes(packet[IP])))
            elif IPv6 in packet:
                rows.append((float(getattr(packet, "time", time.time())), bytes(packet[IPv6])))
        linktype = LINKTYPE_RAW
    loaded = 0
    for ts, packet in rows:
        raw = to_ip_bytes(packet, linktype)
        if not raw:
            continue
        on_ip_packet(raw)
        with PACKETS_LOCK:
            packets[-1]["ts"] = ts
        loaded += 1
    return loaded, linktype


def http_event(event_id: str) -> tuple[dict, bytes]:
    with EVENT_LOCK:
        event = next((row for row in http_events if row.get("event_id") == event_id), None)
        raw = http_raw.get(event_id, b"")
    if not event:
        raise HTTPException(404, "HTTP event not found")
    return event, raw


def drain_watch():
    while True:
        try:
            event = watch_q.get_nowait()
        except queue.Empty:
            break
        watch_events.append(json_event(event))
    del watch_events[:-MAX_WATCH_EVENTS]


