from __future__ import annotations

import time
from collections import Counter
from pathlib import Path

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.deps import OUT_DIR, PACKETS_LOCK
from pnm.app.models import FilePathRequest, MonitorRequest
from pnm.core.net.sniff import LiveSniff
from pnm.core.net.win import port_tuple_set
from pnm.core.pcap.io import LINKTYPE_RAW, PcapWriter
from pnm.core.util.proc import run as run_cmd
from pnm.core.net.follow_stream import follow_stream as build_follow_stream
from pnm.core.net.follow_stream import list_streams
from pnm.core.util.wireshark import find_wireshark, open_file as wireshark_open

router = APIRouter(tags=["capture"])

@router.post("/api/capture/start")
def capture_start(req: MonitorRequest):
    S.selected_pid = req.pid
    if S.sniffer and S.sniffer.running:
        return {"ok": True, "message": "already running"}

    def tuples():
        try:
            return port_tuple_set(S.target_connections(S.selected_pid))
        except Exception:
            return set()

    S.sniffer = LiveSniff(tuples, S.on_ip_packet)
    message = S.sniffer.start()
    S.log(message)
    return {"ok": S.sniffer.ok, "message": message}


@router.post("/api/capture/stop")
def capture_stop():
    if S.sniffer:
        S.sniffer.stop()
        S.log("Live capture stopped")
    return {"ok": True}


@router.post("/api/pktmon/start")
def pktmon_start(req: MonitorRequest):
    run_cmd(["pktmon", "stop"], timeout=15)
    run_cmd(["pktmon", "filter", "remove"], timeout=8)
    add = run_cmd(["pktmon", "filter", "add", "-p", str(req.pid)], timeout=8)
    if add.returncode != 0:
        add = run_cmd(["pktmon", "filter", "add", "--pid", str(req.pid)], timeout=8)
    if add.returncode != 0:
        return {"ok": False, "message": add.stderr or add.stdout or "pktmon filter failed"}
    try:
        S.pktmon_etl.unlink(missing_ok=True)
    except OSError:
        pass
    start = run_cmd(
        ["pktmon", "start", "--capture", "--pkt-size", "0", "-f", str(S.pktmon_etl)],
        timeout=12,
    )
    S.pktmon_running = start.returncode == 0
    message = start.stderr or start.stdout or ("pktmon started" if S.pktmon_running else "pktmon failed")
    S.log(message.strip()[:500])
    return {"ok": S.pktmon_running, "message": message, "etl": str(S.pktmon_etl)}


@router.post("/api/pktmon/stop")
def pktmon_stop():
    stop = run_cmd(["pktmon", "stop"], timeout=20)
    S.pktmon_running = False
    convert = run_cmd(
        ["pktmon", "pcapng", str(S.pktmon_etl), "-o", str(S.pktmon_pcap)],
        timeout=120,
    )
    message = (stop.stdout or stop.stderr or "") + "\n" + (convert.stdout or convert.stderr or "")
    imported = 0
    if S.pktmon_pcap.exists():
        try:
            imported = S.import_capture(S.pktmon_pcap)[0]
        except Exception as ex:
            message += f"\nimport: {ex}"
    S.log("pktmon stopped")
    return {"ok": convert.returncode == 0, "message": message, "pcapng": str(S.pktmon_pcap), "imported": imported}


@router.get("/api/packets")
def packets(after: float = 0, limit: int = 500):
    with PACKETS_LOCK:
        rows = [p for p in S.packets if float(p.get("ts") or 0) > after]
    return {"packets": rows[-min(max(limit, 1), 2000):]}


@router.get("/api/packets/streams")
def packet_streams():
    with PACKETS_LOCK:
        streams = list_streams(S.packets, S.packet_raw)
    return {"streams": streams, "count": len(streams)}


@router.get("/api/packets/streams/{stream_id}")
def packet_stream_detail(stream_id: int):
    with PACKETS_LOCK:
        detail = build_follow_stream(stream_id, S.packets, S.packet_raw)
    if detail is None:
        raise HTTPException(404, f"tcp.stream {stream_id} not found")
    return detail


@router.post("/api/packets/clear")
def packets_clear():
    with PACKETS_LOCK:
        S.packets.clear()
        S.packet_raw.clear()
    return {"ok": True}


@router.post("/api/packets/export")
def packets_export(req: FilePathRequest):
    path = Path(req.path).expanduser()
    if path.suffix.lower() != ".pcap":
        path = path.with_suffix(".pcap")
    writer = PcapWriter(path, LINKTYPE_RAW)
    try:
        with PACKETS_LOCK:
            rows = [(p, S.packet_raw.get(p.get("packet_id", ""), b"")) for p in S.packets]
        for packet, raw in rows:
            ts = float(packet.get("ts") or time.time())
            writer.write_ip(raw, (int(ts), int((ts % 1) * 1_000_000)))
    finally:
        writer.close()
    S.log(f"Exported {len(rows)} packets to {path}")
    return {"ok": True, "path": str(path), "packets": len(rows)}


@router.post("/api/packets/import")
def packets_import(req: FilePathRequest):
    path = Path(req.path).expanduser()
    try:
        loaded, linktype = S.import_capture(path)
    except Exception as ex:
        raise HTTPException(400, str(ex)) from ex
    S.log(f"Imported {loaded} packets from {path}")
    return {"ok": True, "packets": loaded, "linktype": linktype}


@router.post("/api/packets/wireshark")
def packets_wireshark():
    if not find_wireshark():
        return {"ok": False, "message": "Wireshark not found"}
    path = OUT_DIR / "wireshark_live_snapshot.pcap"
    packets_export(FilePathRequest(path=str(path)))
    process = wireshark_open(path)
    return {"ok": bool(process), "path": str(path)}


@router.get("/api/stats")
def stats():
    with PACKETS_LOCK:
        rows = list(S.packets)
    protocols = Counter(str(p.get("proto") or "RAW") for p in rows)
    endpoints = Counter()
    conversations = Counter()
    for p in rows:
        src, dst = str(p.get("src") or ""), str(p.get("dst") or "")
        if src:
            endpoints[src] += int(p.get("length") or 0)
        if dst:
            endpoints[dst] += int(p.get("length") or 0)
        if src or dst:
            conversations[f"{src} ↔ {dst}"] += 1
    first_ts = min((float(p.get("ts") or 0) for p in rows), default=time.time())
    duration = max(time.time() - first_ts, 0.001)
    total_bytes = sum(int(p.get("length") or 0) for p in rows)
    return {
        "total": len(rows),
        "bytes": total_bytes,
        "duration": duration,
        "pps": len(rows) / duration,
        "bytes_per_sec": total_bytes / duration,
        "protocols": protocols.most_common(),
        "endpoints": endpoints.most_common(50),
        "conversations": conversations.most_common(50),
    }


