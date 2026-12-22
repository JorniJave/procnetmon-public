"""Intruder API — sniper / battering-ram / pitchfork on raw HTTP with §markers§."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from pnm.weblab.intruder import (
    active_intruder_job,
    get_intruder_job,
    start_intruder_job,
    stop_intruder_job,
)

router = APIRouter(prefix="/api/intruder", tags=["intruder"])


class IntruderStartRequest(BaseModel):
    raw_request: str = ""
    payloads: str = ""
    payload_file: str = ""
    encoding: str = "none"
    attack: str = "sniper"
    via_mitm: bool = False
    delay_ms: float = 0
    timeout: float = 30.0


@router.post("/start")
def intruder_start(req: IntruderStartRequest):
    raw = (req.raw_request or "").strip()
    if not raw:
        raise HTTPException(400, "raw_request required")
    attack = (req.attack or "sniper").lower().replace("_", "-")
    if attack not in ("sniper", "battering-ram", "pitchfork"):
        raise HTTPException(400, "attack must be sniper|battering-ram|pitchfork")
    enc = (req.encoding or "none").lower()
    if enc not in ("none", "url", "base64", "b64"):
        raise HTTPException(400, "encoding must be none|url|base64")
    out = start_intruder_job(
        raw_request=raw,
        payloads_text=req.payloads,
        payload_file=req.payload_file,
        encoding=enc,
        attack=attack,
        via_mitm=req.via_mitm,
        delay_ms=req.delay_ms,
        timeout=req.timeout,
    )
    if not out.get("ok"):
        raise HTTPException(400, out.get("error") or "start failed")
    return out


@router.post("/stop")
def intruder_stop(job_id: str = ""):
    jid = (job_id or "").strip()
    if not jid:
        active = active_intruder_job()
        jid = (active or {}).get("job_id") or ""
    if not jid:
        raise HTTPException(404, "no active intruder job")
    if not stop_intruder_job(jid):
        raise HTTPException(404, "job not found")
    return {"ok": True, "job_id": jid}


@router.get("/status")
def intruder_status(job_id: str = "", results_tail: int = 200):
    jid = (job_id or "").strip()
    if jid:
        snap = get_intruder_job(jid, results_tail=results_tail)
        if not snap:
            raise HTTPException(404, "job not found")
        return {"ok": True, **snap}
    active = active_intruder_job()
    if active:
        return {"ok": True, **active}
    return {"ok": True, "status": "idle", "results": [], "done": 0, "total": 0}