from __future__ import annotations

import os

from fastapi import APIRouter, HTTPException

from pnm.app.models import OastNewIdRequest, OastPortRequest
from pnm.weblab.oast import oast_service

router = APIRouter(tags=["weblab"])


@router.post("/api/oast/start")
def oast_start(req: OastPortRequest | None = None):
    if req and req.port:
        oast_service.port = int(req.port)
    if req and req.host:
        oast_service.host = req.host.strip() or "127.0.0.1"
    rep = oast_service.start()
    if not rep.get("ok"):
        raise HTTPException(409, rep.get("error") or "OAST start failed")
    os.environ["PNM_OAST_PORT"] = str(oast_service.port)
    return rep


@router.post("/api/oast/stop")
def oast_stop():
    return oast_service.stop()


@router.get("/api/oast/status")
def oast_status():
    return oast_service.status()


@router.get("/api/oast/hits")
def oast_hits(limit: int = 200):
    return {"hits": oast_service.hits(limit)}


@router.post("/api/oast/hits/clear")
def oast_hits_clear():
    return {"ok": True, "cleared": oast_service.clear_hits()}


@router.post("/api/oast/new-id")
def oast_new_id(req: OastNewIdRequest | None = None):
    prefix = (req.prefix if req else "") or ""
    return oast_service.new_id(prefix)