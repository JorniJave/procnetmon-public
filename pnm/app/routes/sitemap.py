from __future__ import annotations

from fastapi import APIRouter, HTTPException

from pnm.app.models import SitemapRequest
from pnm.weblab.sitemap import site_map

router = APIRouter(tags=["weblab"])


@router.get("/api/sitemap")
def sitemap_get(host: str = ""):
    if host:
        return {"host": host, "tree": site_map.tree_for_host(host), "flat": site_map.list_flat(host)}
    return site_map.snapshot()


@router.post("/api/sitemap")
def sitemap_post(req: SitemapRequest):
    action = (req.action or "add").strip().lower()
    if action == "clear":
        site_map.clear()
        return {"ok": True, "action": "clear", **site_map.snapshot()}
    if action == "add":
        try:
            ent = site_map.add(req.host, req.path, req.method, req.proto)
        except ValueError as ex:
            raise HTTPException(400, str(ex)) from ex
        return {"ok": True, "action": "add", "entry": ent, "tree": site_map.to_tree()}
    raise HTTPException(400, "action must be add|clear")