"""ProcNetMon FastAPI composition — create_app() + uvicorn entry."""
from __future__ import annotations

import os
import sys
import threading

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from pnm.app.deps import AGENT_TOKEN, API_PORT
from pnm.app.routes import agent, capture, health, http_events, monitor, oast, proxy, rules, sessions, sitemap, watch, weblab
from pnm.app.routes.httpclient import router as httpclient_router
from pnm.app.routes.intruder import router as intruder_router
from pnm.weblab.nmap import nmap_available


def create_app() -> FastAPI:
    app = FastAPI(title="ProcNetMon API", version="2.1.1")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def _agent_token_guard(request, call_next):
        if AGENT_TOKEN and request.url.path.startswith("/api/agent"):
            got = request.headers.get("x-pnm-token") or request.query_params.get("token") or ""
            if got != AGENT_TOKEN:
                from fastapi.responses import JSONResponse
                return JSONResponse({"detail": "invalid or missing X-PNM-Token"}, status_code=401)
        return await call_next(request)

    for mod in (health, agent, proxy, monitor, capture, http_events, rules, sessions, watch, weblab, sitemap, oast):
        app.include_router(mod.router)
    app.include_router(httpclient_router)
    app.include_router(intruder_router)
    return app


app = create_app()


def main():
    from pnm.app.models import ProxyRequest
    from pnm.app.routes.proxy import proxy_start

    if os.environ.get("PNM_AUTOSTART_PROXY", "1").strip() not in ("0", "false", "False", "no"):
        try:
            proxy_start(ProxyRequest(port=int(os.environ.get("PNM_PROXY_PORT", "8888"))))
        except Exception as ex:
            print(f"proxy start skipped: {ex}", file=sys.stderr)
    else:
        print("MITM autostart disabled (PNM_AUTOSTART_PROXY=0)", flush=True)
    if not nmap_available() and not getattr(sys, "frozen", False):
        def _install_nmap():
            try:
                from scripts.ensure_nmap import ensure_nmap
                ensure_nmap(allow_download=True)
            except Exception as ex:
                print(f"nmap setup skipped: {ex}", file=sys.stderr)
        threading.Thread(target=_install_nmap, daemon=True).start()
    print(f"ProcNetMon API http://127.0.0.1:{API_PORT}", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=API_PORT, log_level="warning")


if __name__ == "__main__":
    main()
