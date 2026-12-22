from __future__ import annotations

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.deps import JOBS_LOCK
from pnm.app.models import AgentActionRequest, MonitorRequest, ProxyRequest, ScanRequest
from pnm.weblab.nmap import active_nmap_job, start_nmap_job, stop_nmap_job

router = APIRouter(tags=["agent"])

@router.get("/api/agent/state")
def agent_state():
    return S.write_agent_state()


@router.post("/api/agent/action")
def agent_action(req: AgentActionRequest):
    action = (req.action or "").strip().lower()
    S.agent_note(action, req.url or req.host or str(req.pid or req.job_id))

    if action in ("get_state", "state"):
        return {"ok": True, "state": S.write_agent_state()}

    if action == "analyze":
        url = (req.url or "").strip()
        if not url:
            raise HTTPException(400, "url required")
        from pnm.weblab.fingerprint import analyze_url
        report = analyze_url(url, use_proxy=bool(req.options.get("use_proxy")))
        return {"ok": True, "report": report}

    if action == "scan_start":
        url = (req.url or "").strip()
        if not url:
            raise HTTPException(400, "url required")
        body = ScanRequest(url=url, **{k: v for k, v in req.options.items() if k in ScanRequest.model_fields})
        from pnm.app.routes.weblab import scan_start
        return scan_start(body)

    if action == "scan_stop":
        job_id = req.job_id
        if not job_id:
            with JOBS_LOCK:
                for jid, job in S.jobs.items():
                    if job.get("status") in ("running", "stopping"):
                        job_id = jid
                        break
        if not job_id:
            raise HTTPException(404, "no active scan")
        from pnm.app.routes.weblab import scan_stop
        return scan_stop(job_id)

    if action == "nmap_start":
        host = (req.host or req.url or "").strip()
        if host.startswith("http"):
            from urllib.parse import urlparse
            host = urlparse(host).hostname or host
        if not host:
            raise HTTPException(400, "host required")
        return start_nmap_job(
            host, ports=req.ports, service_detect=req.service_detect,
            os_detect=req.os_detect, scripts=req.scripts, udp=req.udp, timeout=req.timeout,
        )

    if action == "nmap_stop":
        job_id = req.job_id
        if not job_id:
            active = active_nmap_job()
            job_id = active.get("job_id") if active else ""
        if not job_id or not stop_nmap_job(job_id):
            raise HTTPException(404, "no active nmap job")
        return {"ok": True, "job_id": job_id, "status": "stopping"}

    if action == "attach_pid" and req.pid:
        from pnm.app.routes.monitor import monitor_select
        return monitor_select(MonitorRequest(pid=req.pid))

    if action == "capture_start":
        pid = req.pid or S.selected_pid
        if not pid:
            raise HTTPException(400, "pid required")
        from pnm.app.routes.capture import capture_start
        return capture_start(MonitorRequest(pid=pid))

    if action == "capture_stop":
        from pnm.app.routes.capture import capture_stop
        return capture_stop()

    if action in ("http_list", "list_http"):
        limit = int(req.options.get("limit", 50)) if req.options else 50
        return {"ok": True, "events": S.http_events[-limit:]}

    if action in ("rules_get", "get_rules"):
        return {"ok": True, "rules": S.rules.to_list() if hasattr(S.rules, "to_list") else [r.to_dict() for r in S.rules.rules]}

    if action == "proxy_start":
        port = int(req.options.get("port", 8888)) if req.options else 8888
        from pnm.app.routes.proxy import proxy_start
        return proxy_start(ProxyRequest(port=port))

    if action == "proxy_stop":
        from pnm.app.routes.proxy import proxy_stop
        return proxy_stop()

    if action == "httpclient_send":
        from pnm.app.routes.httpclient import HttpClientSendRequest, httpclient_send
        body = HttpClientSendRequest(
            method=req.options.get("method", "GET"),
            url=req.url or req.host or "",
            headers=req.options.get("headers") or {},
            body=req.options.get("body") or "",
            via_mitm=bool(req.options.get("via_mitm")),
        )
        return httpclient_send(body)

    if action in ("browser_open", "open_url"):
        url = (req.url or req.host or "").strip()
        if not url:
            raise HTTPException(400, "url required")
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        return {"ok": True, "url": url, "state": S.write_agent_state({"pending_browser_url": url})}

    if action in ("browser_clear", "clear_pending_browser"):
        return {"ok": True, "state": S.write_agent_state({"pending_browser_url": ""})}

    raise HTTPException(400, f"unknown action: {action}")


