from __future__ import annotations

import concurrent.futures
import os
import threading
import uuid

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.deps import JOBS_LOCK, OUT_DIR
from pnm.app.models import NmapRequest, ScanRequest
from pnm.weblab.fingerprint import fingerprint_site
from pnm.weblab.nmap import get_nmap_job, run_nmap, start_nmap_job, stop_nmap_job
from pnm.weblab.pentest import Finding, WebPentestEngine, export_report_html, export_report_json

router = APIRouter(tags=["weblab"])

@router.get("/api/analyze")
def analyze(url: str, use_proxy: bool = False, quick: bool = True):
    url = (url or "").strip()
    if not url:
        raise HTTPException(400, "url required")
    port = os.environ.get("PNM_PROXY_PORT", "8888")
    proxy = f"127.0.0.1:{port}" if use_proxy else ""
    deadline = 25.0 if quick else 120.0
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(
            fingerprint_site, url, proxy=proxy, verify_ssl=False, quick=quick, timeout=10.0,
        )
        try:
            rep = fut.result(timeout=deadline)
        except concurrent.futures.TimeoutError:
            raise HTTPException(504, f"analyze timeout ({int(deadline)}s)")
        except Exception as ex:
            raise HTTPException(500, str(ex)) from ex
    return {"report": rep.text_report(), "url": url, "quick": quick}


@router.post("/api/scan/start")
def scan_start(req: ScanRequest):
    url = (req.url or "").strip()
    if not url:
        raise HTTPException(400, "url required")
    job_id = uuid.uuid4().hex[:12]
    with JOBS_LOCK:
        S.jobs[job_id] = {
            "status": "running",
            "url": url,
            "findings": [],
            "log": [],
            "progress": "",
        }

    def worker():
        findings = []
        logs: list[str] = []

        def on_f(f):
            findings.append({
                "key": f.key(),
                "severity": f.severity,
                "category": f.category,
                "title": f.title,
                "url": f.url,
                "param": f.param,
                "payload": f.payload,
                "request": f.request,
                "response_snippet": f.response_snippet[:2000],
                "evidence": (f.evidence or f.response_snippet)[:500],
                "confidence": getattr(f, "confidence", "firm") or "firm",
                "insertion_point": getattr(f, "insertion_point", "") or "",
                "ts": f.ts,
            })
            with JOBS_LOCK:
                S.jobs[job_id]["findings"] = list(findings)

        def on_log(m):
            logs.append(m)
            S.log(f"[scan {job_id}] {m}")
            with JOBS_LOCK:
                S.jobs[job_id]["log"] = logs[-200:]

        def on_prog(phase, cur, total):
            with JOBS_LOCK:
                S.jobs[job_id]["progress"] = f"{phase} {cur}/{total}"

        try:
            eng = WebPentestEngine(
                profile=S.profile(req),
                on_finding=on_f,
                on_log=on_log,
                on_progress=on_prog,
            )
            with JOBS_LOCK:
                S.scan_engines[job_id] = eng
            eng.run(url)
            with JOBS_LOCK:
                S.jobs[job_id]["status"] = "done"
        except Exception as ex:
            with JOBS_LOCK:
                S.jobs[job_id]["status"] = "error"
                S.jobs[job_id]["error"] = str(ex)
        finally:
            with JOBS_LOCK:
                S.scan_engines.pop(job_id, None)

    threading.Thread(target=worker, daemon=True, name=f"scan-{job_id}").start()
    return {"job_id": job_id}


@router.get("/api/scan/{job_id}")
def scan_status(job_id: str):
    with JOBS_LOCK:
        job = S.jobs.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    return job


@router.post("/api/scan/{job_id}/stop")
def scan_stop(job_id: str):
    with JOBS_LOCK:
        engine = S.scan_engines.get(job_id)
        job = S.jobs.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    if engine:
        engine.stop()
        with JOBS_LOCK:
            job["status"] = "stopping"
        return {"ok": True}
    return {"ok": False, "message": "scan is not running"}


@router.post("/api/scan/{job_id}/export")
def scan_export(job_id: str):
    with JOBS_LOCK:
        job = S.jobs.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    from pnm.weblab.pentest import Finding
    findings = [
        Finding(
            severity=f["severity"],
            category=f["category"],
            title=f["title"],
            url=f["url"],
            param=f.get("param", ""),
            payload=f.get("payload", ""),
            evidence=f.get("evidence", ""),
            request=f.get("request", ""),
            response_snippet=f.get("response_snippet", ""),
            confidence=f.get("confidence", "firm"),
            insertion_point=f.get("insertion_point", ""),
        )
        for f in job.get("findings", [])
    ]
    path = OUT_DIR / f"pentest_{job_id}.json"
    export_report_json(findings, str(path), meta={"url": job.get("url", "")})
    return {"path": str(path)}


@router.post("/api/scan/{job_id}/export/html")
def scan_export_html(job_id: str):
    with JOBS_LOCK:
        job = S.jobs.get(job_id)
    if not job:
        raise HTTPException(404, "job not found")
    from pnm.weblab.pentest import Finding
    findings = [Finding(**{
        key: value for key, value in item.items()
        if key in {"severity", "category", "title", "url", "param", "payload",
                   "evidence", "request", "response_snippet", "confidence",
                   "insertion_point", "ts"}
    }) for item in job.get("findings", [])]
    path = OUT_DIR / f"pentest_{job_id}.html"
    export_report_html(findings, str(path), title=f"ProcNetMon — {job.get('url', '')}")
    return {"path": str(path)}


@router.post("/api/nmap/start")
def nmap_start(req: NmapRequest):
    host = (req.host or "").strip()
    if not host:
        raise HTTPException(400, "host required")
    S.agent_note("nmap_start", host)
    return start_nmap_job(
        host, ports=req.ports or "top-100", service_detect=req.service_detect,
        os_detect=req.os_detect, scripts=req.scripts, udp=req.udp, timeout=req.timeout,
    )


@router.get("/api/nmap/{job_id}")
def nmap_status(job_id: str):
    data = get_nmap_job(job_id)
    if not data:
        raise HTTPException(404, "nmap job not found")
    return data


@router.post("/api/nmap/{job_id}/stop")
def nmap_stop(job_id: str):
    if not stop_nmap_job(job_id):
        raise HTTPException(404, "nmap job not found")
    S.agent_note("nmap_stop", job_id)
    return {"ok": True, "job_id": job_id}


@router.post("/api/nmap")
def nmap_scan(req: NmapRequest):
    host = (req.host or "").strip()
    if not host:
        raise HTTPException(400, "host required")
    res = run_nmap(
        host, ports=req.ports or "top-100", service_detect=req.service_detect,
        os_detect=req.os_detect, scripts=req.scripts, udp=req.udp, timeout=req.timeout,
    )
    return {"report": res.text_report(), "ok": res.ok}


