"""Named lab sessions: PID focus, ports, rewrite rules snapshot, notes → local JSON."""
from __future__ import annotations

import json
import re
import time
import uuid
import zipfile
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.deps import EVENT_LOCK, OUT_DIR
from pnm.app.models import CasePackRequest, ReportHtmlRequest, RuleSetRequest, SessionSaveRequest
from pnm.app.routes.monitor import monitor_select
from pnm.app.routes.rules import rules_save
from pnm.app.models import MonitorRequest

router = APIRouter(tags=["sessions"])

SESSIONS_DIR = OUT_DIR / "sessions"
CASE_PACKS_DIR = OUT_DIR / "case-packs"
REPORTS_DIR = OUT_DIR / "reports"
_SAFE_ID = re.compile(r"^[a-zA-Z0-9._-]{1,120}$")
_SAFE_STAMP = re.compile(r"[^a-zA-Z0-9._-]+")


def _sessions_dir() -> Path:
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    return SESSIONS_DIR


def _session_path(sid: str) -> Path:
    if not _SAFE_ID.match(sid):
        raise HTTPException(400, "invalid session id")
    return _sessions_dir() / f"{sid}.json"


def _read_doc(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as ex:
        raise HTTPException(500, f"corrupt session file: {path.name}: {ex}") from ex


def _write_doc(doc: dict) -> None:
    sid = str(doc.get("id") or "")
    if not sid:
        raise HTTPException(500, "session id missing")
    path = _session_path(sid)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


@router.get("/api/sessions")
def sessions_list():
    root = _sessions_dir()
    rows = []
    for path in sorted(root.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        if path.name.endswith(".tmp.json"):
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        rows.append({
            "id": doc.get("id") or path.stem,
            "name": doc.get("name") or path.stem,
            "updated_at": doc.get("updated_at") or doc.get("created_at") or 0,
            "pid": doc.get("pid") or 0,
            "notes_preview": (doc.get("notes") or "")[:120],
        })
    return {"sessions": rows, "dir": str(root)}


@router.get("/api/sessions/{sid}")
def sessions_get(sid: str):
    path = _session_path(sid)
    if not path.is_file():
        raise HTTPException(404, "session not found")
    return _read_doc(path)


@router.post("/api/sessions")
def sessions_save(req: SessionSaveRequest):
    now = time.time()
    sid = (req.id or "").strip() or uuid.uuid4().hex[:12]
    name = (req.name or "").strip() or f"session-{sid[:8]}"
    existing = {}
    path = _session_path(sid)
    if path.is_file():
        try:
            existing = _read_doc(path)
        except HTTPException:
            existing = {}
    doc = {
        "id": sid,
        "name": name,
        "created_at": existing.get("created_at") or now,
        "updated_at": now,
        "pid": int(req.pid or existing.get("pid") or 0),
        "proc_path": req.proc_path or existing.get("proc_path") or "",
        "ports": req.ports or existing.get("ports") or [],
        "watch_pids": req.watch_pids or existing.get("watch_pids") or [],
        "rules_snapshot": req.rules_snapshot if req.rules_snapshot is not None else (existing.get("rules_snapshot") or []),
        "notes": req.notes if req.notes is not None else (existing.get("notes") or ""),
        "monitor": {**(existing.get("monitor") or {}), **(req.monitor or {})},
        "evasion_mode": req.evasion_mode or existing.get("evasion_mode") or "",
    }
    _write_doc(doc)
    S.log(f"Session saved: {name} ({sid})")
    return {"ok": True, "session": doc, "path": str(path)}


@router.delete("/api/sessions/{sid}")
def sessions_delete(sid: str):
    path = _session_path(sid)
    if not path.is_file():
        raise HTTPException(404, "session not found")
    path.unlink(missing_ok=True)
    S.log(f"Session deleted: {sid}")
    return {"ok": True, "id": sid}


@router.post("/api/sessions/{sid}/load")
def sessions_load(sid: str, apply_rules: bool = True):
    path = _session_path(sid)
    if not path.is_file():
        raise HTTPException(404, "session not found")
    doc = _read_doc(path)
    applied = {"pid": False, "rules": False, "errors": []}

    rules = doc.get("rules_snapshot") or []
    if apply_rules and rules:
        try:
            rules_save(RuleSetRequest(rules=rules))
            applied["rules"] = True
        except Exception as ex:
            applied["errors"].append(f"rules: {ex}")

    pid = int(doc.get("pid") or 0)
    if pid > 0:
        try:
            monitor_select(MonitorRequest(pid=pid))
            applied["pid"] = True
        except Exception as ex:
            applied["errors"].append(f"pid: {ex}")

    return {"ok": True, "session": doc, "applied": applied, "path": str(path)}


def _http_exchange_events(ex: int) -> dict:
    with EVENT_LOCK:
        rows = [r for r in S.http_events if int(r.get("exchange_id") or 0) == ex]
    req = next((r for r in rows if str(r.get("dir") or "").startswith("C")), None)
    resp = next((r for r in rows if str(r.get("dir") or "").startswith("S")), None)
    if not req and rows:
        req = rows[0]
    if not resp and len(rows) > 1:
        resp = rows[-1] if rows[-1] is not req else None
    return {"exchange_id": ex, "request": req, "response": resp, "events": rows}


def _sanitize_zip_name(name: str) -> str:
    base = _SAFE_STAMP.sub("-", (name or "case").strip())[:48] or "case"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return f"{stamp}_{base}.zip"


@router.post("/api/sessions/case-pack")
def sessions_case_pack(req: CasePackRequest):
    """Zip notes + rules JSON + selected HTTP exchange pairs → %LOCALAPPDATA%/ProcNetMon/case-packs/."""
    root = CASE_PACKS_DIR
    root.mkdir(parents=True, exist_ok=True)
    name = (req.name or "case").strip() or "case"
    notes = (req.notes or "").strip()
    exchange_ids = sorted({int(x) for x in (req.exchange_ids or []) if int(x) > 0})

    rules_rows: list[dict] = []
    if req.rules is not None:
        rules_rows = list(req.rules)
    else:
        for index, rule in enumerate(S.rules.rules):
            item = rule.to_dict()
            item.update(index=index, hits=rule.hits, last_result=rule.last_result)
            rules_rows.append(item)

    session_doc: dict | None = None
    sid = (req.session_id or "").strip()
    if sid:
        sp = _session_path(sid)
        if sp.is_file():
            session_doc = _read_doc(sp)

    manifest = {
        "tool": "ProcNetMon",
        "created_at": time.time(),
        "name": name,
        "session_id": sid,
        "exchange_ids": exchange_ids,
        "notes_chars": len(notes),
        "rules_count": len(rules_rows),
    }

    zip_name = _sanitize_zip_name(name)
    zip_path = root / zip_name
    try:
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
            zf.writestr("notes.txt", notes or "(empty)")
            zf.writestr("rules.json", json.dumps(rules_rows, ensure_ascii=False, indent=2))
            if session_doc:
                zf.writestr("session.json", json.dumps(session_doc, ensure_ascii=False, indent=2))
            for ex in exchange_ids:
                payload = _http_exchange_events(ex)
                zf.writestr(
                    f"http/exchange_{ex}.json",
                    json.dumps(payload, ensure_ascii=False, indent=2),
                )
            readme = (
                f"ProcNetMon case pack: {name}\n"
                f"Created: {datetime.now().isoformat(timespec='seconds')}\n"
                f"Exchanges: {len(exchange_ids)}\n"
                f"Rules: {len(rules_rows)}\n"
            )
            zf.writestr("README.txt", readme)
    except OSError as ex:
        raise HTTPException(500, f"case pack zip failed: {ex}") from ex

    S.log(f"Case pack: {zip_name} ({len(exchange_ids)} exchanges)")
    return {"ok": True, "path": str(zip_path), "dir": str(root), "zip": zip_name, "manifest": manifest}


def _html_esc(text: str) -> str:
    return (
        (text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _modified_exchange_ids() -> list[int]:
    seen: set[int] = set()
    with EVENT_LOCK:
        for row in S.http_events:
            if not row.get("modified"):
                continue
            ex = int(row.get("exchange_id") or 0)
            if ex > 0:
                seen.add(ex)
    return sorted(seen)


def _build_engagement_html(
    *,
    name: str,
    notes: str,
    rules_rows: list[dict],
    exchange_ids: list[int],
    session_doc: dict | None,
) -> str:
    created = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rules_li = "".join(
        f"<li><code>{_html_esc(str(r.get('name') or r.get('label') or 'rule'))}</code> "
        f"— {_html_esc(str(r.get('action') or ''))} "
        f"host={_html_esc(str(r.get('host') or ''))} path={_html_esc(str(r.get('path') or ''))}</li>"
        for r in rules_rows[:200]
    ) or "<li><em>(no rules)</em></li>"
    exchange_blocks = []
    for ex in exchange_ids[:80]:
        pair = _http_exchange_events(ex)
        req = pair.get("request") or {}
        resp = pair.get("response") or {}
        exchange_blocks.append(
            f"<section class=\"exchange\"><h3>Exchange #{ex}</h3>"
            f"<p><strong>Request</strong> {_html_esc(str(req.get('method') or ''))} "
            f"{_html_esc(str(req.get('host') or ''))}{_html_esc(str(req.get('path') or ''))}"
            f"{' <span class=\"tag\">modified</span>' if req.get('modified') else ''}</p>"
            f"<pre>{_html_esc(str(req.get('info') or ''))}</pre>"
            f"<p><strong>Response</strong> {_html_esc(str(resp.get('http') or resp.get('info') or ''))}"
            f"{' <span class=\"tag\">modified</span>' if resp.get('modified') else ''}</p>"
            f"<pre>{_html_esc(str(resp.get('info') or ''))}</pre></section>"
        )
    if not exchange_blocks:
        exchange_blocks.append("<p><em>No exchanges selected.</em></p>")
    sess_blurb = ""
    if session_doc:
        sess_blurb = (
            f"<p>Session: <code>{_html_esc(str(session_doc.get('name') or session_doc.get('id') or ''))}</code> "
            f"(pid {int(session_doc.get('pid') or 0)})</p>"
        )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<title>ProcNetMon — {_html_esc(name)}</title>
<style>
body{{font-family:Segoe UI,system-ui,sans-serif;margin:2rem;max-width:920px;line-height:1.45;color:#1a1a1a}}
h1{{font-size:1.35rem}} h2{{margin-top:1.6rem;font-size:1.1rem}}
pre{{background:#f4f4f4;padding:.6rem;overflow:auto;font-size:12px}}
.tag{{background:#e8a317;color:#111;padding:0 .35rem;border-radius:3px;font-size:11px}}
.exchange{{border-left:3px solid #2a7; padding-left:.75rem;margin:1rem 0}}
.notes{{white-space:pre-wrap;background:#fafafa;padding:1rem;border:1px solid #ddd}}
</style></head><body>
<h1>Engagement report: {_html_esc(name)}</h1>
<p class="muted">Generated {created} · ProcNetMon</p>
{sess_blurb}
<h2>Notes</h2>
<div class="notes">{_html_esc(notes) or '(empty)'}</div>
<h2>Rewrite rules ({len(rules_rows)})</h2>
<ul>{rules_li}</ul>
<h2>Marked exchanges ({len(exchange_ids)})</h2>
{''.join(exchange_blocks)}
</body></html>"""


@router.post("/api/sessions/report-html")
def sessions_report_html(req: ReportHtmlRequest):
    """Write a simple HTML engagement narrative under %LOCALAPPDATA%/ProcNetMon/reports/."""
    root = REPORTS_DIR
    root.mkdir(parents=True, exist_ok=True)
    name = (req.name or "engagement").strip() or "engagement"
    notes = (req.notes or "").strip()
    exchange_ids = sorted({int(x) for x in (req.exchange_ids or []) if int(x) > 0})
    if req.include_modified and not exchange_ids:
        exchange_ids = _modified_exchange_ids()

    rules_rows: list[dict] = []
    if req.rules is not None:
        rules_rows = list(req.rules)
    else:
        for index, rule in enumerate(S.rules.rules):
            item = rule.to_dict()
            item.update(index=index, hits=rule.hits, last_result=rule.last_result)
            rules_rows.append(item)

    session_doc: dict | None = None
    sid = (req.session_id or "").strip()
    if sid:
        sp = _session_path(sid)
        if sp.is_file():
            session_doc = _read_doc(sp)

    html = _build_engagement_html(
        name=name,
        notes=notes,
        rules_rows=rules_rows,
        exchange_ids=exchange_ids,
        session_doc=session_doc,
    )
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = _SAFE_STAMP.sub("-", name)[:48] or "engagement"
    fname = f"{stamp}_{safe}.html"
    out_path = root / fname
    try:
        out_path.write_text(html, encoding="utf-8")
    except OSError as ex:
        raise HTTPException(500, f"report write failed: {ex}") from ex

    S.log(f"Engagement HTML: {fname} ({len(exchange_ids)} exchanges)")
    return {"ok": True, "path": str(out_path), "dir": str(root), "file": fname, "exchanges": len(exchange_ids)}