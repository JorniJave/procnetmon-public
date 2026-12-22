from __future__ import annotations

import os
from pathlib import Path

from fastapi import APIRouter, HTTPException

from pnm.app import state as S
from pnm.app.models import WatchPathRequest
from pnm.core.net.win import proc_path
from pnm.core.watch.exe import FILE_IMAGE_ACTIONS, is_file_image_activity
from pnm.core.watch.files import format_file_preview

router = APIRouter(tags=["watch"])

@router.get("/api/watch")
def watch_status(after: float = 0, limit: int = 500):
    S.drain_watch()
    rows = [r for r in S.watch_events if float(r.get("ts") or 0) > after]
    return {
        "running": S.watch.running,
        "exe_running": bool(S.exe_watch.running) and not S.exe_etw_disabled(),
        "exe_note": (
            "ETW отключён (PNM_DISABLE_EXE_ETW=1)"
            if S.exe_etw_disabled()
            else ("Admin для kernel ETW" if not S.exe_watch.running else "")
        ),
        "dirs": S.watch.watched_dirs(),
        "registry": [sub for _hive, sub in S.watch.reg_keys.values()],
        "events": rows[-min(max(limit, 1), 2000):],
    }


@router.get("/api/watch/exe")
def watch_exe_events(after: float = 0, limit: int = 400, file_only: bool = True):
    """Recent ETW file/image/registry activity for the watched PID tree."""
    if S.exe_etw_disabled():
        return {
            "running": False,
            "events": [],
            "note": "ETW stub: PNM_DISABLE_EXE_ETW=1. Парсер opcode→action покрыт unit-тестом.",
            "file_actions": sorted(FILE_IMAGE_ACTIONS),
        }
    S.drain_watch()
    lim = min(max(int(limit or 400), 1), 2000)
    rows = [r for r in S.watch_events if float(r.get("ts") or 0) > after and r.get("src") == "exe"]
    if file_only:
        rows = [r for r in rows if is_file_image_activity(str(r.get("action") or ""))]
    return {
        "running": bool(S.exe_watch.running),
        "events": rows[-lim:],
        "note": "" if S.exe_watch.running else "Выберите PID в Мониторе — ETW стартует автоматически.",
        "file_actions": sorted(FILE_IMAGE_ACTIONS),
    }


@router.post("/api/watch/exe/start")
def watch_exe_start():
    if S.exe_etw_disabled():
        return {"ok": False, "message": "PNM_DISABLE_EXE_ETW=1"}
    if not S.selected_pid:
        raise HTTPException(400, "select a PID first")
    S.exe_watch.start()
    return {"ok": True, "running": S.exe_watch.running}


@router.post("/api/watch/exe/stop")
def watch_exe_stop():
    S.exe_watch.stop()
    return {"ok": True, "running": S.exe_watch.running}


@router.post("/api/watch/add")
def watch_add(req: WatchPathRequest):
    try:
        path = S.watch.add_dir(req.path)
    except (OSError, ValueError) as ex:
        raise HTTPException(400, str(ex)) from ex
    return {"ok": True, "path": path}


@router.post("/api/watch/add-reg")
def watch_add_reg(req: WatchPathRequest):
    try:
        key = S.watch.add_reg(req.path)
    except (OSError, ValueError) as ex:
        raise HTTPException(400, str(ex)) from ex
    return {"ok": True, "key": key}


@router.post("/api/watch/remove")
def watch_remove(req: WatchPathRequest):
    key = str(Path(req.path).expanduser().resolve()).lower()
    was_running = S.watch.running
    if was_running:
        S.watch.stop_all()
    S.watch.dir_paths.pop(key, None)
    if was_running:
        S.watch.start()
    return {"ok": True, "dirs": S.watch.watched_dirs()}


@router.post("/api/watch/presets")
def watch_presets():
    candidates = [
        os.environ.get("APPDATA", ""), os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("PROGRAMDATA", ""),
    ]
    if S.selected_pid:
        path = proc_path(S.selected_pid)
        if path:
            candidates.append(str(Path(path).parent))
    added = []
    for candidate in candidates:
        if candidate and Path(candidate).is_dir():
            try:
                added.append(S.watch.add_dir(candidate))
            except OSError:
                pass
    return {"ok": True, "dirs": S.watch.watched_dirs(), "added": added}


@router.post("/api/watch/start")
def watch_start():
    S.watch.start()
    S.log("File watch started")
    return {"ok": True, "dirs": S.watch.watched_dirs()}


@router.post("/api/watch/stop")
def watch_stop():
    S.watch.stop_all()
    S.log("File watch stopped")
    return {"ok": True}


@router.get("/api/watch/preview")
def watch_preview(path: str):
    title, text = format_file_preview(path)
    return {"title": title, "text": text}


