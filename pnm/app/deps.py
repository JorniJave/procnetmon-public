"""Shared settings / paths for ProcNetMon API."""
from __future__ import annotations

import os
import threading
from pathlib import Path


def _resolve_out_dir() -> Path:
    candidates: list[Path] = []
    if os.environ.get("PNM_OUT_DIR"):
        candidates.append(Path(os.environ["PNM_OUT_DIR"]))
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "ProcNetMon")
    prog = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    candidates.append(Path(prog) / "ProcNetMon")
    candidates.append(Path.home() / "ProcNetMon")
    for d in candidates:
        try:
            d.mkdir(parents=True, exist_ok=True)
            probe = d / ".pnm-write-test"
            probe.write_text("1", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return d
        except OSError:
            continue
    return candidates[0]


OUT_DIR = _resolve_out_dir()
try:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    pass
CERT_DIR = OUT_DIR / "certs"
API_PORT = int(os.environ.get("PNM_API_PORT", "8765"))
AGENT_TOKEN = os.environ.get("PNM_AGENT_TOKEN", "").strip()
PROXY_LOCK = threading.Lock()
JOBS_LOCK = threading.Lock()
PACKETS_LOCK = threading.Lock()
EVENT_LOCK = threading.Lock()
