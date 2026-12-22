"""Live agent state written for Cursor / MCP consumers."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable

OUT_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "ProcNetMon"
AGENT_STATE_PATH = OUT_DIR / "agent_state.json"
_last_write = 0.0
_MIN_INTERVAL = float(os.environ.get("PNM_AGENT_STATE_INTERVAL", "1.5"))


def write_agent_state(builder: Callable[[], dict[str, Any]], force: bool = False) -> dict[str, Any]:
    """Throttle disk writes; always return fresh payload."""
    global _last_write
    payload = builder()
    now = time.time()
    if force or (now - _last_write) >= _MIN_INTERVAL:
        try:
            OUT_DIR.mkdir(parents=True, exist_ok=True)
            AGENT_STATE_PATH.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            _last_write = now
        except Exception:
            pass
    return payload


def summarize(payload: dict[str, Any]) -> str:
    lines = [
        f"pid={payload.get('selected_pid')}",
        f"proxy={payload.get('proxy')}",
        f"capture={payload.get('capture')}",
        f"http_events={payload.get('http_events')}",
        f"packets={payload.get('packets')}",
    ]
    scan = payload.get("active_scan")
    if scan:
        lines.append(f"scan={scan.get('url')} findings={scan.get('findings')}")
    return " | ".join(lines)
