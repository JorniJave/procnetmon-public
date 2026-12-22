"""Locate Wireshark and launch live stdin / file capture."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

_ws_cache: Path | None | bool = False  # False = unset, None = missing, Path = found
_ws_cache_ts = 0.0
_WS_TTL = 60.0


def find_wireshark() -> Path | None:
    global _ws_cache, _ws_cache_ts
    now = time.time()
    if _ws_cache is not False and (now - _ws_cache_ts) < _WS_TTL:
        return _ws_cache if isinstance(_ws_cache, Path) else None

    found: Path | None = None
    env = os.environ.get("WIRESHARK") or os.environ.get("WIRESHARK_PATH")
    if env:
        p = Path(env)
        if p.is_file():
            found = p
        else:
            cand = p / "Wireshark.exe"
            if cand.is_file():
                found = cand
    if found is None:
        for root in (
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ):
            exe = Path(root) / "Wireshark" / "Wireshark.exe"
            if exe.is_file():
                found = exe
                break
    if found is None:
        try:
            from pnm.core.util.proc import run as run_cmd
            r = run_cmd(["where", "wireshark"], timeout=6)
            if r.returncode == 0:
                line = (r.stdout or "").strip().splitlines()
                if line and Path(line[0].strip()).is_file():
                    found = Path(line[0].strip())
        except Exception:
            found = None
    _ws_cache = found if found is not None else None
    _ws_cache_ts = now
    return found


def _keylog_args() -> list[str]:
    """Pass ProcNetMon sslkeys.log so Wireshark can decrypt TLS immediately."""
    try:
        from pnm.core.mitm.tls_capture import ensure_keylog_header
        path = ensure_keylog_header()
        return ["-o", f"tls.keylog_file:{path}"]
    except Exception:
        return []


def open_file(path: Path) -> subprocess.Popen | None:
    ws = find_wireshark()
    if not ws:
        return None
    return subprocess.Popen([str(ws), "-r", str(path), *_keylog_args()], close_fds=False)


def live_stdin() -> tuple[subprocess.Popen | None, str]:
    ws = find_wireshark()
    if not ws:
        return None, "Wireshark не найден. Поставь его или укажи WIRESHARK=путь\\Wireshark.exe"
    try:
        proc = subprocess.Popen(
            [str(ws), "-k", "-i", "-", "-l", *_keylog_args()],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return proc, f"Wireshark live ← stdin + keylog  ({ws})"
    except OSError as e:
        return None, f"не удалось запустить Wireshark: {e}"
