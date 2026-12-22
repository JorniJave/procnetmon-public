"""Safe subprocess helpers for Windows OEM/ANSI tool output."""
from __future__ import annotations

import subprocess
from typing import Any


def run(
    args: list[str] | tuple[str, ...],
    *,
    timeout: float | None = 30,
    check: bool = False,
    **kwargs: Any,
) -> subprocess.CompletedProcess:
    """Run a command capturing stdout/stderr as text without UnicodeDecodeError spam.

    Windows tools (pktmon, certutil, where) often emit CP866/CP1251 while
    PYTHONUTF8=1 forces UTF-8 decode — use errors=replace.
    """
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    kwargs.setdefault("encoding", "utf-8")
    kwargs.setdefault("errors", "replace")
    if timeout is not None:
        kwargs.setdefault("timeout", timeout)
    return subprocess.run(args, check=check, **kwargs)
