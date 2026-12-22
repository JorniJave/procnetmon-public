#!/usr/bin/env python3
"""Verify / install ProcNetMon dependencies before launch."""
from __future__ import annotations

import importlib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent if HERE.name == "scripts" else HERE
REQ = ROOT / "requirements.txt"

# (import_name, pip_spec fragment for error messages)
CHECKS = [
    ("cryptography", "cryptography>=42"),
    ("brotli", "brotli"),
    ("scapy", "scapy>=2.5"),
    ("PIL", "pillow>=10"),
    ("fastapi", "fastapi>=0.115"),
    ("uvicorn", "uvicorn>=0.32"),
]


def _missing() -> list[str]:
    miss: list[str] = []
    for mod, _spec in CHECKS:
        try:
            importlib.import_module(mod)
        except ImportError:
            miss.append(mod)
    return miss


def _pip_install() -> int:
    if not REQ.is_file():
        print(f"ERROR: {REQ} not found", file=sys.stderr)
        return 1
    print("ProcNetMon: checking dependencies…")
    cmd = [
        sys.executable, "-m", "pip", "install", "-q", "--upgrade",
        "-r", str(REQ),
    ]
    try:
        subprocess.run(cmd, check=True, timeout=600)
    except subprocess.CalledProcessError as e:
        print(f"ERROR: pip install failed (code {e.returncode})", file=sys.stderr)
        return e.returncode or 1
    except Exception as e:
        print(f"ERROR: pip install: {e}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    miss = _missing()
    if miss:
        print(f"Missing: {', '.join(miss)} — installing from requirements.txt…")
        rc = _pip_install()
        if rc:
            return rc
        miss = _missing()
        if miss:
            print(f"ERROR: still missing after install: {', '.join(miss)}", file=sys.stderr)
            return 1

    print("ProcNetMon: dependencies OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
