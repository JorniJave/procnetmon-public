#!/usr/bin/env python3
"""Download and install bundled Nmap for ProcNetMon (Windows)."""
from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent if HERE.name == "scripts" else HERE
NMAP_ROOT = ROOT / "tools" / "nmap"
NMAP_VERSION = "7.95"
NMAP_INSTALLER = f"nmap-{NMAP_VERSION}-setup.exe"
NMAP_URL = f"https://nmap.org/dist/{NMAP_INSTALLER}"


def _is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _find_exe(root: Path) -> Path | None:
    if not root.is_dir():
        return None
    direct = root / "nmap.exe"
    if direct.is_file():
        return direct
    nested = root / "Nmap" / "nmap.exe"
    if nested.is_file():
        return nested
    for hit in root.rglob("nmap.exe"):
        if hit.is_file():
            return hit
    return None


def bundled_nmap_exe() -> Path | None:
    for base in (NMAP_ROOT, HERE / "tools" / "nmap" / "Nmap"):
        found = _find_exe(base)
        if found:
            return found
    return None


def system_nmap_exe() -> Path | None:
    found = shutil.which("nmap")
    if found:
        return Path(found)
    for candidate in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Nmap" / "nmap.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Nmap" / "nmap.exe",
    ):
        if candidate.is_file():
            return candidate
    return None


def _copy_system_to_bundle(src: Path) -> Path | None:
    """Copy an existing install into tools/nmap so the app is self-contained."""
    src_dir = src.resolve().parent
    if not src_dir.is_dir():
        return None
    if NMAP_ROOT.exists():
        shutil.rmtree(NMAP_ROOT, ignore_errors=True)
    NMAP_ROOT.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copytree(src_dir, NMAP_ROOT / "Nmap", dirs_exist_ok=True)
    except Exception as exc:
        print(f"WARN: could not copy nmap from {src_dir}: {exc}", file=sys.stderr)
        return None
    return bundled_nmap_exe()


def _download_installer(dest: Path) -> bool:
    print(f"ProcNetMon: downloading Nmap {NMAP_VERSION} from nmap.org…")
    try:
        urllib.request.urlretrieve(NMAP_URL, dest)
        return dest.is_file() and dest.stat().st_size > 1_000_000
    except Exception as exc:
        print(f"WARN: nmap download failed: {exc}", file=sys.stderr)
        return False


def _run_installer(installer: Path, target: Path) -> Path | None:
    target.mkdir(parents=True, exist_ok=True)
    args = [str(installer), "/S", f"/D={target.resolve()}"]
    print(f"ProcNetMon: installing bundled nmap to {target}…")
    try:
        proc = subprocess.run(
            args, timeout=900, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
        )
    except OSError as exc:
        if getattr(exc, "winerror", None) != 740 or sys.platform != "win32":
            print(f"WARN: nmap installer failed: {exc}", file=sys.stderr)
            return None
        print("ProcNetMon: requesting elevation for Nmap installer…")
        params = f'/S /D={target.resolve()}'
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", str(installer), params, None, 0)
        if rc <= 32:
            print(f"WARN: elevated nmap install failed (code {rc})", file=sys.stderr)
            return None
        # Wait for installer child process; silent NSIS usually finishes in <60s.
        for _ in range(120):
            found = bundled_nmap_exe()
            if found:
                return found
            import time
            time.sleep(1)
        return bundled_nmap_exe()
    except Exception as exc:
        print(f"WARN: nmap installer failed: {exc}", file=sys.stderr)
        return None

    if proc.returncode not in (0, None):
        err = (proc.stderr or proc.stdout or "").strip()
        if err:
            print(f"WARN: nmap installer exit {proc.returncode}: {err[:400]}", file=sys.stderr)
    return bundled_nmap_exe()


def ensure_nmap(*, allow_download: bool = True) -> Path | None:
    found = bundled_nmap_exe()
    if found:
        print(f"ProcNetMon: bundled nmap OK ({found})")
        return found

    system = system_nmap_exe()
    if system:
        copied = _copy_system_to_bundle(system)
        if copied:
            print(f"ProcNetMon: copied system nmap into bundle ({copied})")
            return copied
        print(f"ProcNetMon: using system nmap ({system})")
        return system

    if sys.platform != "win32":
        print("ProcNetMon: install nmap via package manager (non-Windows).")
        return system_nmap_exe()

    if not allow_download:
        return None

    tmp = Path(tempfile.mkdtemp(prefix="pnm-nmap-"))
    try:
        installer = tmp / NMAP_INSTALLER
        if not _download_installer(installer):
            return system_nmap_exe()
        found = _run_installer(installer, NMAP_ROOT)
        if found:
            print(f"ProcNetMon: bundled nmap installed ({found})")
            return found
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(
        "WARN: bundled nmap unavailable — Web Lab will use the built-in TCP scanner.\n"
        "      Run ProcNetMon.bat as administrator once to auto-install Nmap.",
        file=sys.stderr,
    )
    return system_nmap_exe()


def main() -> int:
    ensure_nmap(allow_download=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
