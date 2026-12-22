#!/usr/bin/env python3
"""Download Npcap installer for bundling into ProcNetMon Setup (Windows).

Npcap = packet-capture driver used by scapy live sniff (not the same as Nmap).
Official installer: https://npcap.com/
"""
from __future__ import annotations

import os
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
NPCAP_DIR = ROOT / "tools" / "npcap"
# Pin a known stable release; update when needed.
NPCAP_VERSION = "1.80"
NPCAP_EXE = f"npcap-{NPCAP_VERSION}.exe"
NPCAP_URL = f"https://npcap.com/dist/{NPCAP_EXE}"


def npcap_installer_path() -> Path | None:
    p = NPCAP_DIR / NPCAP_EXE
    if p.is_file() and p.stat().st_size > 500_000:
        return p
    # any npcap-*.exe in folder
    if NPCAP_DIR.is_dir():
        for hit in sorted(NPCAP_DIR.glob("npcap-*.exe"), reverse=True):
            if hit.stat().st_size > 500_000:
                return hit
    return None


def ensure_npcap_installer(*, allow_download: bool = True) -> Path | None:
    existing = npcap_installer_path()
    if existing:
        print(f"ProcNetMon: Npcap installer ready: {existing}")
        return existing
    if not allow_download:
        return None
    NPCAP_DIR.mkdir(parents=True, exist_ok=True)
    dest = NPCAP_DIR / NPCAP_EXE
    print(f"ProcNetMon: downloading Npcap {NPCAP_VERSION} from npcap.com…")
    try:
        urllib.request.urlretrieve(NPCAP_URL, dest)
    except Exception as exc:
        print(f"WARN: npcap download failed: {exc}", file=sys.stderr)
        return None
    if not dest.is_file() or dest.stat().st_size < 500_000:
        print("WARN: npcap download incomplete", file=sys.stderr)
        return None
    print(f"ProcNetMon: saved {dest} ({dest.stat().st_size} bytes)")
    return dest


def main() -> int:
    path = ensure_npcap_installer(allow_download=True)
    return 0 if path else 1


if __name__ == "__main__":
    raise SystemExit(main())
