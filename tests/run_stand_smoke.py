"""Start HTTP echo stand, hit it directly (no MITM), assert JSON."""
from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAND = ROOT / "tests" / "stands" / "stand_http_echo.py"
HOST = "127.0.0.1"
PORT = 18080
URL = f"http://{HOST}:{PORT}/smoke?q=1"


def _wait_up(timeout: float = 8.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(URL, timeout=1) as resp:
                return resp.status == 200
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.15)
    return False


def run_smoke() -> None:
    proc = subprocess.Popen(
        [sys.executable, str(STAND), "--host", HOST, "--port", str(PORT)],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        if not _wait_up():
            err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
            raise RuntimeError(f"echo stand did not become ready\n{err}")
        req = urllib.request.Request(
            URL,
            data=b'{"ping":true}',
            method="POST",
            headers={"Content-Type": "application/json", "X-Stand": "smoke"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read()
        data = json.loads(raw.decode("utf-8"))
        assert data.get("method") == "POST", data
        assert data.get("path", "").startswith("/smoke"), data
        assert data.get("headers", {}).get("X-Stand") == "smoke", data
        assert "ping" in data.get("body_text", ""), data
        print("stand smoke ok", flush=True)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    run_smoke()