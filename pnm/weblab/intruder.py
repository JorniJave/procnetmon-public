"""Burp-like Intruder: sniper / battering-ram / pitchfork on §marker§ positions."""
from __future__ import annotations

import base64
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

MARKER = "\u00a7"  # §

_RE_RANGE = re.compile(r"^\s*(\d+)\s*-\s*(\d+)(?:\s*:\s*(\d+))?\s*$")


@dataclass
class IntruderPosition:
    start: int
    end: int
    inner_start: int
    inner_end: int
    original: str

    @property
    def placeholder(self) -> str:
        return MARKER + self.original + MARKER


def find_positions(raw: str) -> list[IntruderPosition]:
    """Find §…§ injection points in request text."""
    out: list[IntruderPosition] = []
    if not raw:
        return out
    i = 0
    n = len(raw)
    while i < n:
        j = raw.find(MARKER, i)
        if j < 0:
            break
        k = raw.find(MARKER, j + 1)
        if k < 0:
            break
        inner = raw[j + 1 : k]
        out.append(IntruderPosition(j, k + 1, j + 1, k, inner))
        i = k + 1
    return out


def _substitute_positions(raw: str, positions: list[IntruderPosition], values: list[str]) -> str:
    text = raw
    for pos, pl in zip(reversed(positions), reversed(values)):
        text = text[: pos.start] + pl + text[pos.end :]
    return text


def expand_sniper_combos(
    raw: str,
    positions: list[IntruderPosition],
    payloads: list[str],
) -> list[tuple[int, str, str]]:
    """(position_index, encoded_payload, full_request_text) for sniper mode."""
    if not positions or not payloads:
        return []
    combos: list[tuple[int, str, str]] = []
    for pos_i, pos in enumerate(positions):
        for pl in payloads:
            text = raw[: pos.start] + pl + raw[pos.end :]
            combos.append((pos_i, pl, text))
    return combos


def expand_battering_ram_combos(
    raw: str,
    positions: list[IntruderPosition],
    payloads: list[str],
) -> list[tuple[int, str, str]]:
    """Same payload in every §position§ per round."""
    if not positions or not payloads:
        return []
    return [
        (0, pl, _substitute_positions(raw, positions, [pl] * len(positions)))
        for pl in payloads
    ]


def expand_pitchfork_combos(
    raw: str,
    positions: list[IntruderPosition],
    rows: list[list[str]],
) -> list[tuple[int, str, str]]:
    """One payload column per position; rows from ``p1|p2|…`` lines."""
    if not positions or not rows:
        return []
    npos = len(positions)
    combos: list[tuple[int, str, str]] = []
    for row in rows:
        if len(row) != npos:
            continue
        label = "|".join(row)
        combos.append((0, label, _substitute_positions(raw, positions, row)))
    return combos


def parse_payloads(
    text: str = "",
    *,
    file_path: str = "",
    encoding: str = "none",
) -> list[str]:
    """Newline list, numeric range (1-100 or 1-10:2), optional file lines."""
    items: list[str] = []
    fp = (file_path or "").strip()
    if fp:
        try:
            for line in Path(fp).expanduser().read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.rstrip("\r")
                if line:
                    items.append(line)
        except OSError:
            pass
    block = text or ""
    for line in block.splitlines():
        line = line.strip("\r")
        if not line:
            continue
        m = _RE_RANGE.match(line)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            step = int(m.group(3) or 1)
            if lo <= hi:
                items.extend(str(x) for x in range(lo, hi + 1, max(1, step)))
            continue
        if line.startswith("file:"):
            try:
                for fl in Path(line[5:].strip()).expanduser().read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines():
                    fl = fl.rstrip("\r")
                    if fl:
                        items.append(fl)
            except OSError:
                pass
            continue
        items.append(line)
    enc = (encoding or "none").lower()
    if enc == "url":
        return [urllib.parse.quote(p, safe="") for p in items]
    if enc in ("b64", "base64"):
        return [base64.b64encode(p.encode("utf-8")).decode("ascii") for p in items]
    return items


def _encode_payload_list(items: list[str], encoding: str) -> list[str]:
    enc = (encoding or "none").lower()
    if enc == "url":
        return [urllib.parse.quote(p, safe="") for p in items]
    if enc in ("b64", "base64"):
        return [base64.b64encode(p.encode("utf-8")).decode("ascii") for p in items]
    return items


def parse_pitchfork_payloads(
    text: str = "",
    *,
    file_path: str = "",
    encoding: str = "none",
) -> list[list[str]]:
    """Non-empty lines as ``payload0|payload1|…`` (one column per position)."""
    block = text or ""
    fp = (file_path or "").strip()
    if fp:
        try:
            block = Path(fp).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    rows: list[list[str]] = []
    for line in block.splitlines():
        line = line.strip("\r")
        if not line:
            continue
        parts = [p.strip() for p in line.split("|")]
        if not parts or not any(parts):
            continue
        rows.append(parts)
    if (encoding or "none").lower() != "none":
        return [_encode_payload_list(r, encoding) for r in rows]
    return rows


def _parse_raw_http(text: str) -> tuple[str, str, list[tuple[str, str]], bytes]:
    method, path = "GET", "/"
    headers: list[tuple[str, str]] = []
    body = b""
    if not text:
        return method, path, headers, body
    parts = text.split("\r\n\r\n", 1)
    if len(parts) == 1:
        parts = text.split("\n\n", 1)
    head = parts[0]
    body_s = parts[1] if len(parts) > 1 else ""
    lines = head.replace("\r\n", "\n").split("\n")
    if lines:
        first = lines[0].split()
        if len(first) >= 2:
            method = first[0].upper()
            path = first[1]
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers.append((k.strip(), v.strip()))
    body = body_s.encode("utf-8", "replace")
    return method, path, headers, body


def _header_dict(headers: list[tuple[str, str]]) -> dict[str, str]:
    return {k: v for k, v in headers}


def _build_url(path: str, headers: list[tuple[str, str]]) -> str:
    if path.startswith("http://") or path.startswith("https://"):
        return path
    host = ""
    for k, v in headers:
        if k.lower() == "host":
            host = v.strip()
            break
    if not host:
        return path
    scheme = "https"
    if ":80" in host or host.endswith(":8080") or host.startswith("127."):
        scheme = "http"
    return f"{scheme}://{host}{path}"


def send_raw_request(
    raw: str,
    *,
    timeout: float = 30.0,
    via_mitm: bool = False,
    sender: Callable[..., dict] | None = None,
) -> dict:
    """Execute substituted raw HTTP → {status_code, length, time_ms, error, ...}."""
    if sender is not None:
        return sender(raw=raw, timeout=timeout, via_mitm=via_mitm)

    method, path, headers, body = _parse_raw_http(raw)
    url = _build_url(path, headers)
    hdr = _header_dict(headers)
    for drop in ("Content-Length", "content-length", "Transfer-Encoding", "transfer-encoding"):
        hdr.pop(drop, None)
    t0 = time.perf_counter()
    try:
        return _send_httpx(method, url, hdr, body, via_mitm, timeout, t0)
    except ImportError:
        pass
    except Exception as ex:
        elapsed = (time.perf_counter() - t0) * 1000
        return {
            "status_code": 0,
            "length": 0,
            "time_ms": round(elapsed, 1),
            "error": str(ex),
        }
    return _send_urllib(method, url, hdr, body, via_mitm, timeout, t0)


def _send_httpx(method, url, headers, body, via_mitm, timeout, t0):
    import httpx

    proxies = None
    if via_mitm:
        port = os.environ.get("PNM_PROXY_PORT", "8888")
        proxies = f"http://127.0.0.1:{port}"
    with httpx.Client(proxies=proxies, verify=False, follow_redirects=False, timeout=timeout) as client:
        resp = client.request(method, url, headers=headers, content=body or None)
        raw = resp.content
        elapsed = (time.perf_counter() - t0) * 1000
        return {
            "status_code": resp.status_code,
            "length": len(raw),
            "time_ms": round(elapsed, 1),
            "error": "",
        }


def _send_urllib(method, url, headers, body, via_mitm, timeout, t0):
    import urllib.request

    handlers = []
    if via_mitm:
        port = os.environ.get("PNM_PROXY_PORT", "8888")
        proxy = f"http://127.0.0.1:{port}"
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers) if handlers else urllib.request.build_opener()
    data = body if method not in ("GET", "HEAD", "OPTIONS") else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(2_000_000)
            elapsed = (time.perf_counter() - t0) * 1000
            return {
                "status_code": getattr(resp, "status", 0),
                "length": len(raw),
                "time_ms": round(elapsed, 1),
                "error": "",
            }
    except urllib.error.HTTPError as e:
        raw = e.read(2_000_000) if hasattr(e, "read") else b""
        elapsed = (time.perf_counter() - t0) * 1000
        return {
            "status_code": e.code,
            "length": len(raw),
            "time_ms": round(elapsed, 1),
            "error": "",
        }
    except Exception as ex:
        elapsed = (time.perf_counter() - t0) * 1000
        return {
            "status_code": 0,
            "length": 0,
            "time_ms": round(elapsed, 1),
            "error": str(ex),
        }


@dataclass
class IntruderResult:
    position: int
    payload: str
    status_code: int
    length: int
    time_ms: float
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "position": self.position,
            "payload": self.payload,
            "status_code": self.status_code,
            "length": self.length,
            "time_ms": self.time_ms,
            "error": self.error,
        }


@dataclass
class IntruderJob:
    job_id: str
    attack: str = "sniper"
    raw_request: str = ""
    payloads: list[str] = field(default_factory=list)
    pitchfork_rows: list[list[str]] = field(default_factory=list)
    encoding: str = "none"
    via_mitm: bool = False
    delay_ms: float = 0
    timeout: float = 30.0
    sender: Callable[..., dict] | None = field(default=None, repr=False)

    status: str = "pending"
    total: int = 0
    done: int = 0
    results: list[IntruderResult] = field(default_factory=list)
    error: str = ""
    _stop: threading.Event = field(default_factory=threading.Event, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)

    def start(self):
        self.status = "running"
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self.status == "running":
            self.status = "stopping"

    def _run(self):
        attack = (self.attack or "sniper").lower().replace("_", "-")
        positions = find_positions(self.raw_request)
        if attack not in ("sniper", "battering-ram", "pitchfork"):
            self.status = "error"
            self.error = f"attack not supported: {self.attack}"
            return
        if not positions:
            self.status = "error"
            self.error = "no §positions§ in request"
            return

        combos: list[tuple[int, str, str]]
        if attack == "sniper":
            if not self.payloads:
                self.status = "error"
                self.error = "empty payload list"
                return
            combos = expand_sniper_combos(self.raw_request, positions, self.payloads)
        elif attack == "battering-ram":
            if not self.payloads:
                self.status = "error"
                self.error = "empty payload list"
                return
            combos = expand_battering_ram_combos(self.raw_request, positions, self.payloads)
        else:
            if not self.pitchfork_rows:
                self.status = "error"
                self.error = "empty pitchfork payload rows (use p1|p2 per line)"
                return
            combos = expand_pitchfork_combos(self.raw_request, positions, self.pitchfork_rows)
            if not combos:
                self.status = "error"
                n = len(positions)
                self.error = f"pitchfork: each line needs {n} column(s) separated by |"
                return

        self.total = len(combos)

        for pos_i, payload, raw in combos:
            if self._stop.is_set():
                self.status = "stopped"
                return
            if self.delay_ms > 0:
                time.sleep(self.delay_ms / 1000.0)
            hit = send_raw_request(
                raw,
                timeout=self.timeout,
                via_mitm=self.via_mitm,
                sender=self.sender,
            )
            self.results.append(
                IntruderResult(
                    position=pos_i,
                    payload=payload,
                    status_code=int(hit.get("status_code") or 0),
                    length=int(hit.get("length") or 0),
                    time_ms=float(hit.get("time_ms") or 0),
                    error=str(hit.get("error") or ""),
                )
            )
            self.done += 1

        self.status = "done" if not self._stop.is_set() else "stopped"

    def snapshot(self, results_tail: int = 200) -> dict:
        tail = max(0, int(results_tail))
        res = self.results[-tail:] if tail else list(self.results)
        return {
            "job_id": self.job_id,
            "status": self.status,
            "attack": self.attack,
            "total": self.total,
            "done": self.done,
            "error": self.error,
            "results": [r.to_dict() for r in res],
            "results_count": len(self.results),
        }


_jobs: dict[str, IntruderJob] = {}
_lock = threading.Lock()


def start_intruder_job(
    *,
    raw_request: str,
    payloads_text: str = "",
    payload_file: str = "",
    encoding: str = "none",
    attack: str = "sniper",
    via_mitm: bool = False,
    delay_ms: float = 0,
    timeout: float = 30.0,
    sender: Callable[..., dict] | None = None,
) -> dict:
    attack_norm = (attack or "sniper").lower().replace("_", "-")
    pitchfork_rows: list[list[str]] = []
    if attack_norm == "pitchfork":
        pitchfork_rows = parse_pitchfork_payloads(
            payloads_text, file_path=payload_file, encoding=encoding
        )
        payloads: list[str] = []
    else:
        payloads = parse_payloads(payloads_text, file_path=payload_file, encoding=encoding)
    job_id = uuid.uuid4().hex[:12]
    job = IntruderJob(
        job_id=job_id,
        attack=attack_norm,
        raw_request=raw_request or "",
        payloads=payloads,
        pitchfork_rows=pitchfork_rows,
        encoding=encoding,
        via_mitm=via_mitm,
        delay_ms=delay_ms,
        timeout=timeout,
        sender=sender,
    )
    with _lock:
        _jobs[job_id] = job
    job.start()
    pl_count = len(pitchfork_rows) if attack_norm == "pitchfork" else len(payloads)
    return {"ok": True, "job_id": job_id, "payloads": pl_count}


def get_intruder_job(job_id: str, *, results_tail: int = 200) -> dict | None:
    with _lock:
        job = _jobs.get(job_id)
        if not job:
            return None
        return job.snapshot(results_tail=results_tail)


def stop_intruder_job(job_id: str) -> bool:
    with _lock:
        job = _jobs.get(job_id)
        if not job:
            return False
        job.stop()
        return True


def active_intruder_job() -> dict | None:
    with _lock:
        for job in _jobs.values():
            if job.status in ("running", "stopping"):
                return job.snapshot(results_tail=50)
    return None