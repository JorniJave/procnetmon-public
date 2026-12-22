"""nmap wrapper for Web Lab — prefers bundled nmap in tools/nmap/."""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
NMAP_ROOT = HERE / "tools" / "nmap"


@dataclass
class NmapPort:
    port: int
    proto: str
    state: str
    service: str = ""
    version: str = ""


@dataclass
class NmapResult:
    target: str
    ok: bool
    command: str = ""
    stdout: str = ""
    stderr: str = ""
    ports: list[NmapPort] = field(default_factory=list)
    os_guess: str = ""
    error: str = ""

    def text_report(self) -> str:
        lines = [f"=== NMAP: {self.target} ===", f"Command: {self.command}"]
        if self.error:
            lines.append(f"Error: {self.error}")
        if self.os_guess:
            lines.append(f"OS: {self.os_guess}")
        lines.append("")
        for p in self.ports:
            ver = f" ({p.version})" if p.version else ""
            lines.append(f"  {p.port}/{p.proto}  {p.state}  {p.service}{ver}")
        if self.stdout and not self.ports:
            lines.append("")
            lines.append(self.stdout[:12000])
        return "\n".join(lines)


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


def resolve_nmap() -> str:
    candidates: list[Path] = [
        NMAP_ROOT,
        NMAP_ROOT / "Nmap",
    ]
    env_root = os.environ.get("PNM_NMAP_ROOT", "").strip()
    if env_root:
        candidates.insert(0, Path(env_root))
        candidates.insert(1, Path(env_root) / "Nmap")
    # Packaged Electron: cwd / resources/tools/nmap
    cwd = Path.cwd()
    candidates.extend(
        [
            cwd / "tools" / "nmap",
            cwd / "tools" / "nmap" / "Nmap",
            Path(os.environ.get("PNM_RESOURCES", "")) / "tools" / "nmap"
            if os.environ.get("PNM_RESOURCES")
            else Path(),
        ]
    )
    # Repo layout: pnm/weblab → ../../tools/nmap
    candidates.append(HERE.parents[1] / "tools" / "nmap")

    for base in candidates:
        if not base or str(base) in (".", ""):
            continue
        found = _find_exe(base)
        if found:
            return str(found)
    found = shutil.which("nmap")
    if found:
        return found
    for candidate in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Nmap" / "nmap.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Nmap" / "nmap.exe",
    ):
        if candidate.is_file():
            return str(candidate)
    return ""


def nmap_data_dir(exe_path: str) -> Path:
    return Path(exe_path).resolve().parent


def nmap_available() -> bool:
    return bool(resolve_nmap())


def nmap_path() -> str:
    return resolve_nmap()


def nmap_source() -> str:
    exe = resolve_nmap()
    if not exe:
        return "built-in TCP"
    exe_path = Path(exe).resolve()
    try:
        if exe_path.is_relative_to(NMAP_ROOT.resolve()):
            return "bundled"
    except AttributeError:
        if str(NMAP_ROOT.resolve()).lower() in str(exe_path).lower():
            return "bundled"
    return "system"


def _scan_prefix(*, udp: bool) -> list[str]:
    """Windows-friendly flags: avoid raw sockets unless elevated."""
    if os.name != "nt":
        return []
    flags = ["--unprivileged"]
    if not udp:
        flags.append("-sT")
    return flags


def _is_admin() -> bool:
    if os.name != "nt":
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_nmap_cmd(exe: str, cmd: list[str], *, timeout: int) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["NMAPDIR"] = str(nmap_data_dir(exe))
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=str(nmap_data_dir(exe)),
    )


def build_nmap_cmd(
    target: str,
    *,
    ports: str = "top-100",
    service_detect: bool = True,
    os_detect: bool = False,
    scripts: str = "",
    udp: bool = False,
) -> tuple[list[str], bool]:
    exe = resolve_nmap()
    if not exe:
        return [], False
    cmd = [exe, *_scan_prefix(udp=udp), "-T4", "--open", "--stats-every", "1s"]
    if udp:
        cmd.append("-sU")
    if ports == "top-100":
        cmd.extend(["--top-ports", "100"])
    elif ports == "top-1000":
        cmd.extend(["--top-ports", "1000"])
    elif ports == "all":
        cmd.append("-p-")
    elif ports:
        cmd.extend(["-p", ports])
    if service_detect:
        cmd.append("-sV")
    skipped_os = False
    if os_detect:
        if _is_admin() and not udp:
            cmd.append("-O")
        else:
            skipped_os = True
    if scripts:
        allowed = {"default", "safe", "version", "vuln", "auth", "discovery"}
        chosen = [item.strip() for item in scripts.split(",") if item.strip() in allowed]
        if chosen:
            cmd.extend(["--script", ",".join(chosen)])
    cmd.append(target)
    return cmd, skipped_os


class NmapJob:
    def __init__(self, job_id: str, target: str, cmd: list[str], *, skipped_os: bool, timeout: int):
        self.job_id = job_id
        self.target = target
        self.cmd = cmd
        self.skipped_os = skipped_os
        self.timeout = timeout
        self.status = "running"
        self.progress = 0
        self.progress_text = "Запуск nmap…"
        self.stdout = ""
        self.stderr = ""
        self.result: NmapResult | None = None
        self._proc: subprocess.Popen | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._stop = threading.Event()

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self.status = "stopping"
        proc = self._proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.kill()
            except Exception:
                pass

    def snapshot(self) -> dict:
        res = self.result
        return {
            "job_id": self.job_id,
            "target": self.target,
            "status": self.status,
            "progress": self.progress,
            "progress_text": self.progress_text,
            "command": " ".join(self.cmd),
            "stdout": self.stdout[-12000:],
            "stderr": self.stderr[-4000:],
            "report": res.text_report() if res else self.stdout[-12000:],
            "ok": bool(res.ok) if res else False,
            "ports": len(res.ports) if res else 0,
        }

    def _run(self):
        exe = self.cmd[0] if self.cmd else ""
        try:
            self._proc = subprocess.Popen(
                self.cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env={**os.environ, "NMAPDIR": str(nmap_data_dir(exe))},
                cwd=str(nmap_data_dir(exe)),
            )
        except Exception as ex:
            self.status = "error"
            self.result = NmapResult(target=self.target, ok=False, command=" ".join(self.cmd), error=str(ex))
            return

        start = time.time()
        assert self._proc.stdout is not None
        for line in self._proc.stdout:
            if self._stop.is_set():
                break
            self.stdout += line
            pct = re.search(r"About ([0-9.]+)% done", line)
            if pct:
                self.progress = min(99, int(float(pct.group(1))))
                self.progress_text = f"Nmap: {pct.group(1)}%"
            elif "Discovered open port" in line or "/tcp" in line or "/udp" in line:
                self.progress_text = line.strip()[:120]
            elif line.strip().startswith("Nmap scan report"):
                self.progress_text = line.strip()
            if time.time() - start > self.timeout:
                self.stop()
                break

        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.stop()

        if self._stop.is_set():
            self.status = "stopped"
        elif self._proc.returncode == 0:
            self.status = "done"
        else:
            self.status = "error" if not self.stdout else "done"

        combined = self.stdout
        if self.skipped_os:
            self.stdout = "OS detection (-O) пропущен: нужны права администратора.\n" + self.stdout

        result = NmapResult(
            target=self.target,
            ok=self.status in ("done", "stopped") and ("open" in combined.lower() or "scan report" in combined.lower()),
            command=" ".join(self.cmd),
            stdout=self.stdout,
            stderr=self.stderr,
        )
        _parse_output(result)
        if self.status == "error" and not result.ports:
            result.error = (combined or "nmap failed")[:500]
        if self.status == "stopped":
            result.error = "остановлено пользователем"
        self.result = result
        self.progress = 100 if self.status == "done" else self.progress
        self.progress_text = "Готово" if self.status == "done" else ("Остановлено" if self.status == "stopped" else self.progress_text)


_nmap_jobs: dict[str, NmapJob] = {}
_nmap_lock = threading.Lock()


def start_nmap_job(
    target: str,
    *,
    ports: str = "top-100",
    service_detect: bool = True,
    os_detect: bool = False,
    scripts: str = "",
    udp: bool = False,
    timeout: int = 120,
) -> dict:
    target = (target or "").strip()
    if not target:
        return {"ok": False, "error": "empty target"}
    if not resolve_nmap():
        res = _run_tcp_fallback(target, ports=ports, timeout=timeout)
        job_id = uuid.uuid4().hex[:12]
        job = NmapJob(job_id, target, [res.command], skipped_os=False, timeout=timeout)
        job.status = "done"
        job.progress = 100
        job.progress_text = "Встроенный TCP scanner"
        job.result = res
        job.stdout = res.stdout
        with _nmap_lock:
            _nmap_jobs[job_id] = job
        return {"ok": True, "job_id": job_id, "fallback": True}

    cmd, skipped_os = build_nmap_cmd(
        target, ports=ports, service_detect=service_detect,
        os_detect=os_detect, scripts=scripts, udp=udp,
    )
    job_id = uuid.uuid4().hex[:12]
    job = NmapJob(job_id, target, cmd, skipped_os=skipped_os, timeout=timeout)
    with _nmap_lock:
        _nmap_jobs[job_id] = job
    job.start()
    return {"ok": True, "job_id": job_id}


def get_nmap_job(job_id: str) -> dict | None:
    with _nmap_lock:
        job = _nmap_jobs.get(job_id)
        return job.snapshot() if job else None


def stop_nmap_job(job_id: str) -> bool:
    with _nmap_lock:
        job = _nmap_jobs.get(job_id)
        if not job:
            return False
        job.stop()
        return True


def active_nmap_job() -> dict | None:
    with _nmap_lock:
        for job in _nmap_jobs.values():
            if job.status in ("running", "stopping"):
                return job.snapshot()
    return None


def run_nmap(
    target: str,
    *,
    ports: str = "top-100",
    service_detect: bool = True,
    os_detect: bool = False,
    scripts: str = "",
    udp: bool = False,
    timeout: int = 120,
) -> NmapResult:
    target = (target or "").strip()
    if not target:
        return NmapResult(target="", ok=False, error="empty target")

    exe = resolve_nmap()
    if not exe:
        return _run_tcp_fallback(target, ports=ports, timeout=timeout)

    cmd, skipped_os = build_nmap_cmd(
        target, ports=ports, service_detect=service_detect,
        os_detect=os_detect, scripts=scripts, udp=udp,
    )

    try:
        proc = _run_nmap_cmd(exe, cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        return NmapResult(target=target, ok=False, command=" ".join(cmd), error="timeout")
    except Exception as e:
        return NmapResult(target=target, ok=False, command=" ".join(cmd), error=str(e))

    combined = (proc.stderr or "") + (proc.stdout or "")
    if os_detect and "-O" in cmd and proc.returncode != 0 and "requires root privileges" in combined.lower():
        cmd = [part for part in cmd if part != "-O"]
        skipped_os = True
        try:
            proc = _run_nmap_cmd(exe, cmd, timeout=timeout)
        except subprocess.TimeoutExpired:
            return NmapResult(target=target, ok=False, command=" ".join(cmd), error="timeout")
        except Exception as e:
            return NmapResult(target=target, ok=False, command=" ".join(cmd), error=str(e))

    result = NmapResult(
        target=target,
        ok=proc.returncode == 0,
        command=" ".join(cmd),
        stdout=proc.stdout or "",
        stderr=proc.stderr or "",
    )
    if skipped_os:
        note = "OS detection (-O) пропущен: нужны права администратора. Запустите ProcNetMon.bat от админа.\n"
        result.stdout = note + result.stdout
    _parse_output(result)
    if proc.returncode != 0 and not result.ports:
        result.error = (proc.stderr or proc.stdout or "nmap failed")[:500]
    return result


_COMMON_100 = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465,
    513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
    1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009,
    5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001,
    6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999,
    10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
)


def _port_list(spec: str) -> list[int]:
    if spec == "top-100":
        return list(_COMMON_100)
    if spec == "top-1000":
        return list(range(1, 1001))
    if spec == "all":
        return list(range(1, 65536))
    result: set[int] = set()
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                lo, hi = (int(x) for x in part.split("-", 1))
                result.update(range(max(1, lo), min(65535, hi) + 1))
            else:
                result.add(int(part))
        except ValueError:
            continue
    return sorted(p for p in result if 1 <= p <= 65535)


def _run_tcp_fallback(target: str, *, ports: str, timeout: int) -> NmapResult:
    """Dependency-free TCP connect scan used when nmap.exe is unavailable."""
    try:
        host = socket.gethostbyname(target)
    except OSError as ex:
        return NmapResult(target=target, ok=False, error=f"DNS: {ex}")
    port_list = _port_list(ports)
    if not port_list:
        return NmapResult(target=target, ok=False, error="invalid port list")

    per_port_timeout = min(0.6, max(0.15, timeout / max(len(port_list), 1) / 8))

    def probe(port: int) -> NmapPort | None:
        try:
            with socket.create_connection((host, port), timeout=per_port_timeout):
                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = ""
                return NmapPort(port, "tcp", "open", service=service)
        except OSError:
            return None

    opened: list[NmapPort] = []
    with ThreadPoolExecutor(max_workers=min(96, len(port_list))) as pool:
        futures = [pool.submit(probe, port) for port in port_list]
        for future in as_completed(futures, timeout=max(5, timeout)):
            found = future.result()
            if found:
                opened.append(found)

    opened.sort(key=lambda item: item.port)
    return NmapResult(
        target=target,
        ok=True,
        command=f"Python TCP connect fallback ({len(port_list)} ports) -> {host}",
        ports=opened,
        stdout=(
            "Bundled/system nmap.exe is not available; used the built-in TCP scanner. "
            "Run ProcNetMon.bat once with internet to auto-install Nmap (-sV/-O/NSE)."
        ),
    )


def _parse_output(result: NmapResult):
    text = result.stdout
    for line in text.splitlines():
        line = line.strip()
        m_os = re.search(r"OS details:\s*(.+)", line)
        if m_os:
            result.os_guess = m_os.group(1)
        m = re.match(
            r"(\d+)/(tcp|udp)\s+(open|closed|filtered)(?:\s+(\S+))?(?:\s+(.*))?",
            line,
        )
        if m:
            port, proto, state, svc, ver = m.groups()
            result.ports.append(NmapPort(
                int(port), proto, state,
                service=svc or "",
                version=(ver or "").strip(),
            ))
