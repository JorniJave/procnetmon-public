"""Windows process + TCP/UDP owner-PID tables."""
from __future__ import annotations

import ctypes
import os
import socket
import subprocess
from ctypes import wintypes as w
from pathlib import Path

AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1
ERROR_INSUFFICIENT_BUFFER = 122
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

iphlpapi = ctypes.WinDLL("iphlpapi")
kernel32 = ctypes.WinDLL("kernel32")

GetExtendedTcpTable = iphlpapi.GetExtendedTcpTable
GetExtendedTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.DWORD), w.BOOL, w.ULONG, ctypes.c_int, w.ULONG]
GetExtendedTcpTable.restype = w.DWORD
GetExtendedUdpTable = iphlpapi.GetExtendedUdpTable
GetExtendedUdpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.DWORD), w.BOOL, w.ULONG, ctypes.c_int, w.ULONG]
GetExtendedUdpTable.restype = w.DWORD
OpenProcess = kernel32.OpenProcess
OpenProcess.restype = w.HANDLE
OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
QueryFullProcessImageNameW = kernel32.QueryFullProcessImageNameW
QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
CloseHandle = kernel32.CloseHandle

TCP_STATES = {
    1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD",
    5: "ESTABLISHED", 6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT",
    9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB",
}

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 465: "smtps", 587: "submission",
    993: "imaps", 995: "pop3s", 1433: "mssql", 3306: "mysql", 3389: "rdp",
    5432: "postgres", 5672: "amqp", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
    27015: "steam", 27017: "mongodb", 7777: "game?", 27005: "srcds",
}


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", w.DWORD), ("dwLocalAddr", w.DWORD), ("dwLocalPort", w.DWORD),
        ("dwRemoteAddr", w.DWORD), ("dwRemotePort", w.DWORD), ("dwOwningPid", w.DWORD),
    ]


class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", w.DWORD), ("dwLocalPort", w.DWORD), ("dwOwningPid", w.DWORD),
    ]


class MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16), ("dwLocalScopeId", w.DWORD), ("dwLocalPort", w.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16), ("dwRemoteScopeId", w.DWORD), ("dwRemotePort", w.DWORD),
        ("dwState", w.DWORD), ("dwOwningPid", w.DWORD),
    ]


class MIB_UDP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16), ("dwLocalScopeId", w.DWORD),
        ("dwLocalPort", w.DWORD), ("dwOwningPid", w.DWORD),
    ]


class MIB_TCPROW(ctypes.Structure):
    _fields_ = [
        ("dwState", w.DWORD), ("dwLocalAddr", w.DWORD), ("dwLocalPort", w.DWORD),
        ("dwRemoteAddr", w.DWORD), ("dwRemotePort", w.DWORD),
    ]


MIB_TCP_STATE_DELETE_TCB = 12

SetTcpEntry = iphlpapi.SetTcpEntry
SetTcpEntry.argtypes = [ctypes.POINTER(MIB_TCPROW)]
SetTcpEntry.restype = w.DWORD


def ntohs_dword(p: int) -> int:
    return socket.ntohs(p & 0xFFFF)


def ipv4(dw: int) -> str:
    return ".".join(str(x) for x in dw.to_bytes(4, "little"))


def ipv6(buf) -> str:
    return socket.inet_ntop(socket.AF_INET6, bytes(buf))


def service_name(port: int) -> str:
    return SERVICES.get(port, "")


def proc_path(pid: int) -> str:
    if pid in (0, 4):
        return "System" if pid == 4 else "Idle"
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return ""
    try:
        size = w.DWORD(32768)
        buf = ctypes.create_unicode_buffer(32768)
        if QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
    finally:
        CloseHandle(h)
    return ""


def proc_name(pid: int) -> str:
    p = proc_path(pid)
    if not p:
        return f"pid:{pid}" if pid not in (0, 4) else ("System" if pid == 4 else "Idle")
    return Path(p).name


def enum_processes() -> list[tuple[int, str, int]]:
    class PE(ctypes.Structure):
        _fields_ = [
            ("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ProcessID", w.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)), ("th32ModuleID", w.DWORD),
            ("cntThreads", w.DWORD), ("th32ParentProcessID", w.DWORD),
            ("pcPriClassBase", ctypes.c_long), ("dwFlags", w.DWORD), ("szExeFile", w.WCHAR * 260),
        ]

    CreateToolhelp32Snapshot = kernel32.CreateToolhelp32Snapshot
    CreateToolhelp32Snapshot.restype = w.HANDLE
    snap = CreateToolhelp32Snapshot(0x2, 0)
    if snap in (0, w.HANDLE(-1).value, 0xFFFFFFFFFFFFFFFF):
        return []
    pe = PE()
    pe.dwSize = ctypes.sizeof(PE)
    out: list[tuple[int, str, int]] = []
    ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        out.append((int(pe.th32ProcessID), pe.szExeFile, int(pe.th32ParentProcessID)))
        ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
    CloseHandle(snap)
    out.sort(key=lambda x: x[1].lower())
    return out


def descendant_pids(root: int, procs: list[tuple[int, str, int]]) -> set[int]:
    kids = {root}
    changed = True
    while changed:
        changed = False
        for pid, _n, ppid in procs:
            if ppid in kids and pid not in kids:
                kids.add(pid)
                changed = True
    return kids


def resolve_shortcut(path: str | Path) -> Path:
    """Resolve a .lnk to its TargetPath (or return path unchanged)."""
    info = resolve_shortcut_info(path)
    return Path(info["target"]) if info.get("target") else Path(path).expanduser()


def resolve_shortcut_info(path: str | Path) -> dict[str, str]:
    """Resolve .lnk → {target, cwd, args}; non-.lnk returns {target: path}."""
    p = Path(path).expanduser()
    if p.suffix.lower() != ".lnk":
        return {"target": str(p), "cwd": "", "args": ""}
    try:
        ps = (
            "$s = (New-Object -ComObject WScript.Shell).CreateShortcut([string]$env:PNM_LNK); "
            "Write-Output ('TARGET=' + $s.TargetPath); "
            "Write-Output ('CWD=' + $s.WorkingDirectory); "
            "Write-Output ('ARGS=' + $s.Arguments)"
        )
        env = os.environ.copy()
        env["PNM_LNK"] = str(p.resolve())
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            env=env,
            stderr=subprocess.DEVNULL,
            timeout=8,
            text=True,
            encoding="utf-8",
            errors="replace",
        ).strip().splitlines()
        data: dict[str, str] = {"target": "", "cwd": "", "args": ""}
        for line in out:
            if line.startswith("TARGET="):
                data["target"] = line[7:].strip().strip('"')
            elif line.startswith("CWD="):
                data["cwd"] = line[4:].strip().strip('"')
            elif line.startswith("ARGS="):
                data["args"] = line[5:].strip()
        if data["target"]:
            return data
    except Exception:
        pass
    return {"target": str(p), "cwd": "", "args": ""}


def resolve_launch_target(path: str | Path) -> Path:
    """exe / bat / cmd / .lnk → real file to launch and classify."""
    p = Path(str(path).strip().strip('"')).expanduser()
    if p.suffix.lower() == ".lnk":
        p = resolve_shortcut(p)
    return p


def _table(fn, af, klass, row_t):
    size = w.DWORD(0)
    rc = fn(None, ctypes.byref(size), True, af, klass, 0)
    if rc not in (0, ERROR_INSUFFICIENT_BUFFER) or size.value == 0:
        return []
    buf = ctypes.create_string_buffer(size.value)
    rc = fn(buf, ctypes.byref(size), True, af, klass, 0)
    if rc != 0:
        return []
    count = ctypes.c_ulong.from_buffer_copy(buf, 0).value
    rows, offset = [], ctypes.sizeof(ctypes.c_ulong)
    for _ in range(count):
        if offset + ctypes.sizeof(row_t) > size.value:
            break
        rows.append(row_t.from_buffer_copy(buf, offset))
        offset += ctypes.sizeof(row_t)
    return rows


def snapshot_pid(pid: int) -> list[dict]:
    rows: list[dict] = []
    for r in _table(GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL, MIB_TCPROW_OWNER_PID):
        if r.dwOwningPid != pid:
            continue
        lp, rp = ntohs_dword(r.dwLocalPort), ntohs_dword(r.dwRemotePort)
        la, ra = ipv4(r.dwLocalAddr), ipv4(r.dwRemoteAddr)
        rows.append({
            "proto": "TCP", "local": f"{la}:{lp}", "remote": f"{ra}:{rp}",
            "lip": la, "lport": lp, "rip": ra, "rport": rp,
            "state": TCP_STATES.get(r.dwState, str(r.dwState)),
            "svc": service_name(rp) or service_name(lp),
            "key": f"T4|{la}|{lp}|{ra}|{rp}|{r.dwState}",
        })
    for r in _table(GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID):
        if r.dwOwningPid != pid:
            continue
        lp = ntohs_dword(r.dwLocalPort)
        la = ipv4(r.dwLocalAddr)
        rows.append({
            "proto": "UDP", "local": f"{la}:{lp}", "remote": "*:*",
            "lip": la, "lport": lp, "rip": "", "rport": 0,
            "state": "BOUND", "svc": service_name(lp),
            "key": f"U4|{la}|{lp}",
        })
    for r in _table(GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL, MIB_TCP6ROW_OWNER_PID):
        if r.dwOwningPid != pid:
            continue
        la, ra = ipv6(r.ucLocalAddr), ipv6(r.ucRemoteAddr)
        lp, rp = ntohs_dword(r.dwLocalPort), ntohs_dword(r.dwRemotePort)
        rows.append({
            "proto": "TCP6", "local": f"[{la}]:{lp}", "remote": f"[{ra}]:{rp}",
            "lip": la, "lport": lp, "rip": ra, "rport": rp,
            "state": TCP_STATES.get(r.dwState, str(r.dwState)),
            "svc": service_name(rp) or service_name(lp),
            "key": f"T6|{la}|{lp}|{ra}|{rp}|{r.dwState}",
        })
    for r in _table(GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID):
        if r.dwOwningPid != pid:
            continue
        la = ipv6(r.ucLocalAddr)
        lp = ntohs_dword(r.dwLocalPort)
        rows.append({
            "proto": "UDP6", "local": f"[{la}]:{lp}", "remote": "*:*",
            "lip": la, "lport": lp, "rip": "", "rport": 0,
            "state": "BOUND", "svc": service_name(lp),
            "key": f"U6|{la}|{lp}",
        })
    return rows


def ipv4_to_dw(addr: str) -> int:
    try:
        return int.from_bytes(socket.inet_aton(addr), "little")
    except OSError:
        return 0


def close_tcp_ipv4(*, lip: str, lport: int, rip: str, rport: int) -> tuple[bool, str]:
    """Best-effort SetTcpEntry(DELETE_TCB); needs elevation on many builds."""
    if not lip or not rip or not lport or not rport:
        return False, "incomplete endpoint"
    row = MIB_TCPROW()
    row.dwState = MIB_TCP_STATE_DELETE_TCB
    row.dwLocalAddr = ipv4_to_dw(lip)
    row.dwRemoteAddr = ipv4_to_dw(rip)
    row.dwLocalPort = socket.htons(int(lport) & 0xFFFF)
    row.dwRemotePort = socket.htons(int(rport) & 0xFFFF)
    rc = int(SetTcpEntry(ctypes.byref(row)))
    if rc == 0:
        return True, "closed"
    errors = {
        5: "access denied (run as Admin)",
        87: "invalid parameter",
    }
    return False, errors.get(rc, f"SetTcpEntry={rc}")


def snapshot_system_net(*, q: str = "", limit: int = 8000) -> list[dict]:
    """All local TCP/UDP endpoints (TCPView-style, owner PID)."""
    needle = (q or "").strip().lower()
    cap = min(max(int(limit or 8000), 1), 20_000)
    rows: list[dict] = []
    for r in _table(GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL, MIB_TCPROW_OWNER_PID):
        pid = int(r.dwOwningPid)
        lp, rp = ntohs_dword(r.dwLocalPort), ntohs_dword(r.dwRemotePort)
        la, ra = ipv4(r.dwLocalAddr), ipv4(r.dwRemoteAddr)
        row = {
            "pid": pid,
            "proc": proc_name(pid),
            "proto": "TCP",
            "local": f"{la}:{lp}",
            "remote": f"{ra}:{rp}",
            "lip": la,
            "lport": lp,
            "rip": ra,
            "rport": rp,
            "state": TCP_STATES.get(r.dwState, str(r.dwState)),
            "state_code": int(r.dwState),
            "svc": service_name(rp) or service_name(lp),
            "key": f"{pid}|T4|{la}|{lp}|{ra}|{rp}|{r.dwState}",
            "closable": bool(ra and ra not in ("0.0.0.0", "127.0.0.1") and lp and rp and r.dwState not in (2,)),
        }
        blob = f"{row['proc']} {row['local']} {row['remote']} {row['state']} {pid}".lower()
        if needle and needle not in blob:
            continue
        rows.append(row)
    for r in _table(GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID):
        pid = int(r.dwOwningPid)
        lp = ntohs_dword(r.dwLocalPort)
        la = ipv4(r.dwLocalAddr)
        row = {
            "pid": pid,
            "proc": proc_name(pid),
            "proto": "UDP",
            "local": f"{la}:{lp}",
            "remote": "*:*",
            "lip": la,
            "lport": lp,
            "rip": "",
            "rport": 0,
            "state": "BOUND",
            "state_code": 0,
            "svc": service_name(lp),
            "key": f"{pid}|U4|{la}|{lp}",
            "closable": False,
        }
        blob = f"{row['proc']} {row['local']} {row['state']} {pid}".lower()
        if needle and needle not in blob:
            continue
        rows.append(row)
    for r in _table(GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL, MIB_TCP6ROW_OWNER_PID):
        pid = int(r.dwOwningPid)
        la, ra = ipv6(r.ucLocalAddr), ipv6(r.ucRemoteAddr)
        lp, rp = ntohs_dword(r.dwLocalPort), ntohs_dword(r.dwRemotePort)
        row = {
            "pid": pid,
            "proc": proc_name(pid),
            "proto": "TCP6",
            "local": f"[{la}]:{lp}",
            "remote": f"[{ra}]:{rp}",
            "lip": la,
            "lport": lp,
            "rip": ra,
            "rport": rp,
            "state": TCP_STATES.get(r.dwState, str(r.dwState)),
            "state_code": int(r.dwState),
            "svc": service_name(rp) or service_name(lp),
            "key": f"{pid}|T6|{la}|{lp}|{ra}|{rp}|{r.dwState}",
            "closable": False,
        }
        blob = f"{row['proc']} {row['local']} {row['remote']} {row['state']} {pid}".lower()
        if needle and needle not in blob:
            continue
        rows.append(row)
    for r in _table(GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID):
        pid = int(r.dwOwningPid)
        la = ipv6(r.ucLocalAddr)
        lp = ntohs_dword(r.dwLocalPort)
        row = {
            "pid": pid,
            "proc": proc_name(pid),
            "proto": "UDP6",
            "local": f"[{la}]:{lp}",
            "remote": "*:*",
            "lip": la,
            "lport": lp,
            "rip": "",
            "rport": 0,
            "state": "BOUND",
            "state_code": 0,
            "svc": service_name(lp),
            "key": f"{pid}|U6|{la}|{lp}",
            "closable": False,
        }
        blob = f"{row['proc']} {row['local']} {row['state']} {pid}".lower()
        if needle and needle not in blob:
            continue
        rows.append(row)
    return rows[:cap]


def port_tuple_set(rows: list[dict]) -> set[tuple]:
    """Process-local ports only. Never put remote :443 into lport (that sucks in the whole PC)."""
    s = set()
    for r in rows:
        try:
            lp = int(r.get("lport") or 0)
        except (TypeError, ValueError):
            lp = 0
        if not lp:
            continue
        rip = r.get("rip") or ""
        try:
            rp = int(r.get("rport") or 0)
        except (TypeError, ValueError):
            rp = 0
        proto = str(r.get("proto") or "")
        if proto.startswith("TCP"):
            s.add(("TCP", lp, rip, rp))
        elif proto.startswith("UDP"):
            s.add(("UDP", lp, rip, rp))
    return s
