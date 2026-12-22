"""Windows process + TCP/UDP owner-PID tables."""
from __future__ import annotations

import ctypes


import socket


from ctypes import wintypes as w


AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1
ERROR_INSUFFICIENT_BUFFER = 122


iphlpapi = ctypes.WinDLL("iphlpapi")
kernel32 = ctypes.WinDLL("kernel32")
CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [w.HANDLE]
CloseHandle.restype = w.BOOL

GetExtendedTcpTable = iphlpapi.GetExtendedTcpTable
GetExtendedTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.DWORD), w.BOOL, w.ULONG, ctypes.c_int, w.ULONG]
GetExtendedTcpTable.restype = w.DWORD
GetExtendedUdpTable = iphlpapi.GetExtendedUdpTable
GetExtendedUdpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.DWORD), w.BOOL, w.ULONG, ctypes.c_int, w.ULONG]
GetExtendedUdpTable.restype = w.DWORD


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
