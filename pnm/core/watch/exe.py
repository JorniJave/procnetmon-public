"""Live-слежка за выбранным .exe: ETW (файл/реестр/DLL) + опрос модулей/окон.

Без хуков клавиатуры, буфера и инжекта. Нужны права администратора для ETW.
События: kind=fswatch, src=exe.
"""
from __future__ import annotations

import ctypes
import queue
import threading
import time
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)

SESSION = "ProcNetMonExe"
EVENT_TRACE_CONTROL_STOP = 1
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING = 0x10000000
WNODE_FLAG_TRACED_GUID = 0x00020000
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
TRACE_LEVEL_INFORMATION = 4
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MAX_PATH = 32768

GUID_KERNEL_FILE = "{edd08927-9cc4-4e65-b970-c2560fb5c289}"
GUID_KERNEL_PROCESS = "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}"
GUID_KERNEL_REGISTRY = "{70eb4f03-c1de-4f73-a051-33d13d00142b}"

FILE_IDS = {
    10: "name_create", 11: "name_delete", 12: "create", 13: "cleanup",
    14: "close", 15: "read", 16: "write", 17: "setinfo", 18: "delete",
    19: "rename", 20: "dir_enum", 25: "fsctl", 26: "dir_notify",
    27: "delete_path", 30: "rename_path", 32: "create_new_file",
}
PROC_IDS = {
    1: "proc_start", 2: "proc_stop", 3: "thread_start", 4: "thread_stop",
    5: "image_load", 6: "image_unload",
}
REG_IDS = {
    1: "reg_create", 2: "reg_open", 3: "reg_delete", 4: "reg_query",
    5: "reg_setvalue", 6: "reg_deletevalue", 7: "reg_queryvalue",
    8: "reg_enumkey", 9: "reg_enumvalue",
}

FILE_IMAGE_ACTIONS = frozenset({
    "name_create", "name_delete", "create", "create_new_file", "delete", "delete_path",
    "rename", "rename_path", "write", "image_load", "image_unload",
})


def etw_action_name(event_id: int) -> str:
    """Map kernel ETW opcode id → stable action name (for tests / API filters)."""
    eid = int(event_id)
    return (
        FILE_IDS.get(eid)
        or PROC_IDS.get(eid)
        or REG_IDS.get(eid)
        or f"evt_{eid}"
    )


def is_file_image_activity(action: str) -> bool:
    a = (action or "").strip().lower()
    return a in FILE_IMAGE_ACTIONS or a.startswith("reg_")

NOISE_SUB = (
    r"\windows\prefetch",
    r"\windows\csc",
    r"\windows\servicing",
    r"$recycle.bin",
    r"\windows\system32\winevt",
)


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_str(cls, s: str) -> "GUID":
        s = s.strip("{}")
        p = s.split("-")
        g = cls()
        g.Data1 = int(p[0], 16)
        g.Data2 = int(p[1], 16)
        g.Data3 = int(p[2], 16)
        rest = p[3] + p[4]
        for i in range(8):
            g.Data4[i] = int(rest[i * 2:i * 2 + 2], 16)
        return g


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", ctypes.c_ulong),
        ("ProviderId", ctypes.c_ulong),
        ("HistoricalContext", ctypes.c_uint64),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", GUID),
        ("ClientContext", ctypes.c_ulong),
        ("Flags", ctypes.c_ulong),
    ]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", WNODE_HEADER),
        ("BufferSize", ctypes.c_ulong),
        ("MinimumBuffers", ctypes.c_ulong),
        ("MaximumBuffers", ctypes.c_ulong),
        ("MaximumFileSize", ctypes.c_ulong),
        ("LogFileMode", ctypes.c_ulong),
        ("FlushTimer", ctypes.c_ulong),
        ("EnableFlags", ctypes.c_ulong),
        ("AgeLimit", ctypes.c_long),
        ("NumberOfBuffers", ctypes.c_ulong),
        ("FreeBuffers", ctypes.c_ulong),
        ("EventsLost", ctypes.c_ulong),
        ("BuffersWritten", ctypes.c_ulong),
        ("LogBuffersLost", ctypes.c_ulong),
        ("RealTimeBuffersLost", ctypes.c_ulong),
        ("LoggerThreadId", ctypes.c_void_p),
        ("LogFileNameOffset", ctypes.c_ulong),
        ("LoggerNameOffset", ctypes.c_ulong),
    ]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Id", ctypes.c_ushort),
        ("Version", ctypes.c_ubyte),
        ("Channel", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Opcode", ctypes.c_ubyte),
        ("Task", ctypes.c_ushort),
        ("Keyword", ctypes.c_uint64),
    ]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_ushort),
        ("HeaderType", ctypes.c_ushort),
        ("Flags", ctypes.c_ushort),
        ("EventProperty", ctypes.c_ushort),
        ("ThreadId", ctypes.c_ulong),
        ("ProcessId", ctypes.c_ulong),
        ("TimeStamp", ctypes.c_int64),
        ("ProviderId", GUID),
        ("EventDescriptor", EVENT_DESCRIPTOR),
        ("ProcessorTime", ctypes.c_uint64),
        ("ActivityId", GUID),
    ]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("ProcessorNumber", ctypes.c_ubyte),
        ("Alignment", ctypes.c_ubyte),
        ("LoggerId", ctypes.c_ushort),
    ]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", EVENT_HEADER),
        ("BufferContext", ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", ctypes.c_ushort),
        ("UserDataLength", ctypes.c_ushort),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))
BUFFER_CALLBACK = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)


class EVENT_TRACE_LOGFILE(ctypes.Structure):
    _fields_ = [
        ("LogFileName", wintypes.LPWSTR),
        ("LoggerName", wintypes.LPWSTR),
        ("CurrentTime", ctypes.c_int64),
        ("BuffersRead", ctypes.c_ulong),
        ("ProcessTraceMode", ctypes.c_ulong),
        ("CurrentEvent", ctypes.c_byte * 104),
        ("LogfileHeader", ctypes.c_byte * 280),
        ("BufferCallback", BUFFER_CALLBACK),
        ("BufferSize", ctypes.c_ulong),
        ("Filled", ctypes.c_ulong),
        ("EventsLost", ctypes.c_ulong),
        ("EventRecordCallback", EVENT_RECORD_CALLBACK),
        ("IsKernelTrace", ctypes.c_ulong),
        ("Context", ctypes.c_void_p),
    ]


def _props_buf(name: str):
    extra = (len(name) + 1) * 2 + 16
    size = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + extra
    raw = ctypes.create_string_buffer(size)
    props = EVENT_TRACE_PROPERTIES.from_buffer(raw)
    props.Wnode.BufferSize = size
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    props.Wnode.ClientContext = 1
    props.BufferSize = 64
    props.MinimumBuffers = 4
    props.MaximumBuffers = 64
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING
    props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    ctypes.memmove(
        ctypes.addressof(raw) + props.LoggerNameOffset,
        ctypes.create_unicode_buffer(name),
        (len(name) + 1) * 2,
    )
    return raw, props


def _utf16_paths(data: bytes) -> list[str]:
    out: list[str] = []
    i, n = 0, len(data)
    while i + 8 <= n:
        chars = []
        j = i
        while j + 2 <= n:
            lo, hi = data[j], data[j + 1]
            if lo == 0 and hi == 0:
                break
            if hi == 0 and 32 <= lo < 127:
                chars.append(chr(lo))
            elif hi != 0:
                try:
                    chars.append(bytes((lo, hi)).decode("utf-16le"))
                except Exception:
                    break
            else:
                break
            j += 2
        s = "".join(chars)
        if len(s) >= 4 and (
            s.startswith("\\") or (len(s) > 2 and s[1] == ":")
            or "REGISTRY" in s.upper() or "\\" in s
        ):
            out.append(s)
            i = j + 2
        else:
            i += 2
    seen = set()
    uniq = []
    for s in out:
        k = s.lower()
        if k not in seen:
            seen.add(k)
            uniq.append(s)
    return uniq[:4]


def _noisy(path: str) -> bool:
    low = path.lower().replace("/", "\\")
    return any(x in low for x in NOISE_SUB)


advapi32.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.LPCWSTR, ctypes.c_void_p]
advapi32.StartTraceW.restype = ctypes.c_ulong
advapi32.EnableTraceEx2.argtypes = [
    ctypes.c_uint64, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ubyte,
    ctypes.c_uint64, ctypes.c_uint64, ctypes.c_ulong, ctypes.c_void_p,
]
advapi32.EnableTraceEx2.restype = ctypes.c_ulong
advapi32.ControlTraceW.argtypes = [ctypes.c_uint64, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_ulong]
advapi32.ControlTraceW.restype = ctypes.c_ulong
advapi32.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILE)]
advapi32.OpenTraceW.restype = ctypes.c_uint64
advapi32.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
advapi32.ProcessTrace.restype = ctypes.c_ulong
advapi32.CloseTrace.argtypes = [ctypes.c_uint64]
advapi32.CloseTrace.restype = ctypes.c_ulong


class ExeActionWatch:
    def __init__(self, out_q: queue.Queue, pids_fn, hide_noise=True, hide_threads=True):
        self.out_q = out_q
        self.pids_fn = pids_fn
        self.hide_noise = hide_noise
        self.hide_threads = hide_threads
        self._stop = threading.Event()
        self._trace = ctypes.c_uint64(0)
        self.running = False
        self._mods: dict[int, set[str]] = {}
        self._windows: dict[int, str] = {}
        self._cb = None
        self._buf_cb = None
        self._logfile = None
        self._dropped = 0
        self._last_emit = 0.0
        self._burst = 0

    def start(self):
        if self.running:
            return
        self._stop.clear()
        self.running = True
        threading.Thread(target=self._etw_loop, daemon=True, name="exe-etw").start()
        threading.Thread(target=self._poll_loop, daemon=True, name="exe-poll").start()
        self.out_q.put({
            "kind": "fswatch", "src": "exe", "action": "watch",
            "path": "", "detail": "ETW+модули+окна  (нужен Admin)", "ts": time.time(),
        })

    def stop(self):
        self.running = False
        self._stop.set()
        try:
            raw, props = _props_buf(SESSION)
            advapi32.ControlTraceW(0, SESSION, ctypes.byref(props), EVENT_TRACE_CONTROL_STOP)
        except Exception:
            pass
        if self._trace and self._trace.value not in (0, INVALID_PROCESSTRACE_HANDLE):
            try:
                advapi32.CloseTrace(self._trace)
            except Exception:
                pass

    def _emit(self, action: str, path: str, detail: str, pid: int = 0):
        if self.hide_noise and path and _noisy(path):
            return
        now = time.time()
        if now - self._last_emit < 0.05:
            self._burst += 1
            if self._burst > 80:
                self._dropped += 1
                if self._dropped % 200 == 1:
                    self.out_q.put({
                        "kind": "fswatch", "src": "exe", "action": "drop",
                        "path": "", "detail": f"отброшено {self._dropped} (слишком часто)",
                        "ts": now,
                    })
                return
        else:
            self._burst = 0
            self._last_emit = now
        self.out_q.put({
            "kind": "fswatch", "src": "exe", "action": action,
            "path": path or "", "detail": (detail + (f"  pid={pid}" if pid else ""))[:400],
            "ts": now,
        })

    def _on_event(self, rec_ptr):
        if self._stop.is_set() or not rec_ptr:
            return
        rec = rec_ptr.contents
        pid = int(rec.EventHeader.ProcessId)
        try:
            want = self.pids_fn() or set()
        except Exception:
            want = set()
        if want and pid not in want and pid != 0xFFFFFFFF:
            return
        eid = int(rec.EventHeader.EventDescriptor.Id)
        action = FILE_IDS.get(eid) or PROC_IDS.get(eid) or REG_IDS.get(eid) or f"evt_{eid}"
        if self.hide_threads and action in ("thread_start", "thread_stop"):
            return
        path = ""
        extra = ""
        ud_len = int(rec.UserDataLength)
        if rec.UserData and ud_len > 0:
            buf = ctypes.string_at(rec.UserData, min(ud_len, 4096))
            paths = _utf16_paths(buf)
            path = paths[0] if paths else ""
            extra = " | ".join(paths[1:3])
        if action == "read" and self.hide_noise:
            low = path.lower().replace("/", "\\")
            if low.endswith((".dll", ".sys", ".mui", ".nls", ".exe")) and "\\windows\\" in low:
                return
        self._emit(action, path, extra, pid)

    def _etw_loop(self):
        try:
            raw, props = _props_buf(SESSION)
            advapi32.ControlTraceW(0, SESSION, ctypes.byref(props), EVENT_TRACE_CONTROL_STOP)
            time.sleep(0.15)
        except Exception:
            pass
        raw, props = _props_buf(SESSION)
        h = ctypes.c_uint64(0)
        rc = advapi32.StartTraceW(ctypes.byref(h), SESSION, ctypes.byref(props))
        if rc != 0:
            self._emit("error", "", f"StartTraceW={rc} (запусти ProcNetMon от Admin)")
            return
        for gs in (GUID_KERNEL_FILE, GUID_KERNEL_PROCESS, GUID_KERNEL_REGISTRY):
            g = GUID.from_str(gs)
            er = advapi32.EnableTraceEx2(
                h, ctypes.byref(g), EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION, ctypes.c_uint64(0xFFFFFFFFFFFFFFFF),
                0, 0, None,
            )
            if er != 0:
                self._emit("error", gs, f"EnableTraceEx2={er}")

        self._cb = EVENT_RECORD_CALLBACK(self._on_event)
        self._buf_cb = BUFFER_CALLBACK(lambda *_: 1)
        lf = EVENT_TRACE_LOGFILE()
        ctypes.memset(ctypes.byref(lf), 0, ctypes.sizeof(lf))
        name_buf = ctypes.create_unicode_buffer(SESSION)
        lf.LoggerName = ctypes.cast(name_buf, wintypes.LPWSTR)
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        lf.EventRecordCallback = self._cb
        lf.BufferCallback = self._buf_cb
        self._logfile = (lf, name_buf)
        th = advapi32.OpenTraceW(ctypes.byref(lf))
        self._trace = ctypes.c_uint64(th)
        if th in (0, INVALID_PROCESSTRACE_HANDLE, 0xFFFFFFFF):
            self._emit("error", "", f"OpenTraceW={th} last={ctypes.get_last_error()}")
            return
        arr = (ctypes.c_uint64 * 1)(th)
        advapi32.ProcessTrace(arr, 1, None, None)

    def _poll_loop(self):
        while not self._stop.wait(0.7):
            try:
                pids = set(self.pids_fn() or [])
            except Exception:
                pids = set()
            if not pids:
                continue
            for pid in list(pids):
                self._poll_modules(pid)
                self._poll_windows(pid)

    def _poll_modules(self, pid: int):
        h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h:
            return
        try:
            arr = (ctypes.c_void_p * 1024)()
            need = ctypes.c_ulong()
            if not psapi.EnumProcessModules(h, ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(need)):
                return
            n = min(int(need.value) // ctypes.sizeof(ctypes.c_void_p), 1024)
            names: set[str] = set()
            buf = ctypes.create_unicode_buffer(MAX_PATH)
            for i in range(n):
                if not arr[i]:
                    continue
                psapi.GetModuleFileNameExW(h, arr[i], buf, MAX_PATH)
                names.add(buf.value)
            prev = self._mods.get(pid, set())
            if not prev:
                self._mods[pid] = names
                self._emit("modules", "", f"{len(names)} DLL", pid)
                return
            for m in sorted(names - prev):
                self._emit("image_load", m, "poll", pid)
            self._mods[pid] = names
        finally:
            kernel32.CloseHandle(h)

    def _poll_windows(self, pid: int):
        found: list[str] = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def cb(hwnd, _lp):
            tid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(tid))
            if int(tid.value) != pid:
                return True
            if not user32.IsWindowVisible(hwnd):
                return True
            n = user32.GetWindowTextLengthW(hwnd)
            if n <= 0:
                return True
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            t = buf.value.strip()
            if t:
                found.append(t)
            return True

        user32.EnumWindows(cb, 0)
        title = " | ".join(found[:4])
        old = self._windows.get(pid, "")
        if title and title != old:
            self._windows[pid] = title
            self._emit("window", title, "заголовок окна", pid)


kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
psapi.EnumProcessModules.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
psapi.EnumProcessModules.restype = wintypes.BOOL
psapi.GetModuleFileNameExW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.LPWSTR, ctypes.c_ulong]
psapi.GetModuleFileNameExW.restype = ctypes.c_ulong
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD
user32.IsWindowVisible.argtypes = [wintypes.HWND]
user32.IsWindowVisible.restype = wintypes.BOOL
user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
user32.GetWindowTextLengthW.restype = ctypes.c_int
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
