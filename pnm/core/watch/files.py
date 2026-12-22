"""Наблюдение за папками, реестром и процессом (без хуков клавиатуры/буфера).

События кладутся в очередь: kind=fswatch.
Live-превью текстовых файлов (.txt/.json/.log/…) — отдельно, по запросу GUI.
"""
from __future__ import annotations

import ctypes
import json
import os
import queue
import threading
import time
import winreg
from ctypes import wintypes
from datetime import datetime
from pathlib import Path

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

FILE_LIST_DIRECTORY = 0x0001
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_NOTIFY_CHANGE_FILE_NAME = 0x00000001
FILE_NOTIFY_CHANGE_DIR_NAME = 0x00000002
FILE_NOTIFY_CHANGE_ATTRIBUTES = 0x00000004
FILE_NOTIFY_CHANGE_SIZE = 0x00000008
FILE_NOTIFY_CHANGE_LAST_WRITE = 0x00000010
FILE_NOTIFY_CHANGE_CREATION = 0x00000040
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

FILE_ACTION = {
    1: "created",
    2: "deleted",
    3: "modified",
    4: "renamed_from",
    5: "renamed_to",
}

WATCH_FILTER = (
    FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_ATTRIBUTES
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_CREATION
)

TEXT_EXTS = {
    ".txt", ".json", ".log", ".xml", ".ini", ".cfg", ".csv", ".md",
    ".yml", ".yaml", ".conf", ".prefs", ".jsonl", ".html", ".htm",
    ".css", ".js", ".py", ".cs", ".bat", ".ps1", ".toml", ".env",
}

MAX_PREVIEW = 512 * 1024
MAX_LOAD = 2 * 1024 * 1024

kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.ReadDirectoryChangesW.argtypes = [
    wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, wintypes.BOOL,
    wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID, wintypes.LPVOID,
]
kernel32.ReadDirectoryChangesW.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
kernel32.CancelIoEx.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE


def is_text_path(path: str | Path) -> bool:
    suf = Path(path).suffix.lower()
    if suf in TEXT_EXTS:
        return True
    name = Path(path).name.lower()
    return name in ("prefs", "player.log", "output_log.txt")


def format_file_preview(path: str | Path, pretty_json: bool = True) -> tuple[str, str]:
    """Возвращает (заголовок, текст). Бинарь — короткий hex, не дамп всего файла."""
    p = Path(path)
    if not p.exists():
        return f"{p}  (нет на диске)", ""
    try:
        st = p.stat()
    except OSError as e:
        return f"{p}  ({e})", ""
    hdr = f"{p}   {st.st_size} B   mtime {datetime.fromtimestamp(st.st_mtime):%H:%M:%S}"
    if st.st_size > MAX_LOAD:
        hdr += f"  (большой файл — хвост {MAX_PREVIEW // 1024} КБ)"
    try:
        if st.st_size <= MAX_LOAD:
            raw = p.read_bytes()
        else:
            with p.open("rb") as f:
                f.seek(-MAX_PREVIEW, os.SEEK_END)
                raw = f.read()
            hdr += "\n…показан только хвост"
    except OSError as e:
        return hdr, f"не прочиталось: {e}"
    if not raw:
        return hdr, "(пусто)"
    sample = raw[:800]
    nul = sample.count(b"\x00")
    if nul > 8 and not is_text_path(p):
        hx = " ".join(f"{b:02X}" for b in raw[:256])
        return hdr + "  [binary]", hx + (" …" if len(raw) > 256 else "")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", "replace")
    if pretty_json:
        s = text.strip()
        if s[:1] in "{[":
            try:
                obj = json.loads(s)
                text = json.dumps(obj, ensure_ascii=False, indent=2)
                hdr += "  [JSON pretty]"
            except Exception:
                pass
    return hdr, text


class _DirThread(threading.Thread):
    def __init__(self, root: Path, out_q: queue.Queue, stop: threading.Event):
        super().__init__(daemon=True, name=f"fsw:{root.name}")
        self.root = root
        self.out_q = out_q
        self.stop = stop
        self.handle = None

    def run(self):
        path = str(self.root)
        h = kernel32.CreateFileW(
            path,
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if h == INVALID_HANDLE_VALUE or not h:
            self.out_q.put({
                "kind": "fswatch", "src": "fs", "action": "error",
                "path": path, "detail": f"CreateFileW err={ctypes.get_last_error()}",
            })
            return
        self.handle = h
        buf = ctypes.create_string_buffer(64 * 1024)
        nbytes = wintypes.DWORD(0)
        try:
            while not self.stop.is_set():
                ok = kernel32.ReadDirectoryChangesW(
                    h, buf, len(buf), True, WATCH_FILTER,
                    ctypes.byref(nbytes), None, None,
                )
                if self.stop.is_set():
                    break
                if not ok:
                    err = ctypes.get_last_error()
                    if err in (995, 6):  # cancelled / invalid handle
                        break
                    self.out_q.put({
                        "kind": "fswatch", "src": "fs", "action": "error",
                        "path": path, "detail": f"ReadDirectoryChangesW err={err}",
                    })
                    time.sleep(0.4)
                    continue
                self._parse(buf.raw, nbytes.value)
        finally:
            try:
                kernel32.CloseHandle(h)
            except Exception:
                pass
            self.handle = None

    def _parse(self, data: bytes, n: int):
        off = 0
        while off + 12 <= n:
            next_off = int.from_bytes(data[off:off + 4], "little")
            action = int.from_bytes(data[off + 4:off + 8], "little")
            namelen = int.from_bytes(data[off + 8:off + 12], "little")
            name = data[off + 12:off + 12 + namelen].decode("utf-16le", "replace")
            full = str(self.root / name)
            self.out_q.put({
                "kind": "fswatch",
                "src": "fs",
                "action": FILE_ACTION.get(action, str(action)),
                "path": full,
                "rel": name.replace("\\", "/"),
                "root": str(self.root),
                "ts": time.time(),
            })
            if next_off == 0:
                break
            off += next_off

    def cancel(self):
        if self.handle:
            try:
                kernel32.CancelIoEx(self.handle, None)
            except Exception:
                pass


class _RegThread(threading.Thread):
    def __init__(self, hive: int, subkey: str, out_q: queue.Queue, stop: threading.Event, interval=0.6):
        super().__init__(daemon=True, name=f"reg:{subkey[-24:]}")
        self.hive = hive
        self.subkey = subkey
        self.out_q = out_q
        self.stop = stop
        self.interval = interval
        self._prev: dict[str, str] = {}

    def _snap(self) -> dict[str, str]:
        out: dict[str, str] = {}
        try:
            key = winreg.OpenKey(self.hive, self.subkey, 0, winreg.KEY_READ)
        except OSError:
            return out
        try:
            i = 0
            while True:
                try:
                    name, val, typ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                if isinstance(val, bytes):
                    s = val.decode("utf-8", "replace").rstrip("\x00")
                    if len(s) > 180:
                        s = s[:180] + "…"
                    out[name] = s
                else:
                    out[name] = str(val)
        finally:
            winreg.CloseKey(key)
        return out

    def run(self):
        self._prev = self._snap()
        self.out_q.put({
            "kind": "fswatch", "src": "reg", "action": "watch",
            "path": self.subkey, "detail": f"ключей {len(self._prev)}",
            "ts": time.time(),
        })
        while not self.stop.wait(self.interval):
            cur = self._snap()
            if cur == self._prev:
                continue
            old, new = self._prev, cur
            self._prev = cur
            for k in sorted(set(old) | set(new)):
                a, b = old.get(k), new.get(k)
                if a == b:
                    continue
                if a is None:
                    act, detail = "created", f"{k} = {b}"
                elif b is None:
                    act, detail = "deleted", k
                else:
                    act, detail = "modified", f"{k}: {a} → {b}"
                self.out_q.put({
                    "kind": "fswatch", "src": "reg", "action": act,
                    "path": self.subkey, "detail": detail, "ts": time.time(),
                })


class _ProcThread(threading.Thread):
    """Лёгкий опрос PID: память/потоки, появление/исчезновение детей — без инжекта."""

    def __init__(self, pid_fn, out_q: queue.Queue, stop: threading.Event, interval=1.0):
        super().__init__(daemon=True, name="proc-watch")
        self.pid_fn = pid_fn
        self.out_q = out_q
        self.stop = stop
        self.interval = interval
        self._seen: set[int] = set()
        self._last_ws = 0

    def run(self):
        while not self.stop.wait(self.interval):
            try:
                from pnm.core.net.win import descendant_pids, enum_processes
            except Exception:
                continue
            root = self.pid_fn()
            if not root:
                self._seen = set()
                continue
            procs = enum_processes()
            tree = descendant_pids(root, procs) or {root}
            by = {p: n for p, n, _pp in procs}
            live = {p for p in tree if p in by}
            born = live - self._seen
            dead = self._seen - live
            for p in sorted(born):
                self.out_q.put({
                    "kind": "fswatch", "src": "proc", "action": "start",
                    "path": by.get(p, "?"), "detail": f"pid={p}", "ts": time.time(),
                })
            for p in sorted(dead):
                self.out_q.put({
                    "kind": "fswatch", "src": "proc", "action": "exit",
                    "path": str(p), "detail": f"pid={p}", "ts": time.time(),
                })
            self._seen = live
            ws = _working_set(root)
            if ws and abs(ws - self._last_ws) > 8 * 1024 * 1024 and self._last_ws:
                self.out_q.put({
                    "kind": "fswatch", "src": "proc", "action": "memory",
                    "path": by.get(root, "?"),
                    "detail": f"WS {self._last_ws // 1048576}→{ws // 1048576} МБ  pid={root}",
                    "ts": time.time(),
                })
            if ws:
                self._last_ws = ws


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _working_set(pid: int) -> int:
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return 0
    try:
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        ok = psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
        return int(pmc.WorkingSetSize) if ok else 0
    except Exception:
        return 0
    finally:
        kernel32.CloseHandle(h)


class FileWatchHub:
    def __init__(self, out_q: queue.Queue, pid_fn=None):
        self.out_q = out_q
        self.pid_fn = pid_fn or (lambda: None)
        self.stop = threading.Event()
        self.dir_paths: dict[str, Path] = {}
        self.reg_keys: dict[str, tuple[int, str]] = {}
        self.dirs: dict[str, _DirThread] = {}
        self.regs: dict[str, _RegThread] = {}
        self._proc: _ProcThread | None = None
        self.running = False

    def start(self):
        if self.running:
            return
        self.stop = threading.Event()
        self.running = True
        self.dirs.clear()
        self.regs.clear()
        for key, p in self.dir_paths.items():
            t = _DirThread(p, self.out_q, self.stop)
            self.dirs[key] = t
            t.start()
        for key, (hive, sub) in self.reg_keys.items():
            t = _RegThread(hive, sub, self.out_q, self.stop)
            self.regs[key] = t
            t.start()
        self._proc = _ProcThread(self.pid_fn, self.out_q, self.stop)
        self._proc.start()
        self.out_q.put({
            "kind": "fswatch", "src": "hub", "action": "start",
            "path": "", "detail": f"папок {len(self.dir_paths)}  реестр {len(self.reg_keys)}",
            "ts": time.time(),
        })

    def stop_all(self):
        self.running = False
        self.stop.set()
        for t in list(self.dirs.values()):
            t.cancel()
        self.dirs.clear()
        self.regs.clear()
        self._proc = None
        self.out_q.put({
            "kind": "fswatch", "src": "hub", "action": "stop",
            "path": "", "detail": "", "ts": time.time(),
        })

    def add_dir(self, path: str | Path) -> str:
        p = Path(path).expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(str(p))
        key = str(p).lower()
        if key in self.dir_paths:
            return str(p)
        self.dir_paths[key] = p
        if self.running:
            t = _DirThread(p, self.out_q, self.stop)
            self.dirs[key] = t
            t.start()
        self.out_q.put({
            "kind": "fswatch", "src": "hub", "action": "add_dir",
            "path": str(p), "detail": "recursive", "ts": time.time(),
        })
        return str(p)

    def add_reg(self, subkey: str, hive: int = winreg.HKEY_CURRENT_USER) -> str:
        key = subkey.lower()
        if key in self.reg_keys:
            return subkey
        self.reg_keys[key] = (hive, subkey)
        if self.running:
            t = _RegThread(hive, subkey, self.out_q, self.stop)
            self.regs[key] = t
            t.start()
        self.out_q.put({
            "kind": "fswatch", "src": "hub", "action": "add_reg",
            "path": subkey, "detail": "", "ts": time.time(),
        })
        return subkey

    def watched_dirs(self) -> list[str]:
        return [str(p) for p in self.dir_paths.values()]
