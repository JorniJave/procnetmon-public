"""Win32 CF_UNICODETEXT clipboard. Tk's clipboard dies after another app copies."""
from __future__ import annotations

import ctypes
import time
from ctypes import wintypes

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

OpenClipboard = user32.OpenClipboard
OpenClipboard.argtypes = [wintypes.HWND]
OpenClipboard.restype = wintypes.BOOL
CloseClipboard = user32.CloseClipboard
CloseClipboard.restype = wintypes.BOOL
EmptyClipboard = user32.EmptyClipboard
EmptyClipboard.restype = wintypes.BOOL
SetClipboardData = user32.SetClipboardData
SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
SetClipboardData.restype = wintypes.HANDLE
GetClipboardData = user32.GetClipboardData
GetClipboardData.argtypes = [wintypes.UINT]
GetClipboardData.restype = wintypes.HANDLE
GlobalAlloc = kernel32.GlobalAlloc
GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
GlobalAlloc.restype = wintypes.HGLOBAL
GlobalLock = kernel32.GlobalLock
GlobalLock.argtypes = [wintypes.HGLOBAL]
GlobalLock.restype = ctypes.c_void_p
GlobalUnlock = kernel32.GlobalUnlock
GlobalUnlock.argtypes = [wintypes.HGLOBAL]
GlobalFree = kernel32.GlobalFree
GlobalFree.argtypes = [wintypes.HGLOBAL]
GlobalSize = kernel32.GlobalSize
GlobalSize.argtypes = [wintypes.HGLOBAL]
GlobalSize.restype = ctypes.c_size_t


def _open() -> bool:
    for _ in range(25):
        if OpenClipboard(None):
            return True
        time.sleep(0.02)
    return False


def set_text(text: str) -> bool:
    data = ("" if text is None else str(text)).encode("utf-16-le") + b"\x00\x00"
    if not _open():
        return False
    try:
        EmptyClipboard()
        h = GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not h:
            return False
        ptr = GlobalLock(h)
        if not ptr:
            GlobalFree(h)
            return False
        ctypes.memmove(ptr, data, len(data))
        GlobalUnlock(h)
        if not SetClipboardData(CF_UNICODETEXT, h):
            GlobalFree(h)
            return False
        return True
    finally:
        CloseClipboard()


def get_text() -> str:
    if not _open():
        return ""
    try:
        h = GetClipboardData(CF_UNICODETEXT)
        if not h:
            return ""
        ptr = GlobalLock(h)
        if not ptr:
            return ""
        try:
            n = GlobalSize(h)
            raw = ctypes.string_at(ptr, n)
            return raw.decode("utf-16-le", "replace").rstrip("\x00")
        finally:
            GlobalUnlock(h)
    finally:
        CloseClipboard()
