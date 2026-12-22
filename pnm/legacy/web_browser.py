"""Embedded browser for Web Lab — tkwry / WebView2."""
from __future__ import annotations

import ctypes
import tkinter as tk
from tkinter import ttk
from typing import Callable

LogCb = Callable[[str], None]
NavCb = Callable[[str], None]

_TKWryWebView = None
_TKWryError = ""
try:
    from tkwry import WebView as _TkwryWV

    _TkwryWebView = _TkwryWV
except Exception as _e:
    _TKWryError = str(_e)

_SWP_FLAGS = 0x0001 | 0x0002 | 0x0010  # NOSIZE | NOMOVE | NOACTIVATE
HWND_TOP = 0


def _hwnd(widget: tk.Misc) -> int:
    try:
        widget.update_idletasks()
        return int(widget.winfo_id())
    except tk.TclError:
        return 0


def _raise_hwnd(hwnd: int):
    if not hwnd:
        return
    try:
        ctypes.windll.user32.SetWindowPos(hwnd, HWND_TOP, 0, 0, 0, 0, _SWP_FLAGS)
    except Exception:
        pass


class BrowserPanel(ttk.Frame):
    """WebView host only. URL bar lives OUTSIDE (sibling) so native HWND cannot cover it."""

    def __init__(
        self,
        parent,
        url_var: tk.StringVar | None = None,
        on_navigate: NavCb | None = None,
        on_log: LogCb | None = None,
        **kw,
    ):
        super().__init__(parent, **kw)
        self.url_var = url_var or tk.StringVar(value="https://example.com")
        self._on_navigate = on_navigate or (lambda _u: None)
        self._on_log = on_log or (lambda _m: None)
        self._wv = None
        self._native_ready = False
        self._init_started = False
        self._init_failed = False
        self._pending_url = ""
        self._sync_after: str | None = None
        self._chrome_hwnd = 0
        self._build()

    def _log(self, msg: str):
        try:
            self._on_log(msg)
        except Exception:
            pass

    def _build(self):
        self.host = tk.Frame(self, bg="#e8e8e8", highlightthickness=1, highlightbackground="#888")
        self.host.pack(fill="both", expand=True)

        self.placeholder = tk.Label(
            self.host,
            text="Введи URL в строке выше и нажми Go\n\n(браузер создаётся при первом Go)",
            bg="#e8e8e8",
            fg="#333",
            font=("Segoe UI", 11),
            justify="center",
        )
        self.placeholder.place(relx=0.5, rely=0.5, anchor="center")

        self.host.bind("<Configure>", self._on_configure)

        if not _TkwryWebView:
            self._show_error(
                f"tkwry не установлен.\n\n{_TKWryError}\n\nЗапусти ProcNetMon.bat"
            )

    def set_chrome_hwnd(self, widget: tk.Misc | None):
        """Call with URL-bar frame so it stays above WebView2 HWND."""
        self._chrome_hwnd = _hwnd(widget) if widget else 0
        self._raise_chrome()

    def _raise_chrome(self):
        if self._chrome_hwnd:
            _raise_hwnd(self._chrome_hwnd)

    def _show_error(self, text: str):
        self._init_failed = True
        self.placeholder.place_forget()
        tx = tk.Label(self.host, text=text, bg="#fff0f0", fg="#900", wraplength=420, justify="left")
        tx.pack(fill="both", expand=True, padx=12, pady=12)

    def _on_configure(self, _evt=None):
        if not self._wv or not self._native_ready:
            return
        if self._sync_after:
            try:
                self.after_cancel(self._sync_after)
            except tk.TclError:
                pass
        self._sync_after = self.after(120, self._debounced_sync)

    def _debounced_sync(self):
        self._sync_after = None
        if self._wv and self._native_ready:
            try:
                self._wv.sync_bounds()
                self._raise_chrome()
            except Exception:
                pass

    def _ensure_browser(self):
        if self._init_started or self._init_failed or not _TkwryWebView:
            return
        if self.host.winfo_width() < 60 or self.host.winfo_height() < 60:
            self.after(150, self._ensure_browser)
            return
        self._init_started = True
        try:
            self.placeholder.place_forget()
            self._wv = _TkwryWebView(
                self.host,
                url=None,
                focused=False,
                background_color=(255, 255, 255, 255),
            )
            self._poll_ready()
            self._log("WebView2 starting…")
        except Exception as e:
            self._init_failed = True
            self._show_error(f"Browser init error:\n{e}")

    def _poll_ready(self, n: int = 0):
        if self._init_failed or not self._wv:
            return
        try:
            if getattr(self._wv, "ready", False):
                self._on_wv_ready()
                return
            phase = str(getattr(self._wv, "phase", ""))
            if "CREATE_FAILED" in phase or "DESTROYED" in phase:
                self._init_failed = True
                self._show_error("WebView2 не создан.\nhttps://go.microsoft.com/fwlink/p/?LinkId=2124703")
                return
        except Exception as e:
            self._log(f"poll: {e}")
        if n < 160:
            self.after(200, lambda: self._poll_ready(n + 1))

    def _on_wv_ready(self):
        if self._native_ready:
            return
        self._native_ready = True
        self._log("Browser ready")
        self._debounced_sync()
        self._raise_chrome()
        if self._pending_url:
            url = self._pending_url
            self._pending_url = ""
            self._load_now(url)

    def _load_now(self, url: str):
        if not self._wv or not self._native_ready:
            self._pending_url = url
            return
        try:
            self._wv.load_url(url)
            self._log(f"Go: {url}")
            self._raise_chrome()
            try:
                self._on_navigate(url)
            except Exception:
                pass
        except Exception as e:
            self._log(f"load error: {e}")

    def go(self):
        url = (self.url_var.get() or "").strip()
        if not url:
            return
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        self.url_var.set(url)
        self._pending_url = url
        if not self._init_started:
            self._ensure_browser()
        if self._native_ready:
            self._load_now(url)
        else:
            self._log(f"queued: {url}")

    def load_url(self, url: str):
        self.url_var.set(url)
        self.go()

    def reload(self):
        if self._wv and self._native_ready:
            try:
                self._wv.reload()
            except Exception as e:
                self._log(f"reload: {e}")

    def back(self):
        if self._wv and self._native_ready:
            try:
                self._wv.go_back()
            except Exception as e:
                self._log(f"back: {e}")

    def forward(self):
        if self._wv and self._native_ready:
            try:
                self._wv.go_forward()
            except Exception as e:
                self._log(f"forward: {e}")

    def open_devtools(self):
        if self._wv and self._native_ready:
            try:
                self._wv.open_devtools()
            except Exception as e:
                self._log(f"devtools: {e}")

    def sync_bounds(self):
        self._debounced_sync()

    def on_tab_show(self):
        """Call when Web Lab tab becomes visible."""
        self._raise_chrome()
        if self._wv and self._native_ready:
            try:
                self._wv.sync_bounds()
            except Exception:
                pass
            self.after(100, self._debounced_sync)

    def destroy_browser(self):
        wv, self._wv = self._wv, None
        self._native_ready = False
        if wv:
            try:
                wv.destroy()
            except Exception:
                pass

    def get_current_url(self) -> str:
        return (self.url_var.get() or "").strip()

    def get_html(self, callback: Callable[[str], None]):
        if not self._wv or not self._native_ready:
            callback("")
            return
        try:
            self._wv.eval_js_with_callback(
                "document.documentElement.outerHTML",
                callback=lambda r: callback(r if isinstance(r, str) else str(r or "")),
                on_error=lambda e: callback(f"<!-- {e} -->"),
            )
        except Exception as e:
            callback(f"<!-- {e} -->")

    def browser_available(self) -> bool:
        return bool(self._wv and self._native_ready and not self._init_failed)


def browser_status() -> tuple[bool, str]:
    if not _TkwryWebView:
        return False, _TKWryError or "pip install tkwry"
    return True, "tkwry / WebView2"
