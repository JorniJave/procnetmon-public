#!/usr/bin/env python3
"""
ProcNetMon v2 — монитор сети процесса.
Сокеты по PID, live sniff, pktmon, MITM HTTP(S) с правилами перезаписи ответов,
диссект, синхрон с Wireshark. Самодостаточно: без Wireshark тоже полный разбор /
follow / stats / export.
"""
from __future__ import annotations

import ctypes
import gzip
import json
import os
import queue
import shlex
import subprocess
import sys
import threading
import time
import webbrowser
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
except ImportError:
    print("tkinter required")
    sys.exit(1)

if getattr(sys, "frozen", False):
    HERE = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
else:
    HERE = Path(__file__).resolve().parent
_REPO = HERE.parents[1] if (HERE / "tk_app.py").exists() or HERE.name == "legacy" else HERE
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

import pnm.core.util.clip as clip_win  # noqa: E402
from pnm.core.net.dissect import dissect_ip, hexdump, match_filter, wireshark_filter  # noqa: E402
from pnm.core.net.http_reasm import HttpReassembler, looks_http_start  # noqa: E402
from pnm.core.mitm.proxy import CertStore, MitmProxy, sslkeylog_path  # noqa: E402
from pnm.core.net.toolkit import (  # noqa: E402
    ca_user_root_status, dns_lookup, host_from_record, record_to_curl, record_url,
)
from pnm.core.mitm.rules import ACTIONS, DIRECTIONS, Rule, RuleEngine, brotli_available, decode_body, header_value  # noqa: E402
from pnm.core.decode.collect import (  # noqa: E402
    format_collect_decode, decode_collect_form,
    encode_collect_form, collect_replace_strings_to_form,
)
from pnm.core.decode.media import sniff_image, format_image_report, looks_like_binary  # noqa: E402
from pnm.core.decode.crypto_probe import auto_should_probe, probe_blob  # noqa: E402
from pnm.core.watch.files import FileWatchHub, format_file_preview, is_text_path  # noqa: E402
from pnm.core.watch.exe import ExeActionWatch  # noqa: E402
from pnm.weblab.pentest import (  # noqa: E402
    Finding, ScanProfile, ScanTarget, WebPentestEngine,
    export_report_html, export_report_json, target_from_http_record,
)
from pnm.weblab.fingerprint import fingerprint_site  # noqa: E402
from pnm.weblab.nmap import nmap_available, nmap_path, run_nmap  # noqa: E402
from pnm.weblab.help import WEB_LAB_HELP  # noqa: E402

from pnm.core.net.win import (  # noqa: E402
    descendant_pids, enum_processes, port_tuple_set, proc_name, proc_path,
    service_name, snapshot_pid,
)
from pnm.core.pcap.io import LINKTYPE_RAW, PcapWriter, read_pcap, to_ip_bytes  # noqa: E402
from pnm.core.pcap.synth import SeqTracker, ipv4_tcp, resolve_ip  # noqa: E402
from pnm.core.net.sites import SiteBook, guess_url, is_pc_noise, looks_like_hostname  # noqa: E402
from pnm.core.net.sniff import LiveSniff, npcap_installed  # noqa: E402
from pnm.core.util.wireshark import find_wireshark, live_stdin, open_file as ws_open_file  # noqa: E402

npc_ap_installed = npcap_installed

OUT_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "ProcNetMon"
OUT_DIR.mkdir(parents=True, exist_ok=True)
CERT_DIR = OUT_DIR / "certs"
try:
    from pnm.app.limits import MAX_PACKETS as MAX_PACKETS
except Exception:
    MAX_PACKETS = 3000

# proto tag → very light tint, ALWAYS dark text (selection must not wipe glyphs)
PROTO_TAG = {
    "HTTP": "http", "HTTPS": "https", "HTTP2": "https", "TLS": "tls",
    "DNS": "dns", "TCP": "tcp", "UDP": "udp", "ICMP": "icmp",
}


class DnsCache:
    def __init__(self):
        self._m: dict[str, str] = {}
        self._q: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._worker, daemon=True, name="dns").start()

    def request(self, ip: str):
        if not ip or ip in ("0.0.0.0", "::", "::1", "*", "") or ip in self._m:
            return
        self._m[ip] = "…"
        self._q.put(ip)

    def get(self, ip: str) -> str:
        return self._m.get(ip, "")

    def _worker(self):
        import socket
        while True:
            ip = self._q.get()
            try:
                name, _, _ = socket.gethostbyaddr(ip)
                self._m[ip] = name
            except Exception:
                self._m[ip] = "-"


class PktmonSession:
    def __init__(self):
        self.running = False
        self.etl = OUT_DIR / "capture.etl"
        self.pcap = OUT_DIR / "capture.pcapng"

    def start(self, pid: int) -> str:
        self.stop_quiet()
        try:
            subprocess.run(["pktmon", "filter", "remove"], capture_output=True, timeout=8)
        except Exception:
            pass
        add = subprocess.run(["pktmon", "filter", "add", "-p", str(pid)],
                             capture_output=True, text=True, timeout=8)
        if add.returncode != 0:
            add = subprocess.run(["pktmon", "filter", "add", "--pid", str(pid)],
                                 capture_output=True, text=True, timeout=8)
        if add.returncode != 0:
            return f"pktmon filter failed (нужен Админ):\n{add.stderr or add.stdout}"
        if self.etl.exists():
            try:
                self.etl.unlink()
            except OSError:
                pass
        start = subprocess.run(
            ["pktmon", "start", "--capture", "--pkt-size", "0", "-f", str(self.etl)],
            capture_output=True, text=True, timeout=10,
        )
        if start.returncode != 0:
            start = subprocess.run(
                ["pktmon", "start", "--etw", "-c", "-f", str(self.etl)],
                capture_output=True, text=True, timeout=10,
            )
        if start.returncode != 0:
            return f"pktmon start failed:\n{start.stderr or start.stdout}"
        self.running = True
        return "pktmon capture ON → " + str(self.etl)

    def stop_quiet(self):
        try:
            subprocess.run(["pktmon", "stop"], capture_output=True, timeout=15)
        except Exception:
            pass
        self.running = False

    def stop_and_convert(self) -> str:
        self.stop_quiet()
        if not self.etl.exists():
            return "нет etl"
        try:
            subprocess.run(["pktmon", "pcapng", str(self.etl), "-o", str(self.pcap)],
                           capture_output=True, text=True, timeout=90)
        except Exception as e:
            return f"convert error: {e}"
        msg = f"stopped. etl={self.etl}"
        if self.pcap.exists():
            msg += f"\npcapng={self.pcap}"
        return msg


class PacketStore:
    def __init__(self, maxn: int = MAX_PACKETS):
        self.maxn = maxn
        self.items: list[dict] = []
        self.lock = threading.Lock()
        self.n = 0
        self.t0 = time.time()

    def clear(self):
        with self.lock:
            self.items.clear()
            self.n = 0
            self.t0 = time.time()

    def add(self, rec: dict) -> dict:
        with self.lock:
            self.n += 1
            rec["no"] = self.n
            rec.setdefault("epoch", time.time())
            rec["rel"] = rec["epoch"] - self.t0
            rec.setdefault("length", len(rec.get("raw") or rec.get("payload") or b""))
            self.items.append(rec)
            if len(self.items) > self.maxn:
                self.items = self.items[-self.maxn:]
            return rec

    def snapshot(self) -> list[dict]:
        with self.lock:
            return list(self.items)


def _split_endpoint(s) -> tuple[str, int]:
    s = "" if s is None else str(s).strip()
    if not s or s in ("*:*", "*", "-", "—"):
        return "", 0
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else rest.lstrip(":")
        try:
            return host, int(port) if port else 0
        except ValueError:
            return host, 0
    host, _, port = s.rpartition(":")
    try:
        return host, int(port) if port else 0
    except ValueError:
        return s, 0


class UdpPeerBook:
    """Windows UDP table has no remote. Infer peers from sniffed packets."""

    def __init__(self):
        self.by_lport: dict[int, dict[tuple[str, int], dict]] = {}

    def clear(self):
        self.by_lport.clear()

    def note(self, lport: int, rip: str, rport: int, nbytes: int = 0, outbound: bool = True):
        try:
            lport = int(lport or 0)
            rport = int(rport or 0)
        except (TypeError, ValueError):
            return
        rip = (rip or "").strip()
        if not lport or not rip or rip in ("0.0.0.0", "::", "*", "255.255.255.255"):
            return
        kind = "multicast" if rip.startswith(("224.", "239.", "ff")) else "unicast"
        bucket = self.by_lport.setdefault(lport, {})
        rec = bucket.setdefault((rip, rport), {
            "rip": rip, "rport": rport, "pkts": 0, "bytes": 0,
            "out": 0, "inn": 0, "first": time.time(), "last": time.time(), "kind": kind,
        })
        rec["pkts"] += 1
        rec["bytes"] += int(nbytes or 0)
        rec["last"] = time.time()
        if outbound:
            rec["out"] += 1
        else:
            rec["inn"] += 1

    def all_for(self, lport: int) -> list[dict]:
        try:
            lport = int(lport or 0)
        except (TypeError, ValueError):
            return []
        return sorted(self.by_lport.get(lport, {}).values(), key=lambda r: (-r["pkts"], -r["last"]))

    def best(self, lport: int) -> dict | None:
        peers = self.all_for(lport)
        uni = [p for p in peers if p.get("kind") == "unicast"]
        pool = uni or peers
        if not pool:
            return None
        now = time.time()
        hot = [p for p in pool if now - p["last"] < 8]
        pool = hot or pool
        return max(pool, key=lambda r: (r["last"], r["pkts"]))


def _tag_for(proto: str) -> str:
    p = (proto or "").upper()
    if p.startswith("HTTP/2") or p == "HTTP2":
        return "https"
    if p.startswith("HTTP"):
        return "http" if p == "HTTP" else "https"
    if p.startswith("TLS") or p == "SSL":
        return "tls"
    if p.startswith("DNS"):
        return "dns"
    if p.startswith("UDP"):
        return "udp"
    if p.startswith("ICMP"):
        return "icmp"
    if p.startswith("TCP"):
        return "tcp"
    return "other"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ProcNetMon")
        self.geometry("1440x940")
        self.minsize(1120, 720)
        self.pid: int | None = None
        self.pname = ""
        self.watch_pids: set[int] = set()
        self.root_pid: int | None = None
        self.launched: subprocess.Popen | None = None
        self.prev_keys: set[str] = set()
        self.conn_seen: dict[str, float] = {}
        self.dns = DnsCache()
        self.pktmon = PktmonSession()
        self.certs = CertStore(CERT_DIR)
        self.rules = RuleEngine(OUT_DIR / "rules.json")
        self.proxy: MitmProxy | None = None
        self.sniff: LiveSniff | None = None
        self.pcap: PcapWriter | None = None
        self.seqs = SeqTracker()
        self.store = PacketStore()
        self.http_reasm = HttpReassembler()
        self.q: queue.Queue = queue.Queue()
        self.ws_proc: subprocess.Popen | None = None
        self.log_path = OUT_DIR / "events.log"
        self._proc_rows: list[tuple[int, str, int]] = []
        self._conn_meta: dict[str, dict] = {}
        self.book = SiteBook()
        self._sites_iid: dict[str, str] = {}
        self._sites_dirty = False
        self._ipinfo_key = None
        self._tuples: set = set()
        self.udp_peers = UdpPeerBook()
        self._local_ips: set[str] = set()
        self._sniff_pkts = 0
        self.sites_only_var = tk.BooleanVar(value=True)
        self._paused = False
        self._auto_scroll = tk.BooleanVar(value=False)
        self._filter_after = None
        self._last_rows: list[dict] = []
        self._proxy_reqs = 0
        self._proxy_errs = 0
        self._proxy_bytes_up = 0
        self._proxy_bytes_down = 0
        self.fsw = FileWatchHub(self.q, pid_fn=lambda: self.root_pid or self.pid)
        self.exe_watch = ExeActionWatch(
            self.q,
            pids_fn=lambda: set(self.watch_pids) or ({self.pid} if self.pid else set()),
        )
        self._watch_live_path = ""
        self._watch_live_after = None
        self._pentest_thread: threading.Thread | None = None
        self._pentest_engine: WebPentestEngine | None = None
        self._pentest_findings: list[Finding] = []
        self._pentest_finding_iid: dict[str, str] = {}
        self._pentest_extra_target: ScanTarget | None = None
        self._pentest_queue_urls: list[str] = []
        self._pentest_stop_flag = False
        self._weblab_host = ""
        self._weblab_logs: list[str] = []
        self._style()
        self._build()
        self._install_clipboard()
        self.after(40, self._drain)
        self.after(400, self._tick)
        self.after(250, lambda: self.start_proxy(silent=True))
        self._log("Готово. Прокси сам поднимается на 127.0.0.1:8888, в игру НЕ втыкается. "
                  "Галка «HTTP_PROXY в exe» — только для браузера. "
                  "Копирование через Win32 (не ломается, если копировал в другом окне).")

    # ── theme (light, contrast-safe selection) ─────────────────────────
    def _style(self):
        bg, fg, panel, acc, sel = "#d7e3f4", "#0b1f3a", "#ffffff", "#1d4ed8", "#93c5fd"
        self.configure(bg=bg)
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass

        def fixed_map(option):
            return [e for e in st.map("Treeview", query_opt=option) if e[:2] != ("!disabled", "!selected")]

        st.map("Treeview", foreground=fixed_map("foreground"), background=fixed_map("background"))
        st.configure(".", background=bg, foreground=fg, font=("Segoe UI", 10))
        st.configure("TFrame", background=bg)
        st.configure("TLabel", background=bg, foreground=fg)
        st.configure("TLabelframe", background=bg, foreground=fg, borderwidth=1, relief="solid")
        st.configure("TLabelframe.Label", background=bg, foreground=acc, font=("Segoe UI", 10, "bold"))
        st.configure("TButton", background="#b9d0ee", foreground=fg, padding=(10, 6), borderwidth=1)
        st.map("TButton",
               background=[("active", "#93c5fd"), ("pressed", "#60a5fa")],
               foreground=[("active", "#0b1f3a"), ("disabled", "#64748b")])
        st.configure("Accent.TButton", background=acc, foreground="#ffffff", padding=(12, 7))
        st.map("Accent.TButton",
               background=[("active", "#1e40af"), ("pressed", "#1e3a8a")],
               foreground=[("active", "#ffffff")])
        st.configure("Success.TButton", background="#16a34a", foreground="#ffffff", padding=(10, 6))
        st.map("Success.TButton",
               background=[("active", "#15803d"), ("pressed", "#166534")],
               foreground=[("active", "#ffffff")])
        st.configure("Danger.TButton", background="#dc2626", foreground="#ffffff", padding=(10, 6))
        st.map("Danger.TButton",
               background=[("active", "#b91c1c"), ("pressed", "#991b1b")],
               foreground=[("active", "#ffffff")])
        st.configure("TCheckbutton", background=bg, foreground=fg)
        st.map("TCheckbutton",
               background=[("active", bg)],
               foreground=[("active", fg), ("disabled", "#64748b")])
        st.configure("TRadiobutton", background=bg, foreground=fg)
        st.configure("TEntry", fieldbackground=panel, foreground=fg, insertcolor=fg, padding=4)
        st.map("TEntry",
               fieldbackground=[("focus", "#ffffff"), ("!focus", "#ffffff")],
               foreground=[("focus", "#0b1f3a"), ("!focus", "#0b1f3a")])
        st.configure("TCombobox", fieldbackground=panel, foreground=fg)
        st.configure("TNotebook", background=bg, borderwidth=0)
        st.configure("TNotebook.Tab", background="#9eb8dc", foreground="#0b1f3a", padding=(16, 8))
        st.map("TNotebook.Tab",
               background=[("selected", panel), ("active", "#bfdbfe")],
               foreground=[("selected", "#1d4ed8"), ("active", "#0b1f3a")])
        st.configure("TPanedwindow", background=bg)
        st.configure("Treeview",
                     background=panel, foreground="#0b1f3a", fieldbackground=panel,
                     rowheight=28, font=("Segoe UI", 10), borderwidth=1)
        st.configure("Treeview.Heading",
                     background="#7ea3d4", foreground="#0b1f3a",
                     font=("Segoe UI", 9, "bold"), relief="raised")
        st.map("Treeview",
               background=[("selected", sel)],
               foreground=[("selected", "#0b1f3a")])
        st.map("Treeview.Heading",
               background=[("active", "#60a5fa")],
               foreground=[("active", "#0b1f3a")])
        st.configure("Status.TLabel", font=("Segoe UI", 11, "bold"), foreground=acc, background=bg)
        st.configure("Muted.TLabel", foreground="#334155", background=bg)
        st.configure("Warn.TLabel", foreground="#b45309", background=bg, font=("Segoe UI", 10, "bold"))
        st.configure("TScrollbar", background="#7ea3d4", troughcolor=bg, borderwidth=0, arrowsize=12)
        self._bg, self._fg, self._panel, self._sel = bg, fg, panel, sel

    def _lb(self, parent, **kw):
        opts = dict(
            bg=self._panel, fg="#000000", selectbackground=self._sel, selectforeground="#000000",
            activestyle="none", highlightthickness=1, highlightbackground="#c0c0c0",
            highlightcolor="#0b5cab", borderwidth=1, relief="solid", font=("Consolas", 9),
            exportselection=False,
        )
        opts.update(kw)
        return tk.Listbox(parent, **opts)

    def _tx(self, parent, readonly: bool = True, **kw):
        opts = dict(
            bg=self._panel, fg="#000000", insertbackground="#000000",
            selectbackground=self._sel, selectforeground="#000000",
            inactiveselectbackground="#e3e3e3",
            highlightthickness=1, highlightbackground="#c0c0c0", highlightcolor="#0b5cab",
            borderwidth=1, relief="solid", font=("Consolas", 10), wrap="none",
            undo=False,
        )
        opts.update(kw)
        w = tk.Text(parent, **opts)
        if readonly:
            self._readonly_text(w)
        return w

    def _dlg_shell(self, title: str, geometry: str, minsize: tuple[int, int] | None = None):
        """Диалог: футер снизу ПЕРВЫМ (иначе expand-Text сжимает кнопки в полоску «-»)."""
        dlg = tk.Toplevel(self)
        dlg.title(title)
        dlg.transient(self)
        dlg.geometry(geometry)
        if minsize:
            dlg.minsize(*minsize)
        try:
            dlg.grab_set()
        except tk.TclError:
            pass
        foot = ttk.Frame(dlg)
        foot.pack(side="bottom", fill="x", padx=10, pady=8)
        body = ttk.Frame(dlg)
        body.pack(fill="both", expand=True, padx=10, pady=(8, 0))
        return dlg, body, foot

    def _dlg_footer_buttons(self, foot, buttons: list):
        """buttons: [(text, command), ...] или [(text, command, True)] для accent. Справа налево."""
        # чистим старые (если вызывают повторно)
        for w in foot.winfo_children():
            w.destroy()
        for item in buttons:
            text, cmd = item[0], item[1]
            accent = bool(item[2]) if len(item) > 2 else False
            b = tk.Button(
                foot,
                text=text,
                command=cmd,
                font=("Segoe UI", 9),
                padx=14,
                pady=5,
                bg="#0b5cab" if accent else "#e8e8e8",
                fg="#ffffff" if accent else "#1a1a1a",
                activebackground="#1470c8" if accent else "#d0e8ff",
                activeforeground="#ffffff" if accent else "#000000",
                relief="raised",
                bd=1,
                cursor="hand2",
            )
            b.pack(side="right", padx=4)
        return foot

    def _readonly_text(self, w: tk.Text):
        """Selectable + Win32 copy. Typing/paste/cut blocked."""
        w._pn_readonly = True  # type: ignore[attr-defined]

        def on_key(e):
            ks = e.keysym or ""
            if ks in ("Left", "Right", "Up", "Down", "Home", "End", "Next", "Prior",
                      "Shift_L", "Shift_R", "Control_L", "Control_R", "Alt_L", "Alt_R"):
                return None
            hit = self._evt_ctrl_hotkeys(e)
            if hit == "break":
                return "break"
            if e.state & 0x4:
                return None  # let Ctrl+F / Ctrl+S etc. through
            return "break"

        w.bind("<Key>", on_key)
        w.bind("<<Copy>>", lambda e, tw=w: (self._copy_from_widget(tw), "break")[-1])
        w.bind("<<Paste>>", lambda *_: "break")
        w.bind("<<Cut>>", lambda *_: "break")
        for seq in (
            "<Control-c>", "<Control-C>", "<Control-Insert>",
            "<Control-Cyrillic_es>", "<Control-Cyrillic_ES>",
        ):
            w.bind(seq, lambda e, tw=w: (self._copy_from_widget(tw), "break")[-1])
        for seq in ("<Control-a>", "<Control-A>", "<Control-Cyrillic_ef>", "<Control-Cyrillic_EF>"):
            w.bind(seq, lambda e, tw=w: (self._select_all_widget(tw), "break")[-1])

    def _scroll_tree(self, parent, columns, headings, widths, height=12, stretch_cols=()):
        wrap = ttk.Frame(parent)
        tv = ttk.Treeview(wrap, columns=columns, show="headings", height=height, selectmode="extended")
        tv.column("#0", width=0, minwidth=0, stretch=False)
        n = len(columns)
        for i, (c, h, wdt) in enumerate(zip(columns, headings, widths)):
            stretch = (c in stretch_cols) if stretch_cols else (i == n - 1)
            tv.heading(c, text=h, anchor="w", command=lambda col=c: self._sort_tree(tv, col))
            tv.column(c, width=wdt, minwidth=max(36, wdt // 2), stretch=stretch, anchor="w")
        ys = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview)
        xs = ttk.Scrollbar(wrap, orient="horizontal", command=tv.xview)
        tv.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        tv.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        self._init_proto_tags(tv)
        self._bind_tree_copy(tv)
        self._bind_tree_nojump(tv)
        return wrap, tv

    @staticmethod
    def _tree_at_bottom(tv) -> bool:
        try:
            _lo, hi = tv.yview()
            return float(hi) >= 0.995
        except (tk.TclError, ValueError, TypeError):
            return False

    def _maybe_follow(self, tv, iid, was_at_bottom: bool):
        """Не прыгать вниз, если пользователь листает историю."""
        if not iid or not was_at_bottom or not self._auto_scroll.get():
            return
        try:
            tv.see(iid)
        except tk.TclError:
            pass

    def _bind_tree_nojump(self, tv):
        """Колёсико / drag скролла = пользователь читает историю, не тащим в конец."""
        def _user_scroll(_e=None):
            # галка глобальная остаётся, но follow смотрит yview — этого достаточно
            return None
        tv.bind("<MouseWheel>", _user_scroll, add="+")
        tv.bind("<Button-4>", _user_scroll, add="+")
        tv.bind("<Button-5>", _user_scroll, add="+")

    def _trim_tree(self, tv, recs: dict | None = None, max_rows: int = 2500):
        kids = tv.get_children("")
        extra = len(kids) - max_rows
        if extra <= 0:
            return
        drop = kids[:extra]
        sel = set(tv.selection())
        # не выкидывать выделенное
        drop = [i for i in drop if i not in sel]
        if not drop:
            return
        tv.delete(*drop)
        if recs:
            for iid in drop:
                recs.pop(iid, None)

    def _clipboard(self, text: str, silent: bool = True):
        text = "" if text is None else str(text)
        ok = clip_win.set_text(text)
        if not ok:
            try:
                self.clipboard_clear()
                self.clipboard_append(text)
                self.update_idletasks()
                ok = True
            except tk.TclError:
                ok = False
        if not silent:
            preview = text.replace("\n", " ")[:90]
            self._log(("copied: " if ok else "copy FAILED: ") + preview)

    def _clipboard_get(self) -> str:
        t = clip_win.get_text()
        if t:
            return t
        try:
            return self.clipboard_get()
        except tk.TclError:
            return ""

    def _install_clipboard(self):
        for seq, fn in (
            ("<<Copy>>", self._evt_copy),
            ("<<Cut>>", self._evt_cut),
            ("<<Paste>>", self._evt_paste),
            ("<Control-c>", self._evt_copy),
            ("<Control-C>", self._evt_copy),
            ("<Control-v>", self._evt_paste),
            ("<Control-V>", self._evt_paste),
            ("<Control-x>", self._evt_cut),
            ("<Control-Insert>", self._evt_copy),
            ("<Shift-Insert>", self._evt_paste),
        ):
            for cls in ("Text", "Entry", "TEntry", "Listbox"):
                try:
                    self.bind_class(cls, seq, fn, add="+")
                except tk.TclError:
                    pass
        self.bind_all("<Control-a>", self._evt_select_all)
        self.bind_all("<Control-A>", self._evt_select_all)
        self.bind_all("<KeyPress>", self._evt_ctrl_hotkeys, add="+")
        for seq in (
            "<Control-Cyrillic_es>", "<Control-Cyrillic_ES>",
            "<Control-Cyrillic_ef>", "<Control-Cyrillic_EF>",
            "<Control-Cyrillic_em>", "<Control-Cyrillic_EM>",
            "<Control-Cyrillic_che>", "<Control-Cyrillic_CHE>",
        ):
            try:
                self.bind_all(seq, self._evt_ctrl_hotkeys, add="+")
            except tk.TclError:
                pass
        for cls in ("Text", "Entry", "TEntry", "Listbox", "Treeview"):
            try:
                self.bind_class(cls, "<Control-a>", self._evt_select_all, add="+")
                self.bind_class(cls, "<Control-A>", self._evt_select_all, add="+")
            except tk.TclError:
                pass

    def _copy_from_widget(self, w) -> bool:
        if w is None:
            return False
        cls = str(w.winfo_class())
        try:
            if cls == "Treeview":
                self._copy_tree_rows(w)
                return True
            if w is getattr(self, "plist", None):
                self._copy_plist()
                return True
            if cls == "Text":
                try:
                    data = w.get("sel.first", "sel.last")
                except tk.TclError:
                    data = w.get("1.0", "end-1c")
            elif cls == "Listbox":
                sel = w.curselection()
                if not sel:
                    return False
                data = "\n".join(str(w.get(i)) for i in sel)
            else:
                try:
                    data = w.selection_get()
                except tk.TclError:
                    try:
                        data = w.get()
                    except tk.TclError:
                        return False
        except tk.TclError:
            return False
        if not data:
            return False
        self._clipboard(data)
        return True

    def _paste_into_widget(self, w) -> bool:
        if w is None or getattr(w, "_pn_readonly", False):
            return False
        data = self._clipboard_get()
        if not data:
            return False
        cls = str(w.winfo_class())
        try:
            if cls == "Text":
                try:
                    w.delete("sel.first", "sel.last")
                except tk.TclError:
                    pass
                w.insert("insert", data)
                return True
            if cls in ("Entry", "TEntry"):
                try:
                    if w.selection_present():
                        w.delete(w.index("sel.first"), w.index("sel.last"))
                except tk.TclError:
                    pass
                try:
                    w.insert(w.index("insert"), data)
                except tk.TclError:
                    w.insert("insert", data)
                return True
        except tk.TclError:
            return False
        return False

    def _cut_from_widget(self, w) -> bool:
        if getattr(w, "_pn_readonly", False):
            return False
        if not self._copy_from_widget(w):
            return False
        cls = str(w.winfo_class())
        try:
            if cls == "Text":
                w.delete("sel.first", "sel.last")
            elif cls in ("Entry", "TEntry"):
                if w.selection_present():
                    w.delete(w.index("sel.first"), w.index("sel.last"))
        except tk.TclError:
            pass
        return True

    def _text_context(self, event, w: tk.Text):
        try:
            if not w.tag_ranges("sel"):
                # select word / line under cursor
                i = w.index(f"@{event.x},{event.y}")
                w.mark_set("insert", i)
                w.tag_remove("sel", "1.0", "end")
                w.tag_add("sel", f"{i} linestart", f"{i} lineend")
        except tk.TclError:
            pass
        menu = tk.Menu(self, tearoff=0, bg="#ffffff", fg="#000000",
                       activebackground="#cce8ff", activeforeground="#000000")
        menu.add_command(label="Копировать", command=lambda: self._copy_from_widget(w))
        menu.add_command(label="Копировать всё", command=lambda: self._clipboard(w.get("1.0", "end-1c")))
        menu.add_command(label="Выделить всё", command=lambda: self._select_all_widget(w))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            try:
                menu.grab_release()
            except tk.TclError:
                pass

    def _evt_copy(self, event):
        w = event.widget if event is not None else self.focus_get()
        if not self._copy_from_widget(w):
            self._copy_from_widget(self.focus_get())
        return "break"

    def _evt_paste(self, event):
        self._paste_into_widget(event.widget if event is not None else self.focus_get())
        return "break"

    def _evt_cut(self, event):
        self._cut_from_widget(event.widget if event is not None else self.focus_get())
        return "break"

    def _evt_ctrl_hotkeys(self, event):
        """Ctrl+A/C/V/X by VK / ASCII ctrl-char — works on Russian layout (Cyrillic_es ≠ c)."""
        ch = event.char or ""
        vk = int(getattr(event, "keycode", 0) or 0)
        ctrl = bool(event.state & 0x4)
        ks = (event.keysym or "").lower()
        is_a = ch == "\x01" or vk == 0x41 or ks in ("a", "cyrillic_ef")
        is_c = ch == "\x03" or vk == 0x43 or ks in ("c", "cyrillic_es")
        is_v = ch == "\x16" or vk == 0x56 or ks in ("v", "cyrillic_em")
        is_x = ch == "\x18" or vk == 0x58 or ks in ("x", "cyrillic_che")
        if not (ctrl or ch in ("\x01", "\x03", "\x16", "\x18")):
            return None
        if not (is_a or is_c or is_v or is_x):
            return None
        w = event.widget
        try:
            if not w or str(w.winfo_class()) in ("Tk", "Toplevel", "Frame", "TFrame", "TNotebook", "TButton"):
                w = self.focus_get()
        except tk.TclError:
            w = self.focus_get()
        if is_a:
            if str(getattr(w, "winfo_class", lambda: "")()) not in ("Text", "Entry", "TEntry", "Listbox", "Treeview"):
                w = self._text_for_current_tab()
            self._select_all_widget(w)
            return "break"
        if is_c:
            if not self._copy_from_widget(w):
                tw = self._text_for_current_tab()
                self._copy_from_widget(tw)
            return "break"
        if is_v:
            self._paste_into_widget(w)
            return "break"
        if is_x:
            self._cut_from_widget(w)
            return "break"
        return None

    def _select_all_widget(self, w) -> bool:
        if w is None:
            return False
        try:
            cls = str(w.winfo_class())
        except tk.TclError:
            return False
        try:
            if cls == "Text":
                w.focus_set()
                w.tag_remove("sel", "1.0", "end")
                w.tag_add("sel", "1.0", "end")
                w.mark_set("insert", "1.0")
                w.mark_set("anchor", "end")
                return True
            if cls in ("Entry", "TEntry"):
                w.focus_set()
                w.selection_range(0, "end")
                return True
            if cls == "Listbox":
                w.focus_set()
                if w.size() > 0:
                    w.selection_set(0, "end")
                return True
            if cls == "Treeview":
                w.focus_set()
                kids = w.get_children("")
                if kids:
                    w.selection_set(kids)
                return True
        except tk.TclError:
            return False
        return False

    def _text_for_current_tab(self):
        try:
            cur = str(self.nb.select())
        except tk.TclError:
            return getattr(self, "ev", None)
        mapping = {
            str(self.tab_log): getattr(self, "ev", None),
            str(getattr(self, "tab_proxy", "")): getattr(self, "proxy_console", None),
            str(self.tab_mon): getattr(self, "ipinfo", None),
            str(self.tab_pkt): getattr(self, "details", None),
            str(self.tab_http): getattr(self, "http_body", None),
            str(self.tab_stream): getattr(self, "stream_tx", None),
            str(getattr(self, "tab_watch", "")): getattr(self, "watch_tx", None),
        }
        return mapping.get(cur) or getattr(self, "ev", None)

    def _evt_select_all(self, event=None):
        w = event.widget if event is not None else self.focus_get()
        cls = ""
        try:
            cls = str(w.winfo_class()) if w is not None else ""
        except tk.TclError:
            cls = ""
        if cls not in ("Text", "Entry", "TEntry", "Listbox", "Treeview"):
            w = self.focus_get()
            try:
                cls = str(w.winfo_class()) if w is not None else ""
            except tk.TclError:
                cls = ""
        if cls not in ("Text", "Entry", "TEntry", "Listbox", "Treeview"):
            w = self._text_for_current_tab()
        self._select_all_widget(w)
        return "break"

    def _bind_tree_copy(self, tv: ttk.Treeview):
        tv.bind("<Control-c>", lambda e, t=tv: (self._copy_tree_rows(t), "break")[-1])
        tv.bind("<Control-C>", lambda e, t=tv: (self._copy_tree_rows(t), "break")[-1])
        tv.bind("<Control-a>", lambda e, t=tv: (self._select_all_widget(t), "break")[-1])
        tv.bind("<Control-A>", lambda e, t=tv: (self._select_all_widget(t), "break")[-1])
        tv.bind("<Button-3>", lambda e, t=tv: self._tree_context(t, e))

    def _copy_tree_rows(self, tv: ttk.Treeview, iids=None):
        if iids is None:
            iids = list(tv.selection()) or list(tv.get_children(""))
        if not iids:
            return
        if tv is getattr(self, "tree", None):
            recs = [self._conn_meta[i] for i in iids if i in self._conn_meta]
            if recs:
                parts = [f"===== {len(recs)} connection(s) =====", ""]
                for n, rec in enumerate(recs, 1):
                    parts.append(self._format_conn_block(rec, n))
                    parts.append("")
                self._clipboard("\n".join(parts).rstrip() + "\n")
                return
        if tv is getattr(self, "sites", None):
            recs = [self._site_from_iid(i) for i in iids]
            recs = [r for r in recs if r]
            if recs:
                parts = [f"===== {len(recs)} site(s) =====", ""]
                for n, rec in enumerate(recs, 1):
                    parts.append(self._format_site_block(rec, n))
                    parts.append("")
                self._clipboard("\n".join(parts).rstrip() + "\n")
                return
        cols = list(tv["columns"])
        header = " | ".join(str(tv.heading(c)["text"]) for c in cols)
        lines = [header, "-" * min(100, max(24, len(header)))]
        for iid in iids:
            vals = [("" if x is None else str(x).replace("\n", " ").replace("\r", " "))
                    for x in tv.item(iid, "values")]
            lines.append(" | ".join(vals))
        self._clipboard("\n".join(lines) + "\n")

    def _tree_context(self, tv: ttk.Treeview, event):
        iid = tv.identify_row(event.y)
        col_id = tv.identify_column(event.x)
        if iid and iid not in tv.selection():
            tv.selection_set(iid)
            tv.focus(iid)
        cell = ""
        col_name = ""
        if iid and col_id:
            try:
                idx = int(col_id.replace("#", "") or "0") - 1
            except ValueError:
                idx = -1
            cols = list(tv["columns"])
            vals = tv.item(iid, "values")
            if 0 <= idx < len(vals):
                cell = str(vals[idx])
                col_name = str(tv.heading(cols[idx])["text"]) if idx < len(cols) else ""
        menu = tk.Menu(self, tearoff=0, bg="#ffffff", fg="#000000",
                       activebackground="#cce8ff", activeforeground="#000000")
        if cell:
            label = cell if len(cell) <= 48 else cell[:45] + "…"
            menu.add_command(label=f"Копировать ячейку ({col_name}): {label}",
                             command=lambda v=cell: self._clipboard(v))
        menu.add_command(label="Копировать строку(и)   Ctrl+C",
                         command=lambda: self._copy_tree_rows(tv))
        menu.add_command(label="Копировать все",
                         command=lambda: self._copy_tree_rows(tv, list(tv.get_children(""))))
        if tv is getattr(self, "tree", None):
            rec = self._conn_meta.get(iid) if iid else self._selected_conn()
            if rec:
                lip, lp = rec.get("lip") or "", rec.get("lport") or 0
                rip, rp = rec.get("rip") or "", rec.get("rport") or 0
                host = rec.get("host") or ""
                url = self._url_for_conn(rec)
                menu.add_separator()
                if rip:
                    menu.add_command(label=f"Remote IP   {rip}", command=lambda: self._clipboard(rip))
                if rp:
                    menu.add_command(label=f"Remote port {rp}", command=lambda: self._clipboard(str(rp)))
                if rip or rp:
                    menu.add_command(label=f"Remote      {rip}:{rp}",
                                     command=lambda: self._clipboard(f"{rip}:{rp}"))
                if lip or lp:
                    menu.add_command(label=f"Local       {lip}:{lp}",
                                     command=lambda: self._clipboard(f"{lip}:{lp}"))
                if host and host not in ("", "-", "…"):
                    menu.add_command(label=f"Host        {host[:48]}", command=lambda: self._clipboard(host))
                if url:
                    menu.add_command(label=f"Copy URL    {url[:50]}", command=lambda: self._clipboard(url))
                    menu.add_command(label="Open in browser", command=lambda u=url: self._open_url(u))
                ws = self._conn_ws_filter(rec)
                if ws:
                    menu.add_command(label="Wireshark filter", command=lambda: self._clipboard(ws))
        if tv is getattr(self, "sites", None):
            rec = self._site_from_iid(iid) if iid else self._selected_site()
            if rec:
                url = rec.get("url") or ""
                menu.add_separator()
                if rec.get("label"):
                    menu.add_command(label=f"Copy host   {str(rec['label'])[:48]}",
                                     command=lambda: self._clipboard(rec.get("label") or ""))
                if rec.get("ip"):
                    menu.add_command(label=f"Copy IP     {rec['ip']}",
                                     command=lambda: self._clipboard(rec.get("ip") or ""))
                if url:
                    menu.add_command(label="Copy URL", command=lambda: self._clipboard(url))
                    menu.add_command(label="Open in browser", command=lambda u=url: self._open_url(u))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            try:
                menu.grab_release()
            except tk.TclError:
                pass

    def _init_proto_tags(self, tv: ttk.Treeview):
        # light tints + black text; selected state handled by style.map
        tv.tag_configure("http", background="#bbf7d0", foreground="#0b1f3a")
        tv.tag_configure("https", background="#ddd6fe", foreground="#0b1f3a")
        tv.tag_configure("tls", background="#c4b5fd", foreground="#0b1f3a")
        tv.tag_configure("dns", background="#fde68a", foreground="#0b1f3a")
        tv.tag_configure("tcp", background="#bfdbfe", foreground="#0b1f3a")
        tv.tag_configure("udp", background="#7dd3fc", foreground="#0b1f3a")
        tv.tag_configure("icmp", background="#fdba74", foreground="#0b1f3a")
        tv.tag_configure("other", background="#ffffff", foreground="#0b1f3a")
        tv.tag_configure("err", background="#fca5a5", foreground="#0b1f3a")
        tv.tag_configure("mark", background="#facc15", foreground="#0b1f3a")
        tv.tag_configure("req", background="#93c5fd", foreground="#0b1f3a")
        tv.tag_configure("resp", background="#e2e8f0", foreground="#0b1f3a")
        tv.tag_configure("created", background="#bbf7d0", foreground="#0b1f3a")
        tv.tag_configure("deleted", background="#fca5a5", foreground="#0b1f3a")
        tv.tag_configure("modified", background="#bfdbfe", foreground="#0b1f3a")
        tv.tag_configure("reg", background="#ddd6fe", foreground="#0b1f3a")
        tv.tag_configure("proc", background="#fde68a", foreground="#0b1f3a")

    def _sort_tree(self, tv, col):
        rows = [(tv.set(k, col), k) for k in tv.get_children("")]
        try:
            rows.sort(key=lambda t: float(t[0].replace(",", ".")))
        except ValueError:
            rows.sort(key=lambda t: t[0].lower())
        for i, (_, k) in enumerate(rows):
            tv.move(k, "", i)

    # ── build ──────────────────────────────────────────────────────────
    def _build(self):
        self._menu()
        accent = tk.Frame(self, bg="#1d4ed8", height=5)
        accent.pack(fill="x")
        self._toolbar()
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=(4, 4))
        self.nb = nb
        self.tab_mon = ttk.Frame(nb)
        self.tab_pkt = ttk.Frame(nb)
        self.tab_http = ttk.Frame(nb)
        self.tab_stream = ttk.Frame(nb)
        self.tab_stats = ttk.Frame(nb)
        self.tab_proxy = ttk.Frame(nb)
        self.tab_rules = ttk.Frame(nb)
        self.tab_watch = ttk.Frame(nb)
        self.tab_pentest = ttk.Frame(nb)
        self.tab_log = ttk.Frame(nb)
        nb.add(self.tab_mon, text="  Монитор / IP:порт  ")
        nb.add(self.tab_pkt, text="  Пакеты  ")
        nb.add(self.tab_http, text="  HTTP (MITM)  ")
        nb.add(self.tab_stream, text="  Follow stream  ")
        nb.add(self.tab_stats, text="  Статистика  ")
        nb.add(self.tab_proxy, text="  Прокси  ")
        nb.add(self.tab_rules, text="  Правила (Rewrite)  ")
        nb.add(self.tab_watch, text="  Файлы Live  ")
        nb.add(self.tab_pentest, text="  Web Lab  ")
        nb.add(self.tab_log, text="  Лог  ")
        self._build_monitor()
        self._build_packets()
        self._build_http()
        self._build_stream()
        self._build_stats()
        self._build_proxy()
        self._build_rules()
        self._build_watch()
        self._build_pentest()
        self._build_log()
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=8, pady=(0, 6))
        self.status = ttk.Label(bar, text="не подключено", style="Status.TLabel")
        self.status.pack(side="left")
        self.stats_l = ttk.Label(bar, text="", style="Muted.TLabel")
        self.stats_l.pack(side="right")
        self.bind_all("<Control-f>", lambda *_: (self.nb.select(self.tab_pkt), self.flt.focus_set()))
        self.bind_all("<Control-l>", lambda *_: self.ws_live())
        self.bind_all("<Control-s>", lambda *_: self.save_pcap())
        self.bind_all("<Control-a>", self._evt_select_all)
        self.bind_all("<Control-A>", self._evt_select_all)
        self.nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self.refresh_procs()

    def _menu(self):
        m = tk.Menu(self, tearoff=0, bg="#c5d8f0", fg="#0b1f3a",
                    activebackground="#1d4ed8", activeforeground="#ffffff")
        self.config(menu=m)
        f = tk.Menu(m, tearoff=0, bg="#e8f0fa", fg="#0b1f3a",
                    activebackground="#1d4ed8", activeforeground="#ffffff")
        f.add_command(label="Открыть pcap / pcapng…", command=self.import_pcap)
        f.add_command(label="Сохранить live.pcap", command=self.save_pcap)
        f.add_command(label="Сохранить отфильтрованные…", command=self.save_filtered)
        f.add_separator()
        f.add_command(label="Папка логов", command=lambda: os.startfile(OUT_DIR))
        f.add_separator()
        f.add_command(label="Выход", command=self.destroy)
        m.add_cascade(label="Файл", menu=f)
        c = tk.Menu(m, tearoff=0, bg="#e8f0fa", fg="#0b1f3a",
                    activebackground="#1d4ed8", activeforeground="#ffffff")
        c.add_command(label="Start live sniff + pcap", command=self.start_capture)
        c.add_command(label="Stop capture", command=self.stop_capture)
        c.add_separator()
        c.add_command(label="Start pktmon (Admin)", command=self.start_pktmon)
        c.add_command(label="Stop pktmon → pcapng", command=self.stop_pktmon)
        m.add_cascade(label="Захват", menu=c)
        p = tk.Menu(m, tearoff=0, bg="#e8f0fa", fg="#0b1f3a",
                    activebackground="#1d4ed8", activeforeground="#ffffff")
        p.add_command(label="Старт MITM proxy", command=self.start_proxy)
        p.add_command(label="Стоп MITM", command=self.stop_proxy)
        p.add_separator()
        p.add_command(label="Установить Lab CA в Windows", command=self.install_ca)
        p.add_command(label="Удалить Lab CA", command=self.uninstall_ca)
        p.add_command(label="Проверить Lab CA в Root", command=self.check_lab_ca)
        p.add_command(label="Открыть папку сертификатов", command=lambda: os.startfile(CERT_DIR))
        p.add_separator()
        p.add_command(label="Открыть sslkeys.log", command=self.open_sslkeylog)
        p.add_command(label="Экспорт leaf-сертификата…", command=self.export_leaf_cert)
        m.add_cascade(label="Прокси", menu=p)
        ntk = tk.Menu(m, tearoff=0, bg="#e8f0fa", fg="#0b1f3a",
                      activebackground="#1d4ed8", activeforeground="#ffffff")
        ntk.add_command(label="Copy as curl (HTTP)", command=self._http_copy_curl)
        ntk.add_command(label="Copy URL (HTTP)", command=self._http_copy_url)
        ntk.add_command(label="DNS lookup (HTTP host)", command=self._http_dns)
        ntk.add_command(label="Save HTTP body…", command=self._http_save_body)
        ntk.add_separator()
        ntk.add_command(label="→ Web Pentest (HTTP target)", command=self._pentest_from_http)
        ntk.add_command(label="→ Web Pentest (site URL)", command=self._pentest_from_site)
        ntk.add_separator()
        ntk.add_command(label="Проверить Lab CA", command=self.check_lab_ca)
        ntk.add_command(label="Открыть sslkeys.log", command=self.open_sslkeylog)
        m.add_cascade(label="Сеть", menu=ntk)
        w = tk.Menu(m, tearoff=0, bg="#e8f0fa", fg="#0b1f3a",
                    activebackground="#1d4ed8", activeforeground="#ffffff")
        w.add_command(label="Live pipe в Wireshark  (Ctrl+L)", command=self.ws_live)
        w.add_command(label="Открыть live.pcap в Wireshark", command=self.ws_open_live)
        w.add_command(label="Копировать SSLKEYLOGFILE путь", command=self.copy_sslkeylog)
        w.add_command(label="Копировать display filter выделенного", command=self.copy_ws_filter)
        m.add_cascade(label="Wireshark", menu=w)
        h = tk.Menu(m, tearoff=0, bg="#e8f0fa", fg="#0b1f3a",
                    activebackground="#1d4ed8", activeforeground="#ffffff")
        h.add_command(label="Справка / фильтры", command=self.show_help)
        m.add_cascade(label="Справка", menu=h)

    def _toolbar(self):
        tb = ttk.Frame(self)
        tb.pack(fill="x", padx=8, pady=6)
        ttk.Button(tb, text="▶ Захват", style="Accent.TButton", command=self.start_capture).pack(side="left", padx=2)
        ttk.Button(tb, text="■ Стоп", style="Danger.TButton", command=self.stop_capture).pack(side="left", padx=2)
        ttk.Button(tb, text="MITM ON", style="Success.TButton", command=self.start_proxy).pack(side="left", padx=(12, 2))
        ttk.Button(tb, text="MITM OFF", command=self.stop_proxy).pack(side="left", padx=2)
        ttk.Button(tb, text="Установить CA", command=self.install_ca).pack(side="left", padx=2)
        ttk.Button(tb, text="Wireshark live", command=self.ws_live).pack(side="left", padx=(12, 2))
        ttk.Button(tb, text="Открыть в WS", command=self.ws_open_live).pack(side="left", padx=2)
        ttk.Button(tb, text="Сохранить pcap", command=self.save_pcap).pack(side="left", padx=2)
        ttk.Checkbutton(tb, text="следовать за хвостом", variable=self._auto_scroll).pack(side="left", padx=12)
        self.pause_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(tb, text="пауза списка", variable=self.pause_var,
                        command=self._toggle_pause).pack(side="left")
        self.proxy_l = ttk.Label(tb, text="proxy: starting…", style="Muted.TLabel")
        self.proxy_l.pack(side="right", padx=8)
        self.sniff_l = ttk.Label(tb, text="Npcap: …", style="Muted.TLabel")
        self.sniff_l.pack(side="right", padx=8)
        self.ws_l = ttk.Label(tb, text="Wireshark: " + ("найден" if find_wireshark() else "нет (не обязателен)"),
                              style="Muted.TLabel")
        self.ws_l.pack(side="right", padx=8)
        self.after(300, self._refresh_sniff_label)

    def _build_monitor(self):
        pad = {"padx": 8, "pady": 4}
        launch = ttk.LabelFrame(self.tab_mon, text="  Запустить с подслушкой  ", padding=8)
        launch.pack(fill="x", **pad)
        r1 = ttk.Frame(launch)
        r1.pack(fill="x", pady=2)
        ttk.Label(r1, text="Путь к .exe").pack(side="left")
        self.exe_var = tk.StringVar()
        ttk.Entry(r1, textvariable=self.exe_var).pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(r1, text="Обзор…", command=self.browse_exe).pack(side="left")
        r2 = ttk.Frame(launch)
        r2.pack(fill="x", pady=2)
        ttk.Label(r2, text="Аргументы").pack(side="left")
        self.args_var = tk.StringVar()
        ttk.Entry(r2, textvariable=self.args_var).pack(side="left", fill="x", expand=True, padx=8)
        ttk.Label(r2, text="Папка").pack(side="left")
        self.cwd_var = tk.StringVar()
        ttk.Entry(r2, textvariable=self.cwd_var, width=32).pack(side="left", padx=8)
        ttk.Button(r2, text="…", width=3, command=self.browse_cwd).pack(side="left")
        r3 = ttk.Frame(launch)
        r3.pack(fill="x", pady=4)
        self.follow_var = tk.BooleanVar(value=True)
        self.autopkt_var = tk.BooleanVar(value=False)
        self.autoproxy_var = tk.BooleanVar(value=False)
        self.autosniff_var = tk.BooleanVar(value=True)
        self.sslkey_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(r3, text="Дочерние процессы", variable=self.follow_var).pack(side="left")
        ttk.Checkbutton(r3, text="pktmon", variable=self.autopkt_var).pack(side="left", padx=8)
        ttk.Checkbutton(r3, text="HTTP_PROXY в exe (ломает игры)", variable=self.autoproxy_var).pack(side="left", padx=8)
        ttk.Checkbutton(r3, text="live sniff = Npcap", variable=self.autosniff_var).pack(side="left", padx=8)
        ttk.Checkbutton(r3, text="SSLKEYLOGFILE", variable=self.sslkey_var).pack(side="left", padx=8)
        ttk.Label(r3, text="proxy:").pack(side="left", padx=(12, 2))
        self.proxy_port = tk.StringVar(value="8888")
        ttk.Entry(r3, textvariable=self.proxy_port, width=6).pack(side="left")
        ttk.Button(r3, text="▶  Запустить с подслушкой", style="Accent.TButton",
                   command=self.launch_listen).pack(side="right")
        ttk.Label(
            launch,
            text="Npcap — драйвер Wireshark (не галка). ▶ Захват включает live sniff. "
                 "Таблица TCP/UDP без Захвата — это только сокеты Windows, не пакеты. "
                 "Прокси :8888 в Eclipse не втыкается.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        attach = ttk.LabelFrame(self.tab_mon, text="  Уже запущено  ", padding=8)
        attach.pack(fill="x", **pad)
        r4 = ttk.Frame(attach)
        r4.pack(fill="x")
        ttk.Label(r4, text="Фильтр / имя").pack(side="left")
        self.qvar = tk.StringVar()
        e = ttk.Entry(r4, textvariable=self.qvar, width=28)
        e.pack(side="left", padx=8)
        e.bind("<Return>", lambda *_: self.refresh_procs())
        ttk.Button(r4, text="Обновить", command=self.refresh_procs).pack(side="left", padx=2)
        ttk.Button(r4, text="Слушать выбранный", command=self.attach_selected).pack(side="left", padx=2)
        ttk.Button(r4, text="Слушать по имени", command=self.attach_name).pack(side="left", padx=2)
        ttk.Button(r4, text="Отключить", command=self.detach).pack(side="left", padx=8)
        ttk.Button(r4, text="Start pktmon", command=self.start_pktmon).pack(side="left", padx=2)
        ttk.Button(r4, text="Stop pktmon", command=self.stop_pktmon).pack(side="left", padx=2)

        mid = ttk.Panedwindow(self.tab_mon, orient="horizontal")
        mid.pack(fill="both", expand=True, padx=8, pady=4)
        left = ttk.Frame(mid)
        right = ttk.Frame(mid)
        mid.add(left, weight=1)
        mid.add(right, weight=3)
        ttk.Label(left, text="Процессы").pack(anchor="w")
        self.plist = self._lb(left, selectmode="extended")
        self.plist.pack(fill="both", expand=True)
        self.plist.bind("<Double-1>", lambda *_: self.attach_selected())
        self.plist.bind("<Control-c>", lambda *_: (self._copy_plist(), "break")[-1])
        self.plist.bind("<Control-C>", lambda *_: (self._copy_plist(), "break")[-1])
        self.plist.bind("<Button-3>", lambda e: self._plist_context(e))

        split = ttk.Panedwindow(right, orient="vertical")
        split.pack(fill="both", expand=True)
        top = ttk.Frame(split)
        bot = ttk.Frame(split)
        split.add(top, weight=3)
        split.add(bot, weight=2)
        ttk.Label(top, text="Живые соединения  (Local / Remote = IP:порт)").pack(anchor="w")
        wrap, self.tree = self._scroll_tree(
            top,
            ("proc", "pid", "proto", "state", "local", "remote", "svc", "host", "age"),
            ("Process", "PID", "Proto", "State", "Local", "Remote", "Service", "Host / DNS", "Age"),
            (190, 70, 58, 112, 168, 188, 72, 260, 48),
            height=12,
            stretch_cols=("host",),
        )
        wrap.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", lambda *_: self._on_conn_select())
        self.tree.bind("<Double-1>", lambda *_: self._conn_to_filter())
        cbar = ttk.Frame(top)
        cbar.pack(fill="x", pady=(4, 0))
        ttk.Button(cbar, text="Copy IP", command=lambda: self._copy_conn_field("rip")).pack(side="left", padx=(0, 2))
        ttk.Button(cbar, text="Copy port", command=lambda: self._copy_conn_field("rport")).pack(side="left", padx=2)
        ttk.Button(cbar, text="Copy endpoint", command=lambda: self._copy_conn_field("endpoint")).pack(side="left", padx=2)
        ttk.Button(cbar, text="Copy row", command=lambda: self._copy_tree_rows(self.tree)).pack(side="left", padx=2)
        ttk.Button(cbar, text="Copy all", command=lambda: self._copy_tree_rows(self.tree, list(self.tree.get_children("")))).pack(side="left", padx=2)
        ttk.Button(cbar, text="Copy URL", command=self.copy_selected_url).pack(side="left", padx=2)
        ttk.Button(cbar, text="Open in browser", command=self.open_selected_in_browser).pack(side="left", padx=2)
        ttk.Button(cbar, text="WS filter", command=self.copy_ws_filter).pack(side="left", padx=2)
        ttk.Label(cbar, text="Ctrl+C / ПКМ   •   текст в деталях тоже копируется",
                  style="Muted.TLabel").pack(side="left", padx=10)

        low = ttk.Panedwindow(bot, orient="horizontal")
        low.pack(fill="both", expand=True)
        sitf = ttk.Frame(low)
        detf = ttk.Frame(low)
        low.add(sitf, weight=2)
        low.add(detf, weight=2)
        ttk.Label(sitf, text="Сайты / хосты, куда ходит процесс").pack(anchor="w")
        swrap, self.sites = self._scroll_tree(
            sitf,
            ("host", "ip", "port", "kind", "url", "hits"),
            ("Host / SNI", "IP", "Port", "Kind", "URL", "Hits"),
            (200, 130, 55, 160, 280, 50),
            height=8,
            stretch_cols=("url",),
        )
        swrap.pack(fill="both", expand=True)
        self.sites.bind("<<TreeviewSelect>>", lambda *_: self._on_site_select())
        self.sites.bind("<Double-1>", lambda *_: self.open_selected_in_browser())
        sbar = ttk.Frame(sitf)
        sbar.pack(fill="x", pady=(4, 0))
        ttk.Button(sbar, text="Open site", command=self.open_selected_in_browser).pack(side="left", padx=(0, 2))
        ttk.Button(sbar, text="Copy URL", command=self.copy_selected_url).pack(side="left", padx=2)
        ttk.Button(sbar, text="Copy all sites", command=lambda: self._copy_tree_rows(self.sites, list(self.sites.get_children("")))).pack(side="left", padx=2)
        ttk.Button(sbar, text="→ Pentest", command=self._pentest_from_site).pack(side="left", padx=2)
        ttk.Checkbutton(sbar, text="только этот процесс", variable=self.sites_only_var,
                        command=self._refresh_sites_tree).pack(side="left", padx=10)
        ttk.Button(sbar, text="Убрать чужое (ПК)", command=self._drop_pc_noise).pack(side="left", padx=2)

        dbar = ttk.Frame(detf)
        dbar.pack(fill="x")
        ttk.Label(dbar, text="Детали   Ctrl+C копирует выделение (и на русской раскладке)").pack(side="left")
        ttk.Button(dbar, text="Copy all", command=lambda: self._clipboard(self.ipinfo.get("1.0", "end-1c"))).pack(side="right", padx=2)
        ttk.Button(dbar, text="Copy sel", command=lambda: self._copy_from_widget(self.ipinfo)).pack(side="right", padx=2)
        self.ipinfo = self._tx(detf, height=12, wrap="word", font=("Consolas", 10))
        self.ipinfo.pack(fill="both", expand=True)
        self.ipinfo.insert("1.0", "Выбери соединение или сайт. URL / Open in browser — если это веб.")
        self.ipinfo.bind("<Button-3>", lambda e: self._text_context(e, self.ipinfo))

    def _build_packets(self):
        bar = ttk.Frame(self.tab_pkt)
        bar.pack(fill="x", padx=8, pady=4)
        ttk.Label(bar, text="Display filter").pack(side="left")
        self.flt = ttk.Entry(bar)
        self.flt.pack(side="left", fill="x", expand=True, padx=8)
        self.flt.bind("<KeyRelease>", self._on_filter_key)
        self.flt.bind("<Return>", lambda *_: self.rebuild_packets())
        ttk.Button(bar, text="Применить", command=self.rebuild_packets).pack(side="left", padx=2)
        ttk.Button(bar, text="Сброс", command=self._clear_filter).pack(side="left", padx=2)
        ttk.Button(bar, text="Follow", command=self.follow_selected).pack(side="left", padx=8)
        ttk.Button(bar, text="Копировать WS filter", command=self.copy_ws_filter).pack(side="left", padx=2)
        ttk.Button(bar, text="Пометить", command=self.mark_selected).pack(side="left", padx=2)
        ttk.Label(bar, text='http  tls  dns  ip.addr==1.2.3.4  tcp.port==443  contains "token"  and / or',
                  style="Muted.TLabel").pack(side="left", padx=10)

        pan = ttk.Panedwindow(self.tab_pkt, orient="vertical")
        pan.pack(fill="both", expand=True, padx=8, pady=4)
        top = ttk.Frame(pan)
        bot = ttk.Frame(pan)
        pan.add(top, weight=3)
        pan.add(bot, weight=2)
        wrap, self.pkts = self._scroll_tree(
            top,
            ("no", "time", "src", "dst", "proto", "len", "info"),
            ("No", "Time", "Source", "Destination", "Proto", "Len", "Info"),
            (55, 90, 200, 200, 70, 55, 420),
            height=14,
            stretch_cols=("info",),
        )
        wrap.pack(fill="both", expand=True)
        self.pkts.bind("<<TreeviewSelect>>", lambda *_: self._on_pkt_select())
        self.pkts.bind("<Double-1>", lambda *_: self.follow_selected())
        self._pkt_iid: dict[int, str] = {}

        botp = ttk.Panedwindow(bot, orient="horizontal")
        botp.pack(fill="both", expand=True)
        dfr, hfr = ttk.Frame(botp), ttk.Frame(botp)
        botp.add(dfr, weight=1)
        botp.add(hfr, weight=1)
        ttk.Label(dfr, text="Packet details").pack(anchor="w")
        self.details = self._tx(dfr, wrap="word")
        self.details.pack(fill="both", expand=True)
        ttk.Label(hfr, text="Hex dump + ASCII").pack(anchor="w")
        self.hexv = self._tx(hfr)
        self.hexv.pack(fill="both", expand=True)

    def _build_http(self):
        hint = ttk.Label(
            self.tab_http,
            text="Расшифрованные HTTP/HTTPS через встроенный MITM. Установи Lab CA, затем HTTP(S)_PROXY=127.0.0.1:порт.",
            style="Muted.TLabel",
        )
        hint.pack(anchor="w", padx=8, pady=4)
        wrap, self.http_tv = self._scroll_tree(
            self.tab_http,
            ("ex", "t", "dir", "method", "host", "path", "info", "len"),
            ("#", "Time", "Dir", "Method", "Host", "Path (запрос↔ответ)", "Info", "B"),
            (50, 70, 50, 70, 160, 260, 280, 60),
            height=12,
            stretch_cols=("info",),
        )
        wrap.pack(fill="both", expand=True, padx=8)
        self.http_tv.bind("<<TreeviewSelect>>", lambda *_: self._on_http_select())
        hbar = ttk.Frame(self.tab_http)
        hbar.pack(fill="x", padx=8, pady=(2, 0))
        ttk.Button(hbar, text="JSON pretty", command=lambda: self._http_view_set("json")).pack(side="left")
        ttk.Button(hbar, text="Raw", command=lambda: self._http_view_set("raw")).pack(side="left", padx=4)
        ttk.Button(hbar, text="Hex", command=lambda: self._http_view_set("hex")).pack(side="left", padx=4)
        ttk.Button(hbar, text="Decode d= (collect)", command=lambda: self._http_view_set("collect")).pack(side="left", padx=4)
        ttk.Button(hbar, text="Image", command=lambda: self._http_view_set("image")).pack(side="left", padx=4)
        ttk.Button(hbar, text="Probe", command=lambda: self._http_view_set("probe")).pack(side="left", padx=4)
        ttk.Button(hbar, text="Открыть картинку", command=self._http_open_image).pack(side="left", padx=8)
        self._http_orig_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(hbar, text="оригинал (до правил)", variable=self._http_orig_var,
                        command=self._http_view_orig).pack(side="left", padx=8)
        self.http_mode_l = ttk.Label(hbar, text="", style="Muted.TLabel")
        self.http_mode_l.pack(side="right", padx=4)

        hbar2 = ttk.Frame(self.tab_http)
        hbar2.pack(fill="x", padx=8, pady=(2, 0))
        ttk.Button(hbar2, text="→ Правило: ОТВЕТ клиенту",
                   command=lambda: self._http_add_rule("response")).pack(side="left", padx=(0, 4))
        ttk.Button(hbar2, text="→ Правило: ЗАПРОС на сервер",
                   command=lambda: self._http_add_rule("request")).pack(side="left", padx=4)
        ttk.Button(hbar2, text="Collect: заменить строки…",
                   command=self._http_collect_replace_strings).pack(side="left", padx=8)
        ttk.Button(hbar2, text="Отправить ответ…", command=self._http_send_response).pack(side="left", padx=4)
        ttk.Button(hbar2, text="Отправить запрос…", command=self._http_send_request).pack(side="left", padx=4)
        ttk.Button(hbar2, text="Copy as curl", command=self._http_copy_curl).pack(side="left", padx=4)
        ttk.Button(hbar2, text="Copy URL", command=self._http_copy_url).pack(side="left", padx=4)
        ttk.Button(hbar2, text="Save body…", command=self._http_save_body).pack(side="left", padx=4)
        ttk.Button(hbar2, text="DNS", command=self._http_dns).pack(side="left", padx=4)
        ttk.Button(hbar2, text="→ Pentest", command=self._pentest_from_http).pack(side="left", padx=4)
        ttk.Button(hbar2, text="Очистить список", command=self._http_clear_list).pack(side="right", padx=4)

        self.http_role_l = ttk.Label(
            self.tab_http,
            text="C→S = запрос на сервер (collect PC-data). S→C = ответ клиенту (status JSON).",
            style="Muted.TLabel",
        )
        self.http_role_l.pack(anchor="w", padx=8, pady=(2, 0))
        self.http_split = ttk.Panedwindow(self.tab_http, orient="horizontal")
        self.http_split.pack(fill="both", expand=True, padx=8, pady=4)
        left = ttk.Frame(self.http_split)
        right = ttk.Frame(self.http_split)
        self.http_split.add(left, weight=3)
        self.http_split.add(right, weight=2)
        self.http_body = self._tx(left, height=14, wrap="none")
        self.http_body.pack(fill="both", expand=True)
        ttk.Label(right, text="Превью картинки", style="Muted.TLabel").pack(anchor="w")
        self.http_img_canvas = tk.Canvas(right, bg="#2a2a2a", highlightthickness=0)
        self.http_img_canvas.pack(fill="both", expand=True)
        self.http_img_meta = ttk.Label(right, text="", style="Muted.TLabel")
        self.http_img_meta.pack(anchor="w", pady=2)
        self._http_photo = None  # keep ref for PhotoImage
        self._http_img_bytes: bytes | None = None
        self._http_recs: dict[str, dict] = {}
        self._http_ex: dict[int, dict] = {}  # exchange_id → request rec
        self._http_view_mode = "json"
        self._http_orig_mode = False
        self._http_current_rec: dict | None = None

    def _build_stream(self):
        bar = ttk.Frame(self.tab_stream)
        bar.pack(fill="x", padx=8, pady=4)
        ttk.Button(bar, text="Follow выделенный пакет / соединение",
                   command=self.follow_selected).pack(side="left")
        ttk.Button(bar, text="Как ASCII", command=lambda: self._stream_mode("ascii")).pack(side="left", padx=4)
        ttk.Button(bar, text="Как hex", command=lambda: self._stream_mode("hex")).pack(side="left", padx=4)
        ttk.Button(bar, text="Как raw UTF-8", command=lambda: self._stream_mode("utf8")).pack(side="left", padx=4)
        ttk.Button(bar, text="Сохранить stream…", command=self.save_stream).pack(side="left", padx=8)
        self.stream_meta = ttk.Label(bar, text="", style="Muted.TLabel")
        self.stream_meta.pack(side="left", padx=12)
        self.stream_tx = self._tx(self.tab_stream, wrap="none")
        self.stream_tx.pack(fill="both", expand=True, padx=8, pady=4)
        self._stream_bytes = b""
        self._stream_key = ""

    def _build_stats(self):
        row = ttk.Frame(self.tab_stats)
        row.pack(fill="x", padx=8, pady=4)
        ttk.Button(row, text="Обновить", command=self.refresh_stats).pack(side="left")
        self.pps_l = ttk.Label(row, text="", style="Status.TLabel")
        self.pps_l.pack(side="left", padx=16)
        pan = ttk.Panedwindow(self.tab_stats, orient="horizontal")
        pan.pack(fill="both", expand=True, padx=8, pady=4)
        a, b, c = ttk.Frame(pan), ttk.Frame(pan), ttk.Frame(pan)
        pan.add(a, weight=1)
        pan.add(b, weight=2)
        pan.add(c, weight=2)
        ttk.Label(a, text="Протоколы").pack(anchor="w")
        w1, self.st_proto = self._scroll_tree(
            a, ("p", "n", "b"), ("Proto", "Packets", "Bytes"), (90, 80, 90), 18, stretch_cols=(),
        )
        w1.pack(fill="both", expand=True)
        ttk.Label(b, text="Conversations").pack(anchor="w")
        w2, self.st_conv = self._scroll_tree(
            b, ("a", "b", "proto", "n", "bytes"),
            ("Endpoint A", "Endpoint B", "Proto", "Pkts", "Bytes"),
            (180, 180, 60, 60, 80), 18, stretch_cols=("b",),
        )
        w2.pack(fill="both", expand=True)
        ttk.Label(c, text="Endpoints / top talkers").pack(anchor="w")
        w3, self.st_ep = self._scroll_tree(
            c, ("ip", "n", "bytes", "ports"),
            ("IP", "Pkts", "Bytes", "Ports"),
            (160, 70, 90, 160), 18, stretch_cols=("ports",),
        )
        w3.pack(fill="both", expand=True)

    def _build_proxy(self):
        top = ttk.Frame(self.tab_proxy)
        top.pack(fill="x", padx=8, pady=4)
        self.proxy_stat = ttk.Label(top, text="proxy: starting…", style="Status.TLabel")
        self.proxy_stat.pack(side="left")
        ttk.Button(top, text="Select all", command=lambda: self._select_all_widget(self.proxy_console)).pack(side="right", padx=2)
        ttk.Button(top, text="Copy all", command=self._proxy_copy_all).pack(side="right", padx=2)
        ttk.Button(top, text="Clear", command=self._proxy_clear).pack(side="right", padx=2)
        ttk.Button(top, text="Stop", command=self.stop_proxy).pack(side="right", padx=2)
        ttk.Button(top, text="Start", command=lambda: self.start_proxy(silent=False)).pack(side="right", padx=2)
        ttk.Button(top, text="CA?", command=self.check_lab_ca).pack(side="right", padx=2)
        ttk.Button(top, text="sslkeys.log", command=self.open_sslkeylog).pack(side="right", padx=2)
        ttk.Button(top, text="Leaf cert…", command=self.export_leaf_cert).pack(side="right", padx=2)
        self.proxy_meta = ttk.Label(self.tab_proxy, text="", style="Muted.TLabel")
        self.proxy_meta.pack(anchor="w", padx=8)
        self.tls_insp = ttk.Label(
            self.tab_proxy,
            text="HTTPS: CONNECT → Lab CA MITM → origin. ALPN=http/1.1 (rewrite). "
                 "Ключи сессии пишутся в sslkeys.log самим прокси.",
            style="Muted.TLabel", wraplength=1100,
        )
        self.tls_insp.pack(anchor="w", padx=8)
        ttk.Label(
            self.tab_proxy,
            text="Сюда пишется всё, что проходит через 127.0.0.1:8888: CONNECT, HTTP, TLS, ошибки. "
                 "Игра сюда попадёт только если сама использует HTTP_PROXY.",
            style="Muted.TLabel",
        ).pack(anchor="w", padx=8, pady=(0, 4))
        pan = ttk.Panedwindow(self.tab_proxy, orient="vertical")
        pan.pack(fill="both", expand=True, padx=8, pady=4)
        tf, bf = ttk.Frame(pan), ttk.Frame(pan)
        pan.add(tf, weight=2)
        pan.add(bf, weight=3)
        ttk.Label(tf, text="Запросы / туннели").pack(anchor="w")
        wrap, self.proxy_tv = self._scroll_tree(
            tf,
            ("t", "dir", "method", "host", "path", "len", "info"),
            ("Time", "Dir", "Method", "Host", "Path / status", "B", "Info"),
            (80, 50, 70, 200, 240, 60, 360),
            height=8,
            stretch_cols=("info",),
        )
        wrap.pack(fill="both", expand=True)
        ttk.Label(bf, text="Консоль прокси   Ctrl+A выделить всё   Ctrl+C копировать").pack(anchor="w")
        self.proxy_console = self._tx(bf, wrap="word", height=16)
        self.proxy_console.pack(fill="both", expand=True)
        self._proxy_console_write("ожидание трафика на 127.0.0.1:8888 …")

    def _proxy_console_write(self, line: str):
        if not getattr(self, "proxy_console", None):
            return
        ts = datetime.now().strftime("%H:%M:%S")
        try:
            at_bot = float(self.proxy_console.yview()[1]) >= 0.99
        except (tk.TclError, ValueError, IndexError):
            at_bot = True
        self.proxy_console.insert("end", f"{ts}  {line}\n")
        if at_bot and self._auto_scroll.get():
            self.proxy_console.see("end")

    def _update_proxy_meta(self):
        listen = "off"
        active = 0
        if self.proxy and self.proxy.running:
            listen = f"127.0.0.1:{self.proxy.port}"
            active = int(getattr(self.proxy, "active", 0) or 0)
        txt = (
            f"listen {listen}   active {active}   "
            f"req {self._proxy_reqs}   err {self._proxy_errs}   "
            f"↑ {self._proxy_bytes_up} B   ↓ {self._proxy_bytes_down} B   "
            f"rules {len(self.rules.enabled())}/{len(self.rules.rules)}   "
            f"CA {self.certs.ca_cert_path}"
        )
        if getattr(self, "proxy_meta", None):
            self.proxy_meta.configure(text=txt)
        if getattr(self, "proxy_stat", None):
            self.proxy_stat.configure(text=f"proxy {listen}   conn={active}")

    def _proxy_on_event(self, ev: dict):
        kind = ev.get("kind") or ""
        host = ev.get("host") or ev.get("dst") or ""
        info = ev.get("info") or ev.get("msg") or ""
        ln = int(ev.get("length") or 0)
        direction = ev.get("dir") or ""
        method = ev.get("method") or ""
        path = ev.get("path") or ""
        if kind == "http":
            self._proxy_reqs += 1
            if "C" in direction and "S" in direction and direction.index("C") < direction.index("S"):
                self._proxy_bytes_up += ln
            elif direction.startswith("S"):
                self._proxy_bytes_down += ln
            else:
                self._proxy_bytes_up += ln
            if getattr(self, "proxy_tv", None):
                tags = [_tag_for(ev.get("proto") or "HTTP")]
                if ev.get("modified"):
                    tags.append("mark")
                follow = self._tree_at_bottom(self.proxy_tv)
                iid = self.proxy_tv.insert("", "end", values=(
                    datetime.now().strftime("%H:%M:%S"),
                    direction, method, host, path[:120], ln, (info or "")[:240],
                ), tags=tuple(tags))
                self._trim_tree(self.proxy_tv, max_rows=2500)
                self._maybe_follow(self.proxy_tv, iid, follow)
            line = f"{direction or 'HTTP':5} {method:6} {host}{path}  {ln}B  {info}"
            if ev.get("modified"):
                line = "⚡ " + line
        elif kind == "tls":
            line = f"TLS   {direction or 'open':5} {host}:{ev.get('port') or ''}  {info}"
            if getattr(self, "proxy_tv", None):
                self.proxy_tv.insert("", "end", values=(
                    datetime.now().strftime("%H:%M:%S"), direction or "TLS", "",
                    host, f":{ev.get('port') or ''}", 0, (info or "")[:240],
                ), tags=("tls",))
            if getattr(self, "tls_insp", None):
                self.tls_insp.configure(text=info[:500] or line)
        elif kind == "tls_err":
            self._proxy_errs += 1
            line = f"TLS-ERR  {host}:{ev.get('port') or ''}  {info}"
            if getattr(self, "tls_insp", None):
                self.tls_insp.configure(text=line[:500])
        elif kind == "proxy_err":
            self._proxy_errs += 1
            line = f"ERR   {info}"
        else:
            line = info or str({k: ev[k] for k in ev if k != "payload"})
        self._proxy_console_write(line)
        self._update_proxy_meta()

    def _proxy_clear(self):
        self._proxy_reqs = self._proxy_errs = 0
        self._proxy_bytes_up = self._proxy_bytes_down = 0
        if getattr(self, "proxy_console", None):
            self.proxy_console.delete("1.0", "end")
        if getattr(self, "proxy_tv", None):
            self.proxy_tv.delete(*self.proxy_tv.get_children(""))
        self._update_proxy_meta()
        self._proxy_console_write("лог очищен")

    def _proxy_copy_all(self):
        if not getattr(self, "proxy_console", None):
            return
        self._clipboard(self.proxy_console.get("1.0", "end-1c"))

    # ── правила перезаписи (rewrite) ───────────────────────────────────
    def _build_rules(self):
        top = ttk.Frame(self.tab_rules)
        top.pack(fill="x", padx=8, pady=4)
        ttk.Label(
            top,
            text="Правила применяются в реальном времени к каждому сообщению MITM "
                 "(HTTP/1.1 + WebSocket text/JSON). Матч: Host / Path подстрока или re:regex. "
                 "Первое rewrite/drop выигрывает. Hits — сколько раз сработало. "
                 "Файл: rules.json.",
            style="Muted.TLabel",
        ).pack(anchor="w")
        lim = ttk.Frame(self.tab_rules)
        lim.pack(fill="x", padx=8, pady=2)
        ttk.Label(
            lim,
            text="⚠ Pinning / игнор прокси: этот MITM НЕ обходит certificate pinning и игры, "
                 "которые не читают HTTP_PROXY. Тогда видны только IP:порт / pcap / SSLKEYLOGFILE. "
                 "HTTP/2 принудительно снижен до HTTP/1.1 через ALPN.",
            style="Muted.TLabel",
            wraplength=1100,
        ).pack(anchor="w")
        br = "brotli OK" if brotli_available() else "brotli НЕ установлен (pip install brotli)"
        ttk.Label(lim, text=f"Сжатие тел: gzip / deflate / br ({br})", style="Muted.TLabel").pack(anchor="w")
        btns = ttk.Frame(self.tab_rules)
        btns.pack(fill="x", padx=8, pady=2)
        ttk.Button(btns, text="+ Добавить", style="Accent.TButton", command=self._rule_add).pack(side="left")
        ttk.Button(btns, text="Изменить", command=self._rule_edit).pack(side="left", padx=4)
        ttk.Button(btns, text="Удалить", style="Danger.TButton", command=self._rule_del).pack(side="left", padx=4)
        ttk.Button(btns, text="Вкл/Выкл", command=self._rule_toggle).pack(side="left", padx=4)
        ttk.Button(btns, text="Выключить все", command=self._rules_disable_all).pack(side="left", padx=4)
        ttk.Button(btns, text="Вверх", command=lambda: self._rule_move(-1)).pack(side="left", padx=4)
        ttk.Button(btns, text="Вниз", command=lambda: self._rule_move(1)).pack(side="left", padx=4)
        ttk.Button(btns, text="Сброс hits", command=self._rules_reset_hits).pack(side="left", padx=8)
        ttk.Button(btns, text="Перечитать файл", command=self._rules_reload).pack(side="left", padx=4)
        ttk.Button(btns, text="Сохранить файл", command=self._rules_save_msg).pack(side="left", padx=4)
        ttk.Button(btns, text="Очистить все", style="Danger.TButton", command=self._rules_clear).pack(side="left", padx=4)
        self.rules_count_l = ttk.Label(btns, text="", style="Warn.TLabel")
        self.rules_count_l.pack(side="left", padx=10)
        wrap, self.rules_tv = self._scroll_tree(
            self.tab_rules,
            ("on", "name", "dir", "host", "path", "method", "action", "hits", "last", "summary"),
            ("On", "Name", "Dir", "Host", "Path", "Method", "Action", "Hits", "Last", "Summary"),
            (36, 130, 70, 140, 180, 60, 70, 50, 160, 320),
            height=12,
            stretch_cols=("summary",),
        )
        wrap.pack(fill="both", expand=True, padx=8, pady=4)
        self.rules_tv.bind("<Double-1>", lambda *_: self._rule_edit())
        self.rules_tv.bind("<Delete>", lambda *_: self._rule_del())
        self._rules_hits_pending = False
        self._refresh_rules_tree()

    def _rule_iid(self, i: int) -> str:
        # Tk Treeview запрещает целочисленные iid ("0","1",…) — таблица остаётся пустой.
        return f"r{i}"

    def _rule_index_from_iid(self, s) -> int | None:
        if s is None:
            return None
        t = str(s)
        if t.startswith("r") and t[1:].isdigit():
            return int(t[1:])
        if t.isdigit():
            return int(t)
        return None

    def _refresh_rules_tree(self):
        if not getattr(self, "rules_tv", None):
            return
        sel_idx = []
        for s in self.rules_tv.selection():
            i = self._rule_index_from_iid(s)
            if i is not None:
                sel_idx.append(i)
        try:
            self.rules_tv.delete(*self.rules_tv.get_children())
        except tk.TclError:
            pass
        for i, r in enumerate(self.rules.rules):
            tag = "http" if r.enable else "other"
            last = ""
            if r.hits:
                last = f"{r.last_result}"
                if r.last_preview:
                    last += f" · {r.last_preview[:80]}"
            path_show = r.path or "*"
            if getattr(r, "query", None):
                path_show = f"{path_show}?{r.query}"
            vals = (
                "✓" if r.enable else "—", r.name, r.direction,
                r.host or "*", path_show, r.method or "*", r.action,
                str(r.hits), last, r.summary(),
            )
            try:
                self.rules_tv.insert("", "end", iid=self._rule_iid(i), values=vals, tags=(tag,))
            except tk.TclError:
                self.rules_tv.insert("", "end", values=vals, tags=(tag,))
        for i in sel_idx:
            try:
                self.rules_tv.selection_add(self._rule_iid(i))
            except tk.TclError:
                pass
        self._rules_hits_pending = False
        n = len(self.rules.rules)
        on = len(self.rules.enabled())
        lbl = getattr(self, "rules_count_l", None)
        if lbl is not None:
            path = getattr(self.rules, "path", None) or ""
            if n == 0:
                lbl.configure(text="в памяти 0 правил  (пусто)")
            else:
                lbl.configure(text=f"в памяти {n}  ·  включено {on}  ·  {path}")

    def _rules_reset_hits(self):
        self.rules.reset_hits()
        self._refresh_rules_tree()
        self._log("hits сброшены")

    def _rules_reload(self):
        try:
            self.rules.load()
        except Exception as e:
            messagebox.showerror("Правила", f"Не прочитался файл:\n{e}")
            return
        self._refresh_rules_tree()
        self._log(f"правила перечитаны из {self.rules.path}  ({len(self.rules.rules)} шт.)")
        messagebox.showinfo("Правила", f"Загружено правил: {len(self.rules.rules)}\n{self.rules.path}")

    def _schedule_rules_hits_refresh(self):
        if getattr(self, "_rules_hits_pending", False):
            return
        self._rules_hits_pending = True
        self.after(300, self._refresh_rules_tree)
    def _selected_rule_index(self):
        sel = self.rules_tv.selection()
        if not sel:
            return None
        return self._rule_index_from_iid(sel[0])

    def _rule_add(self):
        self._rule_dialog(None)

    def _rule_edit(self):
        i = self._selected_rule_index()
        if i is None:
            messagebox.showinfo("Правило", "Выбери правило в списке")
            return
        self._rule_dialog(self.rules.rules[i], i)

    def _rule_del(self):
        sel = list(self.rules_tv.selection())
        if not sel:
            messagebox.showinfo("Правило", "Выдели правило(а) в списке и нажми Удалить")
            return
        idxs = []
        for s in sel:
            i = self._rule_index_from_iid(s)
            if i is not None:
                idxs.append(i)
        idxs = sorted(set(idxs), reverse=True)
        if not idxs:
            return
        lines = []
        for i in reversed(idxs):
            if 0 <= i < len(self.rules.rules):
                r = self.rules.rules[i]
                lines.append(f"• [{i}] {r.direction} {r.method or '*'} {r.host}{r.path}  «{r.name}»")
        if not messagebox.askyesno(
            "Удалить правила",
            f"Удалить {len(idxs)} шт. с диска (rules.json)?\n\n" + "\n".join(lines[:12])
            + ("\n…" if len(lines) > 12 else "")
            + "\n\nЕсли файл занят — удаление отменится, правило останется.",
        ):
            return
        snapshot = [r.to_dict() for r in self.rules.rules]
        for i in idxs:
            if 0 <= i < len(self.rules.rules):
                del self.rules.rules[i]
        if not self._rules_save_verified(snapshot):
            return
        self._log(f"удалено правил: {len(idxs)}  осталось {len(self.rules.rules)}")

    def _rules_disable_all(self):
        if not self.rules.rules:
            return
        n = sum(1 for r in self.rules.rules if r.enable)
        if n == 0:
            messagebox.showinfo("Правила", "Все уже выключены")
            return
        if not messagebox.askyesno("Правила", f"Выключить все {n} активных правил?"):
            return
        snapshot = [r.to_dict() for r in self.rules.rules]
        for r in self.rules.rules:
            r.enable = False
        self._rules_save_verified(snapshot)

    def _rule_toggle(self):
        i = self._selected_rule_index()
        if i is None:
            return
        snapshot = [r.to_dict() for r in self.rules.rules]
        r = self.rules.rules[i]
        r.enable = not r.enable
        self._rules_save_verified(snapshot)

    def _rules_clear(self):
        if not self.rules.rules:
            return
        if not messagebox.askyesno("Правила", f"Удалить все {len(self.rules.rules)} правил с диска?"):
            return
        snapshot = [r.to_dict() for r in self.rules.rules]
        self.rules.rules.clear()
        self._rules_save_verified(snapshot)

    def _rules_save_msg(self):
        if self._rules_save_verified():
            self._log(f"правила сохранены → {self.rules.path}")

    def _rules_save_verified(self, restore: list | None = None) -> bool:
        """Пишем rules.json и сверяем. При ошибке откатываем память — правило не «удаляется в GUI, но живёт на диске»."""
        try:
            self.rules.save()
            if self.rules.path and self.rules.path.exists():
                disk = json.loads(self.rules.path.read_text(encoding="utf-8"))
                n_disk = len(disk) if isinstance(disk, list) else -1
                if n_disk != len(self.rules.rules):
                    raise RuntimeError(
                        f"на диске {n_disk} правил, в памяти {len(self.rules.rules)}.\n"
                        f"Файл мог быть занят. Закрой второй ProcNetMon и повтори."
                    )
        except Exception as e:
            if restore is not None:
                from pnm.core.mitm.rules import Rule
                self.rules.rules = [Rule.from_dict(d) for d in restore]
            messagebox.showerror("Правила", f"Не сохранилось — изменения отменены:\n{e}")
            self._log(f"ошибка save rules: {e}")
            self._refresh_rules_tree()
            return False
        self._refresh_rules_tree()
        self._log(f"правил: {len(self.rules.rules)} (активны: {len(self.rules.enabled())})  disk=ok")
        return True

    def _rules_save_and_refresh(self):
        self._rules_save_verified()

    def _rule_move(self, delta: int):
        i = self._selected_rule_index()
        if i is None:
            return
        j = i + delta
        if 0 <= j < len(self.rules.rules):
            snapshot = [r.to_dict() for r in self.rules.rules]
            self.rules.rules[i], self.rules.rules[j] = self.rules.rules[j], self.rules.rules[i]
            if self._rules_save_verified(snapshot):
                try:
                    self.rules_tv.selection_set(self._rule_iid(j))
                except tk.TclError:
                    pass

    def _http_collect_replace_strings(self):
        """Выдели C→S collect.php → правило request: все строковые поля → заданный текст."""
        req, _resp = self._http_resolve_pair()
        if req is None:
            messagebox.showinfo("Collect", "Выдели строку ЗАПРОСА C→S collect.php")
            return
        fields = self._http_req_fields(req)
        if "collect" not in (fields.get("path") or "").lower():
            if not messagebox.askyesno(
                "Collect",
                f"Path не collect.php:\n{fields.get('path')}\n\nВсё равно заменить строки в теле?",
            ):
                return
        body = self._http_body_bytes_from_rec(req)
        if not body:
            messagebox.showerror("Collect", "Пустое тело запроса")
            return

        dlg, fr, foot = self._dlg_shell("Collect: заменить все строки", "520x220")
        ttk.Label(
            fr,
            text="Все строковые значения внутри d= (ник, PC, пути…) станут этим текстом.\n"
                 "Числа (RAM, CPU cores…) не трогаем. Упакуем обратно в d=&r=0.",
            wraplength=480,
        ).pack(anchor="w")
        url_v = tk.StringVar(value="https://t.me/HackerGruppEclips")
        ttk.Entry(fr, textvariable=url_v).pack(fill="x", pady=8)
        layers_v = tk.StringVar(value="")
        row = ttk.Frame(fr)
        row.pack(fill="x")
        ttk.Label(row, text="Слоёв base64 (пусто = как в оригинале):").pack(side="left")
        ttk.Entry(row, textvariable=layers_v, width=6).pack(side="left", padx=6)

        def go():
            text = url_v.get().strip()
            if not text:
                messagebox.showerror("Collect", "Пустая строка", parent=dlg)
                return
            lay = None
            if layers_v.get().strip():
                try:
                    lay = int(layers_v.get().strip())
                except ValueError:
                    messagebox.showerror("Collect", "Слои — число", parent=dlg)
                    return
            res = collect_replace_strings_to_form(body, text, layers=lay)
            if not res.get("ok"):
                messagebox.showerror("Collect", res.get("error") or "fail", parent=dlg)
                return
            form = res["form"]
            host = fields["host"] or "sofront.ru"
            path = fields["path"] or "/apifelina/collect.php"
            method = fields["method"] or "POST"
            rule = Rule(
                enable=True,
                name=f"REQ collect → {text[:40]}",
                direction="request",
                host=host, path=path, query=fields.get("query") or "",
                method=method, action="replace", value=form,
            )
            idx = self._find_rule_index(rule)
            snapshot = [r.to_dict() for r in self.rules.rules]
            if idx is not None:
                self.rules.rules[idx].value = form
                self.rules.rules[idx].enable = True
                self.rules.rules[idx].direction = "request"
            else:
                self.rules.rules.append(rule)
                idx = len(self.rules.rules) - 1
            if not self._rules_save_verified(snapshot):
                return
            messagebox.showinfo(
                "Collect",
                f"Правило[{idx}] на диске\nслоёв={res['layers']}\nvalue=d=… ({len(form)} байт)\n"
                "Следующий POST collect.php уйдёт с новыми строками.",
                parent=dlg,
            )
            dlg.destroy()

        self._dlg_footer_buttons(foot, [
            ("Создать / обновить правило", go, True),
            ("Отмена", dlg.destroy),
        ])

    def _rule_value_text(self, val_var, val_txt) -> str:
        multi = val_txt.get("1.0", "end-1c")
        if multi.strip():
            return multi[:-1] if multi.endswith("\n") else multi
        return val_var.get() or ""

    def _rule_set_value_text(self, val_var, val_txt, text: str):
        val_txt.delete("1.0", "end")
        val_txt.insert("1.0", text)
        val_var.set(text.splitlines()[0] if text else "")

    def _rule_collect_fill_strings(self, val_var, val_txt):
        cur = self._rule_value_text(val_var, val_txt)
        if not cur.strip():
            messagebox.showinfo("Collect", "Сначала тело d=… в поле Значение")
            return
        text = simpledialog.askstring(
            "Collect",
            "На что заменить ВСЕ строковые значения?",
            initialvalue="https://t.me/HackerGruppEclips",
            parent=self,
        )
        if text is None:
            return
        text = text.strip()
        if not text:
            return
        res = collect_replace_strings_to_form(cur, text)
        if not res.get("ok"):
            messagebox.showerror("Collect", res.get("error") or "fail")
            return
        self._rule_set_value_text(val_var, val_txt, res["form"])
        messagebox.showinfo("Collect", f"Готово: слоёв={res['layers']}, длина form={len(res['form'])}")

    def _rule_collect_pack_json(self, val_var, val_txt):
        """Если в value лежит pretty JSON — упаковать в d=&r=0."""
        cur = self._rule_value_text(val_var, val_txt).strip()
        # вытащить JSON из pretty-блока
        if "<!-- collect" in cur or cur.lstrip().startswith("{"):
            i = cur.find("{")
            j = cur.rfind("}")
            if i >= 0 and j > i:
                cur = cur[i:j + 1]
        try:
            obj = json.loads(cur)
        except json.JSONDecodeError as e:
            messagebox.showerror("Collect", f"Нужен JSON объект для упаковки:\n{e}")
            return
        layers = simpledialog.askinteger(
            "Collect", "Сколько слоёв base64? (обычно 3 или 4)",
            initialvalue=3, minvalue=1, maxvalue=8, parent=self,
        )
        if not layers:
            return
        form = encode_collect_form(obj, layers=int(layers))
        self._rule_set_value_text(val_var, val_txt, form)
        messagebox.showinfo("Collect", f"Упаковано в d=… слоёв={layers}, длина={len(form)}")

    def _http_add_rule(self, direction: str = "response"):
        """Правило на ответ клиенту ИЛИ на запрос к серверу — по паре #exchange."""
        direction = "request" if direction == "request" else "response"
        req, resp = self._http_resolve_pair()
        if req is None:
            messagebox.showerror(
                "Нет пары запрос↔ответ",
                "Не найден ЗАПРОС (C→S) для этой строки.\n"
                "Кликни строку collect.php с Dir=C→S или парный S→C с тем же #.",
            )
            return

        fields = self._http_req_fields(req)
        host, path, query, method = fields["host"], fields["path"], fields["query"], fields["method"]
        if not path:
            messagebox.showerror("Нет path", "У запроса пустой Path.")
            return

        # Тело правила берём ТОЛЬКО из нужной стороны пары (не из редактора!)
        value = ""
        src = req if direction == "request" else resp
        if src is None:
            messagebox.showinfo(
                "Нет тела",
                ("Выдели ответ S→C этой же пары (#), либо оставь value пустым и впиши вручную."
                 if direction == "response" else
                 "Не найден запрос C→S — странно. Выдели строку C→S."),
            )
        else:
            body = src.get("payload") or b""
            _hdr, decoded, _note = self._http_decode_message(body)
            # для правила — сырое тело после gunzip, НЕ pretty collect-decode
            try:
                value = decoded.decode("utf-8").strip()
            except UnicodeDecodeError:
                value = self._format_http_body_text(decoded, "raw")

        qshort = ("?" + query[:40]) if query else ""
        side = "REQ" if direction == "request" else "RESP"
        name = f"{side} {method} {path[:36]}{qshort}"
        if not host:
            host = "sofront.ru"

        if direction == "request":
            tip = (
                "Это правило меняет ТЕЛО ЗАПРОСА → уходит НА СЕРВЕР.\n"
                f"Для collect.php это form d=… (не JSON статуса).\n\n"
                f"{method} {host}{path}" + (f"?{query}" if query else "")
            )
        else:
            tip = (
                "Это правило меняет ТЕЛО ОТВЕТА → получает ИГРА/клиент.\n"
                "Для collect.php обычно {\"status\":\"updated\",...} — НЕ PC-collect JSON.\n\n"
                f"На запрос: {method} {host}{path}" + (f"?{query}" if query else "")
            )
        if not messagebox.askyesno("Правило " + side, tip + "\n\nОткрыть редактор правила?"):
            return

        rule = Rule(
            enable=True, name=name, direction=direction,
            host=host, path=path, query=query, method=method,
            action="replace", value=value,
        )
        idx = self._find_rule_index(rule)
        if idx is not None:
            existing = self.rules.rules[idx]
            if value:
                existing.value = value
            if query and not getattr(existing, "query", ""):
                existing.query = query
            existing.direction = direction
            self._rule_dialog(existing, idx)
        else:
            self._rule_dialog(rule, None)

    def _http_find_prev_request(self, resp_iid: str):
        """Предыдущий C→S в таблице над этим ответом."""
        kids = list(self.http_tv.get_children())
        try:
            idx = kids.index(resp_iid)
        except ValueError:
            return None
        for i in range(idx - 1, -1, -1):
            r = self._http_recs.get(kids[i])
            if not r:
                continue
            if (r.get("dir") or "").startswith("C"):
                return r
            meth = (r.get("method") or "").upper()
            info = r.get("info") or ""
            if meth in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD") or info.startswith("GET ") or " GET " in f" {info}":
                if r.get("path") or "/apifelina/" in info or info.startswith("GET"):
                    return r
        return None

    def _http_resolve_pair(self):
        """(req, resp) из выделения HTTP-таблицы; любой может быть None."""
        sel = self.http_tv.selection()
        if not sel:
            return None, None
        iid = sel[0]
        rec = self._http_recs.get(iid)
        if not rec:
            return None, None
        is_req = (rec.get("dir") or "").startswith("C") or rec.get("pair_role") == "request"
        req = rec if is_req else rec.get("paired_request")
        resp = rec.get("paired_response") if is_req else rec
        if not is_req:
            resp = rec
        ex = int(rec.get("exchange_id") or 0)
        if req is None and ex and ex in getattr(self, "_http_ex", {}):
            req = self._http_ex[ex]
        if resp is None and ex:
            for other_iid in self.http_tv.get_children():
                r = self._http_recs.get(other_iid)
                if not r:
                    continue
                if int(r.get("exchange_id") or 0) != ex:
                    continue
                if (r.get("dir") or "").startswith("C") or r.get("pair_role") == "request":
                    if req is None:
                        req = r
                else:
                    resp = r
        if req is None and not is_req:
            req = self._http_find_prev_request(iid)
            if req is not None:
                rec["paired_request"] = req
                req["paired_response"] = rec
        if req is None and is_req:
            req = rec
        if resp is None and req is not None:
            resp = req.get("paired_response")
        return req, resp

    def _http_body_bytes_from_rec(self, rec: dict | None) -> bytes:
        if not rec:
            return b""
        raw = self._http_payload_bytes(rec)
        _hdr, decoded, _note = self._http_decode_message(raw)
        return decoded

    def _http_req_fields(self, req: dict | None) -> dict:
        """host/path/query/method/port/is_tls из записи запроса."""
        out = {
            "host": "", "path": "/", "query": "", "method": "GET",
            "port": 443, "is_tls": True,
        }
        if not req:
            return out
        host = (req.get("http_host") or req.get("host") or "").split(":")[0]
        if host.replace(".", "").isdigit() or host in ("127.0.0.1", "localhost"):
            host = ""
        full = req.get("path") or ""
        if full.startswith("http://") or full.startswith("https://"):
            from urllib.parse import urlparse
            u = urlparse(full)
            full = (u.path or "/") + (("?" + u.query) if u.query else "")
            if not host:
                host = u.hostname or ""
        path = full.split("?", 1)[0] or "/"
        query = full.split("?", 1)[1] if "?" in full else ""
        method = (req.get("method") or "GET").upper()
        port = int(req.get("port") or 0) or 443
        proto = (req.get("proto") or "").upper()
        is_tls = "HTTPS" in proto or port == 443
        if not host:
            host = "sofront.ru"
        out.update(host=host, path=path, query=query, method=method, port=port, is_tls=is_tls)
        return out

    def _http_editor_body_bytes(self) -> bytes:
        """Тело из нижнего редактора (без служебных заголовков JSON pretty)."""
        txt = self.http_body.get("1.0", "end-1c")
        # отрезать префикс вида "--- headers ---" если есть
        if "\n\n" in txt and txt.lstrip().startswith("HTTP/"):
            txt = txt.split("\n\n", 1)[1]
        return txt.encode("utf-8")

    def _http_send_response(self):
        """Ручная отправка ответа: очередь на следующие N запросов или inject сейчас."""
        if not self.proxy or not self.proxy.running:
            messagebox.showinfo("Ответ", "Сначала включи MITM ON")
            return
        req, resp = self._http_resolve_pair()
        fields = self._http_req_fields(req)
        # ВАЖНО: тело ответа только из S→C пары. Редактор — только если сейчас смотрим ответ.
        body0 = self._http_body_bytes_from_rec(resp)
        cur = self._http_current_rec
        looking_resp = bool(
            cur and (
                (cur.get("dir") or "").startswith("S")
                or cur.get("pair_role") == "response"
                or cur is resp
            )
        )
        if looking_resp:
            ed = self.http_body.get("1.0", "end-1c").strip()
            if ed:
                # если в редакторе есть HTTP-заголовки ответа — берём только body после пустой строки
                body0 = self._http_editor_body_bytes()
                # collect-pretty / заголовки POST не должны уехать как ответ
                if body0.lstrip().startswith(b"POST ") or b"<!-- collect decode" in body0[:200]:
                    messagebox.showwarning(
                        "Ответ",
                        "В редакторе сейчас тело ЗАПРОСА (collect).\n"
                        "Для ответа клиенту выдели строку S→C (200 OK),\n"
                        "или вставь JSON статуса вручную в диалоге.",
                    )
                    body0 = self._http_body_bytes_from_rec(resp)

        dlg, fr, foot = self._dlg_shell("Отправить ответ клиенту (не путать с запросом!)", "860x700", minsize=(720, 560))

        def row(lab):
            f = ttk.Frame(fr)
            f.pack(fill="x", pady=2)
            ttk.Label(f, text=lab, width=16).pack(side="left")
            return f

        ttk.Label(
            fr,
            text="Это уйдёт как HTTP-ОТВЕТ клиенту (игра). Не подставляй сюда POST/collect PC-data.",
            style="Muted.TLabel", wraplength=600,
        ).pack(anchor="w", pady=(0, 6))

        host_v = tk.StringVar(value=fields["host"])
        path_v = tk.StringVar(value=fields["path"])
        query_v = tk.StringVar(value=fields["query"])
        method_v = tk.StringVar(value=fields["method"])
        status_v = tk.StringVar(value="200")
        count_v = tk.StringVar(value="1")
        mode_v = tk.StringVar(value="queue")
        ct_v = tk.StringVar(value="application/json; charset=utf-8")

        ttk.Entry(row("Host"), textvariable=host_v).pack(side="left", fill="x", expand=True)
        ttk.Entry(row("Path"), textvariable=path_v).pack(side="left", fill="x", expand=True)
        ttk.Entry(row("Query"), textvariable=query_v).pack(side="left", fill="x", expand=True)
        ttk.Entry(row("Method"), textvariable=method_v, width=12).pack(side="left")
        ttk.Entry(row("Status"), textvariable=status_v, width=8).pack(side="left")
        ttk.Entry(row("Content-Type"), textvariable=ct_v).pack(side="left", fill="x", expand=True)
        ttk.Entry(row("Сколько ×"), textvariable=count_v, width=8).pack(side="left")
        mf = row("Режим")
        ttk.Radiobutton(mf, text="очередь на след. N совпадающих запросов",
                        variable=mode_v, value="queue").pack(side="left")
        ttk.Radiobutton(mf, text="сейчас в живые сокеты (без запроса)",
                        variable=mode_v, value="now").pack(side="left", padx=8)

        ttk.Label(fr, text="Тело ОТВЕТА клиенту:").pack(anchor="w", pady=(8, 2))
        body_tx = tk.Text(fr, height=14, wrap="none", font=("Consolas", 10))
        body_tx.pack(fill="both", expand=True)
        try:
            body_tx.insert("1.0", body0.decode("utf-8"))
        except UnicodeDecodeError:
            body_tx.insert("1.0", body0.decode("latin-1", "replace"))

        def go():
            try:
                count = max(1, int(count_v.get().strip() or "1"))
            except ValueError:
                messagebox.showerror("Ответ", "Сколько × — целое число", parent=dlg)
                return
            try:
                status = int(status_v.get().strip() or "200")
            except ValueError:
                messagebox.showerror("Ответ", "Status — число", parent=dlg)
                return
            body = body_tx.get("1.0", "end-1c").encode("utf-8")
            if body.lstrip().startswith(b"POST ") or b"<!-- collect decode" in body[:200]:
                if not messagebox.askyesno(
                    "Похоже на ЗАПРОС",
                    "Тело выглядит как POST/collect-запрос, а не JSON ответа.\n"
                    "Точно отправить ЭТО клиенту как ответ?",
                    parent=dlg,
                ):
                    return
            name = f"manual {method_v.get()} {path_v.get()}"
            if mode_v.get() == "now":
                n = self.proxy.inject_response_now(
                    body=body, status=status, reason="OK", count=count,
                    host_filter=host_v.get().strip(),
                    content_type=ct_v.get().strip() or "text/plain; charset=utf-8",
                    name=name,
                )
                messagebox.showinfo("Ответ", f"Отправлено кадров в живые сокеты: {n}", parent=dlg)
            else:
                path = path_v.get().strip() or "/"
                q = query_v.get().strip()
                full = path + (("?" + q) if q else "")
                n = self.proxy.queue_fake_responses(
                    host=host_v.get().strip(),
                    path=path,
                    query=q,
                    method=method_v.get().strip(),
                    body=body,
                    status=status,
                    count=count,
                    name=name,
                    content_type=ct_v.get().strip() or "text/plain; charset=utf-8",
                )
                messagebox.showinfo(
                    "Ответ",
                    f"В очередь: {n}× на {method_v.get()} {host_v.get()}{full}\n"
                    "Сработают на следующие совпадающие запросы через MITM.",
                    parent=dlg,
                )
            dlg.destroy()

        self._dlg_footer_buttons(foot, [
            ("Отправить", go, True),
            ("Отмена", dlg.destroy),
        ])

    def _http_send_request(self):
        """Replay запроса на origin ×N раз."""
        if not self.proxy or not self.proxy.running:
            messagebox.showinfo("Запрос", "Сначала включи MITM ON")
            return
        req, _resp = self._http_resolve_pair()
        fields = self._http_req_fields(req)
        body0 = self._http_body_bytes_from_rec(req)
        headers0: list[tuple[str, str]] = []
        if req is not None:
            raw = req.get("payload") or b""
            hdr_txt, _decoded, _note = self._http_decode_message(raw)
            for line in (hdr_txt or "").splitlines():
                if ":" in line and not line.upper().startswith("HTTP/"):
                    k, _, v = line.partition(":")
                    headers0.append((k.strip(), v.strip()))
        cur = self._http_current_rec
        looking_req = bool(
            cur and (
                (cur.get("dir") or "").startswith("C")
                or cur.get("pair_role") == "request"
                or cur is req
            )
        )
        if looking_req:
            ed = self.http_body.get("1.0", "end-1c").strip()
            if ed:
                cand = self._http_editor_body_bytes()
                # не брать pretty collect JSON / ответный status JSON как тело запроса
                if cand.lstrip().startswith(b"{") and b'"status"' in cand[:80]:
                    pass  # оставляем body0 из payload
                elif b"<!-- collect decode" in cand[:200]:
                    pass
                else:
                    body0 = cand

        dlg, fr, foot = self._dlg_shell("Отправить запрос на сервер (replay)", "860x680", minsize=(720, 540))

        def row(lab):
            f = ttk.Frame(fr)
            f.pack(fill="x", pady=2)
            ttk.Label(f, text=lab, width=16).pack(side="left")
            return f

        ttk.Label(
            fr,
            text="Это уйдёт НА СЕРВЕР (replay). Для collect — form d=…, не JSON {status:updated}.",
            style="Muted.TLabel", wraplength=600,
        ).pack(anchor="w", pady=(0, 6))

        host_v = tk.StringVar(value=fields["host"])
        port_v = tk.StringVar(value=str(fields["port"]))
        path_v = tk.StringVar(value=fields["path"] + (("?" + fields["query"]) if fields["query"] else ""))
        method_v = tk.StringVar(value=fields["method"])
        count_v = tk.StringVar(value="1")
        tls_v = tk.BooleanVar(value=bool(fields["is_tls"]))

        ttk.Entry(row("Host"), textvariable=host_v).pack(side="left", fill="x", expand=True)
        ttk.Entry(row("Port"), textvariable=port_v, width=8).pack(side="left")
        ttk.Checkbutton(row("TLS"), text="HTTPS", variable=tls_v).pack(side="left")
        ttk.Entry(row("Method"), textvariable=method_v, width=12).pack(side="left")
        ttk.Entry(row("Path+query"), textvariable=path_v).pack(side="left", fill="x", expand=True)
        ttk.Entry(row("Сколько ×"), textvariable=count_v, width=8).pack(side="left")

        ttk.Label(fr, text="Тело ЗАПРОСА на сервер:").pack(anchor="w", pady=(8, 2))
        body_tx = tk.Text(fr, height=12, wrap="none", font=("Consolas", 10))
        body_tx.pack(fill="both", expand=True)
        try:
            body_tx.insert("1.0", body0.decode("utf-8"))
        except UnicodeDecodeError:
            body_tx.insert("1.0", body0.decode("latin-1", "replace"))

        def go():
            host = host_v.get().strip()
            if not host:
                messagebox.showerror("Запрос", "Укажи Host", parent=dlg)
                return
            try:
                port = int(port_v.get().strip() or ("443" if tls_v.get() else "80"))
                count = max(1, int(count_v.get().strip() or "1"))
            except ValueError:
                messagebox.showerror("Запрос", "Port / Сколько — числа", parent=dlg)
                return
            path = path_v.get().strip() or "/"
            body = body_tx.get("1.0", "end-1c").encode("utf-8")
            n = self.proxy.replay_request(
                host=host, port=port, is_tls=bool(tls_v.get()),
                method=method_v.get().strip() or "GET",
                path=path, headers=headers0, body=body, count=count,
            )
            messagebox.showinfo("Запрос", f"Успешных replay: {n} / {count}", parent=dlg)
            dlg.destroy()

        self._dlg_footer_buttons(foot, [
            ("Отправить", go, True),
            ("Отмена", dlg.destroy),
        ])

    def _find_rule_index(self, like: "Rule") -> int | None:
        key = (
            like.direction,
            (like.host or "").lower(),
            (like.path or "").lower(),
            (like.query or "").lower(),
            (like.method or "").upper(),
        )
        for i, r in enumerate(self.rules.rules):
            got = (
                r.direction,
                (r.host or "").lower(),
                (r.path or "").lower(),
                (getattr(r, "query", "") or "").lower(),
                (r.method or "").upper(),
            )
            if got == key:
                return i
        return None

    def _rule_upsert(self, nr: "Rule") -> int:
        idx = self._find_rule_index(nr)
        if idx is not None:
            old = self.rules.rules[idx]
            nr.hits = old.hits
            nr.last_result = old.last_result
            nr.last_preview = old.last_preview
            self.rules.rules[idx] = nr
            return idx
        self.rules.rules.append(nr)
        return len(self.rules.rules) - 1

    def _rule_dialog(self, rule: Rule | None, index: int | None = None):
        r = rule or Rule()
        dlg, body, foot = self._dlg_shell(
            "Правило перезаписи" + (f"  #{index + 1}" if index is not None else "  (новое)"),
            "980x860",
            minsize=(820, 720),
        )

        def row(label):
            f = ttk.Frame(body)
            f.pack(fill="x", pady=2)
            ttk.Label(f, text=label, width=18).pack(side="left")
            return f

        ttk.Label(
            body,
            text="⚠ direction=response → тело клиенту; direction=request → тело на сервер. Path пустой = опасно.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(0, 4))
        dir_hint = ttk.Label(body, text="", style="Muted.TLabel")
        dir_hint.pack(anchor="w", pady=(0, 4))

        def _upd_dir_hint(*_):
            d = (dir_v.get() or "").lower()
            if d == "request":
                dir_hint.configure(
                    text="Сейчас: ЗАПРОС → сервер (для collect.php это d=… PC-data, не {status:updated})"
                )
            else:
                dir_hint.configure(
                    text="Сейчас: ОТВЕТ → клиент/игра (для collect.php обычно {\"status\":\"updated\",...})"
                )

        en = tk.BooleanVar(value=r.enable)
        f0 = row("Включено")
        ttk.Checkbutton(f0, text="применять", variable=en).pack(side="left")

        name_v = tk.StringVar(value=r.name)
        f1 = row("Имя")
        ttk.Entry(f1, textvariable=name_v).pack(side="left", fill="x", expand=True)

        dir_v = tk.StringVar(value=r.direction)
        f2 = row("Направление")
        ttk.Combobox(f2, textvariable=dir_v, values=list(DIRECTIONS),
                     state="readonly", width=14).pack(side="left")
        dir_v.trace_add("write", _upd_dir_hint)
        _upd_dir_hint()

        host_v = tk.StringVar(value=r.host)
        f3 = row("Host (contains)")
        ttk.Entry(f3, textvariable=host_v).pack(side="left", fill="x", expand=True)
        ttk.Label(f3, text="  sofront.ru, не IP", style="Muted.TLabel").pack(side="left")

        path_v = tk.StringVar(value=r.path)
        f4 = row("Path (contains)")
        ttk.Entry(f4, textvariable=path_v).pack(side="left", fill="x", expand=True)

        query_v = tk.StringVar(value=getattr(r, "query", "") or "")
        f4q = row("Query (contains)")
        ttk.Entry(f4q, textvariable=query_v).pack(side="left", fill="x", expand=True)
        ttk.Label(f4q, text="  keyname=actualGameVersion", style="Muted.TLabel").pack(side="left")

        method_v = tk.StringVar(value=r.method)
        f5 = row("Method")
        ttk.Entry(f5, textvariable=method_v, width=14).pack(side="left")

        act_v = tk.StringVar(value=r.action)
        f6 = row("Действие")
        ttk.Combobox(f6, textvariable=act_v, values=list(ACTIONS),
                     state="readonly", width=18).pack(side="left")
        ttk.Label(f6, text="pass / drop / file / replace / json …", style="Muted.TLabel").pack(side="left", padx=8)

        pat_v = tk.StringVar(value=r.pattern)
        f7 = row("Pattern (regex)")
        ttk.Entry(f7, textvariable=pat_v).pack(side="left", fill="x", expand=True)

        status_v = tk.StringVar(value=str(r.status))
        reason_v = tk.StringVar(value=r.reason)
        delay_v = tk.StringVar(value=str(r.delay_ms))
        f8 = row("Status / Reason / Delay")
        ttk.Entry(f8, textvariable=status_v, width=6).pack(side="left")
        ttk.Entry(f8, textvariable=reason_v, width=14).pack(side="left", padx=4)
        ttk.Entry(f8, textvariable=delay_v, width=8).pack(side="left")

        ttk.Label(body, text="Значение (replace = новое тело целиком, без HTTP-заголовков)").pack(
            anchor="w", pady=(8, 0))
        val_var = tk.StringVar(value="")
        val_entry = ttk.Entry(body, textvariable=val_var)
        val_entry.pack(fill="x", pady=2)
        ttk.Label(body, text="Основное тело (это поле важнее однострочного сверху):",
                  style="Muted.TLabel").pack(anchor="w")

        val_txt = self._tx(body, readonly=False, height=16, wrap="word")
        val_txt.pack(fill="both", expand=True, pady=(2, 4))
        if r.value:
            val_txt.insert("1.0", r.value)
            val_var.set((r.value or "").splitlines()[0])

        col_fr = ttk.Frame(body)
        col_fr.pack(fill="x", pady=4)
        ttk.Label(col_fr, text="Collect d=:", style="Muted.TLabel").pack(side="left")
        ttk.Button(
            col_fr, text="Заменить все строки → URL…",
            command=lambda: self._rule_collect_fill_strings(val_var, val_txt),
        ).pack(side="left", padx=6)
        ttk.Button(
            col_fr, text="JSON → упаковать в d=",
            command=lambda: self._rule_collect_pack_json(val_var, val_txt),
        ).pack(side="left", padx=4)

        ttk.Label(body, text="JSON-обновления (только action=json): {\"account.gold\": 999999}").pack(
            anchor="w")
        json_txt = self._tx(body, readonly=False, height=8, wrap="word")
        json_txt.pack(fill="both", expand=True)
        ju = r.json_updates if isinstance(getattr(r, "json_updates", None), dict) else {}
        if ju:
            json_txt.insert("1.0", json.dumps(ju, ensure_ascii=False, indent=2))

        self._dlg_footer_buttons(foot, [
            ("Применить", lambda: self._rule_apply(
                dlg, index, en, name_v, dir_v, host_v, path_v, query_v, method_v, act_v, pat_v,
                status_v, reason_v, delay_v, val_var, val_txt, json_txt,
            ), True),
            ("Отмена", dlg.destroy),
        ])

    def _rule_apply(self, dlg, index, en, name_v, dir_v, host_v, path_v, query_v, method_v,
                    act_v, pat_v, status_v, reason_v, delay_v, val_var, val_txt, json_txt):
        try:
            status = int(status_v.get().strip() or "200")
        except ValueError:
            status = 200
        try:
            delay_ms = int(delay_v.get().strip() or "0")
        except ValueError:
            delay_ms = 0
        jupd = {}
        jtext = json_txt.get("1.0", "end-1c").strip()
        # JSON-обновления нужны только для action=json; для replace (d=…) поле часто мусорят — игнор
        if jtext and act_v.get() == "json":
            try:
                jupd = json.loads(jtext)
                if not isinstance(jupd, dict):
                    messagebox.showerror("JSON", "JSON-обновления должны быть объектом {...}")
                    return
            except json.JSONDecodeError as e:
                messagebox.showerror("JSON", f"Невалидный JSON в «JSON-обновления»:\n{e}")
                return
        elif jtext and jtext[:1] in "{[" and act_v.get() != "json":
            try:
                parsed = json.loads(jtext)
                if isinstance(parsed, dict):
                    jupd = parsed
            except json.JSONDecodeError:
                pass  # не JSON — для replace не ошибка
        multi = val_txt.get("1.0", "end-1c")
        if multi.strip():
            value = multi
            if value.endswith("\n"):
                value = value[:-1]
        else:
            value = val_var.get()
        host = host_v.get().strip()
        path = path_v.get().strip()
        query = query_v.get().strip()
        # если path случайно с ?query — разложим
        if "?" in path and not query:
            path, _, query = path.partition("?")
        method = method_v.get().strip()
        if host.replace(".", "").isdigit():
            if not messagebox.askyesno(
                "Host = IP?",
                f"Host «{host}» похож на IP.\n"
                f"MITM обычно видит имя (sofront.ru), не IP.\n\n"
                f"Оставить IP? (Нет = очистить Host)",
            ):
                host = ""
                host_v.set("")
        if dir_v.get() == "response" and not path:
            messagebox.showerror(
                "Нужен Path",
                "Правило на ответ без Path будет ломать ВСЕ ответы (*).\n"
                "Укажи path запроса, например /apifelina/auth/check.php",
            )
            return
        nr = Rule(
            enable=en.get(), name=name_v.get().strip() or "rule",
            direction=dir_v.get(), host=host, path=path, query=query,
            method=method, action=act_v.get(),
            value=value, pattern=pat_v.get().strip(),
            json_updates=jupd, status=status, reason=reason_v.get().strip(),
            delay_ms=delay_ms,
        )
        snapshot = [r.to_dict() for r in self.rules.rules]
        if index is not None and 0 <= index < len(self.rules.rules):
            self.rules.rules[index] = nr
            saved_i = index
        else:
            saved_i = self._rule_upsert(nr)
        if not self._rules_save_verified(snapshot):
            return
        qshow = ("?" + nr.query) if nr.query else ""
        self._log(
            f"правило[{saved_i}] «{nr.label()}» {nr.method} {nr.host}{nr.path}{qshow} "
            f"→ value={nr.value[:60]!r}  disk=ok"
        )
        messagebox.showinfo(
            "Сохранено",
            f"Правило привязано к запросу:\n"
            f"  {nr.method or '*'}  {nr.host or '*'}{nr.path or '*'}{qshow}\n\n"
            f"value = {nr.value[:100]!r}\n\n"
            f"Сработает только на этот path+query.\n"
            f"В логе у ответа: ⚡ и Hits ≥ 1.",
        )
        dlg.destroy()

    def _build_watch(self):
        top = ttk.Frame(self.tab_watch)
        top.pack(fill="x", padx=8, pady=4)
        ttk.Label(
            top,
            text="Слежка за .exe: все файловые/реестровые операции процесса (ETW), загрузка DLL, смена заголовка окна. "
                 "Плюс папки и PlayerPrefs. Не кейлоггер — клавиатура и буфер не снимаются. Live — .txt/.json/.log.",
            style="Muted.TLabel",
            wraplength=1200,
        ).pack(anchor="w")
        btns = ttk.Frame(self.tab_watch)
        btns.pack(fill="x", padx=8, pady=2)
        ttk.Button(btns, text="▶ Старт", style="Success.TButton", command=self._watch_start).pack(side="left")
        ttk.Button(btns, text="■ Стоп", style="Danger.TButton", command=self._watch_stop).pack(side="left", padx=4)
        ttk.Button(btns, text="▶ Следить за exe", style="Accent.TButton", command=self._watch_exe).pack(side="left", padx=8)
        ttk.Button(btns, text="+ Папка…", command=self._watch_add_dir).pack(side="left", padx=4)
        ttk.Button(btns, text="Папка процесса", command=self._watch_add_proc_dir).pack(side="left", padx=4)
        ttk.Button(btns, text="LocalLow", command=self._watch_add_locallow).pack(side="left", padx=4)
        ttk.Button(btns, text="ProcNetMon data", command=self._watch_add_outdirs).pack(side="left", padx=4)
        ttk.Button(btns, text="Реестр PlayerPrefs", command=self._watch_add_prefs).pack(side="left", padx=4)
        ttk.Button(btns, text="Очистить", command=self._watch_clear).pack(side="left", padx=8)
        self.watch_status = ttk.Label(btns, text="остановлено", style="Warn.TLabel")
        self.watch_status.pack(side="left", padx=10)
        self.watch_exe_l = ttk.Label(btns, text="exe: не выбран", style="Muted.TLabel")
        self.watch_exe_l.pack(side="right", padx=8)

        flt = ttk.Frame(self.tab_watch)
        flt.pack(fill="x", padx=8, pady=2)
        ttk.Label(flt, text="Фильтр расширений").pack(side="left")
        self.watch_ext = tk.StringVar(value=".txt .json .log .xml .ini .cfg .csv")
        ttk.Entry(flt, textvariable=self.watch_ext, width=42).pack(side="left", padx=6)
        self.watch_text_only = tk.BooleanVar(value=False)
        ttk.Checkbutton(flt, text="только текст (скрыть остальное)", variable=self.watch_text_only).pack(side="left", padx=8)
        self.watch_live = tk.BooleanVar(value=True)
        ttk.Checkbutton(flt, text="Live follow выбранного файла", variable=self.watch_live).pack(side="left", padx=8)
        self.watch_pretty = tk.BooleanVar(value=True)
        ttk.Checkbutton(flt, text="JSON pretty", variable=self.watch_pretty).pack(side="left")

        dirs = ttk.Frame(self.tab_watch)
        dirs.pack(fill="x", padx=8, pady=2)
        ttk.Label(dirs, text="Папки:", style="Muted.TLabel").pack(side="left")
        self.watch_dirs_l = ttk.Label(dirs, text="(нет)", style="Muted.TLabel")
        self.watch_dirs_l.pack(side="left", padx=6)

        split = ttk.Panedwindow(self.tab_watch, orient="vertical")
        split.pack(fill="both", expand=True, padx=8, pady=4)
        wrap, self.watch_tv = self._scroll_tree(
            split,
            ("t", "src", "act", "path", "detail"),
            ("Time", "Src", "Action", "Path", "Detail"),
            (80, 50, 90, 520, 280),
            height=10,
            stretch_cols=("path",),
        )
        split.add(wrap, weight=2)
        bot = ttk.Frame(split)
        split.add(bot, weight=3)
        head = ttk.Frame(bot)
        head.pack(fill="x")
        self.watch_file_l = ttk.Label(head, text="выбери событие с файлом .txt/.json/.log", style="Muted.TLabel")
        self.watch_file_l.pack(side="left")
        ttk.Button(head, text="Открыть папку", command=self._watch_open_folder).pack(side="right", padx=2)
        ttk.Button(head, text="Копировать путь", command=self._watch_copy_path).pack(side="right", padx=2)
        ttk.Button(head, text="Обновить файл", command=self._watch_reload_selected).pack(side="right", padx=2)
        self.watch_tx = self._tx(bot, wrap="none", height=16)
        self.watch_tx.pack(fill="both", expand=True, pady=(4, 0))
        self.watch_tv.bind("<<TreeviewSelect>>", lambda *_: self._watch_on_select())
        self.watch_tv.bind("<Double-1>", lambda *_: self._watch_reload_selected())
        self._watch_paths: dict[str, str] = {}
        self.after(400, self._watch_autoload)

    def _watch_exts(self) -> set[str]:
        raw = (self.watch_ext.get() or "").replace(",", " ").replace(";", " ")
        out = set()
        for p in raw.split():
            p = p.strip().lower()
            if not p:
                continue
            if not p.startswith("."):
                p = "." + p
            out.add(p)
        return out

    def _watch_pass(self, path: str, src: str) -> bool:
        if src in ("reg", "proc", "hub", "exe"):
            return True
        if not path:
            return True
        if self.watch_text_only.get() and not is_text_path(path):
            return False
        exts = self._watch_exts()
        if not exts:
            return True
        suf = Path(path).suffix.lower()
        return (not suf) or suf in exts or is_text_path(path)

    def _watch_refresh_dirs_label(self):
        dirs = self.fsw.watched_dirs()
        if not dirs:
            self.watch_dirs_l.configure(text="(нет)")
            return
        shown = "  |  ".join(dirs[:4])
        if len(dirs) > 4:
            shown += f"  (+{len(dirs) - 4})"
        self.watch_dirs_l.configure(text=shown)

    def _watch_autoload(self):
        try:
            self.fsw.add_dir(OUT_DIR)
        except Exception:
            pass
        low = Path(os.environ.get("USERPROFILE", "")) / "AppData" / "LocalLow" / "Eclipse Team" / "Eclipse Project"
        if low.is_dir():
            try:
                self.fsw.add_dir(low)
            except Exception:
                pass
        try:
            self.fsw.add_reg(r"Software\Eclipse Team\Eclipse Project")
        except Exception:
            pass
        self._watch_refresh_dirs_label()
        self._watch_start()

    def _watch_start(self):
        if not self.fsw.dir_paths and not self.fsw.reg_keys:
            self._watch_autoload()
        self.fsw.start()
        if self.pid:
            self._watch_bind_exe_dirs()
            self.exe_watch.start()
            self._watch_update_exe_label()
        self.watch_status.configure(text="слежка ВКЛ")
        self._log("file-watch start")

    def _watch_stop(self):
        self.fsw.stop_all()
        try:
            self.exe_watch.stop()
        except Exception:
            pass
        self.watch_status.configure(text="остановлено")
        self._log("file-watch stop")

    def _watch_update_exe_label(self):
        lbl = getattr(self, "watch_exe_l", None)
        if lbl is None:
            return
        if self.pid:
            exe = proc_path(self.pid) or self.pname
            n = len(self.watch_pids) or 1
            lbl.configure(text=f"exe: {Path(exe).name}  pid={self.pid}" + (f" +{n-1}" if n > 1 else ""))
        else:
            lbl.configure(text="exe: не выбран — Монитор → Слушать выбранный")

    def _watch_bind_exe_dirs(self):
        pid = self.root_pid or self.pid
        if not pid:
            return
        exe = proc_path(pid) or ""
        if exe:
            try:
                self.fsw.add_dir(str(Path(exe).parent))
            except Exception:
                pass
        low = Path(os.environ.get("USERPROFILE", "")) / "AppData" / "LocalLow"
        if low.is_dir():
            # не весь LocalLow — только папка игры, если уже есть
            game = low / "Eclipse Team" / "Eclipse Project"
            if game.is_dir():
                try:
                    self.fsw.add_dir(str(game))
                except Exception:
                    pass
        self._watch_refresh_dirs_label()

    def _watch_exe(self):
        if not self.pid:
            messagebox.showinfo(
                "Слежка за exe",
                "Сначала на вкладке «Монитор / IP:порт» выбери процесс и нажми «Слушать выбранный».\n"
                "Потом снова «Следить за exe».",
            )
            self.nb.select(self.tab_mon)
            return
        self._watch_bind_exe_dirs()
        self.fsw.start()
        self.exe_watch.stop()
        self.exe_watch = ExeActionWatch(
            self.q,
            pids_fn=lambda: set(self.watch_pids) or ({self.pid} if self.pid else set()),
        )
        self.exe_watch.start()
        self._watch_update_exe_label()
        self.watch_status.configure(text="exe LIVE")
        self.nb.select(self.tab_watch)
        self._log(f"exe-watch {self.pname} pid={self.pid}")

    def _watch_add_dir(self):
        d = filedialog.askdirectory(title="Папка для слежки")
        if not d:
            return
        p = Path(d)
        if p.anchor and str(p).rstrip("\\/") in (p.drive + "\\", p.drive + "/"):
            if not messagebox.askyesno("Корень диска", f"{p}\n\nСледить за ВСЕМ диском будет шумно. Продолжить?"):
                return
        try:
            self.fsw.add_dir(d)
        except Exception as e:
            messagebox.showerror("Слежка", str(e))
            return
        self._watch_refresh_dirs_label()

    def _watch_add_proc_dir(self):
        pid = self.root_pid or self.pid
        if not pid:
            messagebox.showinfo("Слежка", "Сначала прикрепись к процессу на вкладке Монитор")
            return
        exe = proc_path(pid) or ""
        if not exe:
            messagebox.showinfo("Слежка", f"Нет пути exe для pid={pid}")
            return
        folder = str(Path(exe).parent)
        try:
            self.fsw.add_dir(folder)
        except Exception as e:
            messagebox.showerror("Слежка", str(e))
            return
        self._watch_refresh_dirs_label()
        self._log(f"watch exe dir {folder}")

    def _watch_add_locallow(self):
        d = Path(os.environ.get("USERPROFILE", "")) / "AppData" / "LocalLow"
        if not d.is_dir():
            messagebox.showinfo("Слежка", str(d))
            return
        try:
            self.fsw.add_dir(d)
        except Exception as e:
            messagebox.showerror("Слежка", str(e))
            return
        self._watch_refresh_dirs_label()

    def _watch_add_outdirs(self):
        try:
            self.fsw.add_dir(OUT_DIR)
        except Exception as e:
            messagebox.showerror("Слежка", str(e))
            return
        self._watch_refresh_dirs_label()

    def _watch_add_prefs(self):
        try:
            self.fsw.add_reg(r"Software\Eclipse Team\Eclipse Project")
        except Exception as e:
            messagebox.showerror("Слежка", str(e))
            return
        messagebox.showinfo("Реестр", r"HKCU\Software\Eclipse Team\Eclipse Project")

    def _watch_clear(self):
        self.watch_tv.delete(*self.watch_tv.get_children(""))
        self._watch_paths.clear()

    def _watch_on_event(self, ev: dict):
        if not getattr(self, "watch_tv", None):
            return
        path = ev.get("path") or ""
        src = ev.get("src") or ""
        act = ev.get("action") or ""
        if not self._watch_pass(path, src):
            return
        ts = ev.get("ts") or time.time()
        t = datetime.fromtimestamp(ts).strftime("%H:%M:%S")
        detail = (ev.get("detail") or ev.get("rel") or "")[:400]
        tag = "other"
        if src == "reg":
            tag = "reg"
        elif src == "exe":
            tag = "https"
        elif src == "proc":
            tag = "proc"
        elif act == "created":
            tag = "created"
        elif act == "deleted":
            tag = "deleted"
        elif act in ("modified", "renamed_to", "renamed_from"):
            tag = "modified"
        follow = self._tree_at_bottom(self.watch_tv)
        iid = self.watch_tv.insert("", "end", values=(t, src, act, path[:500], detail), tags=(tag,))
        self._watch_paths[iid] = path
        self._trim_tree(self.watch_tv, recs=self._watch_paths, max_rows=4000)
        self._maybe_follow(self.watch_tv, iid, follow)
        if self.watch_live.get() and path and is_text_path(path) and act in (
            "modified", "created", "renamed_to", "write", "create", "create_new_file", "setinfo",
        ):
            live = self._watch_live_path
            if live and os.path.normcase(live) == os.path.normcase(path):
                self._watch_schedule_preview(path)

    def _watch_selected_path(self) -> str:
        sel = self.watch_tv.selection()
        if not sel:
            return self._watch_live_path
        return self._watch_paths.get(sel[0], "") or ""

    def _watch_on_select(self):
        path = self._watch_selected_path()
        if path and (is_text_path(path) or Path(path).suffix.lower() in self._watch_exts()):
            self._watch_live_path = path
            self._watch_show_file(path)

    def _watch_reload_selected(self):
        path = self._watch_selected_path()
        if not path:
            messagebox.showinfo("Live", "Выдели строку с путём к файлу")
            return
        self._watch_live_path = path
        self._watch_show_file(path)

    def _watch_schedule_preview(self, path: str):
        self._watch_live_path = path
        if self._watch_live_after:
            try:
                self.after_cancel(self._watch_live_after)
            except Exception:
                pass
        self._watch_live_after = self.after(120, lambda p=path: self._watch_show_file(p))

    def _watch_show_file(self, path: str):
        if not getattr(self, "watch_tx", None):
            return
        hdr, body = format_file_preview(path, pretty_json=self.watch_pretty.get())
        self.watch_file_l.configure(text=hdr.replace("\n", "  |  ")[:220])
        try:
            at_bot = float(self.watch_tx.yview()[1]) >= 0.98
        except Exception:
            at_bot = True
        self.watch_tx.delete("1.0", "end")
        self.watch_tx.insert("1.0", body)
        if at_bot:
            self.watch_tx.see("end")

    def _watch_copy_path(self):
        p = self._watch_selected_path()
        if p:
            self._clipboard(p)

    def _watch_open_folder(self):
        p = self._watch_selected_path()
        if not p:
            return
        folder = p if Path(p).is_dir() else str(Path(p).parent)
        try:
            os.startfile(folder)
        except OSError as e:
            messagebox.showerror("Папка", str(e))

    def _build_pentest(self):
        pad = {"padx": 6, "pady": 3}
        hint = ttk.Label(
            self.tab_pentest,
            text="Web Lab: сканер работает здесь; Chromium-браузер открывается отдельным "
                 "Electron-окном без конфликтов tkinter/WebView2.",
            style="Muted.TLabel",
        )
        hint.pack(anchor="w", padx=8, pady=4)

        main = ttk.Panedwindow(self.tab_pentest, orient="horizontal")
        main.pack(fill="both", expand=True, padx=6, pady=4)

        left = ttk.Frame(main)
        right = ttk.Frame(main)
        main.add(left, weight=3)
        main.add(right, weight=2)

        # ── Browser launcher (left) ──
        brow_frame = ttk.LabelFrame(left, text="  Chromium Web Lab  ", padding=12)
        brow_frame.pack(fill="both", expand=True)

        nav = ttk.Frame(brow_frame)
        nav.pack(fill="x", pady=(0, 4))
        self.weblab_url = tk.StringVar(value="https://example.com")
        self.weblab_url_entry = ttk.Entry(nav, textvariable=self.weblab_url)
        self.weblab_url_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.weblab_url_entry.bind("<Return>", lambda *_: self._launch_electron_weblab())
        ttk.Button(nav, text="Открыть Chromium Web Lab", style="Accent.TButton",
                   command=self._launch_electron_weblab).pack(side="left", padx=2)
        ttk.Button(nav, text="В браузере ОС", command=self._weblab_open_external).pack(side="left", padx=2)

        self.weblab_browser = None
        ttk.Label(
            brow_frame,
            text=(
                "Встроенный WebView отключён: на Python 3.13 он вызывал GIL-crash и "
                "перекрывал элементы tkinter.\n\n"
                "Нажмите «Открыть Chromium Web Lab». Все остальные вкладки ProcNetMon "
                "остаются в этом окне и продолжают работать."
            ),
            justify="center",
            anchor="center",
            style="Muted.TLabel",
            wraplength=520,
        ).pack(fill="both", expand=True, padx=30, pady=30)
        ttk.Button(
            brow_frame,
            text="▶ Открыть Web Lab",
            style="Success.TButton",
            command=self._launch_electron_weblab,
        ).pack(pady=(0, 20))

        brow_bar = ttk.Frame(left)
        brow_bar.pack(fill="x", pady=4)
        ttk.Button(brow_bar, text="Анализ страницы", style="Accent.TButton",
                   command=self._weblab_analyze).pack(side="left", padx=2)
        ttk.Button(brow_bar, text="▶ Сканировать", style="Success.TButton",
                   command=self._weblab_scan).pack(side="left", padx=2)
        ttk.Button(brow_bar, text="Nmap хост", command=self._weblab_nmap).pack(side="left", padx=2)
        ttk.Button(brow_bar, text="Из сайта", command=self._pentest_from_site).pack(side="left", padx=2)
        ttk.Button(brow_bar, text="Из HTTP", command=self._pentest_from_http).pack(side="left", padx=2)
        self.weblab_status = ttk.Label(brow_bar, text="", style="Muted.TLabel")
        self.weblab_status.pack(side="right", padx=4)

        # ── Toolkit (right) ──
        toolkit = ttk.Notebook(right)
        toolkit.pack(fill="both", expand=True)

        # Site Info
        tab_info = ttk.Frame(toolkit)
        toolkit.add(tab_info, text="  Site Info  ")
        info_bar = ttk.Frame(tab_info)
        info_bar.pack(fill="x", **pad)
        ttk.Button(info_bar, text="Обновить", command=self._weblab_analyze).pack(side="left")
        ttk.Button(info_bar, text="Copy report", command=self._weblab_copy_info).pack(side="left", padx=4)
        self.weblab_info = self._tx(tab_info, wrap="word", height=22)
        self.weblab_info.pack(fill="both", expand=True, padx=4, pady=4)
        self.weblab_info.insert("1.0", "Открой URL в браузере → «Анализ страницы»\n"
                                          "PHP/Java/CMS/headers/версии/cookies/forms")

        # Pentest
        tab_scan = ttk.Frame(toolkit)
        toolkit.add(tab_scan, text="  Pentest  ")

        # Logs (before pentest panel — pentest detail uses this widget)
        tab_logs = ttk.Frame(toolkit)
        toolkit.add(tab_logs, text="  Логи  ")
        log_bar = ttk.Frame(tab_logs)
        log_bar.pack(fill="x", **pad)
        ttk.Button(log_bar, text="Обновить MITM", command=self._weblab_refresh_mitm_log).pack(side="left")
        ttk.Button(log_bar, text="Очистить", command=self._weblab_clear_logs).pack(side="left", padx=4)
        ttk.Button(log_bar, text="Copy all", command=self._weblab_copy_logs).pack(side="left", padx=4)
        self.weblab_logs_tx = self._tx(tab_logs, wrap="word", height=18)
        self.weblab_logs_tx.pack(fill="both", expand=True, padx=4, pady=4)

        self._weblab_build_scan_panel(tab_scan)

        # Nmap
        tab_nmap = ttk.Frame(toolkit)
        toolkit.add(tab_nmap, text="  Nmap  ")
        nmap_bar = ttk.Frame(tab_nmap)
        nmap_bar.pack(fill="x", **pad)
        nmap_ok = (
            "nmap: " + (nmap_path() or "найден")
            if nmap_available()
            else "nmap не найден — используется встроенный TCP scanner"
        )
        ttk.Label(nmap_bar, text=nmap_ok, style="Muted.TLabel").pack(side="left")
        ttk.Button(nmap_bar, text="Quick scan", command=self._weblab_nmap).pack(side="right", padx=2)
        ttk.Button(nmap_bar, text="Top-1000", command=lambda: self._weblab_nmap(ports="top-1000")).pack(side="right")
        self.weblab_nmap_out = self._tx(tab_nmap, wrap="none", height=20)
        self.weblab_nmap_out.pack(fill="both", expand=True, padx=4, pady=4)
        self.weblab_nmap_out.insert("1.0", "Nmap → порты и версии сервисов целевого хоста.\n")

        # Help
        tab_help = ttk.Frame(toolkit)
        toolkit.add(tab_help, text="  Справка  ")
        help_bar = ttk.Frame(tab_help)
        help_bar.pack(fill="x", **pad)
        ttk.Button(help_bar, text="Copy SQLi", command=lambda: self._weblab_copy_help("sqli")).pack(side="left")
        ttk.Button(help_bar, text="Copy XSS", command=lambda: self._weblab_copy_help("xss")).pack(side="left", padx=4)
        self.weblab_help = self._tx(tab_help, wrap="word", height=22)
        self.weblab_help.pack(fill="both", expand=True, padx=4, pady=4)
        self.weblab_help.insert("1.0", WEB_LAB_HELP)

    def _on_tab_changed(self, _evt=None):
        try:
            if str(self.nb.select()) == str(self.tab_pentest):
                if getattr(self, "weblab_browser", None):
                    self.weblab_browser.on_tab_show()
                    if getattr(self, "weblab_url_entry", None):
                        self.weblab_browser.set_chrome_hwnd(self.weblab_url_entry.master)
                        self.after(100, self.weblab_url_entry.focus_set)
        except tk.TclError:
            pass

    def _launch_electron_weblab(self):
        electron_dir = HERE / "electron"
        electron_exe = electron_dir / "node_modules" / "electron" / "dist" / "electron.exe"
        if not electron_exe.exists():
            messagebox.showerror(
                "Web Lab",
                "Electron не установлен.\n\nПерезапустите ProcNetMon.bat: "
                "он автоматически выполнит npm install.",
            )
            return
        try:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            url = (self.weblab_url.get() or "").strip()
            args = [str(electron_exe), str(electron_dir)]
            if url:
                args.append(f"--pnm-url={url}")
            subprocess.Popen(
                args,
                cwd=str(electron_dir),
                creationflags=flags,
            )
            if url:
                self.pentest_url.set(url)
            self._weblab_log("Electron Chromium Web Lab открыт")
        except OSError as ex:
            messagebox.showerror("Web Lab", str(ex))

    def _weblab_open_external(self):
        import webbrowser
        url = (self.weblab_url.get() or "").strip()
        if url and not url.startswith(("http://", "https://")):
            url = "https://" + url
        if url:
            webbrowser.open(url)
            self._weblab_log(f"external: {url}")

    def _weblab_build_scan_panel(self, parent):
        pad = {"padx": 4, "pady": 2}
        opts = ttk.Frame(parent)
        opts.pack(fill="x", **pad)
        self.pentest_crawl = tk.BooleanVar(value=True)
        self.pentest_passive = tk.BooleanVar(value=True)
        self.pentest_sqli = tk.BooleanVar(value=True)
        self.pentest_xss = tk.BooleanVar(value=True)
        self.pentest_lfi = tk.BooleanVar(value=True)
        self.pentest_dir = tk.BooleanVar(value=True)
        self.pentest_cors = tk.BooleanVar(value=True)
        self.pentest_redirect = tk.BooleanVar(value=True)
        self.pentest_sensitive = tk.BooleanVar(value=True)
        self.pentest_headers = tk.BooleanVar(value=True)
        self.pentest_ssl = tk.BooleanVar(value=True)
        row1 = ttk.Frame(opts)
        row1.pack(fill="x")
        row2 = ttk.Frame(opts)
        row2.pack(fill="x", pady=2)
        mods = (
            ("Crawl", self.pentest_crawl), ("Passive", self.pentest_passive),
            ("SQLi", self.pentest_sqli), ("XSS", self.pentest_xss), ("LFI", self.pentest_lfi),
            ("Dir", self.pentest_dir), ("CORS", self.pentest_cors),
            ("Redirect", self.pentest_redirect), ("Sensitive", self.pentest_sensitive),
            ("Headers", self.pentest_headers), ("SSL", self.pentest_ssl),
        )
        for i, (txt, var) in enumerate(mods):
            fr = row1 if i < 6 else row2
            ttk.Checkbutton(fr, text=txt, variable=var).pack(side="left", padx=(0, 6))

        r2 = ttk.Frame(parent)
        r2.pack(fill="x", **pad)
        self.pentest_proxy_var = tk.BooleanVar(value=True)
        self.pentest_verify_var = tk.BooleanVar(value=False)
        self.pentest_url = tk.StringVar(value="https://")
        ttk.Checkbutton(r2, text="MITM proxy", variable=self.pentest_proxy_var).pack(side="left")
        ttk.Label(r2, text="delay").pack(side="left", padx=(8, 2))
        self.pentest_delay = tk.StringVar(value="0.12")
        ttk.Entry(r2, textvariable=self.pentest_delay, width=5).pack(side="left")
        self.pentest_max_urls = tk.StringVar(value="100")
        ttk.Label(r2, text="max").pack(side="left", padx=(6, 2))
        ttk.Entry(r2, textvariable=self.pentest_max_urls, width=5).pack(side="left")

        ctrl = ttk.Frame(parent)
        ctrl.pack(fill="x", **pad)
        ttk.Button(ctrl, text="▶ Scan", style="Accent.TButton", command=self._weblab_scan).pack(side="left")
        ttk.Button(ctrl, text="■ Stop", style="Danger.TButton", command=self._pentest_stop).pack(side="left", padx=4)
        ttk.Button(ctrl, text="Export HTML", command=self._pentest_export_html).pack(side="left", padx=2)
        self.pentest_status = ttk.Label(ctrl, text="ready", style="Muted.TLabel")
        self.pentest_status.pack(side="right")
        self.pentest_sum = ttk.Label(ctrl, text="", style="Muted.TLabel")
        self.pentest_sum.pack(side="right", padx=8)

        wrap, self.pentest_tv = self._scroll_tree(
            parent,
            ("sev", "cat", "title", "param", "evidence"),
            ("Sev", "Cat", "Finding", "Param", "Evidence"),
            (58, 56, 140, 60, 160),
            height=10,
            stretch_cols=("evidence",),
        )
        wrap.pack(fill="both", expand=True, padx=4, pady=4)
        self.pentest_tv.bind("<<TreeviewSelect>>", lambda *_: self._pentest_on_select())
        self._init_pentest_tags(self.pentest_tv)
        self.pentest_detail = self.weblab_logs_tx  # detail → shared logs

    def _weblab_on_navigate(self, url: str):
        try:
            from urllib.parse import urlparse
            self._weblab_host = (urlparse(url).hostname or "").lower()
        except Exception:
            self._weblab_host = ""
        try:
            self.pentest_url.set(url)
            self.weblab_status.configure(text=self._weblab_host or url[:40])
        except tk.TclError:
            pass
        self.after(1000, self._weblab_refresh_mitm_log)

    def _weblab_log(self, msg: str):
        line = f"{datetime.now():%H:%M:%S}  {msg}"
        self._weblab_logs.append(line)
        if len(self._weblab_logs) > 5000:
            self._weblab_logs = self._weblab_logs[-4000:]
        try:
            self.weblab_logs_tx.insert("end", line + "\n")
            self.weblab_logs_tx.see("end")
        except tk.TclError:
            pass

    def _weblab_current_url(self) -> str:
        if getattr(self, "weblab_browser", None):
            u = self.weblab_browser.get_current_url()
            if u and u.startswith("http"):
                return u
        return (self.pentest_url.get() or "").strip()

    def _weblab_analyze(self):
        url = self._weblab_current_url()
        if not url.startswith("http"):
            messagebox.showinfo("Web Lab", "Открой URL в браузере")
            return
        self._weblab_log(f"Analyze: {url}")
        self.weblab_status.configure(text="analyzing…")

        def run(html_override: str = ""):
            port = (self.proxy_port.get() if getattr(self, "proxy_port", None) else "8888") or "8888"
            proxy = f"127.0.0.1:{port}" if getattr(self, "pentest_proxy_var", None) and self.pentest_proxy_var.get() else ""
            rep = fingerprint_site(
                url, proxy=proxy,
                verify_ssl=bool(self.pentest_verify_var.get()) if getattr(self, "pentest_verify_var", None) else False,
                html_override=html_override,
            )
            self.after(0, lambda: self._weblab_show_report(rep.text_report()))

        if getattr(self, "weblab_browser", None) and self.weblab_browser.browser_available():
            def on_html(html: str):
                threading.Thread(target=lambda: run(html), daemon=True).start()
            self.weblab_browser.get_html(on_html)
        else:
            threading.Thread(target=lambda: run(), daemon=True).start()

    def _weblab_show_report(self, text: str):
        self.weblab_info.delete("1.0", "end")
        self.weblab_info.insert("1.0", text)
        self.weblab_status.configure(text="analysis done")
        self._weblab_log("Analyze complete")

    def _weblab_copy_info(self):
        self._clipboard(self.weblab_info.get("1.0", "end-1c"))

    def _weblab_scan(self):
        url = self._weblab_current_url()
        if url:
            self.pentest_url.set(url)
        self._pentest_start()

    def _weblab_nmap(self, ports: str = "top-100"):
        url = self._weblab_current_url()
        if not url.startswith("http"):
            messagebox.showinfo("Nmap", "Открой URL в браузере")
            return
        from urllib.parse import urlparse
        host = urlparse(url).hostname or ""
        if not host:
            return
        self._weblab_log(f"Nmap: {host} ({ports})")
        self.weblab_nmap_out.delete("1.0", "end")
        self.weblab_nmap_out.insert("1.0", f"Scanning {host}…\n")

        def worker():
            res = run_nmap(host, ports=ports)
            self.after(0, lambda: self._weblab_show_nmap(res.text_report()))

        threading.Thread(target=worker, daemon=True).start()

    def _weblab_show_nmap(self, text: str):
        self.weblab_nmap_out.delete("1.0", "end")
        self.weblab_nmap_out.insert("1.0", text)
        self._weblab_log("Nmap done")

    def _weblab_refresh_mitm_log(self):
        host = self._weblab_host
        if not host or not getattr(self, "_http_recs", None):
            return
        lines = [f"--- MITM traffic for {host} ---"]
        for iid in self.http_tv.get_children(""):
            rec = self._http_recs.get(iid)
            if not rec:
                continue
            h = (rec.get("http_host") or rec.get("host") or "").split(":")[0].lower()
            if h != host:
                continue
            lines.append(
                f"{rec.get('method', '?')} {rec.get('path', '/')} "
                f"[{rec.get('dir', '?')}] {rec.get('info', '')} {rec.get('length', 0)}B"
            )
        if len(lines) > 1:
            self._weblab_log("\n".join(lines[1:6]) + (f"\n… +{len(lines)-6} more" if len(lines) > 6 else ""))

    def _weblab_clear_logs(self):
        self._weblab_logs.clear()
        self.weblab_logs_tx.delete("1.0", "end")

    def _weblab_copy_logs(self):
        self._clipboard(self.weblab_logs_tx.get("1.0", "end-1c"))

    def _weblab_copy_help(self, kind: str):
        from web_help import SQLI_QUICK, XSS_QUICK, LFI_QUICK
        if kind == "sqli":
            self._clipboard("\n".join(SQLI_QUICK))
        elif kind == "xss":
            self._clipboard("\n".join(XSS_QUICK))
        else:
            self._clipboard("\n".join(LFI_QUICK))

    def _init_pentest_tags(self, tv):
        tv.tag_configure("critical", background="#fecaca", foreground="#000000")
        tv.tag_configure("high", background="#fed7aa", foreground="#000000")
        tv.tag_configure("medium", background="#fef08a", foreground="#000000")
        tv.tag_configure("low", background="#dbeafe", foreground="#000000")
        tv.tag_configure("info", background="#f3f4f6", foreground="#000000")

    def _pentest_profile(self) -> ScanProfile:
        port = (self.proxy_port.get() if getattr(self, "proxy_port", None) else "8888") or "8888"
        try:
            delay = float(self.pentest_delay.get() or "0.15")
        except ValueError:
            delay = 0.15
        try:
            max_urls = int(self.pentest_max_urls.get() or "80")
        except ValueError:
            max_urls = 80
        return ScanProfile(
            crawl=bool(self.pentest_crawl.get()),
            passive=bool(self.pentest_passive.get()),
            sqli=bool(self.pentest_sqli.get()),
            xss=bool(self.pentest_xss.get()),
            lfi=bool(self.pentest_lfi.get()),
            dir_bust=bool(self.pentest_dir.get()),
            cors=bool(self.pentest_cors.get()),
            redirect=bool(self.pentest_redirect.get()),
            sensitive=bool(self.pentest_sensitive.get()),
            headers=bool(self.pentest_headers.get()),
            ssl=bool(self.pentest_ssl.get()),
            max_urls=max(5, min(max_urls, 500)),
            delay=max(0.0, min(delay, 5.0)),
            proxy=f"127.0.0.1:{port}" if self.pentest_proxy_var.get() else "",
            verify_ssl=bool(self.pentest_verify_var.get()),
        )

    def _pentest_from_site(self):
        rec = self._selected_site()
        url = ""
        if rec:
            url = rec.get("url") or self._url_for_site(rec) or ""
        if not url:
            url = self._active_url() or ""
        if not url:
            messagebox.showinfo("Pentest", "Выбери сайт в таблице «Сайты / хосты»")
            return
        self.pentest_url.set(url)
        if getattr(self, "weblab_browser", None):
            self.weblab_browser.load_url(url)
        self.nb.select(self.tab_pentest)

    def _pentest_from_http(self):
        rec = self._http_selected_rec()
        tgt = target_from_http_record(rec) if rec else None
        if tgt:
            self.pentest_url.set(tgt.url)
            self._pentest_extra_target = tgt
            url = tgt.url
        else:
            url = record_url(rec) if rec else ""
            if not url:
                messagebox.showinfo("Pentest", "Выдели HTTP-строку (C→S запрос)")
                return
            self.pentest_url.set(url)
            self._pentest_extra_target = None
        if getattr(self, "weblab_browser", None):
            self.weblab_browser.load_url(url)
        self.nb.select(self.tab_pentest)

    def _pentest_from_all_sites(self):
        rows = self.book.snapshot(drop_noise=True)
        urls = [r.get("url") or self._url_for_site(r) for r in rows]
        urls = [u for u in urls if u and u.startswith("http")]
        if not urls:
            messagebox.showinfo("Pentest", "Нет сайтов в списке. Сначала слушай процесс с веб-трафиком.")
            return
        self.pentest_url.set(urls[0])
        self._pentest_queue_urls = urls
        self.nb.select(self.tab_pentest)
        messagebox.showinfo("Pentest", f"Цель: {urls[0]}\nВ очереди {len(urls)} URL — ▶ Сканировать пройдёт по списку.")

    def _pentest_start(self):
        if self._pentest_thread and self._pentest_thread.is_alive():
            messagebox.showwarning("Pentest", "Скан уже идёт")
            return
        url = (self.pentest_url.get() or "").strip()
        queue = getattr(self, "_pentest_queue_urls", None) or [url]
        if not queue or not queue[0]:
            messagebox.showinfo("Pentest", "Укажи URL")
            return
        self._pentest_queue_urls = queue
        self._pentest_extra_target = getattr(self, "_pentest_extra_target", None)
        self.pentest_status.configure(text="scanning…")
        self._log(f"Pentest start: {queue[0]}")

        def worker():
            profile = self._pentest_profile()
            for start in queue:
                if getattr(self, "_pentest_stop_flag", False):
                    break
                extra = [self._pentest_extra_target] if self._pentest_extra_target else None
                eng = WebPentestEngine(
                    profile=profile,
                    on_finding=lambda f: self.after(0, lambda ff=f: self._pentest_add_finding(ff)),
                    on_log=lambda m: self.after(0, lambda mm=m: self._pentest_log(mm)),
                    on_progress=lambda m, c, t: self.after(0, lambda mm=m, cc=c, tt=t: self._pentest_progress(mm, cc, tt)),
                )
                self._pentest_engine = eng

                def run_one():
                    eng.run(start, extra_targets=extra)

                t = threading.Thread(target=run_one, daemon=True)
                self._pentest_thread = t
                t.start()
                t.join()
                self._pentest_extra_target = None
            self.after(0, self._pentest_done)

        self._pentest_stop_flag = False
        threading.Thread(target=worker, daemon=True, name="pentest-queue").start()

    def _pentest_stop(self):
        self._pentest_stop_flag = True
        if self._pentest_engine:
            self._pentest_engine.stop()
        self.pentest_status.configure(text="stop requested")
        self._pentest_log("Stop requested")

    def _pentest_done(self):
        self.pentest_status.configure(text=f"done — {len(self._pentest_findings)} finding(s)")
        self._pentest_refresh_summary()
        self._log(f"Pentest done: {len(self._pentest_findings)} finding(s)")

    def _pentest_log(self, msg: str):
        try:
            self.pentest_detail.insert("end", f"{datetime.now():%H:%M:%S}  {msg}\n")
            self.pentest_detail.see("end")
        except tk.TclError:
            pass

    def _pentest_progress(self, phase: str, cur: int, total: int):
        self.pentest_status.configure(text=f"{phase} {cur}/{total}")

    def _pentest_add_finding(self, f: Finding):
        self._pentest_findings.append(f)
        iid = self.pentest_tv.insert("", "end", values=(
            f.severity, f.category, f.title, f.param, (f.evidence or f.response_snippet)[:180],
        ), tags=(f.severity,))
        self._pentest_finding_iid[f.key()] = iid
        self._pentest_refresh_summary()
        self._weblab_log(f"[{f.severity}] {f.category}: {f.title} @ {f.url}")

    def _pentest_refresh_summary(self):
        c = Counter(f.severity for f in self._pentest_findings)
        parts = [f"{k}:{c[k]}" for k in ("critical", "high", "medium", "low", "info") if c.get(k)]
        self.pentest_sum.configure(text="  ".join(parts) if parts else "0 findings")

    def _pentest_on_select(self):
        sel = self.pentest_tv.selection()
        if not sel:
            return
        vals = self.pentest_tv.item(sel[0], "values")
        if not vals or len(vals) < 3:
            return
        title = vals[2]
        for f in reversed(self._pentest_findings):
            if f.title == title:
                block = [
                    f"=== {f.severity.upper()} / {f.category} ===",
                    f.title,
                    f"URL: {f.url}",
                ]
                if f.param:
                    block.append(f"Param: {f.param}")
                if f.payload:
                    block.append(f"Payload: {f.payload}")
                if f.evidence:
                    block.append(f"Evidence:\n{f.evidence}")
                if f.response_snippet:
                    block.append(f"Response:\n{f.response_snippet[:4000]}")
                self._weblab_log("--- finding detail ---")
                for line in block:
                    self._weblab_log(line)
                break

    def _pentest_clear(self):
        self.pentest_tv.delete(*self.pentest_tv.get_children(""))
        self._pentest_findings.clear()
        self._pentest_finding_iid.clear()
        self.pentest_detail.delete("1.0", "end")
        self._pentest_refresh_summary()
        self.pentest_status.configure(text="готов")

    def _pentest_copy_finding(self):
        sel = self.pentest_tv.selection()
        if not sel:
            return
        vals = self.pentest_tv.item(sel[0], "values")
        self._clipboard("\t".join(str(v) for v in vals))

    def _pentest_export_json(self):
        if not self._pentest_findings:
            messagebox.showinfo("Export", "Нет findings")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialdir=str(OUT_DIR),
            initialfile=f"pentest_{datetime.now():%Y%m%d_%H%M%S}.json",
            filetypes=[("JSON", "*.json")],
        )
        if not path:
            return
        export_report_json(
            self._pentest_findings, path,
            meta={"target": self.pentest_url.get(), "tool": "ProcNetMon Web Pentest"},
        )
        self._log(f"Pentest JSON: {path}")
        messagebox.showinfo("Export", path)

    def _pentest_export_html(self):
        if not self._pentest_findings:
            messagebox.showinfo("Export", "Нет findings")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            initialdir=str(OUT_DIR),
            initialfile=f"pentest_{datetime.now():%Y%m%d_%H%M%S}.html",
            filetypes=[("HTML", "*.html")],
        )
        if not path:
            return
        export_report_html(self._pentest_findings, path, title=f"Pentest — {self.pentest_url.get()}")
        self._log(f"Pentest HTML: {path}")
        try:
            os.startfile(path)
        except OSError:
            pass

    def _build_log(self):
        bar = ttk.Frame(self.tab_log)
        bar.pack(fill="x", padx=8, pady=4)
        ttk.Label(bar, text="Общий лог   Ctrl+A / Ctrl+C").pack(side="left")
        ttk.Button(bar, text="Select all", command=lambda: self._select_all_widget(self.ev)).pack(side="right", padx=2)
        ttk.Button(bar, text="Copy all", command=lambda: self._clipboard(self.ev.get("1.0", "end-1c"))).pack(side="right", padx=2)
        self.ev = self._tx(self.tab_log, wrap="word", height=20)
        self.ev.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    # ── logging / queue ────────────────────────────────────────────────
    def _log(self, msg: str):
        line = f"{datetime.now():%H:%M:%S}  {msg}"
        try:
            try:
                at_bot = float(self.ev.yview()[1]) >= 0.99
            except (tk.TclError, ValueError, IndexError):
                at_bot = True
            self.ev.insert("end", line + "\n")
            if at_bot and self._auto_scroll.get():
                self.ev.see("end")
        except tk.TclError:
            pass
        try:
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def emit(self, rec: dict):
        self.q.put(rec)

    def _drain(self):
        n = 0
        while n < 200:
            try:
                rec = self.q.get_nowait()
            except queue.Empty:
                break
            n += 1
            kind = rec.get("kind")
            if kind in ("proxy", "proxy_err", "tls_err", "http", "tls"):
                self._proxy_on_event(rec)
            if kind == "fswatch":
                self._watch_on_event(rec)
                continue
            if kind in ("proxy", "proxy_err", "tls_err", "log"):
                self._log(rec.get("info") or rec.get("msg") or str(rec))
                continue
            if kind in ("http", "tls", "sniff", "import"):
                if kind == "http" and (rec.get("modified") or rec.get("rule")):
                    self._schedule_rules_hits_refresh()
                if kind == "sniff":
                    rec_n = self._normalize(rec)
                    if not self._packet_belongs_to_watch(rec_n):
                        continue
                    rec = rec_n
                    rec["_normalized"] = True
                    self._sniff_pkts += 1
                    if self._sniff_pkts in (1, 10, 50) or self._sniff_pkts % 200 == 0:
                        self._refresh_sniff_label()
                self._ingest(rec)
        self.after(40, self._drain)

    def _ingest(self, ev: dict):
        rec = ev if ev.get("_normalized") else self._normalize(ev)
        rec.pop("_normalized", None)
        stored = self.store.add(rec)
        self._write_pcap(stored)
        sniff_http = rec.get("kind") in ("sniff", "import") and rec.get("proto") in (
            "HTTP", "HTTPS", "HTTP2", "TCP", "WS",
        )
        if sniff_http:
            for msg in self.http_reasm.feed(rec):
                msg["rel"] = rec.get("rel") or 0
                self._add_http_row(msg)
        elif rec.get("kind") == "http" or rec.get("proto") in ("HTTP", "HTTPS", "HTTP2", "WS"):
            self._add_http_row(stored)
        self._note_from_packet(stored)
        if not self._paused and match_filter(self.flt.get(), stored):
            self._append_pkt_row(stored)
        self._update_status_counts()

    def _normalize(self, ev: dict) -> dict:
        kind = ev.get("kind") or "pkt"
        payload = ev.get("payload") or b""
        if isinstance(payload, str):
            payload = payload.encode("utf-8", "replace")
        elif isinstance(payload, (bytearray, memoryview)):
            payload = bytes(payload)
        raw = ev.get("raw")
        proto = ev.get("proto") or "RAW"
        src, dst = str(ev.get("src") or ""), str(ev.get("dst") or "")
        sport, dport = int(ev.get("sport") or 0), int(ev.get("dport") or ev.get("port") or 0)
        info = ev.get("info") or ""
        layers = ev.get("layers") or []
        host = ev.get("host") or ""
        sni = ev.get("sni") or ""
        http_host = ev.get("http_host") or ""
        dns_q = ev.get("dns_q") or ""
        # MITM HTTP уже несёт полное сообщение в payload — dissect_ip его затирать нельзя
        if raw and kind != "http":
            d = dissect_ip(raw)
            proto = d.get("proto") or proto
            src = d.get("src") or src
            dst = d.get("dst") or dst
            sport = d.get("sport") or sport
            dport = d.get("dport") or dport
            info = d.get("info") or info
            layers = d.get("layers") or layers
            payload = d.get("payload") or payload
            sni = d.get("sni") or sni
            http_host = d.get("http_host") or http_host
            dns_q = d.get("dns_q") or dns_q
            host = http_host or sni or d.get("host") or dns_q or host
        elif kind == "http" and not layers:
            layers = [("HTTP", info or f"{ev.get('method','')} {host}{ev.get('path','')}")]
            if not info:
                info = f"{ev.get('dir','')} {ev.get('method','')} {host}{ev.get('path','')}"
            http_host = http_host or host
        return {
            "kind": kind, "proto": proto, "src": src, "dst": dst,
            "sport": sport, "dport": dport, "info": info, "layers": layers,
            "payload": bytes(payload) if payload else b"", "raw": raw, "host": host,
            "sni": sni,
            "http_host": (http_host or ev.get("http_host") or host),
            "dns_q": dns_q,
            "dir": ev.get("dir") or "", "method": ev.get("method") or "",
            "path": ev.get("path") or "", "http": ev.get("http") or info,
            "modified": bool(ev.get("modified")),
            "orig_payload": ev.get("orig_payload") or b"",
            "rule": ev.get("rule") or "",
            "exchange_id": int(ev.get("exchange_id") or 0),
            "epoch": ev.get("epoch") or time.time(),
            "length": ev.get("length") or len(raw or payload or b""),
        }

    def _write_pcap(self, rec: dict):
        if not self.pcap:
            return
        raw = rec.get("raw")
        if raw:
            self.pcap.write_ip(raw)
            return
        payload = rec.get("payload") or b""
        if not payload:
            return
        src = resolve_ip(rec.get("src") or "127.0.0.1")
        dst = resolve_ip(rec.get("dst") or rec.get("host") or "10.0.0.1")
        sp = rec.get("sport") or 40000
        dp = rec.get("dport") or 80
        seq, ack = self.seqs.next(src, sp, dst, dp, len(payload))
        flags = 0x18
        try:
            ipb = ipv4_tcp(src, dst, sp, dp, payload[:65500], seq, ack, flags)
            rec["raw"] = ipb
            self.pcap.write_ip(ipb)
        except Exception:
            pass

    def _append_pkt_row(self, rec: dict):
        tag = _tag_for(rec.get("proto") or "")
        if rec.get("kind") == "tls_err" or "error" in (rec.get("info") or "").lower():
            tag = "err"
        src = rec.get("src") or ""
        dst = rec.get("dst") or ""
        if rec.get("sport"):
            src = f"{src}:{rec['sport']}"
        if rec.get("dport"):
            dst = f"{dst}:{rec['dport']}"
        follow = self._tree_at_bottom(self.pkts)
        iid = self.pkts.insert("", "end", values=(
            rec["no"], f"{rec.get('rel', 0):.6f}", src, dst,
            rec.get("proto") or "", rec.get("length") or 0,
            (rec.get("info") or "")[:300],
        ), tags=(tag,))
        self._pkt_iid[rec["no"]] = iid
        self._trim_tree(self.pkts, max_rows=4000)
        self._maybe_follow(self.pkts, iid, follow)

    def _add_http_row(self, rec: dict):
        # Связка запрос↔ответ по exchange_id (+ fallback сосед сверху)
        self._http_fill_from_info(rec)
        ex = int(rec.get("exchange_id") or 0)
        is_req = (rec.get("dir") or "").startswith("C")
        info0 = rec.get("info") or ""
        if not is_req and not (rec.get("dir") or "").startswith("S"):
            # dir пустой — угадаем по info
            if info0.startswith("GET ") or info0.startswith("POST ") or ("HTTP/1.1" in info0 and not info0.startswith("HTTP/")):
                is_req = True
        if is_req:
            if ex:
                self._http_ex[ex] = rec
            rec["pair_role"] = "request"
            # нормализуем absolute-form path в записи
            pth = rec.get("path") or ""
            if pth.startswith("http://") or pth.startswith("https://"):
                from urllib.parse import urlparse
                u = urlparse(pth)
                rec["path"] = (u.path or "/") + (("?" + u.query) if u.query else "")
                if u.hostname:
                    rec["http_host"] = u.hostname
                    rec["host"] = u.hostname
        else:
            rec["pair_role"] = "response"
            req = None
            if ex and ex in self._http_ex:
                req = self._http_ex[ex]
            # снифф: не брать «соседа сверху» — keep-alive pending/success путаются
            if req is not None:
                rec["paired_request"] = req
                req["paired_response"] = rec
                if not rec.get("path"):
                    rec["path"] = req.get("path") or ""
                if not rec.get("method"):
                    rec["method"] = req.get("method") or ""
                hh = req.get("http_host") or req.get("host") or ""
                if hh and not hh.replace(".", "").isdigit():
                    rec["http_host"] = hh
                    rec["host"] = hh
        tags = [_tag_for(rec.get("proto") or "HTTP")]
        tags.append("req" if rec.get("pair_role") == "request" else "resp")
        if rec.get("modified"):
            tags.append("mark")
        info = (rec.get("info") or "")[:240]
        if rec.get("modified"):
            info = "⚡ " + info
        path_col = rec.get("path") or ""
        if rec.get("pair_role") == "response" and path_col:
            path_col = f"← {path_col}"
        host_col = rec.get("http_host") or rec.get("host") or ""
        if host_col in ("127.0.0.1", "localhost") or host_col.replace(".", "").isdigit():
            host_col = (rec.get("paired_request") or {}).get("http_host") or (rec.get("paired_request") or {}).get("host") or host_col
        follow = self._tree_at_bottom(self.http_tv)
        iid = self.http_tv.insert("", "end", values=(
            str(ex or ""),
            f"{rec.get('rel', 0):.3f}", rec.get("dir") or "", rec.get("method") or "",
            host_col, path_col,
            info, rec.get("length") or 0,
        ), tags=tuple(tags))
        self._http_recs[iid] = rec
        self._trim_tree(self.http_tv, self._http_recs, max_rows=2500)
        self._maybe_follow(self.http_tv, iid, follow)

    @staticmethod
    def _http_fill_from_info(rec: dict):
        """Если Dir/Method/Path пустые — вытащить из Info (GET /path HTTP/1.1)."""
        info = (rec.get("info") or "").strip()
        if not rec.get("dir"):
            if info.startswith("HTTP/"):
                rec["dir"] = "S→C"
            elif info.split(" ", 1)[0].upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                rec["dir"] = "C→S"
        if (rec.get("dir") or "").startswith("C") and not rec.get("method"):
            rec["method"] = info.split(" ", 1)[0].upper()
        if not rec.get("path"):
            parts = info.split()
            if len(parts) >= 2 and parts[0].upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                rec["path"] = parts[1]

    def _http_clear_list(self):
        if getattr(self, "http_tv", None):
            self.http_tv.delete(*self.http_tv.get_children(""))
        if hasattr(self, "_http_recs"):
            self._http_recs.clear()
        if hasattr(self, "_http_ex"):
            self._http_ex.clear()
        self._http_current_rec = None

    def _http_selected_rec(self):
        rec = getattr(self, "_http_current_rec", None)
        if rec:
            return rec
        if not getattr(self, "http_tv", None):
            return None
        sel = self.http_tv.selection()
        if not sel:
            return None
        return (getattr(self, "_http_recs", {}) or {}).get(sel[0])

    def _http_copy_curl(self):
        rec = self._http_selected_rec()
        cmd = record_to_curl(rec)
        if not cmd:
            messagebox.showinfo("curl", "Выдели HTTP-строку на вкладке HTTP")
            return
        self._clipboard(cmd)
        self._log("curl: " + cmd[:240])
        messagebox.showinfo("Copy as curl", cmd[:2000])

    def _http_copy_url(self):
        rec = self._http_selected_rec()
        url = record_url(rec)
        if not url:
            messagebox.showinfo("URL", "Выдели HTTP-строку")
            return
        self._clipboard(url)
        self._log("URL: " + url)

    def _http_save_body(self):
        rec = self._http_selected_rec()
        if not rec:
            messagebox.showinfo("Save", "Выдели HTTP-строку")
            return
        body = self._http_payload_bytes(rec)
        if not body:
            messagebox.showinfo("Save", "В записи нет payload")
            return
        host = host_from_record(rec) or "http"
        path = (rec.get("path") or "body").replace("/", "_")[:40]
        dst = filedialog.asksaveasfilename(
            defaultextension=".bin",
            initialfile=f"{host}{path}.bin",
            filetypes=[("bin", "*.bin"), ("txt", "*.txt"), ("all", "*.*")],
        )
        if not dst:
            return
        Path(dst).write_bytes(body)
        self._log(f"saved {len(body)} B → {dst}")

    def _http_dns(self):
        rec = self._http_selected_rec()
        host = host_from_record(rec)
        if not host:
            host = simpledialog.askstring("DNS", "Hostname:", parent=self) or ""
        if not host:
            return
        txt = dns_lookup(host)
        self._log("DNS " + txt.replace("\n", " | ")[:300])
        messagebox.showinfo("DNS " + host, txt)

    def _update_status_counts(self):
        cap = []
        if self.pcap:
            cap.append(f"pcap={self.pcap.packets}")
        if self.sniff and self.sniff.running:
            cap.append("sniff ON")
        if self.pktmon.running:
            cap.append("pktmon ON")
        if self.proxy and self.proxy.running:
            cap.append(f"MITM :{self.proxy.port} ({self.proxy.active} conn)")
        if self.ws_proc and self.ws_proc.poll() is None:
            cap.append("WS live")
        self.stats_l.configure(
            text=f"pkts={self.store.n}  sniff_pkts={self._sniff_pkts}  " + "  ".join(cap) + f"  log={self.log_path}"
        )

    # ── filter / packets UI ────────────────────────────────────────────
    def _on_filter_key(self, *_):
        if self._filter_after:
            self.after_cancel(self._filter_after)
        self._filter_after = self.after(280, self.rebuild_packets)

    def _clear_filter(self):
        self.flt.delete(0, "end")
        self.rebuild_packets()

    def rebuild_packets(self):
        flt = self.flt.get()
        self.pkts.delete(*self.pkts.get_children())
        self._pkt_iid.clear()
        for rec in self.store.snapshot():
            if match_filter(flt, rec):
                self._append_pkt_row(rec)

    def _toggle_pause(self):
        self._paused = bool(self.pause_var.get())
        if not self._paused:
            self.rebuild_packets()

    def _on_pkt_select(self):
        rec = self._selected_packet()
        if not rec:
            return
        self._fill_details(rec)
        self._fill_ipinfo_from_rec(rec)

    def _selected_packet(self) -> dict | None:
        sel = self.pkts.selection()
        if not sel:
            return None
        try:
            no = int(self.pkts.set(sel[0], "no"))
        except ValueError:
            return None
        for rec in reversed(self.store.snapshot()):
            if rec.get("no") == no:
                return rec
        return None

    def _fill_details(self, rec: dict):
        self.details.delete("1.0", "end")
        self.details.insert("end", f"Frame {rec.get('no')}   {rec.get('length', 0)} bytes   "
                            f"t={rec.get('rel', 0):.6f}s   kind={rec.get('kind')}\n")
        self.details.insert("end", f"Proto: {rec.get('proto')}    "
                            f"{rec.get('src')}:{rec.get('sport')}  →  {rec.get('dst')}:{rec.get('dport')}\n")
        if rec.get("host"):
            self.details.insert("end", f"Host / SNI: {rec.get('host')}\n")
        self.details.insert("end", f"Wireshark filter:\n  {wireshark_filter(rec) or '(n/a)'}\n\n")
        for name, info in rec.get("layers") or []:
            self.details.insert("end", f"▼ {name}\n    {info}\n")
        if rec.get("info"):
            self.details.insert("end", f"\nInfo: {rec.get('info')}\n")
        blob = rec.get("raw") or rec.get("payload") or b""
        self.hexv.delete("1.0", "end")
        self.hexv.insert("1.0", hexdump(blob))

    def _fill_ipinfo_from_rec(self, rec: dict):
        src, dst = rec.get("src") or "", rec.get("dst") or ""
        sp, dp = rec.get("sport") or 0, rec.get("dport") or 0
        self.dns.request(src)
        self.dns.request(dst)
        svc = service_name(dp) or service_name(sp)
        lines = [
            f"Источник:      {src}:{sp}",
            f"  DNS:         {self.dns.get(src) or '—'}",
            f"Назначение:    {dst}:{dp}",
            f"  DNS:         {self.dns.get(dst) or '—'}",
            f"Протокол:      {rec.get('proto') or '?'}",
            f"Сервис:        {svc or '—'}",
            f"Host / SNI:    {rec.get('host') or '—'}",
            f"Направление:   {rec.get('dir') or '—'}",
            f"Длина:         {rec.get('length') or 0} байт",
            f"Кадр №:        {rec.get('no')}",
            f"Wireshark:     {wireshark_filter(rec) or '—'}",
        ]
        self._set_ipinfo("\n".join(lines))

    def _selected_conn(self) -> dict | None:
        sel = self.tree.selection()
        if not sel:
            return None
        rec = self._conn_meta.get(sel[0])
        if rec:
            return rec
        v = self.tree.item(sel[0], "values")
        if len(v) < 6:
            return None
        lip, lp = _split_endpoint(v[4])
        rip, rp = _split_endpoint(v[5])
        try:
            pid = int(v[1])
        except (TypeError, ValueError):
            pid = self.pid
        return {
            "proc": v[0], "pid": pid, "proto": v[2], "state": v[3],
            "lip": lip, "lport": lp, "rip": rip, "rport": rp,
            "svc": v[6] if len(v) > 6 else "", "host": v[7] if len(v) > 7 else "",
            "age": v[8] if len(v) > 8 else "",
        }

    def _conn_ws_filter(self, rec: dict | None) -> str:
        if not rec:
            return ""
        rip, rp = rec.get("rip") or "", rec.get("rport") or 0
        proto = str(rec.get("proto") or "TCP").upper()
        if not rip:
            return ""
        kind = "udp" if proto.startswith("UDP") else "tcp"
        if rp:
            return f"ip.addr == {rip} && {kind}.port == {rp}"
        return f"ip.addr == {rip}"

    def _copy_plist(self):
        sel = self.plist.curselection()
        if not sel:
            return
        self._clipboard("\n".join(str(self.plist.get(i)) for i in sel))

    def _plist_context(self, event):
        idx = self.plist.nearest(event.y)
        if idx >= 0 and idx not in self.plist.curselection():
            self.plist.selection_clear(0, "end")
            self.plist.selection_set(idx)
            self.plist.activate(idx)
        menu = tk.Menu(self, tearoff=0, bg="#ffffff", fg="#000000",
                       activebackground="#cce8ff", activeforeground="#000000")
        menu.add_command(label="Копировать", command=self._copy_plist)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            try:
                menu.grab_release()
            except tk.TclError:
                pass

    def _copy_conn_field(self, field: str):
        rec = self._selected_conn()
        if not rec:
            messagebox.showinfo("Copy", "Сначала выдели соединение")
            return
        if field == "endpoint":
            self._clipboard(f"{rec.get('rip') or ''}:{rec.get('rport') or 0}")
            return
        self._clipboard(str(rec.get(field) or ""))

    def _url_for_conn(self, rec: dict | None) -> str:
        if not rec:
            return ""
        return guess_url(
            host=rec.get("host") or rec.get("sni") or rec.get("http_host") or "",
            ip=str(rec.get("rip") or rec.get("dst") or ""),
            port=int(rec.get("rport") or rec.get("dport") or rec.get("port") or 0),
            path=rec.get("path") or "/",
            sni=rec.get("sni") or "",
            http_host=rec.get("http_host") or "",
        )

    def _url_for_site(self, rec: dict | None) -> str:
        if not rec:
            return ""
        return rec.get("url") or guess_url(
            host=rec.get("label") or rec.get("dns") or "",
            ip=rec.get("ip") or "",
            port=rec.get("port") or 0,
            path=rec.get("path") or "/",
            sni=rec.get("sni") or "",
            http_host=rec.get("http_host") or "",
        )

    def _selected_site(self) -> dict | None:
        sel = getattr(self, "sites", None)
        if not sel:
            return None
        cur = self.sites.selection()
        if not cur:
            return None
        return self._site_from_iid(cur[0])

    def _site_from_iid(self, iid: str) -> dict | None:
        key = None
        for k, i in self._sites_iid.items():
            if i == iid:
                key = k
                break
        if key and key in self.book.sites:
            return self.book.sites[key]
        return None

    def _open_url(self, url: str):
        url = (url or "").strip()
        if not url:
            messagebox.showinfo("Browser", "Нет URL. Нужен Host/SNI или порт 80/443.")
            return
        try:
            webbrowser.open(url)
            self._log(f"browser ← {url}")
        except Exception as e:
            messagebox.showerror("Browser", str(e))

    def _active_url(self) -> str:
        if self._ipinfo_key and self._ipinfo_key in self.book.sites:
            rec = self.book.sites[self._ipinfo_key]
            return rec.get("url") or self._url_for_site(rec) or ""
        conn = self._selected_conn()
        if conn:
            u = self._url_for_conn(conn)
            if u:
                return u
        site = self._selected_site()
        if site:
            return site.get("url") or self._url_for_site(site) or ""
        return ""

    def copy_selected_url(self):
        url = self._active_url()
        if not url:
            messagebox.showinfo("URL", "Это не похоже на сайт (нет SNI/Host и не 80/443).")
            return
        self._clipboard(url)

    def open_selected_in_browser(self):
        url = self._active_url()
        if not url:
            messagebox.showinfo(
                "Browser",
                "Не из чего собрать ссылку.\n"
                "Нужен TLS SNI / HTTP Host или порт 80/443.\n"
                "rDNS вроде *.googleusercontent.com — это PTR, не имя сайта.",
            )
            return
        self._open_url(url)

    def _format_conn_block(self, rec: dict, n: int | None = None) -> str:
        lip, lp = rec.get("lip") or "", rec.get("lport") or 0
        rip, rp = rec.get("rip") or "", rec.get("rport") or 0
        host = rec.get("host") or rec.get("sni") or rec.get("http_host") or ""
        url = self._url_for_conn(rec)
        head = f"[{n}] " if n else ""
        return "\n".join([
            f"{head}{rec.get('proc') or '?'}  PID={rec.get('pid') or '—'}  "
            f"{rec.get('proto') or '?'}  {rec.get('state') or ''}",
            f"    Local:    {lip}:{lp}",
            f"    Remote:   {(f'{rip}:{rp}' if rip else '*:*')}"
            + (f"  ({rec.get('svc')})" if rec.get("svc") else "")
            + ("  [sniff]" if rec.get("udp_inferred") else ""),
            f"    Host:     {host or '—'}",
            f"    URL:      {url or '—'}",
            f"    Age:      {rec.get('age', '')} s",
            f"    WS:       {self._conn_ws_filter(rec) or '—'}",
        ])

    def _format_site_block(self, rec: dict, n: int | None = None) -> str:
        head = f"[{n}] " if n else ""
        return "\n".join([
            f"{head}{rec.get('label') or rec.get('ip') or '?'}",
            f"    Kind:     {rec.get('kind') or '—'}",
            f"    IP:port   {rec.get('ip') or '—'}:{rec.get('port') or 0}",
            f"    SNI:      {rec.get('sni') or '—'}",
            f"    HTTP Host:{rec.get('http_host') or '—'}",
            f"    PTR/DNS:  {rec.get('dns') or '—'}",
            f"    URL:      {rec.get('url') or '—'}",
            f"    Hits:     {rec.get('hits') or 0}",
            f"    Proto:    {rec.get('proto') or '—'}",
        ])

    def _proc_lports(self, proto: str = "") -> set[int]:
        want = (proto or "").upper()
        ports: set[int] = set()
        for r in self._last_rows:
            p = str(r.get("proto") or "").upper()
            if want and not p.startswith(want):
                continue
            try:
                lp = int(r.get("lport") or 0)
            except (TypeError, ValueError):
                continue
            if lp:
                ports.add(lp)
        return ports

    def _packet_belongs_to_watch(self, rec: dict) -> bool:
        try:
            sport = int(rec.get("sport") or 0)
            dport = int(rec.get("dport") or 0)
        except (TypeError, ValueError):
            return False
        proto = (rec.get("proto") or "").upper()
        kind = "UDP" if proto.startswith("UDP") or proto == "DNS" else "TCP"
        lports = self._proc_lports(kind)
        if not lports:
            lports = self._proc_lports("")
        if not lports:
            return False
        if sport in lports or dport in lports:
            return True
        host = " ".join(str(rec.get(k) or "") for k in ("sni", "http_host", "host", "src", "dst"))
        if is_pc_noise(host, rec.get("dst") or rec.get("src") or ""):
            return False
        return False

    def _note_from_packet(self, rec: dict):
        if rec.get("kind") in ("sniff", "import") and not self._packet_belongs_to_watch(rec):
            return
        if is_pc_noise(rec, rec.get("dst") or rec.get("src") or ""):
            return
        proto = rec.get("proto") or ""
        dst, dport = rec.get("dst") or "", rec.get("dport") or 0
        src, sport = rec.get("src") or "", rec.get("sport") or 0
        sni, http_host, dns_q = rec.get("sni") or "", rec.get("http_host") or "", rec.get("dns_q") or ""
        # prefer the remote side vs our process locals
        ip, port = dst, dport
        if dst.startswith("10.") or dst.startswith("192.168.") or dst.startswith("127."):
            if not (src.startswith("10.") or src.startswith("192.168.") or src.startswith("127.")):
                ip, port = src, sport
        _, ch = self.book.note(
            ip=ip, port=port, dns=rec.get("host") if looks_like_hostname(rec.get("host") or "") else "",
            sni=sni, http_host=http_host or (rec.get("host") if proto in ("HTTP", "HTTPS", "HTTP2") else ""),
            proto=proto, path=rec.get("path") or "/", hit=True,
            proc=self.pname, pid=self.pid or 0,
        )
        if dns_q:
            _, ch2 = self.book.note(ip=ip, port=53, dns=dns_q, proto="DNS", hit=True,
                                    proc=self.pname, pid=self.pid or 0)
            ch = ch or ch2
        pu = (proto or "").upper()
        if pu.startswith("UDP") or pu == "DNS":
            self._learn_udp_from_packet(src, sport, dst, dport, rec.get("length") or 0)
        if ch:
            self._sites_dirty = True

    def _udp_lports(self) -> set[int]:
        ports: set[int] = set()
        for r in self._last_rows:
            if str(r.get("proto") or "").startswith("UDP"):
                try:
                    ports.add(int(r.get("lport") or 0))
                except (TypeError, ValueError):
                    pass
        return {p for p in ports if p}

    def _is_local_ip(self, ip: str) -> bool:
        ip = (ip or "").split("%")[0]
        if not ip:
            return False
        if ip in self._local_ips or ip in ("127.0.0.1", "::1", "0.0.0.0"):
            return True
        return False

    def _learn_udp_from_packet(self, src: str, sport, dst: str, dport, nbytes: int = 0):
        try:
            sport = int(sport or 0)
            dport = int(dport or 0)
        except (TypeError, ValueError):
            return
        ports = self._udp_lports()
        if not ports:
            return
        if sport in ports and (self._is_local_ip(src) or src.startswith(("10.", "192.168.", "172.")) or not self._local_ips):
            self.udp_peers.note(sport, dst, dport, nbytes, outbound=True)
            if dst and not self._is_local_ip(dst):
                _, ch = self.book.note(ip=dst, port=dport, proto="UDP", hit=True,
                                       proc=self.pname, pid=self.pid or 0)
                if ch:
                    self._sites_dirty = True
        if dport in ports and (self._is_local_ip(dst) or dst.startswith(("10.", "192.168.", "172.")) or not self._local_ips):
            self.udp_peers.note(dport, src, sport, nbytes, outbound=False)
            if src and not self._is_local_ip(src):
                _, ch = self.book.note(ip=src, port=sport, proto="UDP", hit=True,
                                       proc=self.pname, pid=self.pid or 0)
                if ch:
                    self._sites_dirty = True

    def _refresh_sites_tree(self):
        if not getattr(self, "sites", None):
            return
        y = self.sites.yview()
        sel_key = None
        cur = self.sites.selection()
        if cur:
            rec = self._site_from_iid(cur[0])
            if rec:
                sel_key = rec.get("key")
        self.sites.delete(*self.sites.get_children(""))
        self._sites_iid.clear()
        restore = None
        drop = bool(self.sites_only_var.get()) if getattr(self, "sites_only_var", None) else True
        for rec in self.book.snapshot(
            proc=self.pname if drop else "",
            pids=self.watch_pids if drop else None,
            drop_noise=drop,
        ):
            tag = "https" if rec.get("url", "").startswith("https") else (
                "http" if rec.get("url", "").startswith("http") else (
                    "dns" if rec.get("kind") == "DNS" else "other"
                )
            )
            iid = self.sites.insert("", "end", values=(
                rec.get("label") or "",
                rec.get("ip") or "",
                rec.get("port") or "",
                rec.get("kind") or "",
                rec.get("url") or "",
                rec.get("hits") or 0,
            ), tags=(tag,))
            self._sites_iid[rec["key"]] = iid
            if sel_key and rec.get("key") == sel_key:
                restore = iid
        if restore:
            self.sites.selection_set(restore)
            self.sites.focus(restore)
        try:
            self.sites.yview_moveto(y[0])
        except (tk.TclError, IndexError):
            pass
        self._sites_dirty = False

    def _on_site_select(self):
        rec = self._selected_site()
        if not rec:
            return
        self._ipinfo_key = rec.get("key")
        self._set_ipinfo(self._format_site_detail(rec))

    def _format_site_detail(self, rec: dict) -> str:
        url = rec.get("url") or "—"
        return "\n".join([
            "=== SITE / HOST ===",
            f"Label:       {rec.get('label') or '—'}",
            f"Kind:        {rec.get('kind') or '—'}",
            f"IP:          {rec.get('ip') or '—'}",
            f"Port:        {rec.get('port') or 0}",
            f"Protocol:    {rec.get('proto') or '—'}",
            f"SNI:         {rec.get('sni') or '—'}   ← реальное имя TLS",
            f"HTTP Host:   {rec.get('http_host') or '—'}",
            f"PTR / rDNS:  {rec.get('dns') or '—'}   ← не всегда сайт",
            f"URL:         {url}",
            f"Hits:        {rec.get('hits') or 0}",
            f"Process:     {rec.get('proc') or self.pname or '—'}  pid={rec.get('pid') or self.pid or '—'}",
            "",
            "Open in browser / Copy URL — если URL не пустой.",
            "Игры часто ходят на IP:443 без SNI — браузер откроет заглушку Google/CDN.",
        ])

    def _on_conn_select(self):
        rec = self._selected_conn()
        if not rec:
            return
        infer = ""
        if rec.get("udp_inferred") or rec.get("rip"):
            infer = f"{rec.get('rip')}:{rec.get('rport')}"
        key = f"{rec.get('key') or rec.get('rip')}|{infer}"
        if key == self._ipinfo_key:
            return
        self._ipinfo_key = key
        proc = rec.get("proc") or ""
        pid = rec.get("pid") or self.pid
        proto = rec.get("proto") or ""
        state = rec.get("state") or ""
        lip, lp = rec.get("lip") or "", rec.get("lport") or 0
        rip, rp = rec.get("rip") or "", rec.get("rport") or 0
        svc = rec.get("svc") or ""
        host = rec.get("host") or ""
        age = rec.get("age") or ""
        path = proc_path(int(pid)) if pid else ""
        self.dns.request(str(rip))
        self.dns.request(str(lip))
        ws = self._conn_ws_filter(rec)
        url = self._url_for_conn(rec)
        sni = rec.get("sni") or ""
        http_host = rec.get("http_host") or ""
        kind = ""
        for srec in self.book.snapshot():
            if srec.get("ip") == str(rip) and int(srec.get("port") or 0) == int(rp or 0):
                sni = sni or srec.get("sni") or ""
                http_host = http_host or srec.get("http_host") or ""
                url = url or srec.get("url") or ""
                kind = srec.get("kind") or ""
                break
        try:
            lp_i, rp_i = int(lp or 0), int(rp or 0)
        except (TypeError, ValueError):
            lp_i, rp_i = 0, 0
        udp = str(proto).upper().startswith("UDP")
        peers = rec.get("udp_peers") or (self.udp_peers.all_for(lp_i) if udp else [])
        sniff_on = bool(self.sniff and self.sniff.running)
        lines = [
            "=== CONNECTION ===",
            f"Process:       {proc}",
            f"PID:           {pid or '—'}",
            f"Path:          {path or '—'}",
            f"Protocol:      {proto}",
            f"State:         {state}",
            f"Age:           {age} s",
            "",
            "--- Local ---",
            f"Address:       {lip}:{lp}",
            f"PTR:           {self.dns.get(str(lip)) or '—'}",
            f"Service:       {service_name(lp_i) or '—'}",
            "",
            "--- Remote ---",
        ]
        if udp and not rip:
            lines += [
                "Address:       *:*",
                "Почему пусто:  Windows UDP-таблица НЕ знает peer, только bind.",
                f"Local socket:  {lip}:{lp}  ← ищем пакеты с этим портом",
                f"Sniff:         {'ON' if sniff_on else 'OFF  ← нажми ▶ Захват и зайди на сервер ещё раз'}",
            ]
        else:
            lines += [
                f"Address:       {rip}:{rp}" if rip else "Address:       *:*",
                f"PTR / rDNS:    {self.dns.get(str(rip)) or host or '—'}",
                f"Service:       {svc or service_name(rp_i) or '—'}",
                f"Kind:          {kind or ('Game UDP' if udp else '—')}",
                f"SNI:           {sni or '—'}",
                f"HTTP Host:     {http_host or '—'}",
                f"URL:           {url or '—'}",
            ]
            if rec.get("udp_inferred"):
                lines.append("Источник:      sniff (UDP peer inferred)")
        if udp and peers:
            lines += ["", f"--- UDP peers on :{lp} (sniff) ---"]
            for i, p in enumerate(peers[:12], 1):
                mark = "  ← ACTIVE" if rip and p.get("rip") == rip and int(p.get("rport") or 0) == rp_i else ""
                ago = max(0, int(time.time() - p.get("last", time.time())))
                lines.append(
                    f"  [{i}] {p.get('rip')}:{p.get('rport')}  "
                    f"pkts={p.get('pkts')}  ↑{p.get('out')} ↓{p.get('inn')}  "
                    f"{p.get('bytes')}B  {ago}s ago{mark}"
                )
        lines += [
            "",
            f"Wireshark:     {ws or (f'udp.port == {lp}' if udp and lp else '—')}",
            "",
            "Copy URL / Open in browser — если URL есть.",
            "ПКМ по строке → ячейка / IP / порт / URL.",
        ]
        self._set_ipinfo("\n".join(lines))

    def _set_ipinfo(self, text: str):
        self.ipinfo.delete("1.0", "end")
        self.ipinfo.insert("1.0", text)

    def _conn_to_filter(self):
        rec = self._selected_conn()
        if not rec:
            return
        proto = str(rec.get("proto") or "")
        rip, rp = rec.get("rip") or "", rec.get("rport") or 0
        parts = []
        if rip:
            parts.append(f"ip.addr=={rip}")
        if rp not in (0, "0", "", None):
            p = "udp.port" if proto.upper().startswith("UDP") else "tcp.port"
            parts.append(f"{p}=={rp}")
        self.flt.delete(0, "end")
        self.flt.insert(0, " and ".join(parts))
        self.nb.select(self.tab_pkt)
        self.rebuild_packets()

    def _on_http_select(self):
        sel = self.http_tv.selection()
        if not sel:
            return
        rec = self._http_recs.get(sel[0])
        if not rec:
            return
        self._http_current_rec = rec
        try:
            self._render_http_body()
        except Exception as e:
            try:
                self.http_body.delete("1.0", "end")
                self.http_body.insert("1.0", f"ошибка показа тела: {e}\nlength={rec.get('length')}\ninfo={rec.get('info')}")
            except tk.TclError:
                pass

    @staticmethod
    def _tk_safe_text(s: str) -> str:
        if not s:
            return ""
        return "".join(ch if (ch in "\n\t\r" or ord(ch) >= 32) else f"\\x{ord(ch):02x}" for ch in s)

    def _http_payload_bytes(self, rec: dict) -> bytes:
        if getattr(self, "_http_orig_mode", False) and rec.get("orig_payload"):
            blob = rec.get("orig_payload")
        else:
            blob = rec.get("payload") or rec.get("raw") or b""
        if isinstance(blob, str):
            return blob.encode("utf-8", "replace")
        if isinstance(blob, (bytearray, memoryview)):
            return bytes(blob)
        return blob or b""

    def _render_http_body(self):
        rec = self._http_current_rec
        if not rec:
            return
        body = self._http_payload_bytes(rec)
        mode = getattr(self, "_http_view_mode", "json")
        is_req = (rec.get("dir") or "").startswith("C") or rec.get("pair_role") == "request"
        ex = rec.get("exchange_id") or ""
        path = rec.get("path") or ""
        if is_req:
            role = (
                f"#{ex}  ЗАПРОС C→S → на СЕРВЕР   {rec.get('method','')} {path}   "
                f"| тело уходит на sofront (collect = PC-data). Менять: «Правило: ЗАПРОС»"
            )
        else:
            role = (
                f"#{ex}  ОТВЕТ S→C → КЛИЕНТУ/ИГРЕ   ← {path}   "
                f"| JSON / картинка / бинарник. Менять: «Правило: ОТВЕТ»"
            )
        if getattr(self, "http_role_l", None):
            self.http_role_l.configure(text=role)

        if not body:
            stub = (
                f"<!-- в записи нет payload, но length={rec.get('length') or 0} -->\n"
                f"Info: {rec.get('info') or ''}\n"
                f"Path: {path}\n"
                "Если правило replace сработало — тело должно быть в payload. "
                "Перезапусти ProcNetMon и кликни строку ещё раз. Hex/Raw тоже."
            )
            orig = rec.get("orig_payload") or b""
            if orig:
                stub += f"\n\n--- orig_payload {len(orig)} B ---\n"
                hdr_txt, decoded, note = self._http_decode_message(bytes(orig) if not isinstance(orig, bytes) else orig)
                stub += (hdr_txt + ("\n<!-- " + note + " -->" if note else "") + "\n\n") if hdr_txt else ""
                stub += self._format_http_body_text(decoded, "raw")
            self.http_body.delete("1.0", "end")
            self.http_body.insert("1.0", self._tk_safe_text(stub)[:500_000])
            if getattr(self, "http_mode_l", None):
                self.http_mode_l.configure(text=f"пустое тело  length={rec.get('length') or 0}")
            return

        hdr_txt, decoded, note = self._http_decode_message(body)
        ct = ""
        srv = ""
        for ln in (hdr_txt or "").splitlines():
            low = ln.lower()
            if low.startswith("content-type:"):
                ct = ln.split(":", 1)[1].strip()
            elif low.startswith("server:"):
                srv = ln.split(":", 1)[1].strip()

        img = sniff_image(decoded)
        do_probe = mode == "probe"
        if not do_probe and mode in ("json", "auto") and not img:
            try:
                do_probe = auto_should_probe(decoded, ct)
            except Exception:
                do_probe = False
        if do_probe:
            body_txt = probe_blob(decoded, content_type=ct, server=srv)
            parts = []
            if hdr_txt:
                parts.append(hdr_txt.rstrip())
                if note:
                    parts.append(f"\n<!-- decoded: {note} -->")
                parts.append("")
            parts.append(body_txt)
            text = "\n".join(parts)
            self._http_clear_image_preview()
            if getattr(self, "http_img_meta", None):
                self.http_img_meta.configure(text=f"probe  {len(decoded)} B")
        elif mode in ("json", "raw", "auto", "image") and img and mode != "hex" and mode != "collect":
            body_txt = format_image_report(decoded, ct)
            parts = []
            if hdr_txt:
                parts.append(hdr_txt.rstrip())
                if note:
                    parts.append(f"\n<!-- decoded: {note} -->")
                parts.append("")
            parts.append(body_txt)
            text = "\n".join(parts)
            self._http_show_image_preview(decoded, img)
        elif mode == "hex":
            text = hexdump(decoded or body)
            self._http_clear_image_preview()
        else:
            body_txt = self._format_http_body_text(decoded, mode, content_type=ct)
            parts = []
            if hdr_txt:
                parts.append(hdr_txt.rstrip())
                if note:
                    parts.append(f"\n<!-- decoded: {note} -->")
                parts.append("")
            if body_txt:
                parts.append(body_txt)
            elif decoded:
                parts.append(decoded.decode("utf-8", "replace"))
            elif body:
                parts.append(body.decode("utf-8", "replace"))
            text = "\n".join(parts)
            if sniff_image(decoded):
                self._http_show_image_preview(decoded, sniff_image(decoded))
            else:
                self._http_clear_image_preview()

        if not (text or "").strip():
            text = (
                f"<!-- разбор дал пустую строку -->\n"
                f"payload {len(body)} B  decoded {len(decoded)} B  mode={mode}\n"
                f"{hexdump((decoded or body)[:512])}"
            )

        self.http_body.delete("1.0", "end")
        self.http_body.insert("1.0", self._tk_safe_text(text)[:500_000])
        flag = "   (оригинал до правил)" if (self._http_orig_mode and rec.get("orig_payload")) else ""
        mod = "   ⚡MODIFIED" if rec.get("modified") else ""
        side = "REQ→server" if is_req else "RESP→client"
        img_tag = f"  [{img['format']}]" if img else ""
        self.http_mode_l.configure(text=f"{side}  {mode}{img_tag}{mod}{flag}  {len(decoded or body)} B")
        self._fill_ipinfo_from_rec(rec)

    def _http_clear_image_preview(self):
        self._http_photo = None
        self._http_img_bytes = None
        if getattr(self, "http_img_canvas", None):
            self.http_img_canvas.delete("all")
            self.http_img_canvas.create_text(
                8, 8, anchor="nw", fill="#888888",
                text="нет картинки в этом теле", font=("Segoe UI", 9),
            )
        if getattr(self, "http_img_meta", None):
            self.http_img_meta.configure(text="")

    def _http_show_image_preview(self, data: bytes, info: dict | None = None):
        info = info or sniff_image(data) or {}
        self._http_img_bytes = data
        meta = f"{info.get('format', '?')}  {len(data)} B"
        if info.get("width") and info.get("height"):
            meta += f"  {info['width']}×{info['height']}"
        if getattr(self, "http_img_meta", None):
            self.http_img_meta.configure(text=meta)
        canv = getattr(self, "http_img_canvas", None)
        if not canv:
            return
        canv.delete("all")
        photo = None
        # 1) Pillow (JPEG/WebP/…)
        try:
            from io import BytesIO
            from PIL import Image, ImageTk  # type: ignore
            im = Image.open(BytesIO(data))
            im = im.convert("RGB") if im.mode not in ("RGB", "RGBA") else im
            cw = max(40, int(canv.winfo_width() or 280))
            ch = max(40, int(canv.winfo_height() or 220))
            im.thumbnail((cw - 8, ch - 8))
            photo = ImageTk.PhotoImage(im)
        except Exception:
            photo = None
        # 2) tk PhotoImage — PNG/GIF
        if photo is None:
            try:
                import tempfile
                ext = (info.get("ext") or ".png")
                if ext.lower() in (".png", ".gif", ".pgm", ".ppm"):
                    tmp = Path(tempfile.gettempdir()) / f"procnetmon_preview{ext}"
                    tmp.write_bytes(data)
                    photo = tk.PhotoImage(file=str(tmp))
                    # scale down if huge
                    while photo.width() > 480 or photo.height() > 360:
                        photo = photo.subsample(2, 2)
            except Exception:
                photo = None
        if photo is not None:
            self._http_photo = photo
            canv.create_image(4, 4, anchor="nw", image=photo)
        else:
            canv.create_text(
                8, 8, anchor="nw", fill="#dddddd", font=("Segoe UI", 9),
                text=(
                    f"{info.get('format', 'image')} {meta}\n\n"
                    "Превью в окне: поставь Pillow\n"
                    "  pip install pillow\n\n"
                    "Или жми «Открыть картинку»."
                ),
            )

    def _http_open_image(self):
        data = self._http_img_bytes
        if not data:
            rec = self._http_current_rec
            if rec:
                _h, decoded, _n = self._http_decode_message(rec.get("payload") or b"")
                data = decoded
        if not data or not sniff_image(data):
            messagebox.showinfo("Картинка", "В текущем теле нет JPEG/PNG/GIF/WebP")
            return
        info = sniff_image(data) or {}
        import tempfile
        ext = info.get("ext") or ".bin"
        path = Path(tempfile.gettempdir()) / f"procnetmon_img{ext}"
        try:
            path.write_bytes(data)
            os.startfile(str(path))  # noqa: S606  Windows
        except Exception as e:
            messagebox.showerror("Картинка", f"Не удалось открыть:\n{e}\n\nФайл: {path}")

    @staticmethod
    def _dechunk_http_body(body: bytes) -> bytes:
        """Transfer-Encoding: chunked → сырые байты тела."""
        out = bytearray()
        i = 0
        n = len(body)
        while i < n:
            j = body.find(b"\r\n", i)
            if j < 0:
                return body if not out else bytes(out) + body[i:]
            size_line = body[i:j].split(b";", 1)[0].strip()
            try:
                sz = int(size_line, 16)
            except ValueError:
                return body if not out else bytes(out) + body[i:]
            i = j + 2
            if sz == 0:
                break
            if i + sz > n:
                out += body[i:]
                break
            out += body[i:i + sz]
            i += sz
            if i + 1 < n and body[i:i + 2] == b"\r\n":
                i += 2
        return bytes(out)

    @staticmethod
    def _looks_chunked(body: bytes) -> bool:
        if len(body) < 3:
            return False
        line_end = body.find(b"\r\n")
        if line_end < 0 or line_end > 8:
            return False
        try:
            int(body[:line_end].split(b";", 1)[0].strip(), 16)
            return True
        except ValueError:
            return False

    def _http_decode_message(self, raw: bytes) -> tuple[str, bytes, str]:
        """HTTP-сообщение → (headers_text, decoded_body, note)."""
        if not raw:
            return "", b"", ""
        if b"\r\n\r\n" in raw:
            head, _, body = raw.partition(b"\r\n\r\n")
        elif b"\n\n" in raw:
            head, _, body = raw.partition(b"\n\n")
        else:
            body = raw
            decoded, enc = decode_body([], body)
            if enc:
                return "", decoded, enc
            if body.startswith(b"\x1f\x8b"):
                try:
                    return "", gzip.decompress(body), "gzip"
                except Exception:
                    pass
            return "", body, ""

        try:
            hdr_txt = head.decode("latin-1", "replace")
        except Exception:
            hdr_txt = repr(head)

        first_tok = (hdr_txt.split(" ", 1)[0] if hdr_txt else "").upper()
        if first_tok in ("GET", "POST", "PUT", "HEAD", "DELETE", "PATCH", "OPTIONS", "CONNECT") and looks_http_start(body):
            body = b""

        headers: list[tuple[str, str]] = []
        for ln in hdr_txt.split("\n")[1:]:
            ln = ln.rstrip("\r")
            if ":" in ln:
                k, _, v = ln.partition(":")
                headers.append((k.strip(), v.strip()))

        note_parts: list[str] = []
        te = header_value(headers, "transfer-encoding").lower()
        if "chunked" in te or self._looks_chunked(body):
            body = self._dechunk_http_body(body)
            note_parts.append("dechunked")

        decoded, enc = decode_body(headers, body)
        if enc:
            note_parts.append(enc)
            body = decoded
        elif body.startswith(b"\x1f\x8b"):
            try:
                body = gzip.decompress(body)
                note_parts.append("gzip")
            except Exception:
                pass

        if note_parts:
            lines = hdr_txt.splitlines()
            keep = []
            saw_cl = False
            for ln in lines:
                low = ln.lower()
                if low.startswith("content-encoding:") or low.startswith("transfer-encoding:"):
                    continue
                if low.startswith("content-length:"):
                    keep.append(f"Content-Length: {len(body)}")
                    saw_cl = True
                    continue
                keep.append(ln)
            if not saw_cl:
                keep.append(f"Content-Length: {len(body)}")
            hdr_txt = "\r\n".join(keep)

        return hdr_txt, body, "+".join(note_parts)

    def _format_http_body_text(self, body: bytes, mode: str, content_type: str = "") -> str:
        if not body:
            return ""
        # картинки / бинарник — не показывать как «ÿØÿà»
        img = sniff_image(body)
        if img or (content_type.lower().startswith("image/") and looks_like_binary(body)):
            return format_image_report(body, content_type)
        if mode == "image":
            return format_image_report(body, content_type)
        do_probe = mode == "probe"
        if not do_probe and mode in ("json", "auto"):
            try:
                do_probe = auto_should_probe(body, content_type)
            except Exception:
                do_probe = False
        if do_probe:
            return probe_blob(body, content_type=content_type)
        if looks_like_binary(body) and mode in ("json", "auto"):
            return probe_blob(body, content_type=content_type)
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            if looks_like_binary(body):
                return format_image_report(body, content_type) if sniff_image(body) else (
                    f"<!-- binary {len(body)} B -->\n{hexdump(body[:4096])}"
                )
            try:
                text = body.decode("latin-1")
            except Exception:
                return hexdump(body)

        looks_collect = (
            mode == "collect"
            or text.startswith("d=")
            or ("d=" in text[:64] and "application/x-www-form-urlencoded" in text[:500])
            or (len(text) > 200 and text.startswith("d=") and "&r=" in text[-20:])
        )
        # collect.php: d=<base64 x3> → JSON
        if looks_collect or (mode in ("auto", "json") and text.lstrip().startswith("d=") and len(text) > 80):
            try:
                r = decode_collect_form(text)
                if r.get("ok") and r.get("layers", 0) >= 1:
                    return format_collect_decode(text)
            except Exception:
                if mode == "collect":
                    return format_collect_decode(text)

        if mode in ("auto", "json", "collect"):
            try:
                obj = json.loads(text)
                return json.dumps(obj, ensure_ascii=False, indent=2)
            except Exception:
                pass
            for a, b in (("{", "}"), ("[", "]")):
                i = text.find(a)
                j = text.rfind(b)
                if i >= 0 and j > i:
                    try:
                        obj = json.loads(text[i:j + 1])
                        return json.dumps(obj, ensure_ascii=False, indent=2)
                    except Exception:
                        pass
        return text

    def _decode_pretty(self, body: bytes, mode: str) -> str:
        """Полное HTTP-сообщение или голое тело → читаемый текст."""
        hdr, decoded, note = self._http_decode_message(body)
        body_txt = self._format_http_body_text(decoded, mode)
        if not hdr:
            return body_txt
        extra = f"\n<!-- decoded: {note} -->" if note else ""
        return hdr.rstrip() + extra + "\n\n" + body_txt

    def _http_view_set(self, mode: str):
        self._http_view_mode = mode
        self._render_http_body()

    def _http_view_orig(self):
        self._http_orig_mode = bool(self._http_orig_var.get())
        self._render_http_body()

    # ── follow stream ──────────────────────────────────────────────────
    def follow_selected(self):
        rec = self._selected_packet()
        if not rec:
            conn = self._selected_conn()
            if conn:
                rec = {
                    "src": conn.get("lip") or "", "sport": int(conn.get("lport") or 0),
                    "dst": conn.get("rip") or "", "dport": int(conn.get("rport") or 0),
                    "proto": conn.get("proto") or "",
                }
            else:
                messagebox.showinfo("Follow", "Выдели пакет или соединение")
                return
        a = (rec.get("src"), rec.get("sport"), rec.get("dst"), rec.get("dport"))
        b = (rec.get("dst"), rec.get("dport"), rec.get("src"), rec.get("sport"))
        chunks = []
        for p in self.store.snapshot():
            k = (p.get("src"), p.get("sport"), p.get("dst"), p.get("dport"))
            if k == a or k == b:
                blob = p.get("payload") or b""
                if blob:
                    chunks.append((k == a, blob))
        data = b"".join(c for _, c in chunks)
        self._stream_bytes = data
        self._stream_key = f"{a[0]}:{a[1]} ↔ {b[0]}:{b[1]}"
        self.stream_meta.configure(text=f"{self._stream_key}   {len(chunks)} сегм.  {len(data)} B")
        self.nb.select(self.tab_stream)
        self._stream_mode("ascii")

    def _stream_mode(self, mode: str):
        self.stream_tx.delete("1.0", "end")
        data = self._stream_bytes
        if mode == "hex":
            self.stream_tx.insert("1.0", hexdump(data))
        elif mode == "utf8":
            self.stream_tx.insert("1.0", data.decode("utf-8", "replace"))
        else:
            self.stream_tx.insert("1.0", "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data))

    def save_stream(self):
        if not self._stream_bytes:
            return
        p = filedialog.asksaveasfilename(defaultextension=".bin", filetypes=[("bin", "*.bin"), ("txt", "*.txt")])
        if p:
            Path(p).write_bytes(self._stream_bytes)

    def mark_selected(self):
        sel = self.pkts.selection()
        if sel:
            self.pkts.item(sel[0], tags=("mark",))

    def copy_ws_filter(self):
        rec = self._selected_packet()
        flt = wireshark_filter(rec) if rec else self.flt.get().strip()
        if rec is None:
            conn = self._selected_conn()
            if conn:
                flt = self._conn_ws_filter(conn)
        if not flt:
            messagebox.showinfo("Filter", "Нечего копировать")
            return
        self._clipboard(flt)

    # ── capture / proxy / wireshark ────────────────────────────────────
    def _ensure_pcap(self):
        if self.pcap:
            return
        path = OUT_DIR / "live.pcap"
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass
        self.pcap = PcapWriter(path, linktype=LINKTYPE_RAW)
        self._log(f"pcap → {path}")

    def _npcap_present(self) -> tuple[bool, str]:
        return npc_ap_installed()

    def _refresh_sniff_label(self):
        ok, where = self._npcap_present()
        sniffing = bool(self.sniff and self.sniff.running)
        err = (self.sniff.error if self.sniff else "") or ""
        if sniffing:
            seen = getattr(self.sniff, "seen", 0) or 0
            txt = f"Npcap sniff ON  keep={self._sniff_pkts} seen={seen}"
        elif not ok:
            txt = "Npcap: НЕТ драйвера  (npcap.com, галка WinPcap API)"
        elif err:
            txt = f"Npcap: ошибка  {err[:70]}"
        elif self.pcap:
            txt = "Npcap: idle — ▶ Захват не запустил sniff"
        else:
            txt = ("Npcap: есть, sniff idle — ▶ Захват" if ok
                   else "Npcap: НЕТ — Wireshark найден ≠ драйвер")
        if getattr(self, "sniff_l", None):
            self.sniff_l.configure(text=txt)

    def _sniff_watchdog(self):
        sniffing = bool(self.sniff and self.sniff.running)
        err = (self.sniff.error if self.sniff else "") or ""
        if err and not sniffing:
            self._log(f"sniff умер: {err}")
            self._refresh_sniff_label()
            return
        if sniffing and self._sniff_pkts == 0:
            self._log(
                "sniff ON, но 0 пакетов процесса за 4с. "
                "Нужен Npcap + часто Админ. Игра на VPN 10.8.x — должен сниффиться этот адаптер. "
                "Вкладка Лог / статус справа вверху."
            )
            self._refresh_sniff_label()

    def start_capture(self, force_sniff: bool | None = None):
        self.http_reasm.reset()
        self._ensure_pcap()
        use_sniff = self.autosniff_var.get() if force_sniff is None else force_sniff
        if use_sniff and (not self.sniff or not self.sniff.running):
            self.sniff = LiveSniff(lambda: self._tuples, self._on_sniff_ip)
            msg = self.sniff.start()
            self._log(msg)
            if self.sniff.error or "недоступен" in msg.lower() or "не установлен" in msg.lower():
                ok, _where = self._npcap_present()
                extra = "" if ok else "\nNpcap не найден. Wireshark ≠ Npcap: поставь Npcap (галка WinPcap API)."
                messagebox.showwarning("Npcap / live sniff", msg + extra)
            else:
                self.after(4000, self._sniff_watchdog)
        self._log("захват ON → live.pcap" + (" + sniff" if use_sniff else ""))
        self._refresh_sniff_label()

    def stop_capture(self):
        if self.sniff:
            self.sniff.stop()
        if self.ws_proc:
            try:
                if self.pcap:
                    self.pcap.remove_sink(self.ws_proc.stdin)
            except Exception:
                pass
            try:
                if self.ws_proc.stdin:
                    self.ws_proc.stdin.close()
            except Exception:
                pass
            self.ws_proc = None
        if self.pcap:
            n = self.pcap.packets
            self.pcap.close()
            self.pcap = None
            self._log(f"pcap closed, {n} packets → {OUT_DIR / 'live.pcap'}")
        else:
            self._log("захват already off")
        self._refresh_sniff_label()

    def _on_sniff_ip(self, ip_bytes: bytes):
        self.emit({"kind": "sniff", "raw": ip_bytes, "payload": b"", "proto": "IP"})

    def start_proxy(self, silent: bool = False):
        self.rules.load()
        self._refresh_rules_tree()
        if self.proxy and self.proxy.running:
            if not silent:
                self._log("прокси уже слушает")
            self.proxy_l.configure(text=f"proxy :{self.proxy.port} listen (не в exe)")
            return
        try:
            port = int(self.proxy_port.get().strip() or "8888")
        except ValueError:
            port = 8888
        last_err = None
        for p in range(port, port + 8):
            try:
                self.proxy = MitmProxy("127.0.0.1", p, self.certs, self._on_proxy_event, self.rules)
                self.proxy.start()
                if p != port:
                    self.proxy_port.set(str(p))
                last_err = None
                break
            except OSError as e:
                last_err = e
                self.proxy = None
        if not (self.proxy and self.proxy.running):
            self.proxy_l.configure(text="proxy: off")
            if silent:
                self._log(f"прокси не стартовал: {last_err}")
            else:
                messagebox.showerror("MITM", f"Не удалось слушать 127.0.0.1:{port}+\n{last_err}")
            return
        self.proxy_l.configure(text=f"proxy :{self.proxy.port} listen (не в exe)")
        self._update_proxy_meta()
        self._proxy_console_write(f"LISTEN http://127.0.0.1:{self.proxy.port}")
        self._log(f"прокси поднят http://127.0.0.1:{self.proxy.port}  CA={self.certs.ca_cert_path}")
        self._log("В запускаемый exe НЕ подставляется. Для браузера: галка «HTTP_PROXY в exe» или системный прокси + Lab CA.")

    def stop_proxy(self):
        if self.proxy:
            self.proxy.stop()
            self.proxy = None
        self.proxy_l.configure(text="proxy: off")
        self._update_proxy_meta()
        self._proxy_console_write("STOPPED")
        self._log("прокси off")

    def _on_proxy_event(self, ev: dict):
        self.emit(ev)

    def install_ca(self):
        cer = self.certs.ca_der_path
        r = subprocess.run(
            ["certutil", "-user", "-addstore", "Root", str(cer)],
            capture_output=True, text=True, timeout=30,
        )
        msg = (r.stdout or "") + (r.stderr or "")
        self._log("certutil: " + msg.strip()[:400])
        if r.returncode == 0:
            messagebox.showinfo("CA", "Lab CA установлен в Current User\\Root.\n"
                                f"{cer}\nПерезапусти браузер/приложение.")
        else:
            messagebox.showwarning("CA", "Не удалось установить автоматически.\n"
                                   f"Дважды кликни:\n{self.certs.ca_cert_path}\n"
                                   "или:\ncertutil -user -addstore Root \"" + str(cer) + "\"\n\n" + msg[:500])

    def uninstall_ca(self):
        r = subprocess.run(
            ["certutil", "-user", "-delstore", "Root", "ProcNetMon Lab CA"],
            capture_output=True, text=True, timeout=30,
        )
        self._log((r.stdout or r.stderr or "").strip()[:300])
        messagebox.showinfo("CA", "Попытка удаления Lab CA завершена.")

    def ws_live(self):
        self._ensure_pcap()
        if self.ws_proc and self.ws_proc.poll() is None:
            self._log("Wireshark live уже открыт")
            return
        proc, msg = live_stdin()
        self._log(msg)
        if not proc or not proc.stdin:
            messagebox.showinfo("Wireshark", msg + "\n\nПриложение самодостаточно: вкладки Пакеты / HTTP / Follow / Stats.")
            return
        self.ws_proc = proc
        try:
            self.pcap.add_sink(proc.stdin)
        except Exception as e:
            self._log(f"WS sink error: {e}")
            return
        self.ws_l.configure(text="Wireshark: LIVE stdin")
        self._log("новые пакеты уходят в Wireshark (LINKTYPE_RAW). MITM plaintext тоже как TCP/HTTP.")

    def ws_open_live(self):
        path = OUT_DIR / "live.pcap"
        if not path.exists():
            path = self.pktmon.pcap if self.pktmon.pcap.exists() else None
        if not path or not Path(path).exists():
            messagebox.showinfo("Wireshark", "Нет live.pcap — сначала стартани захват.")
            return
        if self.pcap:
            try:
                self.pcap._fp.flush()
            except Exception:
                pass
        p = ws_open_file(Path(path))
        if not p:
            messagebox.showinfo("Wireshark", "Wireshark не найден. Открой файл вручную:\n" + str(path))
        else:
            self._log(f"Wireshark -r {path}")

    def copy_sslkeylog(self):
        p = str(sslkeylog_path())
        self.clipboard_clear()
        self.clipboard_append(p)
        self._log("SSLKEYLOGFILE=" + p)
        messagebox.showinfo(
            "SSLKEYLOGFILE",
            f"Путь скопирован:\n{p}\n\nWireshark → Edit → Preferences → Protocols → TLS →\n"
            "(Pre)-Master-Secret log filename\n\n"
            "MITM-прокси сам пишет ключи туннелей Lab CA. "
            "Галка SSLKEYLOGFILE при запуске exe — только если процесс (Chrome/OpenSSL) умеет писать ключи. "
            "Schannel/игры часто нет.",
        )

    def open_sslkeylog(self):
        p = sslkeylog_path()
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            if not p.exists():
                p.write_text("", encoding="utf-8")
            os.startfile(p)
        except OSError as e:
            messagebox.showwarning("sslkeys.log", str(e))

    def check_lab_ca(self):
        ok, detail = ca_user_root_status()
        self._log("Lab CA " + ("в Current User\\Root" if ok else "НЕ найден в Root"))
        if ok:
            messagebox.showinfo("Lab CA", "ProcNetMon Lab CA есть в Current User\\Root.\n\n" + detail)
        else:
            messagebox.showwarning(
                "Lab CA",
                "CA не найден в Current User\\Root — HTTPS MITM клиент не примет.\n"
                "Нажми «Установить CA».\n\n" + detail,
            )

    def export_leaf_cert(self):
        rec = self._http_selected_rec()
        host = host_from_record(rec)
        host = simpledialog.askstring("Leaf cert", "Hostname для leaf:", initialvalue=host or "", parent=self)
        if not host:
            return
        try:
            _key, crt = self.certs.leaf_files(host.strip())
        except Exception as e:
            messagebox.showwarning("Leaf", str(e))
            return
        dst = filedialog.asksaveasfilename(
            defaultextension=".crt.pem",
            initialfile=f"leaf_{host.strip()}.crt.pem",
            filetypes=[("PEM", "*.pem;*.crt"), ("all", "*.*")],
        )
        if not dst:
            return
        Path(dst).write_bytes(crt.read_bytes())
        self._log(f"leaf {host} → {dst}")
        os.startfile(str(Path(dst).parent))

    def save_pcap(self):
        src = OUT_DIR / "live.pcap"
        if not src.exists():
            messagebox.showinfo("Save", "Нет live.pcap")
            return
        dst = filedialog.asksaveasfilename(
            defaultextension=".pcap",
            initialfile="procnetmon.pcap",
            filetypes=[("pcap", "*.pcap"), ("all", "*.*")],
        )
        if not dst:
            return
        if self.pcap and self.pcap._fp:
            try:
                self.pcap._fp.flush()
            except Exception:
                pass
        Path(dst).write_bytes(src.read_bytes())
        self._log(f"saved {dst}")

    def save_filtered(self):
        flt = self.flt.get()
        recs = [r for r in self.store.snapshot() if match_filter(flt, r)]
        if not recs:
            messagebox.showinfo("Save", "Нет пакетов под фильтр")
            return
        dst = filedialog.asksaveasfilename(defaultextension=".pcap", filetypes=[("pcap", "*.pcap")])
        if not dst:
            return
        w = PcapWriter(Path(dst), linktype=LINKTYPE_RAW)
        for r in recs:
            raw = r.get("raw")
            if raw:
                w.write_ip(raw)
        w.close()
        self._log(f"saved filtered {len(recs)} → {dst}")

    def import_pcap(self):
        p = filedialog.askopenfilename(filetypes=[
            ("pcap", "*.pcap *.pcapng *.cap"), ("all", "*.*"),
        ])
        if not p:
            return
        path = Path(p)
        recs = []
        try:
            link, pkts = read_pcap(path)
            for ts, blob in pkts:
                ipb = to_ip_bytes(blob, link) or blob
                recs.append({"kind": "import", "raw": ipb, "epoch": ts})
        except Exception:
            try:
                from scapy.all import IP, IPv6, PcapReader
                with PcapReader(str(path)) as rd:
                    for pkt in rd:
                        ts = float(pkt.time)
                        if IP in pkt:
                            raw = bytes(pkt[IP])
                        elif IPv6 in pkt:
                            raw = bytes(pkt[IPv6])
                        else:
                            raw = bytes(pkt)
                        recs.append({"kind": "import", "raw": raw, "epoch": ts})
            except Exception as e:
                messagebox.showerror("Import", f"Не прочиталось:\n{e}")
                return
        self.store.clear()
        self.http_reasm.reset()
        self.pkts.delete(*self.pkts.get_children())
        self._pkt_iid.clear()
        self.http_tv.delete(*self.http_tv.get_children())
        self._http_recs.clear()
        if hasattr(self, "_http_ex"):
            self._http_ex.clear()
        self._ensure_pcap()
        for ev in recs:
            self._ingest(ev)
        self._log(f"imported {len(recs)} from {path.name}")
        self.nb.select(self.tab_pkt)
        self.refresh_stats()

    def refresh_stats(self):
        recs = [r for r in self.store.snapshot() if match_filter(self.flt.get(), r)]
        proto_n, proto_b = Counter(), Counter()
        conv_n, conv_b = Counter(), Counter()
        ep_n, ep_b, ep_ports = Counter(), Counter(), defaultdict(set)
        tmin = tmax = None
        for r in recs:
            p = (r.get("proto") or "?").upper()
            ln = int(r.get("length") or 0)
            proto_n[p] += 1
            proto_b[p] += ln
            src, dst = r.get("src") or "?", r.get("dst") or "?"
            sp, dp = r.get("sport") or 0, r.get("dport") or 0
            a = f"{src}:{sp}"
            b = f"{dst}:{dp}"
            key = tuple(sorted((a, b))) + (p.split("/")[0],)
            conv_n[key] += 1
            conv_b[key] += ln
            ep_n[src] += 1
            ep_b[src] += ln
            ep_n[dst] += 1
            ep_b[dst] += ln
            if sp:
                ep_ports[src].add(sp)
            if dp:
                ep_ports[dst].add(dp)
            t = r.get("epoch")
            if t is not None:
                tmin = t if tmin is None else min(tmin, t)
                tmax = t if tmax is None else max(tmax, t)
        dt = max((tmax or 0) - (tmin or 0), 0.001)
        self.pps_l.configure(text=f"pkts={len(recs)}   bytes={sum(proto_b.values())}   "
                             f"avg {len(recs)/dt:.1f} pkt/s   span {dt:.2f}s")
        self.st_proto.delete(*self.st_proto.get_children())
        for p, n in proto_n.most_common(50):
            self.st_proto.insert("", "end", values=(p, n, proto_b[p]), tags=(_tag_for(p),))
        self.st_conv.delete(*self.st_conv.get_children())
        for key, n in conv_n.most_common(80):
            a, b, pr = key
            self.st_conv.insert("", "end", values=(a, b, pr, n, conv_b[key]))
        self.st_ep.delete(*self.st_ep.get_children())
        for ip, n in ep_n.most_common(80):
            ports = ",".join(str(x) for x in sorted(ep_ports[ip])[:12])
            self.st_ep.insert("", "end", values=(ip, n, ep_b[ip], ports))

    def show_help(self):
        messagebox.showinfo(
            "ProcNetMon",
            "Display filter:\n"
            "  http   https   tls   dns   tcp   udp\n"
            "  ip.addr==1.2.3.4   ip.src==…   ip.dst==…\n"
            "  tcp.port==443   udp.port==53\n"
            "  http.host==example.com\n"
            "  contains \"token\"\n"
            "  frame.len>100\n"
            "  http and ip.addr==1.2.3.4\n"
            "  tcp.port==443 or dns\n\n"
            "Прокси сам слушает 127.0.0.1:8888, в exe сам НЕ втыкается.\n"
            "Браузер: Lab CA + галка HTTP_PROXY или системный прокси.\n"
            "Игра с pinning / без прокси: MITM не поможет (только IP/pcap/SSLKEYLOG).\n"
            "Rewrite JSON: вкладка Правила → action=json → JSON-обновления;\n"
            "или HTTP → ответ → «→ В правило». Смотри Hits/Last.\n"
            "ALPN=http/1.1, gzip/deflate/br, WebSocket text rewrite.\n\n"
            "Wireshark: live pipe (Ctrl+L) или открой live.pcap.\n"
            "SSLKEYLOGFILE для нативного TLS (Chrome/OpenSSL).\n"
            "Без Wireshark: вкладки Пакеты / HTTP / Follow / Stats / export pcap.",
        )

    # ── attach / launch ────────────────────────────────────────────────
    def browse_exe(self):
        p = filedialog.askopenfilename(title="Выбери exe", filetypes=[("Программы", "*.exe"), ("Все", "*.*")])
        if not p:
            return
        self.exe_var.set(p)
        if not self.cwd_var.get().strip():
            self.cwd_var.set(str(Path(p).parent))

    def browse_cwd(self):
        p = filedialog.askdirectory(title="Рабочая папка")
        if p:
            self.cwd_var.set(p)

    def launch_listen(self):
        path = self.exe_var.get().strip().strip('"')
        if not path:
            messagebox.showinfo("ProcNetMon", "Укажи путь к .exe")
            return
        exe = Path(path)
        if not exe.is_file():
            messagebox.showerror("ProcNetMon", f"Файл не найден:\n{path}")
            return
        cwd = self.cwd_var.get().strip() or str(exe.parent)
        raw_args = self.args_var.get().strip()
        cmd = [str(exe)]
        if raw_args:
            try:
                cmd += shlex.split(raw_args, posix=False)
            except ValueError:
                cmd.append(raw_args)
        env = os.environ.copy()
        # never leak a proxy into the game unless MITM is explicitly on
        for k in (
            "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
            "ALL_PROXY", "all_proxy", "FTP_PROXY", "ftp_proxy",
        ):
            env.pop(k, None)
        if self.sslkey_var.get():
            env["SSLKEYLOGFILE"] = str(OUT_DIR / "sslkeys.log")
        else:
            env.pop("SSLKEYLOGFILE", None)
        if self.autoproxy_var.get():
            if not messagebox.askokcancel(
                "MITM",
                "HTTP_PROXY уйдёт в процесс.\n\n"
                "Игры (Eclipse / Unity) почти всегда зависают на «Подключение…»:\n"
                "свой протокол + TLS pin не ходят через MITM.\n\n"
                "Для игр нажми Cancel и сними галку «HTTP_PROXY в exe».\n"
                "Прокси уже слушает локально — этого достаточно для пассивного режима.",
            ):
                return
            try:
                port = int(self.proxy_port.get().strip() or "8888")
            except ValueError:
                port = 8888
            if not (self.proxy and self.proxy.running):
                self.proxy_port.set(str(port))
                self.start_proxy()
            proxy_url = f"http://127.0.0.1:{port}"
            for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                env[k] = proxy_url
            extra = (env.get("NO_PROXY") or "").strip().strip(",")
            env["NO_PROXY"] = env["no_proxy"] = (
                extra + "," if extra else ""
            ) + "localhost,127.0.0.1"
        try:
            self.launched = subprocess.Popen(cmd, cwd=cwd, env=env, creationflags=subprocess.CREATE_NEW_CONSOLE)
        except OSError as e:
            messagebox.showerror("ProcNetMon", f"Не удалось запустить:\n{e}")
            return
        pid = int(self.launched.pid)
        self.root_pid = pid
        self.watch_pids = {pid}
        self._attach(pid, exe.name, launched=True)
        mode = "MITM+proxy" if self.autoproxy_var.get() else "passive (no proxy)"
        self._log(f"LAUNCH {exe.name} pid={pid} cwd={cwd}  [{mode}]")
        self.after(120, self.start_capture)
        if self.autopkt_var.get():
            self.after(200, self.start_pktmon)

    def refresh_procs(self):
        q = self.qvar.get().strip().lower()
        self.plist.delete(0, "end")
        self._proc_rows = []
        for pid, name, ppid in enum_processes():
            if q and q not in name.lower() and q not in str(pid):
                continue
            self._proc_rows.append((pid, name, ppid))
            self.plist.insert("end", f"{pid:>6}  {name}")

    def attach_selected(self):
        sel = self.plist.curselection()
        if not sel:
            messagebox.showinfo("ProcNetMon", "Выбери процесс")
            return
        pid, name, _ = self._proc_rows[sel[0]]
        self.root_pid = pid
        self.watch_pids = {pid}
        self._attach(pid, name)

    def attach_name(self):
        q = self.qvar.get().strip()
        if not q:
            messagebox.showinfo("ProcNetMon", "Введи имя, например Eclipse Project.exe")
            return
        hits = [(p, n, pp) for p, n, pp in enum_processes() if q.lower() in n.lower()]
        if not hits:
            messagebox.showwarning("ProcNetMon", f"Нет процесса «{q}»")
            return
        hits.sort(key=lambda x: (0 if x[1].lower() == q.lower() else 1, -x[0]))
        pid, name, _ = hits[0]
        self.root_pid = pid
        self.watch_pids = {pid}
        self._attach(pid, name)

    def _drop_pc_noise(self):
        n = self.book.drop_noise()
        self._refresh_sites_tree()
        self._log(f"убрано чужих сайтов ПК: {n}")

    def _attach(self, pid: int, name: str, launched: bool = False):
        self.pid = pid
        self.pname = name
        self.prev_keys = set()
        self.book.drop_noise()
        extra = "  [запущен с подслушкой]" if launched else ""
        self.status.configure(text=f"слушаю: {name}  pid={pid}{extra}")
        self._log(f"ATTACH {name} pid={pid}  path={proc_path(pid)}")
        self._watch_update_exe_label()
        if not launched:
            self.start_capture()

    def detach(self):
        if self.pktmon.running:
            self.stop_pktmon()
        self.stop_capture()
        self.pid = None
        self.pname = ""
        self.watch_pids = set()
        self.root_pid = None
        self.launched = None
        self._tuples = set()
        self.status.configure(text="не подключено")
        self.tree.delete(*self.tree.get_children())
        self._conn_meta.clear()
        if getattr(self, "sites", None):
            self.sites.delete(*self.sites.get_children(""))
        self._sites_iid.clear()
        self.book.clear()
        self.udp_peers.clear()
        self._local_ips.clear()
        self._sites_dirty = False
        self._ipinfo_key = None
        self._log("DETACH")

    def start_pktmon(self):
        if not self.watch_pids and not self.pid:
            messagebox.showinfo("ProcNetMon", "Сначала подключись или запусти exe")
            return
        pid = self.pid or next(iter(self.watch_pids))
        msg = self.pktmon.start(pid)
        self._log(msg)
        for extra in list(self.watch_pids):
            if extra != pid:
                subprocess.run(["pktmon", "filter", "add", "-p", str(extra)], capture_output=True, timeout=8)
        if "failed" in msg.lower():
            messagebox.showwarning("pktmon", msg + "\n\nЗапусти ProcNetMon от Администратора.")

    def stop_pktmon(self):
        msg = self.pktmon.stop_and_convert()
        self._log(msg)
        if self.pktmon.pcap.exists():
            if messagebox.askyesno("pktmon", msg + "\n\nОткрыть pcapng в Wireshark?"):
                p = ws_open_file(self.pktmon.pcap)
                if not p:
                    messagebox.showinfo("Wireshark", str(self.pktmon.pcap))
        else:
            messagebox.showinfo("pktmon", msg)

    def _tick(self):
        try:
            if self.pid or self.watch_pids:
                procs = enum_processes()
                by_pid = {p: (n, pp) for p, n, pp in procs}
                if self.follow_var.get() and self.root_pid:
                    tree = descendant_pids(self.root_pid, procs)
                    live = {p for p in tree if p in by_pid}
                    if live - self.watch_pids:
                        for p in sorted(live - self.watch_pids):
                            self._log(f"CHILD + {by_pid[p][0]} pid={p}")
                            if self.pktmon.running:
                                subprocess.run(["pktmon", "filter", "add", "-p", str(p)],
                                               capture_output=True, timeout=8)
                    self.watch_pids = live or self.watch_pids
                    if self.root_pid not in by_pid and live:
                        self.pid = next(iter(sorted(live)))
                        self.pname = by_pid[self.pid][0]
                        self.status.configure(
                            text=f"слушаю дерево: {self.pname}  pid={self.pid}  (+{len(live)-1} child)"
                        )
                alive = bool(self.watch_pids & set(by_pid)) or (self.pid in by_pid)
                if not alive:
                    self._log("процесс(ы) завершились")
                    self.detach()
                else:
                    rows = []
                    names = {p: by_pid[p][0] for p in self.watch_pids if p in by_pid}
                    now = time.time()
                    tuples = set()
                    for wp in list(self.watch_pids):
                        if wp not in by_pid:
                            continue
                        chunk = snapshot_pid(wp)
                        for r in chunk:
                            r["pid"] = wp
                            r["proc"] = names.get(wp, "?")
                            r["key"] = f"{wp}|{r['key']}"
                            self.conn_seen.setdefault(r["key"], now)
                            r["age"] = int(now - self.conn_seen[r["key"]])
                        rows.extend(chunk)
                        tuples |= port_tuple_set(chunk)
                    self._tuples = tuples
                    self._local_ips = {
                        str(r.get("lip") or "")
                        for r in rows
                        if r.get("lip") and r.get("lip") not in ("0.0.0.0", "::", "*")
                    }
                    keys = {r["key"] for r in rows}
                    new = keys - self.prev_keys
                    for r in rows:
                        if r["key"] in new and r["proto"].startswith("TCP") and r["state"] == "ESTABLISHED":
                            self.dns.request(r["rip"])
                            self._log(
                                f"NEW [{r.get('proc','')}] {r['proto']} {r['state']:12} "
                                f"{r['local']:22} → {r['remote']:22}  {self.dns.get(r['rip'])}"
                            )
                        elif r["key"] in new and r["proto"].startswith("UDP"):
                            self._log(f"UDP bind [{r.get('proc','')}] {r['local']}")
                    for k in self.prev_keys - keys:
                        self._log(f"CLOSE {k}")
                        self.conn_seen.pop(k, None)
                    self.prev_keys = keys
                    self._last_rows = rows
                    estab = 0
                    by_key = {m.get("key"): iid for iid, m in self._conn_meta.items() if m.get("key")}
                    live_keys: set[str] = set()
                    new_meta: dict[str, dict] = {}
                    for r in sorted(rows, key=lambda x: (x.get("proc", ""), x["proto"], x["remote"])):
                        if r["state"] in ("ESTABLISHED", "ESTAB"):
                            estab += 1
                        if str(r.get("proto") or "").startswith("UDP") and not r.get("rip"):
                            peer = self.udp_peers.best(r.get("lport") or 0)
                            if peer:
                                r["rip"] = peer["rip"]
                                r["rport"] = peer["rport"]
                                r["remote"] = f"{peer['rip']}:{peer['rport']}"
                                r["udp_inferred"] = True
                                r["udp_peers"] = self.udp_peers.all_for(r.get("lport") or 0)
                                r["state"] = "UDP-PEER"
                                rp = int(peer.get("rport") or 0)
                                r["svc"] = r.get("svc") or {
                                    5058: "Photon NS", 5055: "Photon Master", 5056: "Photon GS",
                                }.get(rp, "game?")
                        if r["rip"]:
                            self.dns.request(r["rip"])
                        host = self.dns.get(r["rip"]) if r["rip"] else ""
                        r["host"] = host
                        if not is_pc_noise(host, r.get("rip") or ""):
                            _, sch = self.book.note(
                                ip=r.get("rip") or "", port=r.get("rport") or 0,
                                dns=host if looks_like_hostname(host) else "",
                                proto=r["proto"], hit=False,
                                proc=r.get("proc") or "", pid=r.get("pid") or 0,
                            )
                            if sch:
                                self._sites_dirty = True
                        tag = "https" if r["rport"] in (443, 8443) else (
                            "http" if r["rport"] in (80, 8080) else (
                                "dns" if r["rport"] == 53 or r["lport"] == 53 else (
                                    "udp" if r["proto"].startswith("UDP") else "tcp"
                                )
                            )
                        )
                        vals = (
                            r.get("proc", self.pname),
                            r.get("pid", ""),
                            r["proto"],
                            r["state"],
                            r.get("local") or "",
                            r.get("remote") or "*:*",
                            r.get("svc") or "",
                            host,
                            r.get("age", 0),
                        )
                        key = r["key"]
                        live_keys.add(key)
                        iid = by_key.get(key)
                        if iid and self.tree.exists(iid):
                            self.tree.item(iid, values=vals, tags=(tag,))
                        else:
                            iid = self.tree.insert("", "end", values=vals, tags=(tag,))
                        new_meta[iid] = dict(r)
                    for iid, meta in list(self._conn_meta.items()):
                        if meta.get("key") not in live_keys:
                            try:
                                self.tree.delete(iid)
                            except tk.TclError:
                                pass
                    self._conn_meta = new_meta
                    if self._sites_dirty:
                        self._refresh_sites_tree()
                    self._update_status_counts()
                    base = self.stats_l.cget("text")
                    extra = f"  sockets={len(rows)} ESTAB={estab}  pids={len(self.watch_pids)}"
                    if "sockets=" not in base:
                        self.stats_l.configure(text=(base + extra)[:240])
            try:
                if self.nb.index(self.nb.select()) == self.nb.index(self.tab_stats) and self.store.n:
                    if self.store.n % 50 == 0:
                        self.refresh_stats()
            except tk.TclError:
                pass
        except Exception as ex:
            self._log(f"tick error: {ex}")
        self.after(700, self._tick)

    def destroy(self):
        try:
            if getattr(self, "weblab_browser", None):
                self.weblab_browser.destroy_browser()
        except Exception:
            pass
        try:
            self.stop_proxy()
            self.stop_capture()
            if self.pktmon.running:
                self.pktmon.stop_quiet()
            self.fsw.stop_all()
            self.exe_watch.stop()
        except Exception:
            pass
        super().destroy()


def _enable_dpi():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _install_excepthook():
    import traceback
    log = OUT_DIR / "crash.log"

    def hook(exc_type, exc, tb):
        try:
            with log.open("a", encoding="utf-8") as f:
                f.write(f"\n--- {datetime.now():%Y-%m-%d %H:%M:%S} ---\n")
                traceback.print_exception(exc_type, exc, tb, file=f)
        except Exception:
            pass
        sys.__excepthook__(exc_type, exc, tb)

    sys.excepthook = hook


def main():
    if sys.platform != "win32":
        print("Windows only")
        sys.exit(1)
    _enable_dpi()
    _install_excepthook()
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
