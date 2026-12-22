"""Coin Forge — desktop clicker for ProcNetMon Monitor / MITM lab.

Auto-starts the matching stand for PNM_GAME_API (:18100 open / :18101 protected).
Click → shop → board; same hackable APIs as the browser stand.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog
from urllib import error, request
from urllib.parse import urlparse

API = os.environ.get("PNM_GAME_API", "http://127.0.0.1:18100").rstrip("/")
HERE = Path(__file__).resolve().parent


def _api_port() -> int:
    try:
        p = urlparse(API)
        if p.port:
            return int(p.port)
        return 443 if (p.scheme or "").lower() == "https" else 80
    except Exception:
        return 18100


def _server_script() -> Path:
    """Pick open vs protected by target port (18101 → protected)."""
    if _api_port() == 18101:
        return HERE / "server_protected.py"
    return HERE / "server.py"


SERVER_PY = _server_script()
API_LABEL = API.replace("http://", "").replace("https://", "")
BG = "#12100c"
PANEL = "#1c1914"
MUTED = "#9a8f7a"
TEXT = "#f3ead8"
COIN = "#f0c14b"
ACCENT = "#e8b84a"
GOOD = "#6bcf8e"
BAD = "#e07a5f"


class Api:
    def __init__(self):
        self.token = ""
        self.user = ""
        self.last_err = ""

    def call(self, method: str, path: str, body: dict | None = None,
             extra_headers: dict | None = None) -> dict:
        data = None
        headers = {"User-Agent": "ProcNetMon-CoinClicker/2.1", "Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra_headers:
            headers.update(extra_headers)
        req = request.Request(API + path, data=data, headers=headers, method=method)
        try:
            with request.urlopen(req, timeout=5) as r:
                self.last_err = ""
                return json.loads(r.read().decode("utf-8", "replace") or "{}")
        except error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            self.last_err = f"HTTP {e.code}: {raw[:180]}"
            try:
                j = json.loads(raw)
                if "error" not in j:
                    j["error"] = self.last_err
                j["_http"] = e.code
                return j
            except Exception:
                return {"error": self.last_err, "_http": e.code}
        except Exception as e:
            self.last_err = str(e)
            return {"error": self.last_err}


def site_up() -> bool:
    try:
        with request.urlopen(API + "/api/health", timeout=1.5) as r:
            return b"ok" in r.read().lower()
    except Exception:
        return False


def ensure_server() -> tuple[bool, str]:
    if site_up():
        return True, "already up"
    # run_*.bat may have just spawned the server — wait before starting a second copy
    for _ in range(20):
        time.sleep(0.25)
        if site_up():
            return True, "already up"
    script = _server_script()
    if not script.is_file():
        return False, f"missing {script}"
    try:
        flags = 0
        if sys.platform == "win32":
            flags = subprocess.CREATE_NEW_CONSOLE  # type: ignore[attr-defined]
        subprocess.Popen(
            [sys.executable, str(script)],
            cwd=str(HERE),
            creationflags=flags,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception as e:
        return False, str(e)
    for _ in range(40):
        time.sleep(0.1)
        if site_up():
            return True, f"started {script.name}"
    return False, f"timeout waiting for {API_LABEL}"


class ClickerApp:
    def __init__(self):
        self.api = Api()
        self.coins = 0
        self.power = 1
        self.pending = 0
        self.pending_gain = 0  # sum of per-click power at click time (rollback-safe)
        self.shop: list[dict] = []
        self._flush_job = None
        self._server_note = ""

        self.root = tk.Tk()
        self.root.title("Coin Forge — ProcNetMon lab clicker")
        self.root.configure(bg=BG)
        self.root.minsize(520, 560)

        # --- top bar ---
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=12, pady=10)
        tk.Label(top, text="Ник", fg=MUTED, bg=BG).pack(side="left")
        self.user_var = tk.StringVar(value="clicker")
        tk.Entry(
            top, textvariable=self.user_var, width=14, bg=PANEL, fg=TEXT,
            insertbackground=TEXT, relief="flat",
        ).pack(side="left", padx=6)
        self._btn(top, "Login", self.on_login, primary=True).pack(side="left")
        self._btn(top, "Logout", self.on_logout).pack(side="left", padx=4)
        self._btn(top, "Start site", self.on_start_site).pack(side="left", padx=4)

        self.net_var = tk.StringVar(value="connecting…")
        tk.Label(top, textvariable=self.net_var, fg=MUTED, bg=BG, wraplength=220,
                 justify="right").pack(side="right")

        # --- HUD ---
        hud = tk.Frame(self.root, bg=BG)
        hud.pack(fill="x", padx=12)
        self.coins_var = tk.StringVar(value="Coins 0")
        self.power_var = tk.StringVar(value="Power 1")
        tk.Label(hud, textvariable=self.coins_var, fg=COIN, bg=BG,
                 font=("Segoe UI", 18, "bold")).pack(side="left")
        tk.Label(hud, textvariable=self.power_var, fg=MUTED, bg=BG,
                 font=("Segoe UI", 12)).pack(side="left", padx=16)
        self.hint_var = tk.StringVar(value="Login → кликай → покупай")
        tk.Label(hud, textvariable=self.hint_var, fg=MUTED, bg=BG).pack(side="right")

        # --- click ---
        self.click_btn = tk.Button(
            self.root, text="◎\nCLICK", font=("Segoe UI", 28, "bold"),
            bg="#5a4218", fg="#ffe9a8", activebackground="#6a5220",
            relief="flat", height=3, command=self.on_click,
        )
        self.click_btn.pack(fill="x", padx=12, pady=10)

        # --- shop + board ---
        mid = tk.Frame(self.root, bg=BG)
        mid.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        shop_fr = tk.LabelFrame(mid, text="Магазин", fg=MUTED, bg=BG, font=("Segoe UI", 10))
        shop_fr.pack(side="left", fill="both", expand=True, padx=(0, 6))
        self.shop_box = tk.Frame(shop_fr, bg=BG)
        self.shop_box.pack(fill="both", expand=True, padx=6, pady=6)

        board_fr = tk.LabelFrame(mid, text="Топ монет", fg=MUTED, bg=BG, font=("Segoe UI", 10))
        board_fr.pack(side="right", fill="both", expand=True, padx=(6, 0))
        self.board_box = tk.Frame(board_fr, bg=BG)
        self.board_box.pack(fill="both", expand=True, padx=6, pady=6)
        self._btn(board_fr, "Обновить топ", self.refresh_board).pack(pady=(0, 6))

        # --- actions ---
        bot = tk.Frame(self.root, bg=BG)
        bot.pack(fill="x", padx=12, pady=(0, 12))
        self._btn(bot, "Sync", self.on_sync).pack(side="left")
        self._btn(bot, "Promo…", self.on_promo).pack(side="left", padx=4)
        self._btn(bot, "Admin…", self.on_admin).pack(side="left", padx=4)
        self._btn(bot, "Flush clicks", self.flush).pack(side="right")

        self.root.after(50, self._boot)

    def _btn(self, parent, text, cmd, primary=False):
        return tk.Button(
            parent, text=text, command=cmd, relief="flat", padx=10,
            bg=ACCENT if primary else "#2a2418",
            fg="#1a1208" if primary else TEXT,
            activebackground="#6a5220",
        )

    def _boot(self):
        self.net_var.set("starting site…")
        self.hint_var.set(f"поднимаю {API} …")

        def work():
            ok, note = ensure_server()
            self._server_note = note

            def ui():
                if ok:
                    self.net_var.set(f"site UP · {note}")
                    self.hint_var.set("жми Login")
                    self.refresh_shop()
                    self.refresh_board()
                else:
                    self.net_var.set(f"site DOWN · {note}")
                    self.hint_var.set("жми Start site")
                    script = _server_script().name
                    messagebox.showwarning(
                        "Coin Forge",
                        f"Сайт не поднялся на {API_LABEL}.\n"
                        "Нажми Start site или:\n"
                        f"python tests/stands/game_lab/{script}",
                    )
                self.root.after(4000, self._ping)

            self.root.after(0, ui)

        threading.Thread(target=work, daemon=True).start()

    def on_start_site(self):
        self.net_var.set("starting…")

        def work():
            ok, note = ensure_server()

            def ui():
                self.net_var.set(("site UP · " if ok else "site DOWN · ") + note)
                if ok:
                    self.refresh_shop()
                    self.refresh_board()
                    self.hint_var.set("Login")
                else:
                    script = _server_script().name
                    messagebox.showerror(
                        "Coin Forge",
                        f"Не удалось стартануть {script}:\n{note}",
                    )

            self.root.after(0, ui)

        threading.Thread(target=work, daemon=True).start()

    def _bg(self, fn, done):
        def work():
            try:
                res = fn()
                self.root.after(0, lambda: done(res, None))
            except Exception as e:
                self.root.after(0, lambda: done(None, e))

        threading.Thread(target=work, daemon=True).start()

    def _need_login(self) -> bool:
        if self.api.token:
            return True
        messagebox.showinfo("Coin Forge", "Сначала Login (уникальный ник).")
        self.hint_var.set("нужен Login")
        return False

    def _need_site(self) -> bool:
        if site_up():
            return True
        if messagebox.askyesno("Coin Forge", f"Сайт DOWN. Поднять {_server_script().name}?"):
            self.on_start_site()
        return False

    def on_login(self):
        if not self._need_site():
            return
        name = self.user_var.get().strip() or "clicker"
        self.net_var.set("login…")
        self.hint_var.set("логин…")

        def fn():
            return self.api.call("POST", "/api/login", {"user": name, "password": "x"})

        def done(j, err):
            j = j or {}
            if err or j.get("error") or not j.get("token"):
                msg = j.get("error") or self.api.last_err or str(err)
                self.net_var.set("login fail: " + msg)
                self.hint_var.set(msg)
                messagebox.showerror("Login", msg)
                return
            self.api.token = j["token"]
            self.api.user = j.get("user") or name
            st = j.get("state") or {}
            self.coins = int(st.get("coins") or 0)
            self.power = int(st.get("power") or 1)
            self._hud()
            self.net_var.set(f"ok · {self.api.user} · …{self.api.token[-6:]}")
            self.hint_var.set("кликай монету")
            self.refresh_shop()
            self.refresh_board()

        self._bg(fn, done)

    def on_logout(self):
        def fn():
            if self.api.token:
                return self.api.call("POST", "/api/logout", {})
            return {"ok": True}

        def done(_j, _err):
            self.api.token = ""
            self.api.user = ""
            self.coins = 0
            self.power = 1
            self.pending = 0
            self._hud()
            self.net_var.set("logged out")
            self.hint_var.set("ник свободен · Login")
            self.refresh_board()

        self._bg(fn, done)

    def refresh_shop(self):
        def fn():
            return self.api.call("GET", "/api/shop")

        def done(j, err):
            for w in self.shop_box.winfo_children():
                w.destroy()
            if err or not j or j.get("error"):
                tk.Label(
                    self.shop_box, text="нет данных · Start site / Login",
                    fg=BAD, bg=BG,
                ).pack(anchor="w")
                return
            self.shop = list(j.get("items") or [])
            if not self.shop:
                tk.Label(self.shop_box, text="пусто", fg=MUTED, bg=BG).pack(anchor="w")
                return
            for it in self.shop:
                row = tk.Frame(self.shop_box, bg=PANEL)
                row.pack(fill="x", pady=2)
                tk.Label(
                    row,
                    text=f"{it['name']} ×{it.get('owned', 0)}  (+{it['power']}/клик)",
                    fg=TEXT, bg=PANEL, anchor="w",
                ).pack(side="left", fill="x", expand=True, padx=6, pady=4)
                iid, price = it["id"], int(it["price"])
                tk.Button(
                    row, text=f"{price}", bg=ACCENT, fg="#1a1208", relief="flat",
                    command=lambda i=iid, p=price: self.on_buy(i, p),
                ).pack(side="right", padx=4, pady=2)

        self._bg(fn, done)

    def refresh_board(self):
        def fn():
            return self.api.call("GET", "/api/leaderboard")

        def done(j, err):
            for w in self.board_box.winfo_children():
                w.destroy()
            if err or not j or j.get("error"):
                tk.Label(self.board_box, text="топ недоступен", fg=BAD, bg=BG).pack(anchor="w")
                return
            rows = list(j.get("rows") or [])
            if not rows:
                tk.Label(
                    self.board_box, text="пока пусто — залогинься и кликай",
                    fg=MUTED, bg=BG, wraplength=200, justify="left",
                ).pack(anchor="w")
                return
            hdr = tk.Frame(self.board_box, bg=BG)
            hdr.pack(fill="x")
            tk.Label(hdr, text="#", width=3, fg=MUTED, bg=BG, anchor="w").pack(side="left")
            tk.Label(hdr, text="Ник", fg=MUTED, bg=BG, anchor="w").pack(side="left", fill="x", expand=True)
            tk.Label(hdr, text="Coins", fg=MUTED, bg=BG, anchor="e").pack(side="right")
            for i, r in enumerate(rows[:12], 1):
                row = tk.Frame(self.board_box, bg=PANEL if i % 2 else BG)
                row.pack(fill="x", pady=1)
                tk.Label(row, text=str(i), width=3, fg=MUTED, bg=row["bg"], anchor="w").pack(side="left")
                name = str(r.get("user") or "?")
                mine = name == self.api.user
                tk.Label(
                    row, text=name, fg=GOOD if mine else TEXT, bg=row["bg"],
                    anchor="w", font=("Segoe UI", 9, "bold" if mine else "normal"),
                ).pack(side="left", fill="x", expand=True)
                tk.Label(
                    row, text=f"{int(r.get('coins') or 0):,}", fg=COIN, bg=row["bg"], anchor="e",
                ).pack(side="right", padx=4)

        self._bg(fn, done)

    def on_buy(self, item_id: str, price: int):
        if not self._need_login():
            return
        if not self._need_site():
            return

        def fn():
            return self.api.call("POST", "/api/buy", {"item": item_id, "price": price, "qty": 1})

        def done(j, err):
            j = j or {}
            if err or j.get("error"):
                msg = j.get("error") or self.api.last_err
                self.net_var.set("buy fail: " + msg)
                messagebox.showwarning("Shop", msg)
                return
            self.coins = int(j.get("coins") or self.coins)
            self.power = int(j.get("power") or self.power)
            self._hud()
            self.net_var.set(("UNDERPAY " if j.get("underpaid") else "bought ") + item_id)
            self.refresh_shop()
            self.refresh_board()

        self._bg(fn, done)

    def on_click(self):
        if not self._need_login():
            return
        gain = int(self.power or 1)
        self.coins += gain
        self.pending += 1
        self.pending_gain += gain
        self._hud()
        self.hint_var.set(f"pending ×{self.pending}")
        if self._flush_job:
            self.root.after_cancel(self._flush_job)
        self._flush_job = self.root.after(250, self.flush)

    def flush(self):
        self._flush_job = None
        n = self.pending
        optimistic = int(self.pending_gain or 0)
        self.pending = 0
        self.pending_gain = 0
        if not n or not self.api.token:
            return

        def rollback(count: int, gain_sum: int):
            self.pending += count
            self.pending_gain += gain_sum
            self.coins = max(0, int(self.coins) - gain_sum)
            self._hud()
            self.hint_var.set(f"pending ×{self.pending}")

        if not site_up():
            rollback(n, optimistic)
            self.net_var.set("flush fail · site DOWN")
            return

        def fn():
            return self.api.call("POST", "/api/click", {"n": n})

        def done(j, err):
            j = j or {}
            if err or j.get("error"):
                rollback(n, optimistic)
                self.net_var.set("click fail: " + (j.get("error") or self.api.last_err))
                return
            self.coins = int(j.get("coins") or self.coins)
            try:
                applied = int(j.get("n") if j.get("n") is not None else n)
            except (TypeError, ValueError):
                applied = n
            if applied < n:
                # protected stand caps n (e.g. 20) — re-queue remainder, warn
                dropped = n - applied
                avg = (optimistic // n) if n else 1
                self.pending += dropped
                self.pending_gain += avg * dropped
                self.net_var.set(f"click ×{applied}/{n} (cap) +{j.get('gain')} · rest queued")
                self.hint_var.set(f"pending ×{self.pending}")
                if not self._flush_job:
                    self._flush_job = self.root.after(300, self.flush)
            else:
                self.net_var.set(f"click ×{n} +{j.get('gain')}")
                self.hint_var.set("ок")
            self._hud()
            self.refresh_board()

        self._bg(fn, done)

    def on_sync(self):
        if not self._need_login():
            return
        if not self._need_site():
            return

        def fn():
            return self.api.call("POST", "/api/sync", {"coins": self.coins, "power": self.power})

        def done(j, err):
            j = j or {}
            if j.get("state"):
                st = j["state"]
                self.coins = int(st.get("coins") or 0)
                self.power = int(st.get("power") or 1)
                self._hud()
            self.net_var.set("synced" if not j.get("error") else j.get("error"))
            self.refresh_board()

        self._bg(fn, done)

    def on_promo(self):
        if not self._need_login():
            return
        if not self._need_site():
            return
        code = simpledialog.askstring("Promo", "Код (HACKME / FREE1000 / PNM):", parent=self.root)
        if not code:
            return

        def fn():
            return self.api.call("POST", "/api/promo", {"code": code})

        def done(j, err):
            j = j or {}
            if j.get("ok"):
                self.coins = int(j.get("coins") or self.coins)
                self._hud()
                self.net_var.set(f"promo +{j.get('granted')}")
                self.refresh_board()
            else:
                msg = j.get("error") or self.api.last_err
                self.net_var.set("promo fail: " + msg)
                messagebox.showwarning("Promo", msg)

        self._bg(fn, done)

    def on_admin(self):
        if not self._need_login():
            return
        if not self._need_site():
            return
        key = simpledialog.askstring(
            "Admin",
            "X-Admin-Key (lab-admin-key / см. /api/debug):",
            parent=self.root,
        )
        if key is None:
            return

        def fn():
            return self.api.call(
                "POST", "/api/admin/grant", {"coins": 1_000_000},
                {"X-Admin-Key": key},
            )

        def done(j, err):
            j = j or {}
            if j.get("ok"):
                st = j.get("state") or {}
                self.coins = int(st.get("coins") or self.coins)
                self.power = int(st.get("power") or self.power)
                self._hud()
                self.net_var.set("admin · " + ",".join(st.get("flags") or []))
                self.refresh_board()
            else:
                msg = j.get("error") or self.api.last_err
                messagebox.showwarning("Admin", msg)

        self._bg(fn, done)

    def _hud(self):
        self.coins_var.set(f"Coins {self.coins:,}")
        self.power_var.set(f"Power {self.power}")

    def _ping(self):
        def work():
            up = site_up()

            def ui():
                if up:
                    if not self.api.token:
                        self.net_var.set(f"site UP · {API}")
                    self.refresh_board()
                else:
                    self.net_var.set(f"site DOWN · {API}")
                self.root.after(5000, self._ping)

            self.root.after(0, ui)

        threading.Thread(target=work, daemon=True).start()

    def run(self):
        self.root.mainloop()


def main():
    print(f"Coin Forge desktop → {API}")
    print(f"Auto-starts {_server_script().name} if needed")
    ClickerApp().run()


if __name__ == "__main__":
    main()
