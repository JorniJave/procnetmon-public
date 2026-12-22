"""Display TCP and UDP sockets owned by a selected Windows process."""

import sys


def main():
    if sys.platform != "win32":
        raise SystemExit("ProcNetMon requires Windows.")

    import tkinter as tk
    from tkinter import ttk

    from .windows import enum_processes, snapshot_pid

    window = tk.Tk()
    window.title("ProcNetMon")
    window.geometry("860x480")
    toolbar = ttk.Frame(window, padding=8)
    toolbar.pack(fill="x")
    ttk.Label(toolbar, text="Process / Процесс").pack(side="left")
    processes = ttk.Combobox(toolbar, state="readonly", width=42)
    processes.pack(side="left", padx=8)
    follow = tk.BooleanVar(value=True)
    ttk.Checkbutton(toolbar, text="Auto refresh / Автообновление", variable=follow).pack(side="right")

    panel = ttk.Frame(window, padding=(8, 0, 8, 0))
    panel.pack(fill="both", expand=True)
    columns = {
        "proto": ("Protocol", 75),
        "local": ("Local address", 240),
        "remote": ("Remote address", 240),
        "state": ("State", 120),
        "svc": ("Service", 100),
    }
    table = ttk.Treeview(panel, columns=tuple(columns), show="headings")
    scrollbar = ttk.Scrollbar(panel, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")
    table.pack(side="left", fill="both", expand=True)
    for key, (title, width) in columns.items():
        table.heading(key, text=title)
        table.column(key, width=width)

    status = ttk.Label(window, padding=8)
    status.pack(fill="x")
    process_ids = []

    def refresh_connections():
        index = processes.current()
        rows = snapshot_pid(process_ids[index]) if index >= 0 else []
        scroll_position = table.yview()[0]
        table.delete(*table.get_children())
        for row in rows:
            table.insert("", "end", values=tuple(row[column] for column in columns))
        table.yview_moveto(scroll_position)
        status.configure(text=f"Sockets / Сокеты: {len(rows)}")

    def refresh_processes():
        previous = processes.current()
        pid = process_ids[previous] if previous >= 0 else None
        rows = enum_processes()
        process_ids[:] = [row[0] for row in rows]
        processes.configure(values=[f"{name} ({pid})" for pid, name, _ in rows])
        if pid in process_ids:
            processes.current(process_ids.index(pid))
        elif rows:
            processes.current(0)
        else:
            processes.set("")
        refresh_connections()

    def tick():
        if follow.get():
            refresh_connections()
        window.after(1000, tick)

    ttk.Button(toolbar, text="Refresh / Обновить", command=refresh_processes).pack(side="left")
    processes.bind("<<ComboboxSelected>>", lambda _event: refresh_connections())
    refresh_processes()
    window.after(1000, tick)
    window.mainloop()


if __name__ == "__main__":
    main()
