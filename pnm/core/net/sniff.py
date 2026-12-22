"""Optional live NIC sniff (scapy/Npcap), filtered by process 5-tuples."""
from __future__ import annotations

import threading
from typing import Callable

GetTuples = Callable[[], set]
OnIp = Callable[[bytes], None]


def npc_ap_dll_paths():
    from pathlib import Path
    return [
        Path(r"C:\Windows\System32\Npcap\wpcap.dll"),
        Path(r"C:\Windows\System32\wpcap.dll"),
        Path(r"C:\Program Files\Npcap\NPFInstall.exe"),
        Path(r"C:\Program Files\Npcap\CheckStatus.exe"),
    ]


def npcap_installed() -> tuple[bool, str]:
    for p in npc_ap_dll_paths():
        if p.exists():
            return True, str(p)
    return False, "wpcap.dll не найден"


def _ifaces() -> list[str]:
    names: list[str] = []
    try:
        from scapy.all import conf, get_if_list
        try:
            for iface in conf.ifaces.values():
                n = getattr(iface, "name", None) or str(iface)
                if n and n not in names:
                    names.append(n)
        except Exception:
            pass
        if not names:
            for n in get_if_list() or []:
                if n and n not in names:
                    names.append(n)
    except Exception:
        pass
    return names


def _l4_ports(pkt) -> tuple[str, int, int]:
    try:
        from scapy.all import TCP, UDP, ICMP, IP, IPv6
    except Exception:
        return "", 0, 0
    if UDP in pkt:
        u = pkt[UDP]
        return "UDP", int(u.sport), int(u.dport)
    if TCP in pkt:
        t = pkt[TCP]
        return "TCP", int(t.sport), int(t.dport)
    if ICMP in pkt:
        return "ICMP", 0, 0
    if IP in pkt:
        return {6: "TCP", 17: "UDP", 1: "ICMP"}.get(int(pkt[IP].proto), ""), 0, 0
    if IPv6 in pkt:
        return {6: "TCP", 17: "UDP", 58: "ICMP"}.get(int(getattr(pkt[IPv6], "nh", 0) or 0), ""), 0, 0
    return "", 0, 0


class LiveSniff:
    def __init__(self, get_tuples: GetTuples, on_ip: OnIp):
        self.get_tuples = get_tuples
        self.on_ip = on_ip
        self._stop = threading.Event()
        self.thread: threading.Thread | None = None
        self.error = ""
        self.ok = False
        self.ifaces: list[str] = []
        self.seen = 0
        self.kept = 0

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def start(self) -> str:
        if self.running:
            return "sniff already on"
        ok, where = npcap_installed()
        if not ok:
            self.error = "Npcap не установлен (Wireshark ≠ Npcap). https://npcap.com — галка WinPcap API"
            return self.error
        try:
            from scapy.all import IP, IPv6, sniff  # noqa: F401
        except Exception as e:
            self.error = f"scapy/Npcap недоступен: {e}"
            return self.error
        self._stop.clear()
        self.ifaces = _ifaces()
        self.thread = threading.Thread(target=self._run, daemon=True, name="live-sniff")
        self.thread.start()
        self.ok = True
        n = len(self.ifaces)
        extra = f"  ifaces={n}" if n else "  iface=default"
        return "live sniff ON (Npcap) — фильтр по IP:порт процесса" + extra

    def stop(self):
        self._stop.set()

    def _run(self):
        try:
            from scapy.all import IP, IPv6, sniff
        except Exception as e:
            self.error = str(e)
            return

        def want(pkt) -> bool:
            self.seen += 1
            tuples = self.get_tuples() or set()
            if not tuples:
                return False
            proto, sport, dport = _l4_ports(pkt)
            if IP not in pkt and IPv6 not in pkt:
                return False
            # Only the process ephemeral local ports. Matching remote :443
            # used to ingest Cursor/Telegram/Store as "Eclipse".
            tcp_l = {int(lp) for kind, lp, _rip, _rp in tuples if str(kind).startswith("TCP") and lp}
            udp_l = {int(lp) for kind, lp, _rip, _rp in tuples if str(kind).startswith("UDP") and lp}
            if proto == "TCP" and tcp_l and (sport in tcp_l or dport in tcp_l):
                return True
            if proto in ("UDP", "DNS") and udp_l and (sport in udp_l or dport in udp_l):
                return True
            return False

        def handle(pkt):
            if self._stop.is_set():
                return
            try:
                raw = b""
                if IP in pkt:
                    raw = bytes(pkt[IP])
                elif IPv6 in pkt:
                    raw = bytes(pkt[IPv6])
                if raw:
                    self.kept += 1
                    self.on_ip(raw)
            except Exception:
                pass

        def go(iface=None):
            kw = dict(
                prn=handle, lfilter=want, store=False,
                stop_filter=lambda *_: self._stop.is_set(), timeout=None,
            )
            if iface is not None:
                kw["iface"] = iface
            sniff(**kw)

        try:
            if self.ifaces:
                try:
                    go(self.ifaces)
                    return
                except Exception as e1:
                    self.error = f"all-ifaces: {e1}; fallback default"
            go(None)
            if self.error.startswith("all-ifaces:"):
                self.error = ""
        except Exception as e:
            self.error = str(e)


# backward-compat alias (old typo name)
npc_ap_installed = npcap_installed
