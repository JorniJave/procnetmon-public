"""Guess website URLs / classify remotes from sockets + SNI + DNS."""
from __future__ import annotations

import time

WEB_PORTS = {80, 443, 8000, 8080, 8443, 8888, 9443, 10443, 3000, 5000, 9090}

# Desktop / IDE / messengers — not the watched game process.
PC_NOISE_HOST = (
    "cursor.sh", "cursor.com", "cline.bot", "anthropic.com",
    "telegram.org", "t.me", "sprinthost.ru",
    "exp-tas.com", "microsoft.com", "windows.com", "live.com",
    "office.com", "xboxlive.com", "msftconnecttest.com",
    "visualstudio.com", "vscode-cdn.net", "github.com", "githubusercontent.com",
    "openai.com", "chatgpt.com", "spotify.com",
)
PC_NOISE_IP = (
    "149.154.167.", "149.154.175.", "91.108.4.", "91.108.8.", "91.108.56.",
    "13.107.",  # Microsoft anycast (exp-tas / store)
)


def _hay(rec_or_host) -> str:
    if isinstance(rec_or_host, dict):
        rec = rec_or_host
        return " ".join(str(rec.get(k) or "") for k in
                        ("label", "sni", "http_host", "dns", "host", "ip", "url", "src", "dst")).lower()
    return str(rec_or_host or "").lower()


def is_pc_noise(rec_or_host, ip: str = "") -> bool:
    h = _hay(rec_or_host)
    ip = (ip or (rec_or_host.get("ip") if isinstance(rec_or_host, dict) else "") or "").strip()
    if any(x in h for x in PC_NOISE_HOST):
        return True
    if any(ip.startswith(p) or p.rstrip(".") in h for p in PC_NOISE_IP):
        return True
    return False


def looks_like_hostname(s: str) -> bool:
    s = (s or "").strip().rstrip(".")
    if not s or s in ("-", "—", "…", "*", "localhost"):
        return False
    if s.replace(".", "").isdigit():
        return False
    if ":" in s:
        return False
    low = s.lower()
    if low.endswith(".in-addr.arpa") or low.endswith(".ip6.arpa"):
        return False
    if "." not in s:
        return False
    return all(c.isalnum() or c in ".-" for c in s)


def classify(host: str = "", ip: str = "", port: int = 0, sni: str = "", http_host: str = "") -> str:
    h = (http_host or sni or host or "").lower()
    port = int(port or 0)
    if port == 53 or h.endswith(".in-addr.arpa"):
        return "DNS"
    if any(x in h for x in (
        "googleusercontent.com", "googleapis.com", "gvt1.com", "gvt2.com",
        "1e100.net", "ggpht.com", "google.com", "gstatic.com",
    )):
        return "Google infra / API"
    if any(x in h for x in ("cloudflare", "akamai", "fastly", "edgekey", "cloudfront", "azureedge", "edgecast")):
        return "CDN"
    if any(x in h for x in ("steam", "valvesoftware", "force.com", "steampowered")):
        return "Steam / Valve"
    if any(x in h for x in ("unity3d", "unity.com", "playfab", "photonengine", "sentry.io", "bugsnag", "amplitude")):
        return "Game backend / telemetry"
    if "exitgames" in h or "photon" in h or port in (5055, 5056, 5057, 5058, 27000, 27001, 27002, 4530, 4531, 4533):
        if port in (5058, 27000, 4533):
            return "Photon NameServer"
        if port in (5055, 27001, 4530, 9090):
            return "Photon Master (lobby)"
        if port in (5056, 27002, 4531, 9091):
            return "Photon Game Server (матч)"
        return "Photon / Exit Games"
    if "sofront" in h or "apifelina" in h or ip == "31.31.198.2":
        return "Eclipse lobby API (sofront)"
    if is_pc_noise(h, ip):
        return "Другой процесс / ПК (не игра)"
    if any(x in h for x in ("discord", "facebook", "twitter", "apple.com", "icloud")):
        return "3rd-party service"
    if http_host or sni:
        return "Website / TLS SNI"
    if port in WEB_PORTS:
        return "HTTP(S) port (no SNI yet)"
    if port in (3074, 27015, 27036, 27005, 7777, 22100, 22101, 6667, 5055, 5056, 5058):
        return "Game traffic"
    return "TCP/UDP endpoint"


def guess_url(host: str = "", ip: str = "", port: int = 0, path: str = "/",
              sni: str = "", http_host: str = "") -> str:
    port = int(port or 0)
    name = http_host or sni
    if not name and looks_like_hostname(host):
        name = host
    if not name:
        name = ip or ""
    name = (name or "").strip().rstrip(".")
    if not name or name in ("-", "—", "…", "*", "0.0.0.0"):
        return ""
    path = path or "/"
    if not str(path).startswith("/"):
        path = "/" + str(path)
    if port in (80, 8000, 8080, 8888, 3000, 5000, 9090) and not sni and not http_host:
        scheme = "http"
        netloc = name if port == 80 else f"{name}:{port}"
    elif port in (443, 8443, 9443, 10443) or sni or http_host:
        scheme = "https"
        netloc = name if port in (443, 0) else f"{name}:{port}"
    elif looks_like_hostname(http_host or sni or host):
        scheme = "https"
        netloc = name
    else:
        return ""
    return f"{scheme}://{netloc}{path}"


class SiteBook:
    def __init__(self):
        self.sites: dict[str, dict] = {}

    def clear(self):
        self.sites.clear()

    def note(self, *, ip: str = "", port: int = 0, dns: str = "", sni: str = "",
             http_host: str = "", proto: str = "", path: str = "",
             pid: int = 0, proc: str = "", hit: bool = True) -> tuple[dict | None, bool]:
        ip = (ip or "").strip()
        dns = "" if dns in ("", "-", "—", "…") else (dns or "").strip().rstrip(".")
        sni = (sni or "").strip().rstrip(".")
        http_host = (http_host or "").strip().rstrip(".")
        try:
            port = int(port or 0)
        except (TypeError, ValueError):
            port = 0
        if ip in ("0.0.0.0", "::", "*", "127.0.0.1", "::1"):
            ip = ""
        label = http_host or sni or dns or ip
        if not label:
            return None, False
        key = f"{label.lower()}|{ip}|{port}"
        is_new = key not in self.sites
        rec = self.sites.setdefault(key, {
            "key": key, "label": label, "ip": ip, "port": port,
            "dns": dns, "sni": sni, "http_host": http_host,
            "proto": proto or "", "path": path or "/",
            "proc": proc or "", "pid": pid or 0,
            "first": time.time(), "last": time.time(), "hits": 0,
            "url": "", "kind": "",
        })
        changed = is_new
        if hit:
            rec["hits"] += 1
            if not is_new:
                changed = True
        rec["last"] = time.time()
        if dns and rec["dns"] != dns:
            rec["dns"] = dns
            changed = True
        if sni and rec["sni"] != sni:
            rec["sni"] = sni
            rec["label"] = sni
            changed = True
        if http_host and rec["http_host"] != http_host:
            rec["http_host"] = http_host
            rec["label"] = http_host
            changed = True
        if proto and not rec["proto"]:
            rec["proto"] = proto
            changed = True
        if path and path != "/" and rec.get("path") in ("", "/"):
            rec["path"] = path
            changed = True
        if proc and not rec["proc"]:
            rec["proc"] = proc
        url = guess_url(host=rec["dns"] or rec["label"], ip=rec["ip"], port=rec["port"],
                        path=rec.get("path") or "/", sni=rec["sni"], http_host=rec["http_host"])
        kind = classify(rec["dns"] or rec["label"], rec["ip"], rec["port"], rec["sni"], rec["http_host"])
        if rec["url"] != url or rec["kind"] != kind:
            rec["url"], rec["kind"] = url, kind
            changed = True
        rec["web"] = bool(url)
        return rec, changed

    def drop_noise(self) -> int:
        dead = [k for k, rec in self.sites.items() if is_pc_noise(rec)]
        for k in dead:
            self.sites.pop(k, None)
        return len(dead)

    def snapshot(self, proc: str = "", pids=None, drop_noise: bool = False) -> list[dict]:
        rows = list(self.sites.values())
        if drop_noise:
            rows = [r for r in rows if not is_pc_noise(r)]
        if pids:
            pset = {int(p) for p in pids if p}
            if pset:
                rows = [r for r in rows if not r.get("pid") or int(r.get("pid") or 0) in pset]
        if proc:
            stem = proc.lower().replace(".exe", "").strip()
            if stem:
                rows = [r for r in rows if not r.get("proc")
                        or stem in (r.get("proc") or "").lower()]
        return sorted(rows, key=lambda r: (-r.get("hits", 0), r.get("label", "")))
