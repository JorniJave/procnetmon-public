"""Detect how a target bypasses MITM/proxy and recommend capture adaptations.

Lab tooling only — no Frida/unpinning payloads. We classify behaviour and switch
to strategies that still work: MITM, SSLKEYLOG, live sniff, pktmon, socket table.
"""
from __future__ import annotations

EVASION_HONESTY = (
    "Честно: только classify (evasion mode) + SSLKEYLOG + live sniff/pktmon + таблица сокетов. "
    "Certificate unpinning / Frida / инжект в чужие процессы не делаем."
)

import time
from pathlib import Path
from typing import Any

# High-level modes apps use to evade local HTTP(S) MITM (public knowledge).
MODE_IDLE = "idle"
MODE_MITM_OK = "mitm_ok"
MODE_PLAIN_HTTP = "plain_http"
MODE_PROXY_IGNORED = "proxy_ignored"      # env/system proxy not used; direct 443
MODE_TLS_REJECT = "tls_reject"            # handshake fail / likely pin or untrusted CA
MODE_OPAQUE_TLS = "opaque_tls"            # CONNECT or 443 but no HTTP bodies (H2/custom)
MODE_QUIC = "quic_udp"                    # UDP/443 — HTTP proxy cannot see
MODE_DOH = "doh"                          # DNS-over-HTTPS peers
MODE_FAKE_IP = "fake_ip_vpn"              # 198.18/19 clash-like

DOH_HINTS = (
    "dns.google", "cloudflare-dns", "dns.quad9", "mozilla.cloudflare-dns",
    "dns.adguard", "doh.", "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
)

GAME_HINTS = (
    "unity", "unreal", "gameassembly", "steam", "epicgames", "battle.net",
    "riot", "valorant", "cs2", "dota", "genshin", "wgc", "easports",
)
BROWSER_HINTS = ("chrome", "msedge", "firefox", "opera", "brave", "chromium", "vivaldi")
ELECTRON_HINTS = (
    "electron", "cursor", "code", "discord", "slack", "teams", "spotify",
    "opencode", "vscode",
)


def classify_exe(exe: str | Path) -> dict[str, Any]:
    name = Path(exe).name.lower()
    stem = Path(exe).stem.lower()
    blob = f"{name} {stem}"
    kind = "app"
    if any(h in blob for h in GAME_HINTS):
        kind = "game"
    elif any(h in blob for h in BROWSER_HINTS):
        kind = "browser"
    elif any(h in blob for h in ELECTRON_HINTS):
        kind = "electron"
    elif name.endswith(".exe") and any(x in blob for x in ("server", "service", "svchost")):
        kind = "service"

    # Launch profile: what usually works for this kind
    if kind == "game":
        profile = {
            "use_proxy": False,
            "ssl_keylog": True,
            "follow_children": True,
            "auto_capture": True,
            "prefer_pktmon": True,
            "reason": "Игры часто игнорируют HTTP_PROXY и делают pinning/свой TLS → SSLKEYLOG+sniff/pktmon",
        }
    elif kind == "browser":
        profile = {
            "use_proxy": True,
            "ssl_keylog": True,
            "follow_children": True,
            "auto_capture": True,
            "prefer_pktmon": False,
            "reason": "Браузеры уважают proxy + пишут SSLKEYLOGFILE (Chrome/Edge/Firefox)",
        }
    elif kind == "electron":
        profile = {
            "use_proxy": True,
            "ssl_keylog": True,
            "follow_children": True,
            "auto_capture": True,
            "prefer_pktmon": False,
            "reason": "Electron: Chromium-стек через proxy; Node-стек — только SSLKEYLOG/env",
        }
    else:
        profile = {
            "use_proxy": True,
            "ssl_keylog": True,
            "follow_children": True,
            "auto_capture": True,
            "prefer_pktmon": False,
            "reason": "Обычное приложение: пробуем MITM+proxy, параллельно SSLKEYLOG",
        }
    return {"kind": kind, "exe": str(exe), "profile": profile}


def _recent(rows: list[dict], *, seconds: float = 90.0) -> list[dict]:
    cut = time.time() - seconds
    out = []
    for r in rows:
        ts = float(r.get("ts") or 0)
        if ts >= cut or ts == 0:
            out.append(r)
    return out


def analyze(
    *,
    pid: int,
    connections: list[dict],
    http_events: list[dict],
    proxy_events: list[dict],
    packet_rows: list[dict] | None = None,
    proxy_running: bool = False,
    ca_installed: bool = False,
    exe_path: str = "",
) -> dict[str, Any]:
    """Classify active bypass mode for selected PID / site traffic."""
    packets = packet_rows or []
    http_r = _recent(http_events)
    proxy_r = _recent(proxy_events)
    tls_err = [e for e in proxy_r if e.get("kind") == "tls_err"]
    tls_ok = [e for e in proxy_r if e.get("kind") == "tls"]
    http_bodies = [
        e for e in http_r
        if e.get("kind") == "http" and str(e.get("method") or "").upper() not in ("", "CONNECT")
    ]
    connects = [
        e for e in http_r
        if str(e.get("method") or "").upper() == "CONNECT" or "CONNECT" in str(e.get("info") or "")
    ]

    tcp443 = []
    udp443 = []
    doh_peers = []
    fake_ips = []
    for c in connections or []:
        try:
            rport = int(c.get("rport") or 0)
        except (TypeError, ValueError):
            rport = 0
        rip = str(c.get("rip") or "")
        proto = str(c.get("proto") or "").upper()
        state = str(c.get("state") or "").upper()
        host = str(c.get("host") or c.get("dns") or "")
        if rip.startswith("198.18.") or rip.startswith("198.19."):
            fake_ips.append(rip)
        blob = f"{host} {rip}".lower()
        if any(h in blob for h in DOH_HINTS) or (rport == 443 and any(h in blob for h in ("dns.", "doh"))):
            doh_peers.append({"ip": rip, "host": host, "port": rport})
        if "UDP" in proto and rport in (443, 853):
            udp443.append(c)
        if "TCP" in proto and rport in (443, 8443) and state in ("ESTABLISHED", "SYN_SENT", ""):
            tcp443.append(c)

    # Packet-level QUIC/DoH hints
    for p in packets[-200:]:
        proto = str(p.get("proto") or "")
        try:
            dport = int(p.get("dport") or 0)
            sport = int(p.get("sport") or 0)
        except (TypeError, ValueError):
            continue
        if proto.startswith("UDP") and 443 in (dport, sport):
            udp443.append({"from": "packet", "dport": dport})

    signals: list[str] = []
    mode = MODE_IDLE
    confidence = 0.4

    def _rport80(c: dict) -> bool:
        try:
            return int(c.get("rport") or 0) == 80
        except (TypeError, ValueError):
            return False

    plain_http_hint = any(
        e.get("kind") == "http" and "HTTP/1." in str(e.get("info") or "") and ":80" in str(e.get("info") or "")
        for e in http_r
    ) or any(_rport80(c) for c in connections or [])
    plain_http_visible = http_bodies or any("HTTP" in str(e.get("info") or "") for e in http_r)

    if fake_ips:
        mode = MODE_FAKE_IP
        confidence = 0.9
        signals.append(f"fake-IP VPN {fake_ips[:3]}")
    elif udp443 and not http_bodies:
        mode = MODE_QUIC
        confidence = 0.75
        signals.append(f"UDP/443 peers={len(udp443)} (QUIC/HTTP3 — HTTP MITM не видит)")
    elif doh_peers and not http_bodies:
        mode = MODE_DOH
        confidence = 0.7
        signals.append(f"DoH-like peers={len(doh_peers)}")
    elif tls_err and not http_bodies:
        mode = MODE_TLS_REJECT
        confidence = 0.85
        signals.append(f"tls_err={len(tls_err)} (pinning / отказ Lab CA / broken handshake)")
    elif http_bodies and (tls_ok or connects or proxy_running):
        mode = MODE_MITM_OK
        confidence = 0.95
        signals.append(f"MITM HTTP bodies={len(http_bodies)} tls_open={len(tls_ok)}")
    elif plain_http_hint and plain_http_visible:
        # Guard is part of elif — port-80 alone must not block proxy_ignored / opaque_tls
        mode = MODE_PLAIN_HTTP
        confidence = 0.8
        signals.append("plain HTTP visible")
    elif tcp443 and proxy_running and not connects and not http_bodies:
        mode = MODE_PROXY_IGNORED
        confidence = 0.8
        signals.append(f"TCP/443={len(tcp443)} but MITM empty → proxy ignored / raw sockets")
    elif connects and not http_bodies and not tls_err:
        mode = MODE_OPAQUE_TLS
        confidence = 0.7
        signals.append("CONNECT without HTTP bodies (HTTP/2 raw / custom / pinned drop)")
    elif tcp443 and not proxy_running:
        mode = MODE_PROXY_IGNORED
        confidence = 0.6
        signals.append("TCP/443 without MITM proxy running")
    elif not tcp443 and not http_bodies:
        mode = MODE_IDLE
        confidence = 0.5
        signals.append("no relevant traffic yet")

    if not ca_installed and mode in (MODE_TLS_REJECT, MODE_PROXY_IGNORED, MODE_OPAQUE_TLS):
        signals.append("Lab CA not in user Root — install CA before blaming pinning")

    exe_info = classify_exe(exe_path) if exe_path else {"kind": "unknown", "profile": {}}
    strategy = recommend_strategy(mode, exe_info.get("kind") or "app", proxy_running=proxy_running, ca_installed=ca_installed)

    return {
        "ok": True,
        "pid": pid,
        "mode": mode,
        "confidence": confidence,
        "signals": signals,
        "counts": {
            "tcp443": len(tcp443),
            "udp443": len(udp443),
            "http_bodies": len(http_bodies),
            "connects": len(connects),
            "tls_ok": len(tls_ok),
            "tls_err": len(tls_err),
            "doh_peers": len(doh_peers),
            "fake_ips": len(fake_ips),
        },
        "exe": exe_info,
        "strategy": strategy,
        "modes_help": MODES_HELP,
    }


MODES_HELP = {
    MODE_MITM_OK: "Трафик идёт через MITM — тела HTTP/HTTPS видны.",
    MODE_PLAIN_HTTP: "Cleartext HTTP — MITM не обязателен.",
    MODE_PROXY_IGNORED: "Приложение не использует HTTP_PROXY (часто игры/Flutter/свой стек).",
    MODE_TLS_REJECT: "Клиент рвёт TLS с Lab CA — pinning или CA не доверен.",
    MODE_OPAQUE_TLS: "Туннель есть, plaintext HTTP нет (H2/custom/обрыв).",
    MODE_QUIC: "QUIC/HTTP3 по UDP/443 — классический HTTP-прокси не перехватывает.",
    MODE_DOH: "Похоже на DNS-over-HTTPS — имена могут не резолвиться локально.",
    MODE_FAKE_IP: "198.18/19 — VPN/fake-IP (Clash/sing-box); TLS до origin не дойдёт.",
    MODE_IDLE: "Пока нет диагностического трафика.",
}


def recommend_strategy(
    mode: str,
    kind: str = "app",
    *,
    proxy_running: bool = False,
    ca_installed: bool = False,
) -> dict[str, Any]:
    """What ProcNetMon should enable next — defensive adaptations only."""
    base = {
        "ensure_proxy": False,
        "ensure_ca": False,
        "ssl_keylog": True,
        "live_sniff": False,
        "pktmon": False,
        "follow_children": True,
        "browser_mitm": False,
        "use_proxy_env": False,
        "message": "",
        "actions": [],
    }
    if mode == MODE_MITM_OK:
        base.update(
            ensure_proxy=True,
            ensure_ca=True,
            use_proxy_env=True,
            browser_mitm=True,
            message="MITM работает — оставляем proxy+CA, keylog для Wireshark.",
            actions=["keep_mitm", "keep_keylog"],
        )
    elif mode == MODE_PLAIN_HTTP:
        base.update(
            ensure_proxy=True,
            live_sniff=True,
            message="HTTP plaintext — sniff + MITM для rewrite.",
            actions=["keep_mitm", "start_sniff"],
        )
    elif mode == MODE_PROXY_IGNORED:
        base.update(
            ensure_proxy=False,
            ssl_keylog=True,
            live_sniff=True,
            pktmon=True,
            use_proxy_env=False,
            message="Proxy игнорируется → SSLKEYLOG + live sniff + pktmon (без ожидания MITM bodies).",
            actions=["force_keylog", "start_sniff", "start_pktmon", "disable_proxy_expectation"],
        )
    elif mode == MODE_TLS_REJECT:
        base.update(
            ensure_proxy=True,
            ensure_ca=True,
            ssl_keylog=True,
            live_sniff=True,
            pktmon=kind == "game",
            use_proxy_env=False if kind == "game" else True,
            message="TLS reject/pinning → поставь Lab CA; если снова reject — только keylog+pcap (unpinning не делаем).",
            actions=["ensure_ca", "force_keylog", "start_sniff", "note_pinning"],
        )
    elif mode == MODE_OPAQUE_TLS:
        base.update(
            ensure_proxy=True,
            ensure_ca=True,
            ssl_keylog=True,
            live_sniff=True,
            message="Opaque TLS → keylog для Wireshark + sniff SNI; MITM может видеть только CONNECT.",
            actions=["force_keylog", "start_sniff", "keep_mitm"],
        )
    elif mode == MODE_QUIC:
        base.update(
            ssl_keylog=True,
            live_sniff=True,
            message="QUIC/UDP443 → HTTP MITM бессилен; sniff метаданные + SSLKEYLOG если стек NSS/BoringSSL пишет ключи.",
            actions=["start_sniff", "force_keylog", "note_quic"],
        )
    elif mode == MODE_DOH:
        base.update(
            live_sniff=True,
            ssl_keylog=True,
            message="DoH → смотри UDP/TCP 443 к DNS-резолверам; имена из SNI/HTTP Host.",
            actions=["start_sniff", "force_keylog"],
        )
    elif mode == MODE_FAKE_IP:
        base.update(
            message="Fake-IP VPN — отключи TUN/fake-ip или добавь bypass для цели, иначе TLS не установится.",
            actions=["note_fake_ip"],
        )
    else:
        base.update(
            ensure_proxy=True,
            ensure_ca=True,
            ssl_keylog=True,
            use_proxy_env=True,
            browser_mitm=True,
            message="Ждём трафик: proxy+CA+keylog наготове.",
            actions=["ensure_proxy", "ensure_ca", "force_keylog"],
        )

    if kind == "game":
        base["pktmon"] = True
        base["follow_children"] = True
        if "force_keylog" not in base["actions"]:
            base["actions"].append("force_keylog")
    if kind in ("browser", "electron"):
        base["browser_mitm"] = True
        base["ssl_keylog"] = True

    if not ca_installed and base.get("ensure_ca"):
        base["actions"].insert(0, "install_ca")
    if not proxy_running and base.get("ensure_proxy"):
        base["actions"].insert(0, "start_proxy")

    return base


def apply_strategy(strategy: dict[str, Any], state_mod) -> dict[str, Any]:
    """Execute safe auto-adaptations against app state module `S`."""
    done: list[str] = []
    errors: list[str] = []
    actions = list(strategy.get("actions") or [])

    try:
        from pnm.core.mitm.tls_capture import ensure_keylog_header
        if strategy.get("ssl_keylog") or "force_keylog" in actions:
            ensure_keylog_header()
            done.append("keylog_ready")
    except Exception as ex:
        errors.append(f"keylog: {ex}")

    if "start_proxy" in actions or strategy.get("ensure_proxy"):
        try:
            if not (state_mod.proxy and getattr(state_mod.proxy, "running", False)):
                from pnm.app.models import ProxyRequest
                from pnm.app.routes.proxy import proxy_start
                proxy_start(ProxyRequest(port=int(__import__("os").environ.get("PNM_PROXY_PORT", "8888"))))
                done.append("proxy_started")
            else:
                done.append("proxy_already")
        except Exception as ex:
            errors.append(f"proxy: {ex}")

    if "install_ca" in actions and strategy.get("ensure_ca"):
        try:
            from pnm.core.net.toolkit import ca_user_root_status
            ok, _ = ca_user_root_status()
            if not ok:
                from pnm.app.routes.proxy import install_ca
                install_ca()
                done.append("ca_install_attempted")
            else:
                done.append("ca_ok")
        except Exception as ex:
            errors.append(f"ca: {ex}")

    if strategy.get("live_sniff") or "start_sniff" in actions:
        try:
            if state_mod.selected_pid and not (state_mod.sniffer and state_mod.sniffer.running):
                from pnm.app.models import MonitorRequest
                from pnm.app.routes.capture import capture_start
                capture_start(MonitorRequest(pid=state_mod.selected_pid))
                done.append("sniff_started")
            elif state_mod.sniffer and state_mod.sniffer.running:
                done.append("sniff_already")
        except Exception as ex:
            errors.append(f"sniff: {ex}")

    if strategy.get("pktmon") or "start_pktmon" in actions:
        try:
            if state_mod.selected_pid and not state_mod.pktmon_running:
                from pnm.app.models import MonitorRequest
                from pnm.app.routes.capture import pktmon_start
                r = pktmon_start(MonitorRequest(pid=state_mod.selected_pid))
                done.append("pktmon:" + ("ok" if r.get("ok") else "fail"))
            elif state_mod.pktmon_running:
                done.append("pktmon_already")
        except Exception as ex:
            errors.append(f"pktmon: {ex}")

    if strategy.get("follow_children"):
        state_mod.follow_children = True
        done.append("follow_children")

    return {"done": done, "errors": errors, "strategy": strategy}
