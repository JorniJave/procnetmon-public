"""Playwright UI smoke: nav groups + sub-nav + page modules + tab isolation."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent / "ui_artifacts"
OUT.mkdir(exist_ok=True)
BASE = "http://127.0.0.1:5177"
PRIMARY_NAV = ["monitor", "traffic", "tamper", "request", "files", "more"]
PAGES = [
    "monitor", "systemnet", "traffic", "tamper", "postman", "streams", "stats",
    "proxy", "files", "web", "agent", "logs",
]
SHELL_TABS = [
    ("traffic", "packets", "traffic-panel-packets"),
    ("traffic", "http", "traffic-panel-http"),
    ("tamper", "rules", "tamper-panel-rules"),
    ("tamper", "inject", "tamper-panel-inject"),
    ("tamper", "intercept", "tamper-panel-intercept"),
    ("tamper", "lab", "tamper-panel-lab"),
]
WEB_TABS = ["info", "network", "pentest", "weblogs", "nmap", "devtools", "help"]


def go_page(page, name: str) -> None:
    page.evaluate(f"(name) => {{ if (window.pnmUi?.selectPage) window.pnmUi.selectPage(name); }}", name)
    page.wait_for_timeout(120)


def main() -> int:
    report = {"ok": True, "failures": [], "screens": []}
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(BASE, wait_until="domcontentloaded")
        page.wait_for_timeout(1500)

        for group in PRIMARY_NAV:
            btn = page.locator(f'#appNav button[data-nav-group="{group}"]')
            if btn.count() != 1:
                report["ok"] = False
                report["failures"].append({"where": f"primary-nav:{group}", "count": btn.count()})
                continue
            btn.click()
            page.wait_for_timeout(120)

        for name in PAGES:
            go_page(page, name)
            active_pages = page.locator("section.page.active").count()
            has = page.locator(f"#page-{name}.active").count() == 1
            if active_pages != 1 or not has:
                report["ok"] = False
                report["failures"].append({
                    "where": f"page:{name}",
                    "active_pages": active_pages,
                    "page_active": has,
                })
            shot = OUT / f"nav_{name}.png"
            page.screenshot(path=str(shot))
            report["screens"].append(str(shot))

        for _shell, tab, panel_id in SHELL_TABS:
            go_page(page, _shell)
            if _shell == "traffic":
                page.locator(f'#trafficShellTabs button[data-traffic="{tab}"]').click()
            else:
                page.locator(f'#tamperShellTabs button[data-tamper="{tab}"]').click()
            page.wait_for_timeout(80)
            panel_ok = page.locator(f"#{panel_id}:not([hidden])").count() == 1
            if not panel_ok:
                report["ok"] = False
                report["failures"].append({"where": f"shell:{_shell}:{tab}", "panel": panel_id})

        for alias in ("packets", "http", "rules"):
            go_page(page, alias)
            canon = {"packets": "traffic", "http": "traffic", "rules": "tamper"}[alias]
            if page.locator(f"#page-{canon}.active").count() != 1:
                report["ok"] = False
                report["failures"].append({"where": f"alias:{alias}", "canon": canon})

        go_page(page, "postman")
        page.locator('.pm-tabs button[data-pm="body"]').click()
        page.wait_for_timeout(80)
        if page.locator('.pm-tabs button[data-pm="body"].active').count() != 1:
            report["ok"] = False
            report["failures"].append({"where": "postman-body-activate"})

        go_page(page, "web")
        page.locator('#panel .tabs button[data-tab="pentest"]').click()
        page.wait_for_timeout(80)
        body_still = page.locator('.pm-tabs button[data-pm="body"].active').count() == 1
        if not body_still:
            report["ok"] = False
            report["failures"].append({"where": "isolation:web-tab-wiped-pm-active"})

        for tab in WEB_TABS:
            page.locator(f'#panel .tabs button[data-tab="{tab}"]').click()
            page.wait_for_timeout(60)
            tab_ok = page.locator(f"#tab-{tab}.active").count() == 1
            btn_ok = page.locator(f'#panel .tabs button[data-tab="{tab}"].active').count() == 1
            web_active = page.locator("#panel .tab.active").count()
            if not tab_ok or not btn_ok or web_active != 1:
                report["ok"] = False
                report["failures"].append({
                    "where": f"webtab:{tab}",
                    "tab_ok": tab_ok,
                    "btn_ok": btn_ok,
                    "web_active": web_active,
                })

        page.locator('#panel .tabs button[data-tab="pentest"]').click()
        for ws in ("target", "repeater", "intruder", "scanner", "ws", "oast"):
            page.locator(f'#tab-pentest .ws-tabs button[data-ws="{ws}"]').click()
            page.wait_for_timeout(50)
            panel_ok = page.locator(f"#ws-{ws}.active:not([hidden])").count() == 1
            if not panel_ok:
                report["ok"] = False
                report["failures"].append({"where": f"workspace:{ws}", "panel_ok": panel_ok})

        lab_btn = page.locator("#btnTopLab")
        if lab_btn.count() != 1:
            report["ok"] = False
            report["failures"].append({"where": "lab-pill-missing"})
        else:
            lab_btn.click()
            page.wait_for_timeout(100)
            if page.locator("#page-web.active").count() != 1:
                report["ok"] = False
                report["failures"].append({"where": "lab-pill-nav"})

        status = page.locator("#globalStatus").inner_text()
        for pill in ("API", "PROXY", "PID", "CAPTURE", "LAB"):
            if pill not in status:
                report["ok"] = False
                report["failures"].append({"where": f"status-pill:{pill}", "text": status})
        if "Agent API" in status:
            report["ok"] = False
            report["failures"].append({"where": "status-collision", "text": status})

        page.screenshot(path=str(OUT / "final.png"), full_page=True)
        browser.close()

    (OUT / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())