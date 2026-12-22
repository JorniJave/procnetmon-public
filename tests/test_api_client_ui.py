"""Playwright: API Client layout (checkbox gap, button widths) + draft fill."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent / "ui_artifacts"
OUT.mkdir(exist_ok=True)
BASE = "http://127.0.0.1:5177"


def main() -> int:
    report: dict = {"ok": True, "failures": [], "metrics": {}}
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(BASE, wait_until="domcontentloaded")
        page.wait_for_timeout(1200)

        # --- API Client page ---
        page.locator('#appNav button[data-page="postman"]').click()
        page.wait_for_timeout(200)
        page.screenshot(path=str(OUT / "api_client.png"))

        chk = page.locator("label.chk").filter(has=page.locator("#pmViaMitm"))
        box = chk.locator('input[type="checkbox"]')
        box_box = box.bounding_box()
        label_box = chk.bounding_box()
        if not box_box or not label_box:
            report["ok"] = False
            report["failures"].append({"where": "pmViaMitm-missing-box"})
        else:
            report["metrics"]["checkbox_w"] = round(box_box["width"], 1)
            report["metrics"]["checkbox_h"] = round(box_box["height"], 1)
            # checkbox must be compact, not a stretched input
            if box_box["width"] > 28 or box_box["height"] > 28:
                report["ok"] = False
                report["failures"].append({
                    "where": "checkbox-too-wide",
                    "w": box_box["width"],
                    "h": box_box["height"],
                })
            # label should hug checkbox: text not far to the right of a huge box
            # gap from checkbox right edge to end of label content should be modest
            text_overflow = label_box["width"] - box_box["width"]
            report["metrics"]["chk_label_extra_w"] = round(text_overflow, 1)
            # The stretched bug made the input ~200px+; label width was huge
            if label_box["width"] > 160:
                report["ok"] = False
                report["failures"].append({
                    "where": "chk-label-too-wide",
                    "label_w": label_box["width"],
                })

        method_box = page.locator("#pmMethod").bounding_box()
        url_box = page.locator("#pmUrl").bounding_box()
        send_box = page.locator("#btnPmSend").bounding_box()
        if method_box:
            report["metrics"]["pmMethod_w"] = round(method_box["width"], 1)
            if method_box["width"] > 140:
                report["ok"] = False
                report["failures"].append({"where": "pmMethod-too-wide", "w": method_box["width"]})
        if url_box:
            report["metrics"]["pmUrl_w"] = round(url_box["width"], 1)
            if url_box["width"] > 520:
                report["ok"] = False
                report["failures"].append({"where": "pmUrl-too-wide", "w": url_box["width"]})
        if send_box:
            report["metrics"]["btnPmSend_w"] = round(send_box["width"], 1)

        # Clear → empty form
        page.locator("#btnPmClear").click()
        page.wait_for_timeout(80)
        if page.locator("#pmUrl").input_value() != "":
            report["ok"] = False
            report["failures"].append({"where": "clear-url"})

        # applyDraft via exposed API
        page.evaluate("""() => {
          window.pnmHttpClient.applyDraft({
            method: 'POST',
            url: 'http://127.0.0.1:9/api/demo',
            headers: {'Content-Type': 'application/json'},
            body: '{"n":1}',
            event_id: 'test-ev',
          });
        }""")
        page.wait_for_timeout(80)
        if page.locator("#pmMethod").input_value() != "POST":
            report["ok"] = False
            report["failures"].append({"where": "fill-method"})
        if page.locator("#pmUrl").input_value() != "http://127.0.0.1:9/api/demo":
            report["ok"] = False
            report["failures"].append({"where": "fill-url", "got": page.locator("#pmUrl").input_value()})
        body_val = page.locator("#pmBody").input_value()
        if '{"n":1}' not in body_val:
            report["ok"] = False
            report["failures"].append({"where": "fill-body", "got": body_val[:80]})

        # --- Network toolbar checkboxes ---
        page.locator('#appNav button[data-page="web"]').click()
        page.wait_for_timeout(150)
        page.locator('#panel .tabs button[data-tab="network"]').click()
        page.wait_for_timeout(200)
        page.screenshot(path=str(OUT / "network_tab.png"))

        net_chk = page.locator("label.chk").filter(has=page.locator("#netOnlyBrowser"))
        net_box = net_chk.locator('input[type="checkbox"]').bounding_box()
        net_lab = net_chk.bounding_box()
        if net_box and net_lab:
            report["metrics"]["net_chk_w"] = round(net_box["width"], 1)
            report["metrics"]["net_label_w"] = round(net_lab["width"], 1)
            if net_box["width"] > 28 or net_lab["width"] > 180:
                report["ok"] = False
                report["failures"].append({
                    "where": "net-host-chk-layout",
                    "box_w": net_box["width"],
                    "label_w": net_lab["width"],
                })

        api_btn = page.locator("#btnNetToApi").bounding_box()
        refresh_btn = page.locator("#btnNetRefresh").bounding_box()
        if api_btn and refresh_btn:
            report["metrics"]["btnNetToApi_w"] = round(api_btn["width"], 1)
            report["metrics"]["btnNetRefresh_w"] = round(refresh_btn["width"], 1)
            # primary should not be wildly wider than peers (was stretching)
            if api_btn["width"] > refresh_btn["width"] * 2.5:
                report["ok"] = False
                report["failures"].append({
                    "where": "api-btn-oversized",
                    "api": api_btn["width"],
                    "refresh": refresh_btn["width"],
                })

        # no game-specific copy left in network hint
        hint = page.locator(".net-hint").inner_text()
        for banned in ("peck", "цап", "куку", "зёрн"):
            if banned.lower() in hint.lower():
                report["ok"] = False
                report["failures"].append({"where": "game-copy-in-hint", "word": banned})

        browser.close()

    out = OUT / "api_client_ui_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
