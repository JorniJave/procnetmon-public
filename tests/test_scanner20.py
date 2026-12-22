"""Scanner 2.0: insertion points and confidence (no live network)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from pnm.weblab.pentest import (  # noqa: E402
    Finding,
    HttpResult,
    ScanProfile,
    ScanTarget,
    WebPentestEngine,
    collect_insertion_points,
    export_report_html,
    export_report_json,
)


class TestCollectInsertionPoints(unittest.TestCase):
    def test_query_and_form(self):
        url = "https://lab.test/page?id=1&q=hello"
        body = b"user=alice&role=guest"
        pts = collect_insertion_points(url, "POST", {"Content-Type": "application/x-www-form-urlencoded"}, body)
        types = {(p["type"], p["name"]) for p in pts}
        self.assertIn(("query", "id"), types)
        self.assertIn(("query", "q"), types)
        self.assertIn(("body", "user"), types)
        self.assertIn(("body", "role"), types)
        self.assertEqual(pts[0]["sample"], "1")

    def test_json_cookie_header(self):
        body = json.dumps({"token": "abc", "count": 2}).encode()
        hdrs = {
            "Content-Type": "application/json",
            "Authorization": "Bearer secret",
            "X-Request-Id": "req-7",
            "Cookie": "sid=deadbeef; theme=dark",
        }
        pts = collect_insertion_points("https://lab.test/api", "POST", hdrs, body)
        self.assertIn("token", [p["name"] for p in pts if p["type"] == "json"])
        self.assertIn("sid", [p["name"] for p in pts if p["type"] == "cookie"])
        self.assertIn("Authorization", [p["name"] for p in pts if p["type"] == "header"])
        self.assertIn("X-Request-Id", [p["name"] for p in pts if p["type"] == "header"])

    def test_dedup(self):
        pts = collect_insertion_points("https://x.test/?a=1&a=2", "GET", None, b"")
        names = [p["name"] for p in pts if p["type"] == "query"]
        self.assertEqual(names.count("a"), 1)


class TestFindingKeyAndExport(unittest.TestCase):
    def test_key_includes_insertion_point(self):
        a = Finding("high", "xss", "t", "https://x", param="q", insertion_point="query")
        b = Finding("high", "xss", "t", "https://x", param="q", insertion_point="header")
        self.assertNotEqual(a.key(), b.key())

    def test_export_includes_new_fields(self):
        findings = [
            Finding("high", "xss", "Reflected", "https://x", param="q",
                    confidence="certain", insertion_point="query"),
        ]
        with tempfile.TemporaryDirectory() as td:
            jp = os.path.join(td, "r.json")
            hp = os.path.join(td, "r.html")
            export_report_json(findings, jp)
            export_report_html(findings, hp)
            data = json.load(open(jp, encoding="utf-8"))
            self.assertEqual(data["findings"][0]["confidence"], "certain")
            self.assertEqual(data["findings"][0]["insertion_point"], "query")
            html = open(hp, encoding="utf-8").read()
            self.assertIn("Confidence", html)
            self.assertIn("certain", html)
            self.assertIn("query", html)


class TestConfidenceAssignment(unittest.TestCase):
    def _engine(self) -> WebPentestEngine:
        prof = ScanProfile(delay=0, sqli=True, xss=True, lfi=False,
                           crawl=False, passive=False, cors=False, redirect=False,
                           sensitive=False, headers=False, ssl=False, methods=False,
                           secrets=False, jwt=False)
        return WebPentestEngine(profile=prof)

    def test_xss_certain_on_canary(self):
        eng = self._engine()
        tgt = ScanTarget(url="https://lab.test/?q=1")
        captured: list[Finding] = []
        eng.on_finding = captured.append

        def fake_request(url, method="GET", headers=None, body=None, content_type=""):
            from pnm.weblab.pentest import XSS_CANARY
            if "'" in url or XSS_CANARY in url:
                return HttpResult(url, 200, {}, f"<div>{XSS_CANARY}</div>".encode(), 0.05)
            return HttpResult(url, 200, {}, b"ok", 0.05)

        with patch.object(eng.client, "request", side_effect=fake_request):
            eng._xss_points(tgt, [{"type": "query", "name": "q", "sample": "1"}])

        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].confidence, "certain")
        self.assertEqual(captured[0].insertion_point, "query")

    def test_sqli_firm_on_error_tentative_on_time(self):
        eng = self._engine()
        tgt = ScanTarget(url="https://lab.test/?id=1")
        captured: list[Finding] = []

        def on_f(f):
            captured.append(f)

        eng.on_finding = on_f

        call_n = {"n": 0}

        def fake_request(url, method="GET", headers=None, body=None, content_type=""):
            call_n["n"] += 1
            if "SLEEP" in url.upper():
                return HttpResult(url, 200, {}, b"ok", 4.0)
            if "id=" in url and url != tgt.url:
                return HttpResult(url, 500, {}, b"You have an error in your SQL syntax", 0.05)
            return HttpResult(url, 200, {}, b"ok", 0.05)

        with patch.object(eng.client, "request", side_effect=fake_request):
            eng._baseline_for_target = lambda _t: HttpResult(tgt.url, 200, {}, b"ok", 0.1)
            eng._sqli_points(tgt, [{"type": "query", "name": "id", "sample": "1"}])

        conf = {f.confidence for f in captured}
        ips = {f.insertion_point for f in captured}
        self.assertIn("firm", conf)
        if any("Time-based" in f.title for f in captured):
            self.assertIn("tentative", conf)
        self.assertEqual(ips, {"query"})

    def test_passive_header_firm(self):
        eng = self._engine()
        eng.profile.headers = True
        eng.profile.passive = True
        captured: list[Finding] = []
        eng.on_finding = captured.append
        resp = HttpResult("https://lab.test/", 200, {"server": "nginx"}, b"hi", 0.01)
        eng._check_response_passive("https://lab.test/", resp)
        missing = [f for f in captured if f.category == "headers" and "HSTS" in f.title]
        self.assertTrue(missing)
        self.assertEqual(missing[0].confidence, "firm")
        self.assertEqual(missing[0].insertion_point, "passive")


if __name__ == "__main__":
    unittest.main()