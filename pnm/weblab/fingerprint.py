"""Deep website / stack fingerprinting for Web Lab (authorized targets only)."""
from __future__ import annotations

import re
import ssl
import socket
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from pnm.weblab.pentest import HttpClient, HttpResult, ScanProfile, parse_page, ssl_info


@dataclass
class TechHit:
    category: str
    name: str
    version: str = ""
    evidence: str = ""
    confidence: str = "medium"  # high / medium / low


@dataclass
class SiteReport:
    url: str
    host: str = ""
    ip: str = ""
    status: int = 0
    title: str = ""
    technologies: list[TechHit] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    links_count: int = 0
    notes: list[str] = field(default_factory=list)
    ssl: dict = field(default_factory=dict)

    def add(self, category: str, name: str, version: str = "", evidence: str = "", confidence: str = "medium"):
        self.technologies.append(TechHit(category, name, version, evidence[:300], confidence))

    def text_report(self) -> str:
        lines = [
            f"=== SITE REPORT: {self.url} ===",
            f"Host: {self.host}  IP: {self.ip or '-'}  HTTP: {self.status}",
        ]
        if self.title:
            lines.append(f"Title: {self.title}")
        if self.ssl:
            lines.append(
                f"TLS: {self.ssl.get('version', '-')} | {self.ssl.get('cipher', '-')} | "
                f"expires {self.ssl.get('notAfter', '-')}"
            )
        lines.append("")
        lines.append("--- Technologies ---")
        for t in self.technologies:
            ver = f" {t.version}" if t.version else ""
            lines.append(f"  [{t.confidence}] {t.category}: {t.name}{ver}")
            if t.evidence:
                lines.append(f"      {t.evidence[:200]}")
        if self.headers:
            lines.append("")
            lines.append("--- Response headers ---")
            for k, v in sorted(self.headers.items()):
                lines.append(f"  {k}: {v[:160]}")
        if self.cookies:
            lines.append("")
            lines.append("--- Set-Cookie ---")
            for c in self.cookies:
                lines.append(f"  {c[:200]}")
        lines.append("")
        lines.append(f"Links: {self.links_count}  Forms: {len(self.forms)}")
        for n in self.notes:
            lines.append(f"  • {n}")
        return "\n".join(lines)


HEADER_SIGS = [
    ("server", "Web server", r"([\w./-]+)", "headers"),
    ("x-powered-by", "Runtime", r"(.+)", "headers"),
    ("x-aspnet-version", "ASP.NET", r"(.+)", "headers"),
    ("x-aspnetmvc-version", "ASP.NET MVC", r"(.+)", "headers"),
    ("x-generator", "Generator", r"(.+)", "headers"),
    ("x-drupal-cache", "Drupal", "", "headers"),
    ("x-shopify-stage", "Shopify", "", "headers"),
    ("x-varnish", "Varnish", r"(.*)", "headers"),
    ("via", "Proxy/CDN", r"(.+)", "headers"),
    ("cf-ray", "Cloudflare", "", "headers"),
    ("x-amz-cf-id", "AWS CloudFront", "", "headers"),
    ("x-backend-server", "Backend", r"(.+)", "headers"),
    ("x-php-version", "PHP", r"(.+)", "headers"),
]

HTML_SIGS = [
    (r"(?i)wp-content/", "CMS", "WordPress"),
    (r"(?i)wp-includes/", "CMS", "WordPress"),
    (r"(?i)/joomla/", "CMS", "Joomla"),
    (r"(?i)drupal\.js", "CMS", "Drupal"),
    (r"(?i)bitrix", "CMS", "1C-Bitrix"),
    (r"(?i)laravel", "Framework", "Laravel"),
    (r"(?i)symfony", "Framework", "Symfony"),
    (r"(?i)django", "Framework", "Django"),
    (r"(?i)react(?:\.|/|@)", "JS", "React"),
    (r"(?i)vue(?:\.|@)", "JS", "Vue.js"),
    (r"(?i)angular(?:\.|@)", "JS", "Angular"),
    (r"(?i)jquery[.-]([\d.]+)", "JS", "jQuery"),
    (r"(?i)bootstrap[./-]([\d.]+)", "CSS", "Bootstrap"),
    (r"(?i)phpinfo\(\)", "PHP", "phpinfo page"),
    (r"(?i)<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", "Meta", "generator"),
    (r"(?i)JSESSIONID", "Java", "Java servlet session"),
    (r"(?i)csrfmiddlewaretoken", "Framework", "Django CSRF"),
    (r"(?i)_csrf", "Framework", "CSRF token"),
    (r"(?i)ASP\.NET", "Runtime", "ASP.NET"),
    (r"(?i)__VIEWSTATE", "Runtime", "ASP.NET WebForms"),
    (r"(?i)Tomcat", "Java", "Apache Tomcat"),
    (r"(?i)Spring", "Java", "Spring"),
    (r"(?i)Struts", "Java", "Apache Struts"),
    (r"(?i)phpMyAdmin", "App", "phpMyAdmin"),
    (r"(?i)grafana", "App", "Grafana"),
    (r"(?i)swagger", "API", "Swagger UI"),
    (r"(?i)graphql", "API", "GraphQL"),
]

PHP_PATHS = [
    "/phpinfo.php", "/info.php", "/test.php", "/index.php", "/config.php",
    "/wp-login.php", "/administrator/index.php",
]

JAVA_PATHS = [
    "/manager/html", "/host-manager/html", "/swagger-ui.html", "/actuator/health",
    "/actuator/env", "/api", "/login", "/jmx-console/",
]

VERSION_PROBES = [
    ("/readme.html", r"(?i)version\s+([\d.]+)", "WordPress"),
    ("/license.txt", r"(?i)wordpress", "WordPress"),
    ("/CHANGELOG.txt", r"(?i)joomla", "Joomla"),
    ("/composer.json", r'"php"\s*:\s*"([^"]+)"', "PHP requirement"),
    ("/package.json", r'"version"\s*:\s*"([^"]+)"', "Node app"),
    ("/.well-known/security.txt", r"(?s).+", "security.txt"),
]


def _resolve_ip(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


def _extract_title(html: str) -> str:
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    return html_lib_unescape(m.group(1).strip()) if m else ""


def html_lib_unescape(s: str) -> str:
    import html
    return html.unescape(re.sub(r"\s+", " ", s))


def analyze_headers(report: SiteReport, headers: dict[str, str]):
    report.headers = dict(headers)
    for hk, name, ver_re, cat in HEADER_SIGS:
        val = headers.get(hk, "")
        if not val:
            continue
        ver = ""
        if ver_re:
            m = re.search(ver_re, val)
            if m:
                ver = (m.group(1) or "").strip()
        report.add(cat, name, ver or val[:80], f"{hk}: {val}", "high")

    srv = headers.get("server", "").lower()
    if "apache" in srv:
        m = re.search(r"apache/([\d.]+)", srv, re.I)
        report.add("Web server", "Apache", m.group(1) if m else "", srv, "high")
    if "nginx" in srv:
        m = re.search(r"nginx/([\d.]+)", srv, re.I)
        report.add("Web server", "nginx", m.group(1) if m else "", srv, "high")
    if "iis" in srv or "microsoft-iis" in srv:
        m = re.search(r"iis/([\d.]+)", srv, re.I)
        report.add("Web server", "Microsoft IIS", m.group(1) if m else "", srv, "high")

    xpb = headers.get("x-powered-by", "")
    if re.search(r"(?i)php", xpb):
        m = re.search(r"([\d.]+)", xpb)
        report.add("Runtime", "PHP", m.group(1) if m else "", xpb, "high")
    if re.search(r"(?i)servlet|jsp|tomcat|java", xpb):
        report.add("Runtime", "Java", "", xpb, "high")
    if re.search(r"(?i)express", xpb):
        report.add("Runtime", "Node.js/Express", "", xpb, "medium")


def analyze_html(report: SiteReport, html: str, url: str):
    report.title = _extract_title(html)
    for pat, cat, name in HTML_SIGS:
        m = re.search(pat, html)
        if m:
            ver = m.group(1) if m.lastindex else ""
            report.add(cat, name, ver or "", pat[:60], "medium")

    if re.search(r"(?i)\.php[\?\"']", html) or url.lower().endswith(".php"):
        report.add("Language", "PHP page", "", "URL/HTML hints .php", "high")

    if re.search(r"(?i)\.jsp[\?\"']", html) or url.lower().endswith(".jsp"):
        report.add("Language", "JSP page", "", "URL/HTML hints .jsp", "high")

    if re.search(r"(?i)\.aspx", html) or url.lower().endswith(".aspx"):
        report.add("Language", "ASP.NET page", "", "URL/HTML hints .aspx", "high")


def analyze_cookies(report: SiteReport, headers: dict[str, str]):
    raw = headers.get("set-cookie", "")
    if not raw:
        return
    for part in re.split(r",(?=\s*\w+=)", raw):
        part = part.strip()
        if part:
            report.cookies.append(part)
    for c in report.cookies:
        cl = c.lower()
        if "jsessionid" in cl:
            report.add("Java", "JSESSIONID cookie", "", c[:100], "high")
        if "phpsessid" in cl:
            report.add("PHP", "PHPSESSID cookie", "", c[:100], "high")
        if "asp.net_sessionid" in cl:
            report.add("Runtime", "ASP.NET session", "", c[:100], "high")


def probe_paths(client: HttpClient, origin: str, report: SiteReport):
    for path in PHP_PATHS:
        url = origin + path
        resp = client.request(url)
        if resp.status == 200:
            if "phpinfo()" in resp.text or "PHP Version" in resp.text:
                m = re.search(r"PHP Version\s*([\d.]+)", resp.text)
                report.add("PHP", "phpinfo exposed", m.group(1) if m else "", url, "critical")
            elif path.endswith(".php"):
                report.add("PHP", f"PHP endpoint alive", "", f"{url} → {resp.status}", "info")

    for path in JAVA_PATHS:
        url = origin + path
        resp = client.request(url)
        if resp.status in (200, 401, 403):
            hint = "Tomcat manager" if "manager" in path else path.strip("/")
            sev = "high" if resp.status == 200 and "manager" in path else "medium"
            report.add("Java", hint, "", f"{url} → {resp.status}", sev)

    for path, ver_re, label in VERSION_PROBES:
        url = origin + path
        resp = client.request(url)
        if resp.status == 200 and len(resp.body) > 10:
            m = re.search(ver_re, resp.text)
            ver = m.group(1)[:40] if m and m.lastindex else ""
            report.add("Probe", label, ver, url, "medium")


def fingerprint_site(
    url: str,
    *,
    proxy: str = "",
    verify_ssl: bool = False,
    html_override: str = "",
    timeout: float = 12.0,
    quick: bool = False,
) -> SiteReport:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    p = urllib.parse.urlparse(url)
    host = p.hostname or ""
    report = SiteReport(url=url, host=host, ip=_resolve_ip(host))

    profile = ScanProfile(proxy=proxy, verify_ssl=verify_ssl, timeout=timeout, delay=0.05)
    client = HttpClient(profile)

    resp = client.request(url)
    report.status = resp.status
    if resp.error:
        report.notes.append(f"Fetch error: {resp.error}")
        return report

    analyze_headers(report, resp.headers)
    analyze_cookies(report, resp.headers)

    html = html_override or resp.text
    analyze_html(report, html, url)
    links, forms = parse_page(url, html.encode("utf-8", "replace"))
    report.links_count = len(links)
    report.forms = forms

    if url.startswith("https://"):
        report.ssl = ssl_info(url, min(timeout, 8.0))

    origin = f"{p.scheme}://{p.netloc}"
    if quick:
        report.notes.append("Быстрый анализ (без перебора путей phpinfo/actuator и т.п.)")
    else:
        probe_paths(client, origin, report)

    # Security quick notes
    if not report.headers.get("strict-transport-security") and url.startswith("https://"):
        report.notes.append("HSTS header missing")
    if not report.headers.get("content-security-policy"):
        report.notes.append("CSP missing")
    if report.forms:
        report.notes.append(f"Found {len(report.forms)} HTML form(s) — test CSRF / injection on fields")

    if report.ip.startswith("198.18.") or report.ip.startswith("198.19."):
        report.notes.append(
            f"DNS → {report.ip} — fake-IP VPN/прокси; при проблемах отключите VPN или DIRECT для {report.host}"
        )

    return report


def analyze_url(url: str, *, use_proxy: bool = False, verify_ssl: bool = False, quick: bool = True) -> str:
    import os
    port = os.environ.get("PNM_PROXY_PORT", "8888")
    proxy = f"127.0.0.1:{port}" if use_proxy else ""
    rep = fingerprint_site(url, proxy=proxy, verify_ssl=verify_ssl, quick=quick, timeout=10.0)
    return rep.text_report()
