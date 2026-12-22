"""MCP server for ProcNetMon — exposes tools over stdio for Cursor / Claude."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

API = os.environ.get("PNM_API", "http://127.0.0.1:8765").rstrip("/")
TOKEN = os.environ.get("PNM_AGENT_TOKEN", "").strip()


def _api(method: str, path: str, body: dict | None = None) -> Any:
    url = f"{API}{path}"
    data = None
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if TOKEN:
        headers["X-PNM-Token"] = TOKEN
    if body is not None:
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err = e.read().decode("utf-8", "replace")
        raise RuntimeError(f"API {method} {path}: {e.code} {err}") from e


TOOLS = [
    {
        "name": "pnm_get_state",
        "description": "ProcNetMon live state summary (PID, proxy, capture, scans, counts).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "pnm_list_http",
        "description": "List recent MITM HTTP events (id, host, method, path, info).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 50},
                "host": {"type": "string", "description": "optional host substring filter"},
            },
        },
    },
    {
        "name": "pnm_get_http",
        "description": "Get one MITM HTTP event tools/body by event_id.",
        "inputSchema": {
            "type": "object",
            "properties": {"event_id": {"type": "string"}},
            "required": ["event_id"],
        },
    },
    {
        "name": "pnm_send_request",
        "description": "Send HTTP request via built-in Postman client (optional via MITM).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "default": "GET"},
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "body": {"type": "string"},
                "via_mitm": {"type": "boolean", "default": False},
            },
            "required": ["url"],
        },
    },
    {
        "name": "pnm_rules_list",
        "description": "List MITM rewrite rules.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "pnm_rules_get",
        "description": "Alias of pnm_rules_list — get current rewrite rules.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "pnm_rules_put",
        "description": "Replace MITM rewrite rules (full list). Empty-host drop rules are rejected.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rules": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["rules"],
        },
    },
    {
        "name": "pnm_analyze_url",
        "description": "Fingerprint / analyze a URL.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "pnm_scan_start",
        "description": "Start Web Lab pentest scan for a URL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "options": {"type": "object"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "pnm_scan_stop",
        "description": "Stop an active pentest scan (optional job_id).",
        "inputSchema": {
            "type": "object",
            "properties": {"job_id": {"type": "string"}},
        },
    },
    {
        "name": "pnm_nmap_start",
        "description": "Start nmap job for a host.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "ports": {"type": "string", "default": "top-100"},
                "service_detect": {"type": "boolean", "default": True},
            },
            "required": ["host"],
        },
    },
    {
        "name": "pnm_nmap_stop",
        "description": "Stop active nmap job.",
        "inputSchema": {
            "type": "object",
            "properties": {"job_id": {"type": "string"}},
        },
    },
    {
        "name": "pnm_nmap_status",
        "description": "Get nmap job status by job_id (or active job from agent state).",
        "inputSchema": {
            "type": "object",
            "properties": {"job_id": {"type": "string"}},
        },
    },
    {
        "name": "pnm_browser_open",
        "description": "Ask Electron Web Lab to open a URL in the embedded browser.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "pnm_agent_action",
        "description": "Run agent action (analyze, scan_start/stop, nmap_start/stop, attach_pid, capture_start/stop, get_state, browser_open).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string"},
                "url": {"type": "string"},
                "host": {"type": "string"},
                "pid": {"type": "integer"},
                "job_id": {"type": "string"},
                "options": {"type": "object"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "interceptor_status",
        "description": "MITM Intercept hold queue status (paused, pending items, config).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "interceptor_action",
        "description": "Intercept control: pause, resume, forward, drop, clear, forward_all, config.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string"},
                "item_id": {"type": "string"},
                "edited": {"type": "string"},
                "intercept_request": {"type": "boolean"},
                "intercept_response": {"type": "boolean"},
                "host_filter": {"type": "string"},
                "path_filter": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "intruder_status",
        "description": "Active or specific Intruder job status and recent results.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "results_tail": {"type": "integer", "default": 200},
            },
        },
    },
    {
        "name": "sitemap_get",
        "description": "Site map tree / flat paths (optional host filter).",
        "inputSchema": {
            "type": "object",
            "properties": {"host": {"type": "string", "default": ""}},
        },
    },
]


def call_tool(name: str, arguments: dict) -> Any:
    args = arguments or {}
    if name == "pnm_get_state":
        return _api("GET", "/api/agent/state")
    if name == "pnm_list_http":
        limit = int(args.get("limit") or 50)
        data = _api("GET", f"/api/http/events?limit={limit}")
        events = data.get("events") or data.get("http") or []
        host_f = (args.get("host") or "").lower()
        out = []
        for e in events:
            if host_f and host_f not in str(e.get("host") or "").lower():
                continue
            out.append({
                "event_id": e.get("event_id"),
                "host": e.get("host"),
                "method": e.get("method"),
                "path": e.get("path"),
                "dir": e.get("dir"),
                "info": e.get("info"),
                "length": e.get("length"),
            })
        return {"events": out, "count": len(out)}
    if name == "pnm_get_http":
        eid = args.get("event_id") or ""
        return _api("GET", f"/api/http/{eid}/tools")
    if name == "pnm_send_request":
        return _api("POST", "/api/httpclient/send", {
            "method": args.get("method") or "GET",
            "url": args["url"],
            "headers": args.get("headers") or {},
            "body": args.get("body") or "",
            "via_mitm": bool(args.get("via_mitm")),
        })
    if name in ("pnm_rules_list", "pnm_rules_get"):
        return _api("GET", "/api/rules")
    if name == "pnm_rules_put":
        return _api("PUT", "/api/rules", {"rules": args.get("rules") or []})
    if name == "pnm_analyze_url":
        return _api("POST", "/api/agent/action", {"action": "analyze", "url": args["url"]})
    if name == "pnm_scan_start":
        payload = {"action": "scan_start", "url": args["url"], "options": args.get("options") or {}}
        return _api("POST", "/api/agent/action", payload)
    if name == "pnm_scan_stop":
        return _api("POST", "/api/agent/action", {"action": "scan_stop", "job_id": args.get("job_id") or ""})
    if name == "pnm_nmap_start":
        return _api("POST", "/api/agent/action", {
            "action": "nmap_start",
            "host": args["host"],
            "ports": args.get("ports") or "top-100",
            "service_detect": args.get("service_detect", True),
        })
    if name == "pnm_nmap_stop":
        return _api("POST", "/api/agent/action", {"action": "nmap_stop", "job_id": args.get("job_id") or ""})
    if name == "pnm_nmap_status":
        job_id = (args.get("job_id") or "").strip()
        if not job_id:
            state = _api("GET", "/api/agent/state")
            active = state.get("active_nmap") or {}
            job_id = str(active.get("job_id") or "")
            if not job_id:
                return {"ok": False, "message": "no active nmap job", "state": active}
        return _api("GET", f"/api/nmap/{job_id}")
    if name == "pnm_browser_open":
        return _api("POST", "/api/agent/action", {"action": "browser_open", "url": args["url"]})
    if name == "pnm_agent_action":
        return _api("POST", "/api/agent/action", args)
    if name == "interceptor_status":
        return _api("GET", "/api/proxy/interceptor")
    if name == "interceptor_action":
        body = {k: v for k, v in args.items() if v is not None}
        return _api("POST", "/api/proxy/interceptor", body)
    if name == "intruder_status":
        jid = (args.get("job_id") or "").strip()
        tail = int(args.get("results_tail") or 200)
        q = f"results_tail={tail}"
        if jid:
            q = f"job_id={urllib.parse.quote(jid)}&{q}"
        return _api("GET", f"/api/intruder/status?{q}")
    if name == "sitemap_get":
        host = (args.get("host") or "").strip()
        path = "/api/sitemap"
        if host:
            path += f"?host={urllib.parse.quote(host)}"
        return _api("GET", path)
    raise ValueError(f"unknown tool: {name}")


def run_with_mcp_sdk() -> None:
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("ProcNetMon")

    @mcp.tool()
    def pnm_get_state() -> str:
        return json.dumps(call_tool("pnm_get_state", {}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_list_http(limit: int = 50, host: str = "") -> str:
        return json.dumps(call_tool("pnm_list_http", {"limit": limit, "host": host}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_get_http(event_id: str) -> str:
        return json.dumps(call_tool("pnm_get_http", {"event_id": event_id}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_send_request(url: str, method: str = "GET", body: str = "", via_mitm: bool = False) -> str:
        return json.dumps(
            call_tool("pnm_send_request", {"url": url, "method": method, "body": body, "via_mitm": via_mitm}),
            ensure_ascii=False, indent=2,
        )

    @mcp.tool()
    def pnm_rules_list() -> str:
        return json.dumps(call_tool("pnm_rules_list", {}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_rules_get() -> str:
        return json.dumps(call_tool("pnm_rules_get", {}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_rules_put(rules: list) -> str:
        return json.dumps(call_tool("pnm_rules_put", {"rules": rules}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_analyze_url(url: str) -> str:
        return json.dumps(call_tool("pnm_analyze_url", {"url": url}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_scan_start(url: str) -> str:
        return json.dumps(call_tool("pnm_scan_start", {"url": url}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_scan_stop(job_id: str = "") -> str:
        return json.dumps(call_tool("pnm_scan_stop", {"job_id": job_id}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_nmap_start(host: str, ports: str = "top-100") -> str:
        return json.dumps(call_tool("pnm_nmap_start", {"host": host, "ports": ports}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_nmap_stop(job_id: str = "") -> str:
        return json.dumps(call_tool("pnm_nmap_stop", {"job_id": job_id}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_nmap_status(job_id: str = "") -> str:
        return json.dumps(call_tool("pnm_nmap_status", {"job_id": job_id}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_browser_open(url: str) -> str:
        return json.dumps(call_tool("pnm_browser_open", {"url": url}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def pnm_agent_action(action: str, url: str = "", host: str = "", pid: int = 0, job_id: str = "") -> str:
        payload = {"action": action}
        if url:
            payload["url"] = url
        if host:
            payload["host"] = host
        if pid:
            payload["pid"] = pid
        if job_id:
            payload["job_id"] = job_id
        return json.dumps(call_tool("pnm_agent_action", payload), ensure_ascii=False, indent=2)

    @mcp.tool()
    def interceptor_status() -> str:
        return json.dumps(call_tool("interceptor_status", {}), ensure_ascii=False, indent=2)

    @mcp.tool()
    def interceptor_action(action: str, item_id: str = "") -> str:
        return json.dumps(
            call_tool("interceptor_action", {"action": action, "item_id": item_id}),
            ensure_ascii=False,
            indent=2,
        )

    @mcp.tool()
    def intruder_status(job_id: str = "", results_tail: int = 200) -> str:
        return json.dumps(
            call_tool("intruder_status", {"job_id": job_id, "results_tail": results_tail}),
            ensure_ascii=False,
            indent=2,
        )

    @mcp.tool()
    def sitemap_get(host: str = "") -> str:
        return json.dumps(call_tool("sitemap_get", {"host": host}), ensure_ascii=False, indent=2)

    mcp.run()


def run_stdio_fallback() -> None:
    """Minimal MCP JSON-RPC over stdio if mcp package missing."""
    def reply(msg_id, result=None, error=None):
        out: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id}
        if error is not None:
            out["error"] = error
        else:
            out["result"] = result
        sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        mid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "initialize":
            reply(mid, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ProcNetMon", "version": "2.1.0"},
            })
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            reply(mid, {"tools": TOOLS})
        elif method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            try:
                result = call_tool(name, arguments)
                reply(mid, {
                    "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}],
                })
            except Exception as e:
                reply(mid, error={"code": -32000, "message": str(e)})
        elif method == "ping":
            reply(mid, {})
        else:
            if mid is not None:
                reply(mid, error={"code": -32601, "message": f"method not found: {method}"})


def main() -> None:
    try:
        run_with_mcp_sdk()
    except ImportError:
        print("mcp package not installed — using stdio JSON-RPC fallback", file=sys.stderr)
        run_stdio_fallback()


if __name__ == "__main__":
    main()
