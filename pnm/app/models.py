"""Pydantic request models for ProcNetMon API."""
from __future__ import annotations

from pydantic import BaseModel, Field


class MonitorRequest(BaseModel):
    pid: int = Field(gt=0)


class ReplayRequest(BaseModel):
    event_id: str
    count: int = Field(default=1, ge=1, le=100)


class RuleSetRequest(BaseModel):
    rules: list[dict] = Field(default_factory=list)


class ProxyRequest(BaseModel):
    port: int = 8888
    upstream_proxy: str = ""


class ProxyConfigRequest(BaseModel):
    upstream_proxy: str = ""


class SitemapRequest(BaseModel):
    action: str = "add"
    host: str = ""
    path: str = "/"
    method: str = "GET"
    proto: str = "HTTP"


class OastPortRequest(BaseModel):
    host: str = "127.0.0.1"
    port: int = 0


class OastNewIdRequest(BaseModel):
    prefix: str = ""


class AgentActionRequest(BaseModel):
    action: str
    url: str = ""
    host: str = ""
    pid: int = 0
    job_id: str = ""
    ports: str = "top-100"
    service_detect: bool = True
    os_detect: bool = False
    scripts: str = ""
    udp: bool = False
    timeout: int = 180
    options: dict = Field(default_factory=dict)


class LaunchRequest(BaseModel):
    exe: str
    args: str = ""
    cwd: str = ""
    use_proxy: bool = False
    ssl_keylog: bool = True
    follow_children: bool = True
    auto_capture: bool = True


class InjectRequest(BaseModel):
    host: str = ""
    path: str = ""
    method: str = ""
    status: int = 200
    reason: str = "OK"
    body: str = ""
    count: int = Field(default=1, ge=1, le=100)
    immediate: bool = False


class WatchPathRequest(BaseModel):
    path: str


class ScanRequest(BaseModel):
    url: str
    crawl: bool = True
    passive: bool = True
    sqli: bool = True
    xss: bool = True
    lfi: bool = True
    dir_bust: bool = True
    cors: bool = True
    redirect: bool = True
    sensitive: bool = True
    headers: bool = True
    ssl: bool = True
    secrets: bool = True
    jwt: bool = True
    methods: bool = True
    graphql: bool = False
    max_depth: int = 2
    max_urls: int = 120
    max_params: int = 12
    timeout: float = 12.0
    delay: float = 0.1
    use_proxy: bool = True
    verify_ssl: bool = False
    user_agent: str = "ProcNetMon-Pentest/2.0"


class NmapRequest(BaseModel):
    host: str
    ports: str = "top-100"
    service_detect: bool = True
    os_detect: bool = False
    scripts: str = ""
    udp: bool = False
    timeout: int = Field(default=180, ge=10, le=1800)


class AttachNameRequest(BaseModel):
    name: str
    follow_children: bool = True
    auto_capture: bool = True


class FilePathRequest(BaseModel):
    path: str


class MonitorOptionsRequest(BaseModel):
    follow_children: bool = True


class HostRequest(BaseModel):
    host: str


class SessionSaveRequest(BaseModel):
    id: str = ""
    name: str = ""
    pid: int = 0
    proc_path: str = ""
    ports: list[int] = Field(default_factory=list)
    watch_pids: list[int] = Field(default_factory=list)
    rules_snapshot: list[dict] | None = None
    notes: str | None = None
    monitor: dict = Field(default_factory=dict)
    evasion_mode: str = ""


class CasePackRequest(BaseModel):
    name: str = "case"
    notes: str = ""
    session_id: str = ""
    exchange_ids: list[int] = Field(default_factory=list)
    rules: list[dict] | None = None


class ReportHtmlRequest(BaseModel):
    name: str = "engagement"
    notes: str = ""
    session_id: str = ""
    exchange_ids: list[int] = Field(default_factory=list)
    rules: list[dict] | None = None
    include_modified: bool = True


class InterceptorActionRequest(BaseModel):
    action: str = Field(
        description="pause | resume | forward | drop | clear | config | forward_all",
    )
    item_id: str = ""
    edited: str | None = Field(default=None, description="raw HTTP for forward with edits")
    intercept_request: bool | None = None
    intercept_response: bool | None = None
    host_filter: str | None = None
    path_filter: str | None = None


class SystemNetCloseRequest(BaseModel):
    proto: str = "TCP"
    lip: str = ""
    lport: int = 0
    rip: str = ""
    rport: int = Field(default=0, ge=0, le=65535)


class UiSnapshotRequest(BaseModel):
    page: str = ""
    web_tab: str = ""
    url: str = ""
    browser_url: str = ""
    scan_job: str = ""
    scan_summary: str = ""
    scan_status: str = ""
    findings_count: int = 0
    findings_text: str = ""
    nmap_text: str = ""
    nmap_job: str = ""
    nmap_progress: int = 0
    info_text: str = ""
    guest_console: str = ""
    web_logs: str = ""
    help_text: str = ""
    app_logs: str = ""
    global_status: str = ""
    user_actions: list[str] = Field(default_factory=list)
    ts: float = 0.0


