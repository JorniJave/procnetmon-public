const $ = (id) => document.getElementById(id);
let UI_ROW_CAP = Number(window.pnm?.uiTableLimit || 400);
const NAV_GROUPS = {
  monitor: { label: "Монитор", pages: ["monitor", "systemnet"], default: "monitor" },
  traffic: { label: "Трафик", pages: ["traffic"], default: "traffic" },
  tamper: { label: "Подмена", pages: ["tamper"], default: "tamper" },
  request: { label: "Запрос", pages: ["postman"], default: "postman" },
  files: { label: "Файлы", pages: ["files"], default: "files" },
  more: { label: "Ещё", pages: ["web", "proxy", "agent", "stats", "streams", "logs"], default: "web" },
};
const LAB_PAGES = new Set(NAV_GROUPS.more.pages);
const PAGE_TO_NAV_GROUP = {};
Object.entries(NAV_GROUPS).forEach(([group, cfg]) => {
  cfg.pages.forEach((p) => { PAGE_TO_NAV_GROUP[p] = group; });
});
["packets", "http"].forEach((p) => { PAGE_TO_NAV_GROUP[p] = "traffic"; });
PAGE_TO_NAV_GROUP.rules = "tamper";

const state = { page: "monitor", navLast: {}, trafficTab: "packets", tamperTab: "rules", pid: 0, health: null, connections: [], sites: [], selectedConnection: null, selectedSite: null, selectedProcPath: "", monitorPreset: "lab", packets: [], http: [], watch: [], rules: [], selectedRule: -1, selectedPacket: "", markedPackets: new Set(),
  markedExchanges: new Set(), scanJob: "", lastScanJob: "", pollCount: 0, selectedHttp: "", httpTools: null, urlEditing: false, openFindings: new Set(), scanFindings: [], selectedFindingKey: "", activeWebTab: "info", activeWorkspaceTab: "target", uiSnapshotPath: "", nmapJob: "", nmapPoll: null, userActions: [], findingsHover: false, findingsScrollLock: false, procExpanded: new Set(), procList: [], evasion: null, _lastEvasionAdapt: "", sessions: [], activeSessionId: "", activeSessionName: "", interceptorPaused: false, interceptorQueue: [], selectedInterceptId: "",
  interceptRequest: true, interceptResponse: false, selectedSitemap: null,
  systemNet: [], systemNetSelected: -1, watchExeNote: "" };
window.pnmUiState = state;
const jsonOpts = (body, method = "POST") => ({
  method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
});
const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const timeText = (ts) => ts ? new Date(ts * 1000).toLocaleTimeString() : "";

const NET_ERRORS = {
  "-2": "ошибка операции",
  "-3": "навигация прервана",
  "-100": "TLS handshake не завершён (соединение закрыто)",
  "-101": "соединение сброшено",
  "-102": "соединение отклонено",
  "-105": "DNS: имя не найдено",
  "-106": "нет интернета",
  "-200": "недействительный сертификат",
  "-201": "ошибка сертификата",
};

async function explainLoadFailure(url, errorCode, errorDescription = "") {
  const code = String(errorCode);
  let host = "";
  try { host = new URL(url).hostname; } catch {}
  let extra = "";
  if (host) {
    try {
      const d = await api(`/api/dns/resolve?host=${encodeURIComponent(host)}`);
      if (d.fake_ip_warning) {
        extra = `\nDNS → ${(d.ips || []).join(", ")} — fake-IP VPN/прокси (Clash, sing-box). Отключите VPN или добавьте домен в DIRECT.`;
      } else if (d.ips?.length) {
        extra = `\nDNS: ${d.ips.join(", ")}`;
      }
      if (d.hint && d.fake_ip_warning) extra += `\n${d.hint}`;
    } catch {}
  }
  const base = errorDescription || NET_ERRORS[code] || `код ${code}`;
  return `${base}${extra}`;
}

function log(message) {
  const line = `[${new Date().toLocaleTimeString()}] ${message}\n`;
  $("logOut").textContent += line;
  $("logOut").scrollTop = $("logOut").scrollHeight;
}

async function api(path, options = {}) {
  try { return await window.pnm.api(path, options); }
  catch (error) {
    if (!options.silent) log(`${path}: ${error.message || error}`);
    if (path.startsWith("/api/health")) $("globalStatus").textContent = "ошибка API";
    throw error;
  }
}

function hasLiveWebview() {
  const webview = $("browserWebview");
  return Boolean(webview && typeof webview.loadURL === "function");
}

function layoutBrowser() {
  const page = $("page-web");
  const slot = $("browserSlot");
  const webview = $("browserWebview");
  if (!page || !slot || !webview) return;
  const visible = page.classList.contains("active");
  if (!visible) {
    webview.style.display = "none";
    return;
  }
  webview.style.display = hasLiveWebview() ? "flex" : "block";
  const rect = slot.getBoundingClientRect();
  const w = Math.max(0, Math.floor(rect.width));
  const h = Math.max(0, Math.floor(rect.height));
  if (w < 8 || h < 8) return;
  webview.style.width = `${w}px`;
  webview.style.height = `${h}px`;
}

function syncUrlFromBrowser(url) {
  if (state.urlEditing || !url || url === "about:blank") return;
  $("urlInput").value = url;
}

function navGroupForPage(name) {
  return PAGE_TO_NAV_GROUP[name] || "monitor";
}

function syncAppNav(name) {
  const group = navGroupForPage(name);
  document.querySelectorAll("#appNav button[data-nav-group]").forEach((b) => {
    const on = b.dataset.navGroup === group;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  const cfg = NAV_GROUPS[group];
  const sub = $("appSubNav");
  const showSub = Boolean(sub && cfg && cfg.pages.length > 1);
  if (sub) {
    sub.hidden = !showSub;
    document.body.classList.toggle("has-sub-nav", showSub);
    document.querySelectorAll("#appSubNav .sub-group").forEach((el) => {
      el.hidden = el.dataset.for !== group;
    });
    // Clear ALL sub-tab actives so System Net + Web Lab never both look selected
    document.querySelectorAll("#appSubNav button[data-page]").forEach((b) => {
      const on = !b.closest(".sub-group")?.hidden && b.dataset.page === name;
      b.classList.toggle("active", on);
    });
  }
  document.body.classList.toggle("disclaimer-visible", Boolean($("labDisclaimer") && !$("labDisclaimer").hidden));
}

function renderGlobalStatus(h) {
  const statusEl = $("globalStatus");
  if (!statusEl) return;
  if (!h) {
    statusEl.innerHTML = `<span class="pill off">API…</span>`;
    return;
  }
  const labOn = LAB_PAGES.has(state.page) || Boolean(state.scanJob) || Boolean(state.nmapJob);
  statusEl.innerHTML = [
    `<span class="pill on">API</span>`,
    `<span class="pill ${h.proxy ? "on" : "off"}">PROXY</span>`,
    `<span class="pill ${state.pid ? "on" : "off"}">PID</span>`,
    `<span class="pill ${h.capture || h.pktmon ? "on" : "off"}">CAPTURE</span>`,
    `<span class="pill ${labOn ? "on" : "off"}">LAB</span>`,
  ].join("");
}

function selectPage(name) {
  if (!name) return;
  const alias = (typeof PAGE_ALIASES !== "undefined" && PAGE_ALIASES[name]) || { page: name };
  const page = alias.page;
  if (!document.getElementById(`page-${page}`)) return;
  const prev = state.page;
  state.page = page;
  const group = navGroupForPage(page);
  state.navLast[group] = page;
  if (alias.trafficTab) state.trafficTab = alias.trafficTab;
  if (alias.tamperTab) state.tamperTab = alias.tamperTab;
  document.querySelectorAll("#pages > .page").forEach((p) => {
    const on = p.id === `page-${page}`;
    p.classList.toggle("active", on);
    if (on) p.setAttribute("data-entered", "1");
  });
  syncAppNav(page);
  renderGlobalStatus(state.health);
  requestAnimationFrame(layoutBrowser);
  if (page === "traffic" && typeof selectTrafficTab === "function") {
    selectTrafficTab(alias.trafficTab || state.trafficTab || "packets");
  }
  if (page === "tamper" && typeof selectTamperTab === "function") {
    selectTamperTab(alias.tamperTab || state.tamperTab || "rules");
  }
  if (page === "monitor" && prev !== "monitor") refreshProcesses().catch(() => {});
  if (page === "systemnet") refreshSystemNet().catch(() => {});
  if (page === "stats") refreshStats().catch(() => {});
  if (page === "agent" && window.pnmAgent) window.pnmAgent.refresh().catch(() => {});
  if (page === "web" && state.activeWebTab === "network") refreshNetworkTab().catch(() => {});
}

function setSelectedRow(tbody, row) {
  tbody.querySelectorAll("tr").forEach((tr) => tr.classList.remove("selected"));
  row.classList.add("selected");
}

async function refreshHealth() {
  const h = await api("/api/health");
  state.health = h;
  if (h && h.ui_table_limit) {
    UI_ROW_CAP = Number(h.ui_table_limit) || UI_ROW_CAP;
    if (window.pnmUi) window.pnmUi.UI_ROW_CAP = UI_ROW_CAP;
  }
  state.pid = h.selected_pid || state.pid;
  $("selectedPid").textContent = state.pid ? `PID ${state.pid}` : "PID —";
  renderGlobalStatus(h);
  const brand = $("brandMark");
  const live = Boolean(h.proxy || h.capture || h.pktmon);
  if (brand) brand.classList.toggle("is-live", live);
  const brandLive = $("brandLive");
  if (brandLive) brandLive.classList.toggle("live", live);
  const upstream = h.upstream_proxy ? `\nUpstream CONNECT: ${h.upstream_proxy}` : "\nUpstream: (none)";
  $("proxyMeta").textContent = `Listen: 127.0.0.1:${$("proxyPort").value}   active=${h.proxy_active}${upstream}\nCA: ${h.ca_path}\nSSLKEYLOG (Wireshark decrypt): ${h.sslkeylog}\nPeer certs: %PROGRAMDATA%\\ProcNetMon\\peer_certs\nnpcap: ${h.npcap ? "found" : "missing"}   Wireshark: ${h.wireshark || "missing"}`;
  if ($("upstreamProxy") && h.upstream_proxy && !$("upstreamProxy").value) {
    $("upstreamProxy").value = h.upstream_proxy;
  }
  if ($("nmapStatus")) {
    $("nmapStatus").textContent = h.nmap
      ? `Nmap ${h.nmap_source || "ready"}: ${h.nmap_path}`
      : "Nmap не найден — используется встроенный TCP scanner (запустите ProcNetMon.bat для автоустановки)";
  }
}


window.pnmUi = { state, api, log, esc, selectPage, UI_ROW_CAP, NAV_GROUPS, syncAppNav, renderGlobalStatus };
