/* page module — shares globals from app.js */

const MONITOR_PRESET_KEY = "pnm.monitorPreset";
const MONITOR_PRESET_PREFS_KEY = "pnm.monitorPresetPrefs";

const MONITOR_PRESETS = {
  game: {
    label: "Игра",
    hint: "Coin Forge OPEN :18100 — слабый API (sync/gain/underpay). MITM proxy ON.",
    launchProxy: true,
    optSslKeylog: true,
    optChildren: true,
    optAutoCapture: true,
    autoStartProxy: true,
    browserMitm: true,
    preferPktmon: false,
    // Bat name under health.game_lab_dir (packaged: resources/stands/game_lab)
    fillBat: "run_open.bat",
  },
  lab: {
    label: "Lab",
    hint: "MITM proxy + CA + SSLKEYLOG — браузер / HTTP-клиенты (не кликер).",
    launchProxy: true,
    optSslKeylog: true,
    optChildren: true,
    optAutoCapture: true,
    autoStartProxy: true,
    browserMitm: true,
    preferPktmon: false,
  },
  protected: {
    label: "Protected",
    hint: "Coin Forge PROTECTED :18101 — сервер не верит клиенту. Сравни обходы с «Игра».",
    launchProxy: true,
    optSslKeylog: true,
    optChildren: true,
    optAutoCapture: true,
    autoStartProxy: true,
    browserMitm: true,
    preferPktmon: false,
    fillBat: "run_protect.bat",
  },
};

function loadMonitorPresetId() {
  try {
    const id = localStorage.getItem(MONITOR_PRESET_KEY) || "lab";
    return MONITOR_PRESETS[id] ? id : "lab";
  } catch {
    return "lab";
  }
}

function _persistMonitorPresetPrefs(presetId, preset) {
  try {
    const prev = JSON.parse(localStorage.getItem(MONITOR_PRESET_PREFS_KEY) || "{}");
    prev[presetId] = { preferPktmon: !!preset.preferPktmon, browserMitm: !!preset.browserMitm };
    localStorage.setItem(MONITOR_PRESET_PREFS_KEY, JSON.stringify(prev));
  } catch {}
}

function applyMonitorPreset(id, opts = {}) {
  const { persist = true, logChange = true, sideEffects = true } = opts;
  const preset = MONITOR_PRESETS[id];
  if (!preset) return;
  state.monitorPreset = id;
  if ($("launchProxy")) $("launchProxy").checked = !!preset.launchProxy;
  if ($("optSslKeylog")) $("optSslKeylog").checked = !!preset.optSslKeylog;
  if ($("optChildren")) {
    $("optChildren").checked = !!preset.optChildren;
    if (sideEffects) api("/api/monitor/options", jsonOpts({ follow_children: $("optChildren").checked })).catch(() => {});
  }
  if ($("optAutoCapture")) $("optAutoCapture").checked = !!preset.optAutoCapture;
  document.querySelectorAll("#monitorPresets .preset-chip").forEach((b) => {
    b.classList.toggle("active", b.dataset.preset === id);
    b.setAttribute("aria-pressed", b.dataset.preset === id ? "true" : "false");
  });
  const hint = $("monitorPresetHint");
  if (hint) hint.textContent = preset.hint || "";
  // Fill launch path only when game_lab stands are present (dev repo or packaged resources)
  if (preset.fillBat && $("launchExe")) {
    const lab = (state.health && state.health.game_lab_dir) || "";
    if (lab) {
      try { localStorage.setItem("pnm.toolRoot", (state.health && state.health.tool_root) || ""); } catch {}
      const full = `${lab}\\${preset.fillBat}`.replace(/\//g, "\\");
      $("launchExe").value = full;
      if ($("launchCwd")) $("launchCwd").value = lab.replace(/\//g, "\\");
      if ($("launchArgs")) $("launchArgs").value = "";
    } else if (logChange) {
      log("Пресет: стенд game_lab не найден (dev: tests/stands/game_lab · pack: resources/stands/game_lab)");
    }
  }
  if (persist) {
    try { localStorage.setItem(MONITOR_PRESET_KEY, id); } catch {}
    _persistMonitorPresetPrefs(id, preset);
  }
  if (logChange) log(`Пресет: ${preset.label}`);
  if (sideEffects && $("browserMitm") && preset.browserMitm !== undefined) {
    const want = !!preset.browserMitm;
    if ($("browserMitm").checked !== want) {
      $("browserMitm").checked = want;
      window.pnm.browserProxy(want, Number($("proxyPort")?.value) || 8888).catch(() => {});
    }
  }
  if (sideEffects && preset.autoStartProxy) maybeAutoStartProxyForPreset().catch(() => {});
}

function _guessToolRoot() {
  try {
    // Climb from launchExe when it already points into game_lab
    const cur = ($("launchExe")?.value || "").replace(/\//g, "\\");
    const m = cur.match(/^(.*)\\(?:tests\\)?stands\\game_lab\\/i);
    if (m) return m[1];
  } catch {}
  try {
    const saved = localStorage.getItem("pnm.toolRoot");
    if (saved) return saved;
  } catch {}
  // No hard-coded machine path — wait for health.tool_root / game_lab_dir
  return "";
}

async function maybeAutoStartProxyForPreset() {
  const preset = MONITOR_PRESETS[state.monitorPreset] || MONITOR_PRESETS.lab;
  if (!preset.autoStartProxy) return;
  await refreshHealth().catch(() => {});
  if (state.health?.proxy) return;
  try {
    await api("/api/proxy/start", jsonOpts({ port: Number($("proxyPort")?.value) || 8888 }));
    await refreshHealth();
    log("Lab: MITM proxy запущен");
  } catch (e) {
    log(`proxy: ${e.message || e}`);
  }
}

function hideMonitorCtxMenu() {
  const menu = $("monitorCtxMenu");
  if (!menu) return;
  menu.hidden = true;
  menu.innerHTML = "";
}

function showMonitorCtxMenu(clientX, clientY, items) {
  const menu = $("monitorCtxMenu");
  if (!menu || !items?.length) return;
  menu.innerHTML = items.map((it, i) => `<li role="menuitem" tabindex="-1" data-idx="${i}">${esc(it.label)}</li>`).join("");
  menu.hidden = false;
  const pad = 8;
  const rect = menu.getBoundingClientRect();
  let x = clientX;
  let y = clientY;
  if (x + rect.width > window.innerWidth - pad) x = window.innerWidth - rect.width - pad;
  if (y + rect.height > window.innerHeight - pad) y = window.innerHeight - rect.height - pad;
  menu.style.left = `${Math.max(pad, x)}px`;
  menu.style.top = `${Math.max(pad, y)}px`;
  menu.querySelectorAll("li").forEach((li) => {
    li.onclick = async (e) => {
      e.stopPropagation();
      const it = items[Number(li.dataset.idx)];
      if (it?.value != null && it.value !== "") {
        await window.pnm.copyText(String(it.value));
        log(`Скопировано: ${it.label}`);
      }
      hideMonitorCtxMenu();
    };
  });
}

function monitorProcCopyItems(forPid = state.pid) {
  const items = [];
  if (forPid) items.push({ label: `PID ${forPid}`, value: forPid });
  const p = state.procList.find((x) => x.pid === forPid);
  if (p?.name) items.push({ label: "Имя процесса", value: p.name });
  if (forPid === state.pid && state.selectedProcPath) items.push({ label: "Путь процесса", value: state.selectedProcPath });
  return items;
}

function monitorConnCopyItems(conn) {
  const c = conn || state.selectedConnection;
  if (!c) return [];
  const items = [];
  if (c.pid || state.pid) items.push({ label: "PID", value: c.pid || state.pid });
  if (c.rip) items.push({ label: "Remote IP", value: c.rip });
  if (c.rport) items.push({ label: "Remote port", value: c.rport });
  if (c.remote) items.push({ label: "Remote endpoint", value: c.remote });
  if (c.local) items.push({ label: "Local", value: c.local });
  return items;
}

function monitorSiteCopyItems(site) {
  const s = site || state.selectedSite;
  if (!s) return [];
  const items = [];
  if (s.host) items.push({ label: "Host", value: s.host });
  if (s.ip) items.push({ label: "IP", value: s.ip });
  if (s.url) items.push({ label: "URL", value: s.url });
  return items;
}

function _bindMonitorContextMenu(root, getItems) {
  if (!root || root._pnmCtx) return;
  root._pnmCtx = true;
  root.addEventListener("contextmenu", (e) => {
    const items = getItems(e);
    if (!items?.length) return;
    e.preventDefault();
    showMonitorCtxMenu(e.clientX, e.clientY, items);
  });
}

function initMonitorUx() {
  if (typeof initMonitorDock === "function") initMonitorDock();
  applyMonitorPreset(loadMonitorPresetId(), { logChange: false, sideEffects: false });
  document.querySelectorAll("#monitorPresets .preset-chip").forEach((btn) => {
    btn.onclick = () => applyMonitorPreset(btn.dataset.preset);
  });
  document.addEventListener("click", (e) => {
    if ($("monitorCtxMenu") && !$("monitorCtxMenu").contains(e.target)) hideMonitorCtxMenu();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") hideMonitorCtxMenu();
  });
  const procTable = document.querySelector("#page-monitor .proc-table");
  if (procTable) {
    _bindMonitorContextMenu(procTable, (e) => {
      const row = e.target.closest("tr[data-pid]");
      if (!row) return [];
      return monitorProcCopyItems(Number(row.dataset.pid));
    });
  }
  const connTable = document.querySelector("#page-monitor .monitor-conn-table");
  if (connTable) {
    _bindMonitorContextMenu(connTable, (e) => {
      const row = e.target.closest("tr[data-index]");
      if (!row) return [];
      const c = state.connections[Number(row.dataset.index)];
      return monitorConnCopyItems(c);
    });
  }
  const siteTable = document.querySelector("#page-monitor #siteRows")?.closest("table");
  if (siteTable) {
    _bindMonitorContextMenu(siteTable, (e) => {
      const row = e.target.closest("tr[data-index]");
      if (!row) return [];
      const s = state.sites[Number(row.dataset.index)];
      return monitorSiteCopyItems(s);
    });
  }
  const overflowAt = (btn, getItems) => {
    if (!btn) return;
    btn.onclick = (e) => {
      e.stopPropagation();
      const items = getItems();
      if (!items.length) return log("Нечего копировать — выберите строку");
      const r = btn.getBoundingClientRect();
      showMonitorCtxMenu(r.left, r.bottom + 4, items);
    };
  };
  overflowAt($("btnProcCopyMenu"), () => monitorProcCopyItems(state.pid));
  overflowAt($("btnConnCopyMenu"), () => monitorConnCopyItems());
  overflowAt($("btnSiteCopyMenu"), () => monitorSiteCopyItems());
  if ($("btnProcExpandAll")) {
    $("btnProcExpandAll").onclick = () => {
      for (const p of state.procList) {
        const hasChild = state.procList.some((c) => c.ppid === p.pid && c.pid !== p.pid);
        if (hasChild) state.procExpanded.add(p.pid);
      }
      _paintProcTree();
    };
  }
  if ($("btnProcCollapseAll")) {
    $("btnProcCollapseAll").onclick = () => {
      state.procExpanded.clear();
      _paintProcTree();
    };
  }
  if (typeof wireSessions === "function") wireSessions();
}

function _procMatches(p, needle) {
  if (!needle) return true;
  return String(p.name).toLowerCase().includes(needle) || String(p.pid).includes(needle);
}

function _buildProcTree(processes, needle) {
  const byPid = new Map();
  for (const p of processes) byPid.set(p.pid, p);

  const children = new Map();
  for (const p of processes) {
    const parentOk = p.ppid !== p.pid && byPid.has(p.ppid);
    const key = parentOk ? p.ppid : 0;
    if (!children.has(key)) children.set(key, []);
    children.get(key).push(p);
  }
  for (const list of children.values()) {
    list.sort((a, b) => String(a.name).localeCompare(String(b.name), undefined, { sensitivity: "base" }) || a.pid - b.pid);
  }

  const matchSet = new Set();
  if (needle) {
    for (const p of processes) {
      if (_procMatches(p, needle)) matchSet.add(p.pid);
    }
    // keep ancestors of matches so the tree path stays visible
    for (const pid of [...matchSet]) {
      let cur = byPid.get(pid);
      const seen = new Set();
      while (cur) {
        if (seen.has(cur.pid)) break;
        seen.add(cur.pid);
        matchSet.add(cur.pid);
        if (!byPid.has(cur.ppid) || cur.ppid === cur.pid) break;
        cur = byPid.get(cur.ppid);
      }
    }
    // auto-expand ancestors while filtering
    for (const pid of matchSet) {
      const p = byPid.get(pid);
      if (!p) continue;
      let cur = p;
      const seen = new Set();
      while (cur && byPid.has(cur.ppid) && cur.ppid !== cur.pid) {
        if (seen.has(cur.pid)) break;
        seen.add(cur.pid);
        state.procExpanded.add(cur.ppid);
        cur = byPid.get(cur.ppid);
      }
    }
  }

  function visibleKids(pid) {
    const kids = children.get(pid) || [];
    if (!needle) return kids;
    return kids.filter((k) => matchSet.has(k.pid));
  }

  const rows = [];
  function walk(pid, depth) {
    for (const p of visibleKids(pid)) {
      const kids = visibleKids(p.pid);
      const hasKids = kids.length > 0;
      const open = hasKids && state.procExpanded.has(p.pid);
      rows.push({ p, depth, hasKids, open, childCount: kids.length });
      if (open) walk(p.pid, depth + 1);
    }
  }
  walk(0, 0);
  return rows;
}

function _renderProcRows(rows) {
  return rows.map(({ p, depth, hasKids, open, childCount }) => {
    const pad = depth * 14;
    const toggle = hasKids
      ? `<button type="button" class="proc-toggle${open ? " open" : ""}" data-toggle-pid="${p.pid}" aria-label="${open ? "Свернуть" : "Развернуть"}" title="${open ? "Свернуть" : "Развернуть"}"><span class="proc-chevron" aria-hidden="true"></span></button>`
      : `<span class="proc-toggle-spacer"></span>`;
    const count = hasKids ? `<span class="proc-count">(${childCount})</span>` : "";
    return `<tr data-pid="${p.pid}" class="${state.pid === p.pid ? "selected" : ""}">
      <td class="proc-pid">${p.pid}</td>
      <td class="proc-name-cell"><div class="proc-name" style="padding-left:${pad}px">${toggle}<span class="proc-label">${esc(p.name)}</span>${count}</div></td>
      <td class="proc-ppid">${p.ppid}</td>
    </tr>`;
  }).join("");
}

function _paintProcTree() {
  const needle = $("processFilter").value.trim().toLowerCase();
  const body = $("processRows");
  body.innerHTML = _renderProcRows(_buildProcTree(state.procList, needle));

  body.querySelectorAll(".proc-toggle").forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      const pid = Number(btn.dataset.togglePid);
      if (state.procExpanded.has(pid)) state.procExpanded.delete(pid);
      else state.procExpanded.add(pid);
      _paintProcTree();
    };
  });

  body.querySelectorAll("tr").forEach((row) => {
    row.onclick = async () => {
      setSelectedRow(body, row);
      state.pid = Number(row.dataset.pid);
      const selected = await api("/api/monitor/select", jsonOpts({ pid: state.pid }));
      state.selectedProcPath = selected.path || "";
      $("selectedPid").textContent = `PID ${state.pid}`;
      $("ipDetails").textContent = JSON.stringify({ pid: selected.pid, path: selected.path, connections: selected.connections.length, evasion: selected.evasion?.mode }, null, 2);
      if (selected.evasion) showEvasion(selected.evasion);
      refreshConnections();
      refreshSites();
      refreshEvasion(false).catch(() => {});
    };
  });
}

async function refreshProcesses() {
  // always fetch full list so parent/child links stay intact while filtering
  const data = await api(`/api/processes`);
  state.procList = data.processes || [];
  _paintProcTree();
}

async function refreshConnections() {
  if (!state.pid) return;
  const data = await api(`/api/connections?pid=${state.pid}`);
  state.connections = data.connections || [];
  const body = $("connectionRows");
  body.innerHTML = state.connections.map((c, i) => `<tr data-index="${i}" data-ip="${esc(c.rip)}"><td>${c.pid || state.pid}</td><td>${esc(c.proto)}</td><td>${esc(c.local)}</td><td>${esc(c.remote)}</td><td>${esc(c.state)}</td><td>${esc(c.svc)}</td></tr>`).join("");
  body.querySelectorAll("tr").forEach((row) => row.onclick = () => {
    setSelectedRow(body, row);
    state.selectedConnection = state.connections[Number(row.dataset.index)];
    if (row.dataset.ip) inspectTarget(row.dataset.ip);
  });
}

async function refreshSites() {
  if (!state.pid) return;
  const data = await api(`/api/sites?pid=${state.pid}`);
  state.sites = data.sites || [];
  const body = $("siteRows");
  body.innerHTML = state.sites.map((s, i) => `<tr data-index="${i}" data-target="${esc(s.host || s.ip)}" data-url="${esc(s.url)}"><td>${esc(s.host)}</td><td>${esc(s.ip)}</td><td>${s.port || ""}</td><td>${esc(s.proto)}</td><td>${esc(s.url)}</td></tr>`).join("");
  body.querySelectorAll("tr").forEach((row) => {
    row.onclick = () => { setSelectedRow(body, row); state.selectedSite = state.sites[Number(row.dataset.index)]; inspectTarget(row.dataset.target); };
    row.ondblclick = () => {
      $("urlInput").value = row.dataset.url;
      selectPage("web");
      go();
    };
  });
}

async function inspectTarget(target) {
  if (!target) return;
  $("ipDetails").textContent = `Loading ${target}…`;
  const info = await api(`/api/ip/info?value=${encodeURIComponent(target)}`);
  $("ipDetails").textContent = JSON.stringify(info, null, 2);
}

async function launchProcess() {
  const exe = $("launchExe").value.trim().replace(/^"|"$/g, "");
  if (!exe) return log("Укажите путь к .exe");
  await maybeAutoStartProxyForPreset();
  try {
    const data = await api("/api/monitor/launch", jsonOpts({
      exe,
      args: $("launchArgs").value,
      cwd: $("launchCwd").value.trim(),
      use_proxy: $("launchProxy").checked,
      ssl_keylog: $("optSslKeylog").checked,
      follow_children: $("optChildren").checked,
      auto_capture: $("optAutoCapture").checked,
    }));
    state.pid = data.pid;
    state.selectedProcPath = data.path || "";
    $("selectedPid").textContent = `PID ${state.pid}`;
    const watch = Array.isArray(data.watch_pids) ? data.watch_pids.join(",") : "";
    const src = data.source && data.source !== data.path ? ` (из ${data.source})` : "";
    log(`Запущен PID ${data.pid}: ${data.path}${src}${watch ? ` watch=[${watch}]` : ""}${data.capture_warning ? ` (capture: ${data.capture_warning})` : ""}`);
    if (MONITOR_PRESETS[state.monitorPreset]?.preferPktmon) log("Игра: при QUIC/pinning используйте Pktmon в панели «Захват».");
    if (data.pid) state.procExpanded.add(data.pid);
    await refreshProcesses();
    await refreshSites();
  } catch (e) {
    log(`Запуск не удался: ${e.message || e}`);
  }
}

async function startCapture() {
  if (!state.pid) return log("Сначала выберите процесс");
  const r = await api("/api/capture/start", jsonOpts({ pid: state.pid }));
  log(r.message || "Capture started");
  refreshHealth();
}

function showEvasion(report) {
  const el = $("evasionBanner");
  if (!el || !report) return;
  const mode = report.mode || "idle";
  const strat = report.strategy || {};
  const help = (report.modes_help && report.modes_help[mode]) || "";
  const signals = (report.signals || []).join("; ");
  el.hidden = false;
  el.dataset.mode = mode;
  el.textContent = [
    `Обход/режим: ${mode}  (confidence ${Math.round((report.confidence || 0) * 100)}%)`,
    help,
    signals ? `Сигналы: ${signals}` : "",
    strat.message || "",
    report.exe?.kind ? `Тип: ${report.exe.kind} — ${report.exe.profile?.reason || ""}` : "",
    report.applied ? `Adapt: ${(report.applied.done || []).join(", ") || "—"}${(report.applied.errors || []).length ? " ERR " + report.applied.errors.join("; ") : ""}` : "",
  ].filter(Boolean).join("\n");
  state.evasion = report;
}

async function refreshEvasion(adapt = false) {
  if (!state.pid && !adapt) {
    const el = $("evasionBanner");
    if (el) el.hidden = true;
    return null;
  }
  const report = await api(`/api/monitor/evasion?adapt=${adapt ? "true" : "false"}`);
  showEvasion(report);
  return report;
}

async function adaptEvasion() {
  if (!state.pid) return log("Сначала выберите процесс");
  const report = await refreshEvasion(true);
  log(`Evasion ${report?.mode}: ${report?.strategy?.message || ""}`);
  if (report?.strategy?.browser_mitm && $("browserMitm") && !$("browserMitm").checked) {
    $("browserMitm").checked = true;
    await window.pnm.browserProxy(true, Number($("proxyPort").value) || 8888);
  }
  refreshHealth();
}
