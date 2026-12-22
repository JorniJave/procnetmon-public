/* boot after pages */
function wireNav() {
  document.querySelectorAll("#appNav button[data-nav-group]").forEach((b) => {
    b.onclick = () => {
      const cfg = NAV_GROUPS[b.dataset.navGroup];
      if (!cfg) return;
      selectPage(state.navLast[b.dataset.navGroup] || cfg.default || cfg.pages[0]);
    };
  });
  document.querySelectorAll("#appSubNav button[data-page]").forEach((b) => {
    b.onclick = () => selectPage(b.dataset.page);
  });
  if ($("btnTopLab")) $("btnTopLab").onclick = () => selectPage("web");
}

function wireLabDisclaimer() {
  const box = $("labDisclaimer");
  if (!box) return;
  const key = "pnm.lab_disclaimer.dismissed";
  try {
    if (localStorage.getItem(key) !== "1") box.hidden = false;
  } catch {
    box.hidden = false;
  }
  document.body.classList.toggle("disclaimer-visible", !box.hidden);
  const dismiss = () => {
    box.hidden = true;
    try { localStorage.setItem(key, "1"); } catch { /* */ }
    document.body.classList.remove("disclaimer-visible");
  };
  if ($("btnDisclaimerDismiss")) $("btnDisclaimerDismiss").onclick = dismiss;
  if ($("btnDisclaimerAbout")) {
    $("btnDisclaimerAbout").onclick = () => {
      dismiss();
      selectPage("web");
      const helpBtn = document.querySelector('#panel .tabs button[data-tab="help"]');
      if (helpBtn) helpBtn.click();
    };
  }
}

function wireShellTabs() {
  document.querySelectorAll("#trafficShellTabs button[data-traffic]").forEach((b) => {
    b.onclick = () => {
      selectPage("traffic");
      selectTrafficTab(b.dataset.traffic);
    };
  });
  document.querySelectorAll("#tamperShellTabs button[data-tamper]").forEach((b) => {
    b.onclick = () => {
      selectPage("tamper");
      selectTamperTab(b.dataset.tamper);
    };
  });
  if ($("btnTamperGotoProxy")) $("btnTamperGotoProxy").onclick = () => selectPage("proxy");
}

function wireEvents() {
  wireNav();
  wireLabDisclaimer();
  wireShellTabs();
  if (typeof initMonitorUx === "function") initMonitorUx();
  if (typeof wireInterceptor === "function") wireInterceptor();
  if (typeof wireLabPanel === "function") wireLabPanel();
  if (typeof wireSystemNet === "function") wireSystemNet();
  // ONLY Web Lab panel tabs — never touch Postman .pm-tabs
  document.querySelectorAll("#panel .tabs button[data-tab]").forEach((b) => {
    b.onclick = () => selectWebTab(b.dataset.tab);
  });
  document.querySelectorAll("#tab-pentest .ws-tabs button[data-ws]").forEach((b) => {
    b.onclick = () => selectWorkspaceTab(b.dataset.ws);
  });
  if ($("btnTargetAnalyze")) $("btnTargetAnalyze").onclick = () => { selectWorkspaceTab("target"); analyze(); };
  if ($("btnTargetScan")) $("btnTargetScan").onclick = () => startScan();
  if ($("btnTargetNmap")) $("btnTargetNmap").onclick = () => runNmap();
  if ($("btnLeakRefresh")) $("btnLeakRefresh").onclick = () => renderLeakIntel().catch((e) => log(e.message || e));
  if ($("btnSitemapRefresh")) $("btnSitemapRefresh").onclick = () => refreshSitemap().catch((e) => log(e.message || e));
  if ($("btnSitemapClear")) $("btnSitemapClear").onclick = () => clearSitemap().catch((e) => log(e.message || e));
  if ($("btnSitemapToRepeater")) $("btnSitemapToRepeater").onclick = () => sendSitemapToRepeater();
  if ($("btnOastStart")) $("btnOastStart").onclick = () => oastStart().catch((e) => log(e.message || e));
  if ($("btnOastStop")) $("btnOastStop").onclick = () => oastStop().catch((e) => log(e.message || e));
  if ($("btnOastNewId")) $("btnOastNewId").onclick = () => oastNewUrl().catch((e) => log(e.message || e));
  if ($("btnOastCopyUrl")) $("btnOastCopyUrl").onclick = () => oastCopyUrl().catch((e) => log(e.message || e));
  if ($("btnOastHitsRefresh")) $("btnOastHitsRefresh").onclick = () => refreshOastHits().catch((e) => log(e.message || e));
  if ($("btnOastHitsClear")) $("btnOastHitsClear").onclick = () => api("/api/oast/hits/clear", { method: "POST" }).then(() => refreshOastHits());
  if ($("btnWsRefresh")) $("btnWsRefresh").onclick = () => refreshWsFrames().catch((e) => log(e.message || e));
  if ($("btnWsClearView")) $("btnWsClearView").onclick = () => {
    state.wsAfter = 0;
    state.selectedWs = "";
    const d = $("wsFrameDetail");
    if (d) { d.hidden = true; d.textContent = ""; }
    refreshWsFrames().catch(() => {});
  };
  if ($("btnUpstreamSave")) $("btnUpstreamSave").onclick = () => saveUpstreamProxy().catch((e) => log(e.message || e));
  if ($("btnRepSend")) $("btnRepSend").onclick = () => sendRepeater().catch((e) => log(e.message || e));
  if ($("btnRepFromNet")) $("btnRepFromNet").onclick = () => loadRepeaterFromNet().catch((e) => log(e.message || e));
  if ($("btnRepToApi")) $("btnRepToApi").onclick = () => sendNetToApiClient();
  if ($("btnIntrStart")) $("btnIntrStart").onclick = () => startIntruder().catch((e) => log(e.message || e));
  if ($("btnIntrStop")) $("btnIntrStop").onclick = () => stopIntruder().catch((e) => log(e.message || e));
  if ($("btnIntrFromRep")) $("btnIntrFromRep").onclick = () => loadIntruderFromRep().catch((e) => log(e.message || e));
  $("btnRefreshProcesses").onclick = refreshProcesses; $("processFilter").oninput = refreshProcesses;
  if ($("btnEvasionAdapt")) $("btnEvasionAdapt").onclick = adaptEvasion;
  async function applyLaunchPath(path) {
    if (!path) return;
    $("launchExe").value = path;
    try {
      const prof = await api(`/api/monitor/launch-profile?exe=${encodeURIComponent(path)}`);
      const p = prof.profile || {};
      if ($("launchProxy")) $("launchProxy").checked = !!p.use_proxy;
      if ($("optSslKeylog")) $("optSslKeylog").checked = p.ssl_keylog !== false;
      if ($("optChildren")) $("optChildren").checked = p.follow_children !== false;
      if ($("optAutoCapture")) $("optAutoCapture").checked = p.auto_capture !== false;
      if (prof.source && prof.source !== path) log(`Ярлык → ${prof.source}`);
      log(`Профиль ${prof.kind}: ${p.reason || ""}`);
    } catch (e) { log(`profile: ${e.message || e}`); }
  }
  $("btnChooseExe").onclick = async () => {
    const path = await window.pnm.chooseExe();
    await applyLaunchPath(path);
  };
  const dropOverlay = $("dropOverlay");
  const dropZone = $("launchDropZone") || document.querySelector(".launchbar");
  let dragDepth = 0;
  const showDropOverlay = (on) => {
    if (!dropOverlay) return;
    dropOverlay.hidden = !on;
    dropOverlay.setAttribute("aria-hidden", on ? "false" : "true");
    if (dropZone) dropZone.classList.toggle("drop-hover", on);
  };
  const isFileDrag = (e) => {
    const types = e.dataTransfer?.types;
    if (!types) return false;
    return [...types].includes("Files");
  };
  document.addEventListener("dragenter", (e) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    dragDepth += 1;
    showDropOverlay(true);
  });
  document.addEventListener("dragover", (e) => {
    if (!isFileDrag(e)) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
    showDropOverlay(true);
  });
  document.addEventListener("dragleave", (e) => {
    if (!isFileDrag(e)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) showDropOverlay(false);
  });
  document.addEventListener("drop", async (e) => {
    e.preventDefault();
    dragDepth = 0;
    showDropOverlay(false);
    const file = e.dataTransfer?.files?.[0];
    // Electron 33+: File.path is empty in renderer — use webUtils via preload
    let path = "";
    try {
      if (window.pnm && typeof window.pnm.pathForFile === "function") {
        path = window.pnm.pathForFile(file) || "";
      }
    } catch { /* */ }
    if (!path) path = file?.path || "";
    if (!path) {
      log("Drop: не удалось получить путь файла (Electron). Используй … или вставь путь.");
      return;
    }
    if (!/\.(exe|bat|cmd|lnk)$/i.test(path)) {
      return log(`Drop: нужен .exe / .bat / .cmd / .lnk, получено: ${path}`);
    }
    log(`Drop: ${path}`);
    selectPage("monitor");
    await applyLaunchPath(path);
    if (!e.shiftKey) await launchProcess();
    else log("Shift: путь заполнен, запуск пропущен");
  });
  // Paste path / quoted .lnk into launch field
  if ($("launchExe")) {
    $("launchExe").addEventListener("paste", (e) => {
      const raw = (e.clipboardData?.getData("text") || "").trim();
      if (!raw) return;
      const cleaned = raw.replace(/^["']+|["']+$/g, "").trim();
      if (!cleaned) return;
      e.preventDefault();
      applyLaunchPath(cleaned);
    });
  }
  $("btnLaunch").onclick = launchProcess; $("btnCaptureStart").onclick = startCapture;
  $("btnCaptureStop").onclick = () => api("/api/capture/stop", { method: "POST" }).then(refreshHealth);
  $("optChildren").onchange = () => api("/api/monitor/options", jsonOpts({ follow_children: $("optChildren").checked }));
  $("btnDetach").onclick = async () => {
    try { await api("/api/monitor/detach", { method: "POST" }); } catch {}
    try { await api("/api/capture/stop", { method: "POST" }); } catch {}
    state.pid = 0; state.selectedProcPath = ""; $("selectedPid").textContent = "PID —";
    $("connectionRows").innerHTML = ""; $("siteRows").innerHTML = "";
    refreshHealth();
    log("Слежка отключена");
  };
  $("btnPktmonStart").onclick = () => state.pid && api("/api/pktmon/start", jsonOpts({ pid: state.pid })).then((r) => log(r.message));
  $("btnPktmonStop").onclick = () => api("/api/pktmon/stop", { method: "POST" }).then((r) => log(`${r.message}\n${r.pcapng || ""}`));
  $("btnRefreshSites").onclick = refreshSites;
  $("btnCopyIp").onclick = () => state.selectedConnection && window.pnm.copyText(state.selectedConnection.rip);
  $("btnCopyPort").onclick = () => state.selectedConnection && window.pnm.copyText(state.selectedConnection.rport);
  $("btnCopyEndpoint").onclick = () => state.selectedConnection && window.pnm.copyText(state.selectedConnection.remote);
  $("btnCopyWsFilter").onclick = () => {
    const c = state.selectedConnection; if (!c) return;
    window.pnm.copyText(`ip.addr==${c.rip} && ${String(c.proto).toLowerCase().startsWith("udp") ? "udp" : "tcp"}.port==${c.rport}`);
  };
  $("btnCopySiteUrl").onclick = () => state.selectedSite && window.pnm.copyText(state.selectedSite.url);
  $("btnOpenSite").onclick = () => state.selectedSite && window.pnm.openExternal(state.selectedSite.url);
  $("btnSitePentest").onclick = () => {
    if (!state.selectedSite) return;
    $("urlInput").value = state.selectedSite.url;
    selectPage("web");
    selectWebTab("pentest");
    selectWorkspaceTab("target");
    go();
  };
  $("packetFilter").oninput = refreshPackets;
  $("btnMarkPacket").onclick = () => {
    if (!state.selectedPacket) return;
    if (state.markedPackets.has(state.selectedPacket)) state.markedPackets.delete(state.selectedPacket);
    else state.markedPackets.add(state.selectedPacket);
    refreshPackets();
  };
  $("btnImportPcap").onclick = async () => {
    const path = await window.pnm.choosePcapOpen();
    if (path) { const r = await api("/api/packets/import", jsonOpts({ path })); log(`Imported ${r.packets} packets`); refreshPackets(); }
  };
  $("btnExportPcap").onclick = async () => {
    const path = await window.pnm.choosePcapSave();
    if (path) { const r = await api("/api/packets/export", jsonOpts({ path })); log(`Exported ${r.packets}: ${r.path}`); }
  };
  $("btnWireshark").onclick = () => api("/api/packets/wireshark", { method: "POST" }).then((r) => log(r.ok ? `Wireshark: ${r.path}` : r.message));
  $("btnFollowStream").onclick = async () => {
    const p = state.packets.find((item) => item.packet_id === state.selectedPacket);
    const sid = p?.tcp_stream;
    if (sid == null || sid === "") {
      const listed = await api("/api/packets/streams");
      const first = (listed.streams || [])[0];
      if (!first) return log("Нет TCP streams — захватите трафик или import pcap");
      await loadFollowStream(first.id);
      log(`Follow Stream: tcp.stream ${first.id}`);
      return;
    }
    await loadFollowStream(Number(sid));
    log(`Follow Stream: tcp.stream ${sid}`);
  };
  $("btnClearPackets").onclick = () => api("/api/packets/clear", { method: "POST" }).then(() => {
    $("packetStreamPanel").hidden = true;
    packetStreamCache = null;
    refreshPackets();
  });
  $("btnMarkHttp").onclick = () => {
    if (!state.selectedHttp) return;
    const event = state.http.find((item) => item.event_id === state.selectedHttp);
    const ex = Number(event?.exchange_id || 0);
    if (ex <= 0) return log("Нет exchange_id у выбранной строки HTTP");
    if (state.markedExchanges.has(ex)) state.markedExchanges.delete(ex);
    else state.markedExchanges.add(ex);
    refreshHttp();
  };
  $("btnHttpClear").onclick = async () => {
    await api("/api/http/clear", { method: "POST" });
    state.selectedHttp = "";
    state.http = [];
    const body = $("httpRows");
    if (body) body.innerHTML = "";
    if ($("httpReqText")) $("httpReqText").textContent = "Выберите строку в history";
    if ($("httpRespText")) $("httpRespText").textContent = "Пара по exchange_id";
    if ($("httpText")) $("httpText").textContent = "—";
    if ($("httpHex")) $("httpHex").textContent = "Hex";
    if ($("httpReqMeta")) $("httpReqMeta").textContent = "—";
    if ($("httpRespMeta")) $("httpRespMeta").textContent = "—";
    if ($("httpImageWrap")) $("httpImageWrap").hidden = true;
    if ($("streamOut")) $("streamOut").textContent = "";
    await refreshHttp();
    log("HTTP history cleared");
  };
  if ($("btnNetClear")) {
    $("btnNetClear").onclick = async () => {
      await api("/api/http/clear", { method: "POST" });
      state.selectedHttp = "";
      state.selectedNet = "";
      state.http = [];
      await refreshNetworkTab();
      log("Web Lab network history cleared");
    };
  }
  for (const id of ["httpSearchQ", "httpFilterMethod", "httpFilterHost", "httpFilterStatus"]) {
    const el = $(id);
    if (el) el.oninput = () => refreshHttp();
  }
  const httpRx = $("httpSearchRegex");
  if (httpRx) httpRx.onchange = () => refreshHttp();
  $("btnHttpPretty").onclick = () => state.httpTools && showHttpBody(state.httpTools.body_pretty);
  $("btnHttpRaw").onclick = () => state.httpTools && showHttpBody(`${state.httpTools.headers}\n\n${state.httpTools.body_text}`);
  $("btnHttpCollect").onclick = () => state.httpTools && showHttpBody(state.httpTools.collect_report);
  $("btnHttpProbe").onclick = () => state.httpTools && showHttpBody(state.httpTools.probe_report);
  $("btnHttpImage").onclick = () => {
    if (!state.httpTools) return;
    showHttpBody(state.httpTools.image_report || "Не изображение");
    showHttpImagePreview(state.httpTools);
  };
  $("btnHttpCopyUrl").onclick = () => state.httpTools && window.pnm.copyText(state.httpTools.url);
  $("btnHttpCopyCurl").onclick = () => state.httpTools && window.pnm.copyText(state.httpTools.curl);
  $("btnHttpDns").onclick = () => {
    const event = state.http.find((item) => item.event_id === state.selectedHttp);
    if (!event) return; selectPage("monitor"); inspectTarget(event.host || event.http_host);
  };
  $("btnHttpRule").onclick = () => {
    const event = state.http.find((item) => item.event_id === state.selectedHttp);
    if (!event) return;
    state.rules.push({
      enable: true, name: `HTTP ${event.host || ""}${event.path || ""}`,
      direction: event.dir === "C→S" ? "request" : "response", host: event.host || "",
      path: event.path || "", query: "", method: event.method || "", action: "replace",
      value: "", pattern: "", json_updates: {}, status: 200, reason: "OK", delay_ms: 0,
    });
    state.selectedRule = state.rules.length - 1; loadRuleForm(state.rules[state.selectedRule]);
    renderRuleDrafts(); selectPage("tamper");
  };
  $("btnHttpReplay").onclick = () => state.selectedHttp && api("/api/http/replay", jsonOpts({ event_id: state.selectedHttp, count: 1 })).then((r) => log(`Replay sent: ${r.sent}`));
  if ($("btnHttpToPostman")) $("btnHttpToPostman").onclick = () => sendNetToApiClient();
  $("btnHttpSave").onclick = async () => {
    if (!state.selectedHttp) return;
    const path = await window.pnm.chooseSaveFile("http-body.bin");
    if (path) { const r = await api(`/api/http/${state.selectedHttp}/save`, jsonOpts({ path })); log(`Saved ${r.bytes} bytes: ${r.path}`); }
  };
  $("btnRefreshStats").onclick = refreshStats;
  $("btnProxyStart").onclick = () => api("/api/proxy/start", jsonOpts({
    port: Number($("proxyPort").value),
    upstream_proxy: ($("upstreamProxy")?.value || "").trim(),
  })).then(refreshHealth);
  $("btnProxyStop").onclick = () => api("/api/proxy/stop", { method: "POST" }).then(refreshHealth);
  $("btnInstallCa").onclick = () => api("/api/proxy/install-ca", { method: "POST" }).then((r) => log(r.message || "CA installed"));
  $("btnCheckCa").onclick = () => api("/api/proxy/ca-status").then((r) => log(`CA installed=${r.installed}\n${r.message}`));
  $("btnUninstallCa").onclick = () => api("/api/proxy/uninstall-ca", { method: "POST" }).then((r) => log(r.message));
  $("btnOpenSslKeys").onclick = () => state.health && window.pnm.openExternal(`file:///${state.health.sslkeylog.replace(/\\/g, "/")}`);
  $("btnCopyKeylog").onclick = async () => {
    const data = await api("/api/proxy/tls-secrets");
    const path = data.keylog?.path || state.health?.sslkeylog || "";
    if (path) { await window.pnm.copyText(path); log(`SSLKEYLOG path copied:\n${path}\n${data.keylog?.wireshark_hint || ""}`); }
  };
  $("btnRefreshTlsSecrets").onclick = refreshTlsSecrets;
  $("btnOpenPeerCerts").onclick = async () => {
    const data = await api("/api/proxy/tls-secrets");
    const dir = data.peers_dir || "";
    if (dir) window.pnm.openExternal(`file:///${dir.replace(/\\/g, "/")}`);
  };
  $("btnLeafCert").onclick = () => api("/api/proxy/leaf", jsonOpts({ host: $("leafHost").value.trim() })).then((r) => {
    log(`Leaf cert: ${r.cert}\nKey: ${r.key}`); window.pnm.openExternal(`file:///${r.cert.replace(/\\/g, "/")}`);
  });
  const inject = (immediate) => api("/api/proxy/inject", jsonOpts({
    host: $("injectHost").value, path: $("injectPath").value, method: $("injectMethod").value,
    status: Number($("injectStatus").value) || 200, reason: "OK", body: $("injectBody").value,
    count: 1, immediate,
  })).then((r) => log(`Inject ${r.mode}: ${r.sent ?? r.queued ?? 0}`));
  $("btnInjectQueue").onclick = () => inject(false);
  $("btnInjectNow").onclick = () => inject(true);
  $("btnRulesReload").onclick = () => api("/api/rules/reload", { method: "POST" }).then(refreshRules);
  $("btnRulesDisable").onclick = () => api("/api/rules/disable-all", { method: "POST" }).then(refreshRules);
  $("btnRulesResetHits").onclick = () => api("/api/rules/reset-hits", { method: "POST" }).then(refreshRules);
  $("btnRulesSave").onclick = saveRules;
  $("btnRuleAdd").onclick = () => {
    state.rules.push({ enable: true, name: "new rule", direction: "response", host: "", path: "", query: "", method: "", action: "replace", value: "", pattern: "", json_updates: {}, status: 200, reason: "OK", delay_ms: 0 });
    state.selectedRule = state.rules.length - 1; loadRuleForm(state.rules[state.selectedRule]); renderRuleDrafts();
  };
  $("btnRuleApply").onclick = () => {
    if (state.selectedRule < 0) state.selectedRule = state.rules.length;
    state.rules[state.selectedRule] = ruleFromForm(); renderRuleDrafts();
  };
  $("btnRuleDelete").onclick = async () => {
    if (state.selectedRule < 0) return;
    const name = state.rules[state.selectedRule]?.name || `#${state.selectedRule + 1}`;
    if (!confirm(`Удалить правило «${name}» и сохранить на диск?`)) return;
    state.rules.splice(state.selectedRule, 1);
    state.selectedRule = -1;
    renderRuleDrafts();
    await saveRules();
  };
  $("btnRuleToggle").onclick = () => {
    if (state.selectedRule < 0) return; state.rules[state.selectedRule].enable = !state.rules[state.selectedRule].enable; renderRuleDrafts();
  };
  $("btnRuleUp").onclick = () => {
    const i = state.selectedRule; if (i <= 0) return; [state.rules[i - 1], state.rules[i]] = [state.rules[i], state.rules[i - 1]]; state.selectedRule--; renderRuleDrafts();
  };
  $("btnRuleDown").onclick = () => {
    const i = state.selectedRule; if (i < 0 || i >= state.rules.length - 1) return; [state.rules[i + 1], state.rules[i]] = [state.rules[i], state.rules[i + 1]]; state.selectedRule++; renderRuleDrafts();
  };
  $("btnChooseWatch").onclick = async () => { const path = await window.pnm.chooseDirectory(); if (path) $("watchPath").value = path; };
  $("btnWatchAdd").onclick = () => api("/api/watch/add", jsonOpts({ path: $("watchPath").value.trim() })).then(refreshWatch);
  $("btnWatchPresets").onclick = () => api("/api/watch/presets", { method: "POST" }).then(refreshWatch);
  $("btnWatchRegistry").onclick = () => api("/api/watch/add-reg", jsonOpts({ path: $("watchRegistry").value.trim() })).then(refreshWatch);
  $("btnWatchStart").onclick = () => api("/api/watch/start", { method: "POST" }).then(refreshWatch);
  $("btnWatchStop").onclick = () => api("/api/watch/stop", { method: "POST" }).then(refreshWatch);
  if ($("btnWatchExeStart")) {
    $("btnWatchExeStart").onclick = () => api("/api/watch/exe/start", { method: "POST" })
      .then((r) => { log(r.message || (r.ok ? "EXE ETW started" : "EXE ETW")); return refreshWatch(); });
  }
  if ($("btnNetRefresh")) $("btnNetRefresh").onclick = () => refreshNetworkTab();
  if ($("btnNetToApi")) $("btnNetToApi").onclick = () => sendNetToApiClient();
  if ($("btnNetResend")) $("btnNetResend").onclick = () => resendNetRequest().catch((e) => log(e.message || e));
  if ($("netFilter")) $("netFilter").oninput = () => refreshNetworkTab();
  if ($("netOnlyBrowser")) $("netOnlyBrowser").onchange = () => refreshNetworkTab();
  if ($("netMode")) $("netMode").onchange = () => refreshNetworkTab();
  if ($("netReqOnly")) $("netReqOnly").onchange = () => refreshNetworkTab();
  const webview = $("browserWebview");
  const urlInput = $("urlInput");
  $("btnGo").onclick = go;
  urlInput.addEventListener("focus", () => { state.urlEditing = true; });
  urlInput.addEventListener("blur", () => { state.urlEditing = false; });
  urlInput.addEventListener("mousedown", (e) => { e.stopPropagation(); urlInput.focus(); });
  urlInput.addEventListener("keydown", (e) => {
    e.stopPropagation();
    if (e.key === "Enter") { e.preventDefault(); go(); }
  });
  $("btnBack").onclick = () => webview.canGoBack() && webview.goBack();
  $("btnFwd").onclick = () => webview.canGoForward() && webview.goForward();
  $("btnReload").onclick = () => webview.reload();
  $("btnDev").onclick = () => { selectWebTab("devtools"); showGuestInfo(); };
  $("btnExt").onclick = () => window.pnm.openExternal(currentUrl());
  $("browserMitm").onchange = async () => {
    await window.pnm.browserProxy($("browserMitm").checked, Number($("proxyPort").value) || 8888);
    log(`Browser MITM ${$("browserMitm").checked ? "ВКЛ" : "ВЫКЛ"}`);
  };
  $("browserIgnoreCert").onchange = async () => {
    await window.pnm.browserIgnoreCert($("browserIgnoreCert").checked);
    log(`Игнор. TLS в браузере: ${$("browserIgnoreCert").checked ? "ВКЛ" : "ВЫКЛ"}`);
  };
  $("btnAnalyze").onclick = analyze; $("btnScan").onclick = startScan;
  $("btnScanStop").onclick = () => state.scanJob && api(`/api/scan/${state.scanJob}/stop`, { method: "POST" });
  $("btnNmap").onclick = runNmap;
  $("btnNmapRunFull").onclick = runNmap;
  $("btnNmapStop").onclick = stopNmap;
  $("btnCopyForAi").onclick = () => pushUiSnapshot(true);
  $("btnExpandFindings").onclick = () => {
    state.scanFindings.forEach((f) => state.openFindings.add(findingKey(f)));
    if (state.scanFindings[0]) state.selectedFindingKey = findingKey(state.scanFindings[0]);
    renderFindings(state.scanFindings, { preserveOpen: false });
    recordAction("Развернуть все находки");
  };
  $("btnCollapseFindings").onclick = () => {
    state.openFindings.clear();
    state.selectedFindingKey = "";
    const det = $("findingDetail");
    if (det) det.hidden = true;
    renderFindings(state.scanFindings, { preserveOpen: false });
    recordAction("Свернуть все находки");
  };
  const findingsBox = $("findings");
  if (findingsBox) {
    findingsBox.addEventListener("mouseenter", () => { state.findingsHover = true; });
    findingsBox.addEventListener("mouseleave", () => { state.findingsHover = false; state.findingsScrollLock = false; });
    findingsBox.addEventListener("wheel", (e) => { e.stopPropagation(); state.findingsScrollLock = true; }, { passive: true });
  }
  const pentestTab = $("tab-pentest");
  if (pentestTab) {
    pentestTab.addEventListener("wheel", (e) => {
      const box = $("findings");
      if (!box || !e.target.closest("#findings")) return;
      e.stopPropagation();
    }, { passive: true });
  }
  $("btnExportScan").onclick = async () => {
    if (!state.lastScanJob) return log("No scan to export");
    const r = await api(`/api/scan/${state.lastScanJob}/export`, { method: "POST" });
    log(`Scan report: ${r.path}`);
  };
  $("btnExportScanHtml").onclick = async () => {
    if (!state.lastScanJob) return log("No scan to export");
    const r = await api(`/api/scan/${state.lastScanJob}/export/html`, { method: "POST" });
    log(`HTML report: ${r.path}`);
    window.pnm.openExternal(`file:///${r.path.replace(/\\/g, "/")}`);
  };
  window.addEventListener("resize", () => requestAnimationFrame(layoutBrowser));
  window.pnm.onRequestBrowserLayout(() => requestAnimationFrame(layoutBrowser));
  window.pnm.onBrowserCommand((command) => {
    if (command.action === "go") webview.loadURL(command.url);
    if (command.action === "back" && webview.canGoBack()) webview.goBack();
    if (command.action === "forward" && webview.canGoForward()) webview.goForward();
    if (command.action === "reload") webview.reload();
    if (command.action === "devtools") webview.openDevTools();
  });
  webview.addEventListener("did-start-loading", () => { $("status").textContent = "загрузка…"; });
  webview.addEventListener("did-stop-loading", () => { $("status").textContent = "готово"; guestLog(`Загружено ${webview.getURL()}`); });
  webview.addEventListener("did-navigate", (event) => { syncUrlFromBrowser(event.url); guestLog(`Переход ${event.url}`); });
  webview.addEventListener("did-navigate-in-page", (event) => { syncUrlFromBrowser(event.url); });
  webview.addEventListener("page-title-updated", (event) => guestLog(`Title: ${event.title}`));
  webview.addEventListener("console-message", (event) => guestLog(`[console:${event.level}] ${event.message} (${event.sourceId}:${event.line})`));
  webview.addEventListener("did-fail-load", async (event) => {
    if (event.errorCode === -3 || !event.isMainFrame) return;
    const url = event.validatedURL || currentUrl();
    $("status").textContent = "ошибка загрузки";
    log(`Браузер: ${await explainLoadFailure(url, event.errorCode, event.errorDescription)}`);
  });
  window.pnm.onBrowserUrl((url) => { syncUrlFromBrowser(url); });
  window.pnm.onBrowserError((message) => { $("status").textContent = "ошибка браузера"; log(message); });
  window.pnm.onApiState((s) => { if (!s.ok) $("globalStatus").textContent = s.message || "API недоступен"; });
  $("btnGuestInfo").onclick = showGuestInfo;
  $("btnGuestReloadHard").onclick = () => guestAction("reload-ignore-cache");
  $("btnGuestClearCache").onclick = () => guestAction("clear-cache").then(() => guestLog("Cache cleared"));
  $("btnGuestClearStorage").onclick = () => guestAction("clear-storage").then(() => guestLog("Cookies/storage cleared"));
  $("btnGuestNativeTools").onclick = () => guestAction("open-devtools");
  $("btnGuestExec").onclick = async () => {
    try {
      const result = await guestAction("execute", $("guestJs").value);
      guestLog(`> ${$("guestJs").value}\n${JSON.stringify(result, null, 2)}`);
    } catch (error) { guestLog(`JS error: ${error.message || error}`); }
  };
  $("btnCopyLogs").onclick = () => window.pnm.copyText($("appLogOut").textContent);
  $("btnExportLogs").onclick = async () => {
    const path = await window.pnm.chooseSaveFile("procnetmon.log");
    if (path) { const r = await api("/api/logs/export", jsonOpts({ path })); log(`Log exported: ${r.path}`); }
  };
}

async function consumePendingBrowserUrl() {
  try {
    const st = await api("/api/agent/state", { silent: true });
    const url = st && st.pending_browser_url;
    if (!url) return;
    await api("/api/agent/action", jsonOpts({ action: "browser_clear" }));
    $("urlInput").value = url;
    selectPage("web");
    if (hasLiveWebview()) await go();
  } catch {}
}

async function poll() {
  if (document.hidden) return;
  try {
    state.pollCount += 1;
    await refreshHealth();
    if (state.pollCount % 2 === 0) await consumePendingBrowserUrl();
    if (state.page === "systemnet") await refreshSystemNet();
    if (state.page === "monitor") {
      await refreshConnections();
      if (state.pollCount % 3 === 0) await refreshSites();
      if (state.pid && state.pollCount % 4 === 0) {
        // auto-detect bypass; adapt only when clearly broken (not on every poll)
        const rep = await refreshEvasion(false);
        if (rep && ["proxy_ignored", "tls_reject", "quic_udp", "opaque_tls"].includes(rep.mode)) {
          if (!state._lastEvasionAdapt || state._lastEvasionAdapt !== rep.mode) {
            state._lastEvasionAdapt = rep.mode;
            await refreshEvasion(true);
          }
        }
      }
    }
    if (state.page === "traffic") {
      if (state.trafficTab === "http") await refreshHttp();
      else await refreshPackets();
    }
    if (state.page === "web" && state.activeWebTab === "network") await refreshNetworkTab();
    if (
      state.page === "web" && state.activeWebTab === "pentest"
      && state.activeWorkspaceTab === "ws" && $("wsAutoRefresh")?.checked
    ) {
      await refreshWsFrames();
    }
    if (state.page === "proxy") await refreshProxy();
    if (state.page === "tamper" && state.tamperTab === "intercept") await refreshInterceptor();
    if (state.page === "monitor" && state.pollCount % 6 === 0 && typeof refreshSessionList === "function") {
      await refreshSessionList().catch(() => {});
    }
    if (state.page === "files") await refreshWatch();
    if (state.page === "logs") await refreshAppLogs();
  } catch {}
}

async function init() {
  wireEvents();
  syncAppNav(state.page);
  if (window.pnmHttpClient) window.pnmHttpClient.init();
  if (window.pnmAgent) window.pnmAgent.init();
  window.pushUiSnapshot = pushUiSnapshot;
  await refreshHealth();
  // Preset chips run in wireEvents before health — refill launchExe now that tool_root exists
  if (typeof applyMonitorPreset === "function" && typeof loadMonitorPresetId === "function") {
    applyMonitorPreset(loadMonitorPresetId(), { logChange: false, sideEffects: false, persist: false });
  }
  if (typeof loadProxyConfig === "function") await loadProxyConfig().catch(() => {});
  await refreshProcesses();
  await refreshRules();
  if (typeof refreshSessionList === "function") await refreshSessionList().catch(() => {});
  if ($("browserIgnoreCert")) await window.pnm.browserIgnoreCert($("browserIgnoreCert").checked);
  // Built-in browser: MITM TLS on by default → sites decrypt via Lab CA + keylog
  if ($("browserMitm") && $("browserMitm").checked) {
    try {
      await window.pnm.browserProxy(true, Number($("proxyPort").value) || 8888);
      log("Web Lab: MITM TLS включён для встроенного браузера");
    } catch (e) { log(`browser MITM: ${e.message || e}`); }
  }
  const help = await api("/api/help");
  $("helpOut").textContent = help.text || "";
  if (hasLiveWebview()) await go();
  else $("status").textContent = "готово";
  setInterval(poll, 2000);
  setInterval(() => { if (!document.hidden) pushUiSnapshot(false); }, 8000);
  layoutBrowser();
  pushUiSnapshot(false);
}
init();

