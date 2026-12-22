/* Stage D/E: named sessions → %LOCALAPPDATA%/ProcNetMon/sessions + case-packs */

function monitorSnapshotFromUi() {
  const ports = [];
  for (const c of state.connections || []) {
    const p = Number(c.rport || c.port || 0);
    if (p > 0 && !ports.includes(p)) ports.push(p);
  }
  return {
    pid: state.pid || 0,
    proc_path: state.selectedProcPath || "",
    ports,
    watch_pids: [],
    notes: "",
    monitor: {
      preset: state.monitorPreset || "lab",
      launch_exe: $("launchExe")?.value?.trim() || "",
      launch_args: $("launchArgs")?.value?.trim() || "",
      launch_cwd: $("launchCwd")?.value?.trim() || "",
      launch_proxy: !!$("launchProxy")?.checked,
      ssl_keylog: !!$("optSslKeylog")?.checked,
      follow_children: !!$("optChildren")?.checked,
      auto_capture: !!$("optAutoCapture")?.checked,
    },
    evasion_mode: state.evasion?.mode || "",
  };
}

function applyMonitorSnapshot(mon = {}) {
  if (!mon || typeof mon !== "object") return;
  if (mon.preset && MONITOR_PRESETS[mon.preset]) {
    applyMonitorPreset(mon.preset, { logChange: true, sideEffects: true });
  }
  // Only overwrite when non-empty — empty "" must not wipe preset fillBat paths
  if ($("launchExe") && typeof mon.launch_exe === "string" && mon.launch_exe.trim()) {
    $("launchExe").value = mon.launch_exe;
  }
  if ($("launchArgs") && typeof mon.launch_args === "string") $("launchArgs").value = mon.launch_args;
  if ($("launchCwd") && typeof mon.launch_cwd === "string" && mon.launch_cwd.trim()) {
    $("launchCwd").value = mon.launch_cwd;
  }
  if ($("launchProxy") && mon.launch_proxy != null) $("launchProxy").checked = !!mon.launch_proxy;
  if ($("optSslKeylog") && mon.ssl_keylog != null) $("optSslKeylog").checked = !!mon.ssl_keylog;
  if ($("optChildren") && mon.follow_children != null) {
    $("optChildren").checked = !!mon.follow_children;
    api("/api/monitor/options", jsonOpts({ follow_children: $("optChildren").checked })).catch(() => {});
  }
  if ($("optAutoCapture") && mon.auto_capture != null) $("optAutoCapture").checked = !!mon.auto_capture;
}

function sessionSelectOptions(blankLabel) {
  return ['<option value="">' + esc(blankLabel) + "</option>"].concat(
    (state.sessions || []).map((s) => `<option value="${esc(s.id)}">${esc(s.name)}${s.pid ? ` (pid ${s.pid})` : ""}</option>`),
  );
}

async function refreshSessionList() {
  const sel = $("sessionList");
  if (!sel) return;
  const cur = sel.value;
  const diffCur = $("sessionDiffB")?.value || "";
  const data = await api("/api/sessions");
  state.sessions = data.sessions || [];
  if ($("sessionMeta")) {
    $("sessionMeta").textContent = `sessions: ${data.dir || ""} · case-packs: %LOCALAPPDATA%\\ProcNetMon\\case-packs\\`;
  }
  const opts = sessionSelectOptions("— выберите —");
  sel.innerHTML = opts.join("");
  if (cur && state.sessions.some((s) => s.id === cur)) sel.value = cur;
  const diffSel = $("sessionDiffB");
  if (diffSel) {
    diffSel.innerHTML = sessionSelectOptions("Diff B…").join("");
    if (diffCur && state.sessions.some((s) => s.id === diffCur)) diffSel.value = diffCur;
  }
}

function collectCaseExchangeIds() {
  const ids = new Set(state.markedExchanges || []);
  if (!ids.size && state.selectedHttp) {
    const ev = (state.http || []).find((x) => x.event_id === state.selectedHttp);
    const ex = Number(ev?.exchange_id || 0);
    if (ex > 0) ids.add(ex);
  }
  return [...ids].sort((a, b) => a - b);
}

async function exportCasePack() {
  const nameDefault = state.activeSessionName || (state.pid ? `PID-${state.pid}` : "case");
  const name = prompt("Имя case pack:", nameDefault);
  if (name == null || !name.trim()) return;
  const rulesData = await api("/api/rules");
  const body = {
    name: name.trim(),
    notes: "",
    session_id: state.activeSessionId || $("sessionList")?.value || "",
    exchange_ids: collectCaseExchangeIds(),
    rules: rulesData.rules || [],
  };
  const r = await api("/api/sessions/case-pack", jsonOpts(body));
  log(`Case pack: ${r.zip || ""} → ${r.path || ""} (${body.exchange_ids.length} HTTP)`);
}

function rulesDiffLines(left, right) {
  const a = JSON.stringify(left || [], null, 2).split("\n");
  const b = JSON.stringify(right || [], null, 2).split("\n");
  const max = Math.max(a.length, b.length);
  const out = [`rules A: ${(left || []).length} · rules B: ${(right || []).length}`, ""];
  for (let i = 0; i < max; i++) {
    const la = a[i];
    const lb = b[i];
    if (la === lb) {
      if (la !== undefined) out.push(`  ${la}`);
    } else {
      if (la !== undefined) out.push(`- ${la}`);
      if (lb !== undefined) out.push(`+ ${lb}`);
    }
  }
  if (max <= 2 && (left || []).length === (right || []).length) {
    out.push("", "(stub: line diff of rules_snapshot JSON — identical counts)");
  }
  return out.join("\n");
}

async function diffSessionRules() {
  const idA = $("sessionList")?.value || "";
  const idB = $("sessionDiffB")?.value || "";
  if (!idA || !idB) return log("Выберите сессию A (список) и B (Diff)");
  if (idA === idB) return log("Нужны две разные сессии");
  const [docA, docB] = await Promise.all([api(`/api/sessions/${idA}`), api(`/api/sessions/${idB}`)]);
  const text = rulesDiffLines(docA.rules_snapshot || [], docB.rules_snapshot || []);
  const el = $("sessionDiffOut");
  if (el) {
    el.hidden = false;
    el.textContent = `A: ${docA.name || idA}\nB: ${docB.name || idB}\n\n${text}`;
  }
  log(`Rules diff: ${docA.name || idA} vs ${docB.name || idB}`);
}

async function saveSession() {
  const id = state.activeSessionId || "";
  const nameDefault = state.activeSessionName || (state.pid ? `PID ${state.pid}` : "New session");
  const name = prompt("Имя сессии:", nameDefault);
  if (name == null || !name.trim()) return;
  const rulesData = await api("/api/rules");
  const body = { ...monitorSnapshotFromUi(), id, name: name.trim(), rules_snapshot: rulesData.rules || [] };
  const r = await api("/api/sessions", jsonOpts(body));
  state.activeSessionId = r.session?.id || id;
  state.activeSessionName = r.session?.name || name.trim();
  log(`Session saved: ${r.session?.name} → ${r.path || ""}`);
  await refreshSessionList();
  if ($("sessionList")) $("sessionList").value = state.activeSessionId;
}

async function loadSession() {
  const id = $("sessionList")?.value || state.activeSessionId;
  if (!id) return log("Выберите сессию");
  const r = await api(`/api/sessions/${id}/load?apply_rules=true`, { method: "POST" });
  const doc = r.session || {};
  state.activeSessionId = id;
  state.activeSessionName = doc.name || id;
  /* session notes UI removed — keep field in JSON if present */
  applyMonitorSnapshot(doc.monitor);
  if (r.applied?.rules) await refreshRules();
  if (r.applied?.pid) {
    state.pid = doc.pid || state.pid;
    $("selectedPid").textContent = `PID ${state.pid}`;
    await refreshProcesses();
    await refreshConnections();
    await refreshSites();
  }
  log(`Session loaded: ${doc.name}${r.applied?.errors?.length ? " ERR " + r.applied.errors.join("; ") : ""}`);
}

async function deleteSession() {
  const id = $("sessionList")?.value;
  if (!id) return log("Выберите сессию");
  if (!confirm(`Удалить сессию ${id}?`)) return;
  await api(`/api/sessions/${id}`, { method: "DELETE" });
  if (state.activeSessionId === id) {
    state.activeSessionId = "";
    state.activeSessionName = "";
  }
  await refreshSessionList();
  log(`Session deleted: ${id}`);
}

function newSession() {
  state.activeSessionId = "";
  state.activeSessionName = "";
  if ($("sessionList")) $("sessionList").value = "";
  log("Новая сессия — Save когда готово");
}

function wireSessions() {
  if ($("btnSessionNew")) $("btnSessionNew").onclick = () => newSession();
  if ($("btnSessionSave")) $("btnSessionSave").onclick = () => saveSession().catch((e) => log(e.message || e));
  if ($("btnSessionLoad")) $("btnSessionLoad").onclick = () => loadSession().catch((e) => log(e.message || e));
  if ($("btnSessionDelete")) $("btnSessionDelete").onclick = () => deleteSession().catch((e) => log(e.message || e));
  if ($("btnSessionCasePack")) {
    $("btnSessionCasePack").onclick = () => exportCasePack().catch((e) => log(e.message || e));
  }
  if ($("btnSessionDiff")) {
    $("btnSessionDiff").onclick = () => diffSessionRules().catch((e) => log(e.message || e));
  }
  if ($("sessionList")) {
    $("sessionList").onchange = () => {
      state.activeSessionId = $("sessionList").value;
      const row = (state.sessions || []).find((s) => s.id === state.activeSessionId);
      if (row) state.activeSessionName = row.name;
    };
  }
}