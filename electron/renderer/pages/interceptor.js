/* MITM intercept hold — queue from HoldQueue via GET/POST /api/proxy/interceptor */

function applyInterceptorConfig(data) {
  state.interceptorPaused = !!data?.paused;
  state.interceptRequest = data?.intercept_request !== false;
  state.interceptResponse = !!data?.intercept_response;
  if ($("chkInterceptRequest")) $("chkInterceptRequest").checked = state.interceptRequest;
  if ($("chkInterceptResponse")) $("chkInterceptResponse").checked = state.interceptResponse;
  if ($("interceptHostFilter") && data?.host_filter != null) {
    $("interceptHostFilter").value = data.host_filter || "";
  }
  if ($("interceptPathFilter") && data?.path_filter != null) {
    $("interceptPathFilter").value = data.path_filter || "";
  }
}

function renderInterceptorQueue(data) {
  const body = $("interceptRows");
  if (!body) return;
  const q = data?.queue || state.interceptorQueue || [];
  state.interceptorQueue = q;
  applyInterceptorConfig(data);
  body.innerHTML = q.map((item) => {
    const id = esc(item.id || "");
    const dir = esc(item.direction || item.dir || "");
    const st = item.status ? String(item.status) : "";
    return `<tr data-id="${id}"><td>${timeText(item.ts)}</td><td>${esc(dir)}</td><td>${esc(item.method || "")}</td><td>${esc(item.host || "")}</td><td>${esc(item.path || "")}</td><td>${esc(st)}</td><td class="mono">${id}</td></tr>`;
  }).join("");
  body.querySelectorAll("tr").forEach((row) => {
    row.onclick = () => {
      setSelectedRow(body, row);
      state.selectedInterceptId = row.dataset.id;
      const item = q.find((x) => (x.id || "") === row.dataset.id);
      if (item && $("interceptRawEditor")) {
        $("interceptRawEditor").value = item.raw_text || "";
      }
    };
  });
  if ($("interceptMeta")) {
    $("interceptMeta").textContent =
      `pause=${state.interceptorPaused} · q=${q.length}` +
      ` · req=${state.interceptRequest ? "on" : "off"} · resp=${state.interceptResponse ? "on" : "off"}`;
  }
}

async function refreshInterceptor() {
  try {
    const data = await api("/api/proxy/interceptor");
    if (Array.isArray(data.queue)) state.interceptorQueue = data.queue;
    renderInterceptorQueue(data);
  } catch { /* proxy may be down */ }
}

async function postInterceptorConfig() {
  const payload = {
    action: "config",
    intercept_request: !!$("chkInterceptRequest")?.checked,
    intercept_response: !!$("chkInterceptResponse")?.checked,
    host_filter: ($("interceptHostFilter")?.value || "").trim(),
    path_filter: ($("interceptPathFilter")?.value || "").trim(),
  };
  const data = await api("/api/proxy/interceptor", jsonOpts(payload));
  renderInterceptorQueue(data);
}

async function interceptorAction(action, extra = {}) {
  const item_id = state.selectedInterceptId || "";
  const edited = (action === "forward" || action === "forward_edited")
    ? ($("interceptRawEditor")?.value ?? undefined)
    : undefined;
  const act = action === "forward_edited" ? "forward" : action;
  const data = await api("/api/proxy/interceptor", jsonOpts({ action: act, item_id, edited, ...extra }));
  applyInterceptorConfig(data);
  if (action === "clear") state.interceptorQueue = [];
  if (item_id && (act === "forward" || action === "drop")) {
    state.interceptorQueue = (state.interceptorQueue || []).filter((x) => (x.id || "") !== item_id);
    if ($("interceptRawEditor")) $("interceptRawEditor").value = "";
  }
  renderInterceptorQueue({ ...data, queue: data.queue || state.interceptorQueue });
  log(`Intercept ${action}${item_id ? " " + item_id : ""}`);
}

function wireInterceptor() {
  if ($("btnInterceptPause")) $("btnInterceptPause").onclick = () => interceptorAction("pause").catch((e) => log(e.message || e));
  if ($("btnInterceptResume")) $("btnInterceptResume").onclick = () => interceptorAction("resume").catch((e) => log(e.message || e));
  if ($("btnInterceptForward")) $("btnInterceptForward").onclick = () => interceptorAction("forward").catch((e) => log(e.message || e));
  if ($("btnInterceptForwardEdited")) {
    $("btnInterceptForwardEdited").onclick = () => interceptorAction("forward_edited").catch((e) => log(e.message || e));
  }
  if ($("btnInterceptDrop")) $("btnInterceptDrop").onclick = () => interceptorAction("drop").catch((e) => log(e.message || e));
  if ($("btnInterceptClear")) $("btnInterceptClear").onclick = () => interceptorAction("clear").catch((e) => log(e.message || e));
  if ($("btnInterceptApplyScope")) {
    $("btnInterceptApplyScope").onclick = () => postInterceptorConfig().catch((e) => log(e.message || e));
  }
  ["chkInterceptRequest", "chkInterceptResponse"].forEach((id) => {
    const el = $(id);
    if (el) el.onchange = () => postInterceptorConfig().catch(() => {});
  });
}