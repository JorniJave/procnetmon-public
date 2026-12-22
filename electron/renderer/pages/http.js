/* page module — shares globals from app.js */

function showHttpBody(text) {
  const el = $("httpText");
  if (el) el.textContent = text || "";
}

function _formatHttpToolsBlock(tools, label) {
  if (!tools) return `${label}: (нет данных)`;
  const encNote = tools.decoded_encoding ? `\n[decoded ${tools.decoded_encoding}; ${tools.body_len}/${tools.raw_len}]` : "";
  return `${label}\n${tools.headers || ""}\n\n${tools.body_text || ""}${encNote}`;
}

function showHttpImagePreview(tools) {
  const wrap = $("httpImageWrap");
  const img = $("httpImage");
  if (!wrap || !img) return;
  const mime = tools?.image?.mime || "";
  const b64 = tools?.body_b64 || "";
  if (mime && b64) {
    img.src = `data:${mime};base64,${b64}`;
    wrap.hidden = false;
  } else {
    img.removeAttribute("src");
    wrap.hidden = true;
  }
}

function httpStatusCode(e) {
  if (e.status != null && e.status !== "") return String(e.status);
  const line = String(e.http || e.info || "");
  const m = line.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
  if (m) return m[1];
  if (String(e.dir || "").includes("C→S") && e.method) return "";
  return "";
}

async function _loadHttpPair(exchangeId, picked) {
  const exNum = Number(exchangeId || 0);
  const reqMeta = $("httpReqMeta");
  const respMeta = $("httpRespMeta");
  const reqText = $("httpReqText");
  const respText = $("httpRespText");
  if (!reqText || !respText) return;

  let reqEv = null;
  let respEv = null;
  if (exNum > 0) {
    try {
      const pair = await api(`/api/http/exchange/${exNum}`);
      reqEv = pair.request;
      respEv = pair.response;
    } catch {
      const rows = state.http.filter((x) => Number(x.exchange_id || 0) === exNum);
      reqEv = rows.find((x) => String(x.dir || "").startsWith("C")) || rows[0];
      respEv = rows.find((x) => String(x.dir || "").startsWith("S"));
    }
  } else if (picked) {
    if (String(picked.dir || "").startsWith("C")) reqEv = picked;
    else respEv = picked;
  }

  if (reqMeta) reqMeta.textContent = reqEv ? `${reqEv.method || "?"} ${reqEv.path || ""}` : "—";
  if (respMeta) respMeta.textContent = respEv ? (httpStatusCode(respEv) || respEv.info || "response") : "—";

  if (reqEv?.event_id) {
    const t = await api(`/api/http/${reqEv.event_id}/tools`);
    reqText.textContent = _formatHttpToolsBlock(t, "Request");
  } else reqText.textContent = "Request: —";

  if (respEv?.event_id) {
    const t = await api(`/api/http/${respEv.event_id}/tools`);
    respText.textContent = _formatHttpToolsBlock(t, "Response");
    showHttpImagePreview(t);
  } else {
    respText.textContent = "Response: (ожидание или только половина пары)";
    showHttpImagePreview(null);
  }
}

function httpEventsQuery() {
  const q = $("httpSearchQ")?.value?.trim() || "";
  const method = $("httpFilterMethod")?.value?.trim() || "";
  const host = $("httpFilterHost")?.value?.trim() || "";
  const status = $("httpFilterStatus")?.value?.trim() || "";
  const regex = $("httpSearchRegex")?.checked ? "1" : "0";
  const p = new URLSearchParams({ limit: String(UI_ROW_CAP) });
  if (q) p.set("q", q);
  if (method) p.set("method", method);
  if (host) p.set("host", host);
  if (status) p.set("status", status);
  if (regex !== "0") p.set("regex", regex);
  return p.toString();
}

async function refreshHttp() {
  const data = await api(`/api/http/events?${httpEventsQuery()}`);
  state.http = data.events || [];
  const body = $("httpRows");
  body.innerHTML = state.http.slice().reverse().map((e) => {
    const st = httpStatusCode(e);
    const host = esc(e.host || e.http_host || "");
    const size = e.length || 0;
    const ex = e.exchange_id ? ` data-ex="${esc(e.exchange_id)}"` : "";
    const exNum = Number(e.exchange_id || 0);
    const marked = exNum > 0 && state.markedExchanges?.has(exNum) ? " marked" : "";
    return `<tr data-id="${esc(e.event_id)}"${ex} class="${marked.trim()}"><td>${timeText(e.ts)}</td><td>${esc(e.method || "")}</td><td>${host}</td><td>${esc(e.path || "")}</td><td class="http-status">${esc(st || "—")}</td><td>${size}</td><td>${esc(e.dir || "")}</td><td>${esc(e.info || "")}</td></tr>`;
  }).join("");
  body.querySelectorAll("tr").forEach((row) => row.onclick = async () => {
    setSelectedRow(body, row);
    const e = state.http.find((item) => item.event_id === row.dataset.id);
    if (!e) return;
    state.selectedHttp = e.event_id;
    state.httpTools = await api(`/api/http/${e.event_id}/tools`);
    const t = state.httpTools;
    showHttpBody(_formatHttpToolsBlock(t, e.dir || "Message"));
    $("httpHex").textContent = t.body_hex || e.payload_hex || "";
    const exchange = e.exchange_id
      ? state.http.filter((x) => x.exchange_id === e.exchange_id)
      : [e];
    $("streamOut").textContent = exchange.map((x) =>
      `--- ${timeText(x.ts)} ${x.dir || ""} ${x.method || ""} ${x.path || ""} ---\n${x.payload_text || x.info || ""}`
    ).join("\n\n");
    await _loadHttpPair(Number(e.exchange_id || row.dataset.ex || 0), e);
  });
}