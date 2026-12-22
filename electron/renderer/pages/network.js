/* page module — shares globals from app.js */
function currentBrowserHost() {
  try {
    const u = ($("urlInput")?.value || "").trim();
    if (!u) return "";
    return new URL(/^https?:\/\//i.test(u) ? u : `https://${u}`).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function netPathOf(e) {
  return String(e.path || e.info || "").split(/\s+/)[0] || "";
}

function isStaticAssetPath(path) {
  const p = String(path || "").split("?")[0].toLowerCase();
  if (!p) return true;
  if (p === "/" || p === "/index.html") return true;
  if (/\/fonts\//.test(p)) return true;
  return /\.(css|js|mjs|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|otf|eot|mp3|mp4|webm|wasm|html?)$/i.test(p);
}

function isApiPath(path) {
  const p = String(path || "").toLowerCase();
  return p.includes("/api/");
}

async function refreshNetworkTab() {
  if (!$("netRows")) return;
  const data = await api(`/api/http/events?limit=${UI_ROW_CAP}`);
  const reqOnly = $("netReqOnly")?.checked !== false;
  let all = (data.events || []).filter((e) => {
    if (e.method === "CONNECT") return false;
    const dir = String(e.dir || "");
    if (reqOnly && (dir.includes("S→C") || dir.includes("S->C"))) return false;
    if (!e.method && !e.path) return false;
    return true;
  });
  const mode = $("netMode")?.value || "api";
  if (mode === "api") all = all.filter((e) => isApiPath(netPathOf(e) || e.path));
  else if (mode === "xhr") all = all.filter((e) => !isStaticAssetPath(netPathOf(e) || e.path));

  const host = currentBrowserHost();
  const only = $("netOnlyBrowser")?.checked;
  const q = ($("netFilter")?.value || "").trim().toLowerCase();
  let rows = all;
  if (only && host) rows = rows.filter((e) => String(e.host || e.http_host || "").toLowerCase().includes(host));
  if (q) {
    rows = rows.filter((e) =>
      `${e.method || ""} ${e.host || ""} ${e.path || ""} ${e.info || ""}`.toLowerCase().includes(q)
    );
  }
  state.netEvents = rows;
  const body = $("netRows");
  const emptyHint = mode === "api"
    ? "Нет /api/* запросов. Включите MITM и выполните действие на сайте слева."
    : "Нет запросов. Включите MITM → откройте сайт слева.";
  body.innerHTML = rows.slice().reverse().map((e) =>
    `<tr data-id="${esc(e.event_id)}" class="${String(e.method || "").toUpperCase() === "POST" ? "net-post" : ""}"><td>${timeText(e.ts)}</td><td>${esc(e.method || "")}</td><td>${esc(e.host || e.http_host || "")}</td><td>${esc(e.path || "")}</td><td>${e.length || 0}</td><td>${esc(e.info || "")}</td></tr>`
  ).join("") || `<tr><td colspan="6" class="muted">${emptyHint}</td></tr>`;
  body.querySelectorAll("tr[data-id]").forEach((row) => {
    row.onclick = () => {
      setSelectedRow(body, row);
      state.selectedNet = row.dataset.id;
      state.selectedHttp = row.dataset.id;
      const e = rows.find((x) => x.event_id === row.dataset.id);
      if (!e) return;
      $("netPreview").textContent = [
        `${e.method || ""} ${e.host || ""}${e.path || ""}`,
        e.info || "",
        "",
        "→ API Client — подставит Method / URL / Headers / Body",
        "",
        (e.payload_text || "").slice(0, 8000) || "(тело подтянется с сервера при переносе в API Client)",
      ].join("\n");
    };
  });
}

async function sendNetToApiClient() {
  const eid = state.selectedNet || state.selectedHttp;
  if (!eid) return log("Сначала выберите запрос в Network");
  state.selectedHttp = eid;
  const hint = (state.netEvents || state.http || []).find((e) => e.event_id === eid) || {};
  selectPage("postman");
  try {
    if (window.pnmHttpClient?.loadFromEventId) {
      await window.pnmHttpClient.loadFromEventId(eid, hint);
    } else {
      await new Promise((r) => setTimeout(r, 80));
      $("btnPmFromHttp")?.click();
    }
    log("Запрос в API Client — правьте Body/Headers и Send (или Clear для пустого)");
  } catch (e) {
    log(String(e.message || e));
  }
}

async function resendNetRequest() {
  const eid = state.selectedNet || state.selectedHttp;
  if (!eid) return log("Выберите запрос");
  const ev = (state.netEvents || state.http || []).find((e) => e.event_id === eid) || {};
  const draft = await api("/api/httpclient/from-event", jsonOpts({
    event_id: eid,
    host: ev.host || ev.http_host || "",
    path: ev.path || "/",
    method: ev.method || "GET",
    port: ev.port || 0,
    proto: ev.proto || "",
    payload_text: ev.payload_text || "",
  }));
  const d = draft.draft || {};
  const r = await api("/api/httpclient/send", jsonOpts({
    method: d.method || "GET",
    url: d.url,
    headers: d.headers || {},
    body: d.body || "",
    via_mitm: !!$("browserMitm")?.checked,
  }));
  $("netPreview").textContent = `Resend → ${r.status} ${r.reason || ""} (${r.elapsed_ms} ms)\n\n${(r.body || "").slice(0, 4000)}`;
  log(`Resend ${d.method} ${d.url} → ${r.status}`);
}

