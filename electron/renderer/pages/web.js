/* page module — shares globals from app.js */
function currentUrl() { return $("urlInput").value.trim(); }

function guestLog(message) {
  $("guestConsole").textContent += `[${new Date().toLocaleTimeString()}] ${message}\n`;
  $("guestConsole").scrollTop = $("guestConsole").scrollHeight;
}

async function guestAction(action, value = "") {
  return window.pnm.guestTool($("browserWebview").getWebContentsId(), action, value);
}

async function showGuestInfo() {
  $("guestInfo").textContent = JSON.stringify(await guestAction("info"), null, 2);
}

async function go() {
  if (!currentUrl()) return;
  if (!hasLiveWebview()) {
    $("status").textContent = "webview недоступен";
    return;
  }
  recordAction(`Переход: ${currentUrl()}`);
  $("status").textContent = "загрузка…";
  let url = currentUrl();
  if (!/^https?:\/\//i.test(url)) url = `https://${url}`;
  try {
    await $("browserWebview").loadURL(url);
  } catch (error) {
    const msg = String(error.message || error);
    if (msg.includes("ERR_ABORTED") || msg.includes("(-3)")) return;
    $("status").textContent = "ошибка загрузки";
    log(`Браузер: ${await explainLoadFailure(url, -100, msg)}`);
  }
}

async function analyze() {
  const target = currentUrl();
  if (!target) return log("Укажите URL");
  recordAction(`Анализ: ${target}`);
  $("status").textContent = "анализ…";
  selectWebTab("info");
  $("infoOut").textContent = "Запрос анализа…";
  try {
    const r = await api(
      `/api/analyze?url=${encodeURIComponent(target)}&quick=1`,
      { timeoutMs: 35000, silent: true },
    );
    $("infoOut").textContent = r.report || "(пустой отчёт)";
    $("status").textContent = "анализ готов";
  } catch (error) {
    $("status").textContent = "ошибка анализа";
    $("infoOut").textContent = `Ошибка анализа:\n${error.message || error}\n\nПроверьте, что backend отвечает: http://127.0.0.1:8765/api/health`;
    log(`Анализ: ${error.message || error}`);
  }
}

async function startScan() {
  recordAction(`Пентест старт: ${currentUrl()}`);
  $("status").textContent = "сканирование…";
  selectWebTab("pentest");
  selectWorkspaceTab("scanner");
  selectPage("web");
  $("findings").innerHTML = "<p class=\"muted\">Сканирование…</p>";
  const start = await api("/api/scan/start", jsonOpts({
    url: currentUrl(), crawl: $("oCrawl").checked, passive: $("oPassive").checked, sqli: $("oSqli").checked,
    xss: $("oXss").checked, lfi: $("oLfi").checked, dir_bust: $("oDir").checked,
    cors: $("oCors").checked, sensitive: $("oSens").checked, redirect: $("oRedirect").checked,
    headers: $("oHeaders").checked, ssl: $("oSsl").checked,
    max_urls: Number($("scanMaxUrls").value), max_depth: Number($("scanDepth").value),
    max_params: Number($("scanMaxParams").value), delay: Number($("scanDelay").value),
    timeout: Number($("scanTimeout").value), use_proxy: $("oScanProxy").checked,
    verify_ssl: $("oVerifySsl").checked, secrets: $("oSecrets").checked,
    jwt: $("oJwt").checked, methods: $("oMethods").checked, graphql: $("oGraphql").checked,
  }));
  state.scanJob = start.job_id;
  state.lastScanJob = start.job_id;
  state._scanLogSeen = 0;
  const poll = setInterval(async () => {
    try {
      const s = await api(`/api/scan/${start.job_id}`);
      renderFindings(s.findings || []);
      renderLeakIntel();
      const prog = trProgress(s.progress) || trStatus(s.status);
      $("scanSummary").textContent = `${trStatus(s.status)} · ${(s.findings || []).length} ${I18N.ui.findings}${prog ? ` · ${prog}` : ""}`;
      $("status").textContent = prog || trStatus(s.status);
      const logs = s.log || [];
      if (logs.length) {
        const seen = state._scanLogSeen || 0;
        logs.slice(seen).forEach((line) => log(`[скан] ${line}`));
        state._scanLogSeen = logs.length;
      }
      pushUiSnapshot(false);
      if (!["running", "stopping"].includes(s.status)) {
        clearInterval(poll); state.scanJob = ""; log(`Скан ${trStatus(s.status)}: ${(s.findings || []).length} находок`);
        pushUiSnapshot(false);
      }
    } catch { clearInterval(poll); state.scanJob = ""; }
  }, 800);
}

function activeWebTabName() {
  return document.querySelector(".tabs button.active")?.dataset.tab || state.activeWebTab || "info";
}

function findingKey(f) {
  return f.key || `${f.category}|${f.url}|${f.param || ""}|${f.title}|${f.insertion_point || ""}`;
}

function findingHostPath(f) {
  try {
    const u = new URL(f.url);
    return { host: u.hostname, path: u.pathname + u.search };
  } catch {
    return { host: "", path: String(f.url || "").slice(0, 120) };
  }
}

const SENSITIVE_HDR_RE = /^(authorization|cookie|set-cookie|x-api-key|x-auth-token|api-key|proxy-authorization|x-csrf|x-xsrf)/i;
const LEAK_CATEGORIES = new Set(["headers", "cookie", "secrets", "jwt", "disclosure", "sensitive"]);

function parseHeadersBlock(text) {
  const items = [];
  if (!text) return items;
  for (const line of String(text).split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!m) continue;
    const name = m[1];
    const value = m[2].trim();
    if (!SENSITIVE_HDR_RE.test(name) && !/^set-cookie$/i.test(name)) continue;
    items.push({ name, value, source: "capture" });
  }
  return items;
}

function analyzeSetCookie(value) {
  const flags = [];
  const low = value.toLowerCase();
  if (!/;\s*httponly/i.test(value)) flags.push("no HttpOnly");
  if (!/;\s*secure/i.test(value) && /^https:/i.test(currentUrl())) flags.push("no Secure");
  if (/;\s*samesite=/i.test(value)) {
    const m = value.match(/samesite=([^;\s]+)/i);
    if (m && ["none", "lax", "strict"].includes(m[1].toLowerCase())) flags.push(`SameSite=${m[1]}`);
  } else flags.push("no SameSite");
  return flags;
}


function leakItemsFromFindings(list) {
  const out = [];
  (list || []).forEach((f) => {
    if (!LEAK_CATEGORIES.has(String(f.category || "").toLowerCase())) return;
    const t = trFinding(f);
    const { host } = findingHostPath(f);
    const blob = `${f.evidence || ""}\n${f.response_snippet || ""}\n${f.request || ""}`;
    blob.split(/\r?\n/).forEach((line) => {
      const m = line.match(/^(set-cookie|cookie|authorization|x-api-key|[^:]+):\s*(.*)$/i);
      if (!m) return;
      const name = m[1].trim();
      const value = m[2].trim();
      if (!SENSITIVE_HDR_RE.test(name) && !/^set-cookie$/i.test(name) && !/^cookie$/i.test(name)) return;
      const item = { name, value, source: `scan · ${host || t.category_ru}`, flags: [] };
      if (/^set-cookie$/i.test(name)) item.flags = analyzeSetCookie(value);
      out.push(item);
    });
    if (String(f.category).toLowerCase() === "cookie" || /cookie|httponly|secure/i.test(f.title || "")) {
      out.push({
        name: t.title_ru,
        value: (t.evidence_ru || f.evidence || f.title || "").slice(0, 300),
        source: `finding · ${host}`,
        flags: /without HttpOnly/i.test(f.title || "") ? ["no HttpOnly"] : [],
      });
    }
  });
  return out;
}

async function renderLeakIntel() {
  const box = $("leakIntel");
  if (!box) return;
  const fromScan = leakItemsFromFindings(state.scanFindings);
  let fromCapture = [];
  try {
    const data = await api("/api/http/events?limit=120", { silent: true });
    (data.events || []).forEach((e) => {
      const src = `${e.host || e.http_host || ""} · MITM`;
      parseHeadersBlock(e.payload_text || "").forEach((it) => {
        it.source = src;
        if (/^set-cookie$/i.test(it.name)) it.flags = analyzeSetCookie(it.value);
        fromCapture.push(it);
      });
    });
  } catch { /* ignore */ }
  const seen = new Set();
  const merged = [];
  [...fromScan, ...fromCapture].forEach((it) => {
    const k = `${it.name}|${it.value.slice(0, 80)}|${it.source}`;
    if (seen.has(k)) return;
    seen.add(k);
    merged.push(it);
  });
  if (!merged.length) {
    box.innerHTML = "<p class=\"muted\">Пока нет чувствительных заголовков. Включите MITM, походите по сайту или запустите скан с «Заголовки» / passive.</p>";
    return;
  }
  box.innerHTML = merged.slice(0, 40).map((it) => {
    const hint = it.flags?.length ? `<span class="leak-flag">${esc(it.flags.join(", "))}</span>` : "";
    return `<div class="leak-row"><span class="leak-name">${esc(it.name)}</span> <span class="leak-src">${esc(it.source)}</span><code>${esc(it.value.slice(0, 240))}${it.value.length > 240 ? "…" : ""}</code>${hint}</div>`;
  }).join("");
}

function renderSitemapChildren(children, host, depth = 0) {
  return (children || []).map((node) => {
    const label = node.name || "/";
    const leaf = !!node.leaf;
    const path = node.path || "";
    const methods = (node.methods || []).join(", ");
    let html = `<div class="sitemap-node${leaf ? " leaf" : ""}" data-host="${esc(host)}" data-path="${esc(path)}" data-methods="${esc(methods)}" style="padding-left:${depth * 14}px">${esc(label)}${leaf ? ` <span class="hint">${esc(methods)}</span>` : ""}</div>`;
    html += renderSitemapChildren(node.children, host, depth + 1);
    return html;
  }).join("");
}

async function refreshSitemap() {
  const box = $("sitemapTree");
  if (!box) return;
  try {
    const data = await api("/api/sitemap", { silent: true });
    const meta = $("sitemapMeta");
    if (meta) meta.textContent = `${data.paths || 0} paths · ${data.hosts || 0} hosts`;
    const trees = data.tree || [];
    if (!trees.length) {
      box.innerHTML = "<p class=\"muted\">Нет путей — включите MITM и походите по цели.</p>";
      state.selectedSitemap = null;
      return;
    }
    box.innerHTML = trees.map((t) => {
      const host = t.host || "?";
      return `<div class="sitemap-host"><div class="sitemap-host-label">${esc(host)}</div>${renderSitemapChildren(t.children || [], host)}</div>`;
    }).join("");
    box.querySelectorAll(".sitemap-node.leaf").forEach((el) => {
      el.onclick = () => {
        box.querySelectorAll(".sitemap-node").forEach((n) => n.classList.remove("selected"));
        el.classList.add("selected");
        state.selectedSitemap = {
          host: el.dataset.host,
          path: el.dataset.path,
          methods: el.dataset.methods || "GET",
        };
      };
    });
  } catch (e) {
    box.textContent = `Site map: ${e.message || e}`;
  }
}

async function clearSitemap() {
  await api("/api/sitemap", jsonOpts({ action: "clear" }));
  state.selectedSitemap = null;
  await refreshSitemap();
  log("Site map очищен");
}

function sendSitemapToRepeater() {
  const sel = state.selectedSitemap;
  if (!sel?.path) return log("Выберите путь в Site Map");
  const method = (sel.methods || "GET").split(",")[0].trim() || "GET";
  const url = `https://${sel.host}${sel.path.startsWith("/") ? sel.path : `/${sel.path}`}`;
  if ($("repMethod")) $("repMethod").value = method.toUpperCase();
  if ($("repUrl")) $("repUrl").value = url;
  if ($("repHeaders")) $("repHeaders").value = `Host: ${sel.host}`;
  if ($("repBody")) $("repBody").value = "";
  selectWorkspaceTab("repeater");
  recordAction(`Repeater ← sitemap ${url}`);
}

async function refreshOastStatus() {
  try {
    const s = await api("/api/oast/status", { silent: true });
    const badge = $("oastStatusBadge");
    if (badge) badge.textContent = s.running ? `on :${s.port}` : "off";
    return s;
  } catch {
    return null;
  }
}

async function refreshOastHits() {
  const body = $("oastHitRows");
  if (!body) return;
  try {
    const data = await api("/api/oast/hits?limit=120", { silent: true });
    const rows = data.hits || [];
    if (!rows.length) {
      body.innerHTML = "<tr><td colspan=\"5\" class=\"muted\">Пока нет колбэков</td></tr>";
      return;
    }
    body.innerHTML = rows.slice().reverse().map((h) => `<tr>
      <td>${esc(timeText(h.ts))}</td>
      <td>${esc(h.token || "")}</td>
      <td>${esc(h.method || "")}</td>
      <td>${esc(h.path || "")}</td>
      <td>${esc(h.client || "")}</td>
    </tr>`).join("");
  } catch (e) {
    body.innerHTML = `<tr><td colspan="5">${esc(e.message || e)}</td></tr>`;
  }
}

async function oastStart() {
  const r = await api("/api/oast/start", { method: "POST" });
  log(`OAST ${r.running ? "started" : "failed"} :${r.port || "?"}`);
  await refreshOastStatus();
}

async function oastStop() {
  await api("/api/oast/stop", { method: "POST" });
  await refreshOastStatus();
  log("OAST stopped");
}

async function oastNewUrl() {
  const r = await api("/api/oast/new-id", { method: "POST" });
  if ($("oastUrl")) $("oastUrl").value = r.url || "";
  log(`OAST URL: ${r.url || ""}`);
  return r;
}

async function oastCopyUrl() {
  const url = $("oastUrl")?.value?.trim();
  if (!url) return log("Сначала сгенерируйте URL");
  await window.pnm.copyText(url);
  log("OAST URL скопирован");
}

function refreshTargetScope() {
  const urlEl = $("targetUrl");
  const hostEl = $("targetHost");
  if (!urlEl) return;
  let raw = currentUrl();
  if (!/^https?:\/\//i.test(raw)) raw = raw ? `https://${raw}` : "";
  urlEl.textContent = raw || "—";
  try {
    hostEl.textContent = raw ? new URL(raw).hostname : "—";
  } catch {
    hostEl.textContent = "—";
  }
}

function headersMapToText(headers) {
  if (!headers || typeof headers !== "object") return "";
  return Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join("\n");
}

function parseHeaderLines(text) {
  const headers = {};
  String(text || "").split(/\r?\n/).forEach((line) => {
    const i = line.indexOf(":");
    if (i < 1) return;
    headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  });
  return headers;
}

async function loadRepeaterFromNet() {
  const eid = state.selectedNet || state.selectedHttp;
  if (!eid) return log("Выберите запрос во вкладке Network");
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
  $("repMethod").value = (d.method || "GET").toUpperCase();
  $("repUrl").value = d.url || "";
  $("repHeaders").value = headersMapToText(d.headers);
  $("repBody").value = d.body || "";
  selectWorkspaceTab("repeater");
  log("Repeater: загружено из Network");
}

function buildRawHttpFromRepeater() {
  const method = ($("repMethod")?.value || "GET").toUpperCase();
  const url = ($("repUrl")?.value || "").trim();
  const headersText = $("repHeaders")?.value || "";
  const body = $("repBody")?.value || "";
  let path = "/";
  let hostLine = "";
  try {
    const u = new URL(url);
    path = u.pathname + u.search;
    hostLine = `Host: ${u.host}\r\n`;
  } catch {
    path = url || "/";
  }
  const hdrLines = headersText.split(/\r?\n/).filter((l) => l.trim()).map((l) => `${l}\r\n`).join("");
  const head = `${method} ${path} HTTP/1.1\r\n${hostLine}${hdrLines}\r\n`;
  return head + body;
}

function renderIntruderTable(rows, sortKey, sortDir) {
  const body = $("intrRows");
  if (!body) return;
  const list = [...(rows || [])];
  const key = sortKey || "length";
  const dir = sortDir === "asc" ? 1 : -1;
  list.sort((a, b) => {
    const av = a[key];
    const bv = b[key];
    if (typeof av === "number" && typeof bv === "number") return (av - bv) * dir;
    return String(av).localeCompare(String(bv)) * dir;
  });
  body.innerHTML = list.map((r, i) => `<tr>
    <td>${esc(r.position)}</td>
    <td>${esc(r.payload)}</td>
    <td>${esc(r.status_code)}</td>
    <td>${esc(r.length)}</td>
    <td>${esc(r.time_ms)}</td>
    <td>${esc(r.error || "")}</td>
  </tr>`).join("");
  $("intrTable")?.querySelectorAll("th[data-sort]").forEach((th) => {
    th.classList.toggle("sorted-asc", th.dataset.sort === key && sortDir === "asc");
    th.classList.toggle("sorted-desc", th.dataset.sort === key && sortDir !== "asc");
  });
}

async function loadIntruderFromRep() {
  const eid = state.selectedNet || state.selectedHttp;
  if (eid) {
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
    $("repMethod").value = (d.method || "GET").toUpperCase();
    $("repUrl").value = d.url || "";
    $("repHeaders").value = headersMapToText(d.headers);
    $("repBody").value = d.body || "";
  }
  $("intrRaw").value = buildRawHttpFromRepeater();
  selectWorkspaceTab("intruder");
  log("Intruder: загружен черновик запроса");
}

async function startIntruder() {
  const raw = ($("intrRaw")?.value || "").trim();
  if (!raw) return log("Intruder: укажите raw request с §маркерами§");
  if (state.intrPoll) clearInterval(state.intrPoll);
  state.intrSort = state.intrSort || { key: "length", dir: "desc" };
  $("btnIntrStop").disabled = false;
  $("intrProgress").textContent = "Запуск…";
  const start = await api("/api/intruder/start", jsonOpts({
    raw_request: raw,
    payloads: $("intrPayloads")?.value || "",
    encoding: $("intrEncoding")?.value || "none",
    attack: $("intrAttack")?.value || "sniper",
    via_mitm: !!$("intrViaMitm")?.checked,
    delay_ms: Number($("intrDelay")?.value) || 0,
  }));
  state.intruderJob = start.job_id;
  recordAction(`Intruder start: ${start.payloads || 0} payloads`);
  state.intrPoll = setInterval(async () => {
    try {
      const s = await api(`/api/intruder/status?job_id=${encodeURIComponent(state.intruderJob)}&results_tail=500`);
      $("intrProgress").textContent = `${s.done || 0}/${s.total || "?"} • ${s.status || ""}`;
      state.intrLastResults = s.results || [];
      renderIntruderTable(state.intrLastResults, state.intrSort.key, state.intrSort.dir);
      if (!["running", "stopping", "pending"].includes(s.status)) {
        clearInterval(state.intrPoll);
        state.intrPoll = null;
        $("btnIntrStop").disabled = true;
        log(`Intruder ${s.status}: ${s.results_count || s.done || 0} hits`);
      }
    } catch {
      clearInterval(state.intrPoll);
      state.intrPoll = null;
      $("btnIntrStop").disabled = true;
    }
  }, 500);
}

async function stopIntruder() {
  if (!state.intruderJob) return;
  recordAction("Intruder stop");
  await api(`/api/intruder/stop?job_id=${encodeURIComponent(state.intruderJob)}`, { method: "POST" });
  $("intrProgress").textContent = "остановка…";
}

function wireIntruderSort() {
  $("intrTable")?.querySelectorAll("th[data-sort]").forEach((th) => {
    th.onclick = () => {
      state.intrSort = state.intrSort || { key: "length", dir: "desc" };
      const key = th.dataset.sort;
      if (state.intrSort.key === key) {
        state.intrSort.dir = state.intrSort.dir === "asc" ? "desc" : "asc";
      } else {
        state.intrSort = { key, dir: "desc" };
      }
      if (state.intrLastResults?.length) {
        renderIntruderTable(state.intrLastResults, state.intrSort.key, state.intrSort.dir);
      }
    };
  });
}

async function sendRepeater() {
  const url = ($("repUrl")?.value || "").trim();
  if (!url) return log("Repeater: укажите URL");
  $("repResponse").textContent = "Отправка…";
  try {
    const r = await api("/api/httpclient/send", jsonOpts({
      method: ($("repMethod")?.value || "GET").toUpperCase(),
      url,
      headers: parseHeaderLines($("repHeaders")?.value),
      body: $("repBody")?.value || "",
      via_mitm: !!$("browserMitm")?.checked,
    }));
    $("repResponse").textContent = [
      `${r.status} ${r.reason || ""} (${r.elapsed_ms} ms)`,
      "",
      (r.headers && typeof r.headers === "object")
        ? Object.entries(r.headers).map(([k, v]) => `${k}: ${v}`).join("\n")
        : "",
      "",
      (r.body || "").slice(0, 12000),
    ].join("\n");
    recordAction(`Repeater ${r.status} ${url.slice(0, 60)}`);
    renderLeakIntel().catch(() => {});
  } catch (e) {
    $("repResponse").textContent = `Ошибка: ${e.message || e}`;
  }
}

async function refreshWsFrames() {
  const body = $("wsFrameRows");
  const meta = $("wsFrameMeta");
  if (!body) return;
  const after = Number(state.wsAfter || 0);
  const data = await api(`/api/http/ws-frames?after=${after}&limit=400`);
  const frames = data.frames || [];
  if (frames.length) {
  const lastTs = Math.max(...frames.map((f) => Number(f.ts) || 0));
    if (lastTs > after) state.wsAfter = lastTs;
  }
  body.innerHTML = frames.slice().reverse().map((e) => {
    const ts = e.ts ? new Date(e.ts * 1000).toLocaleTimeString() : "";
    const sel = state.selectedWs === e.event_id ? " selected" : "";
    return `<tr data-id="${e.event_id || ""}" class="${sel}">
      <td>${ts}</td><td>${e.dir || ""}</td><td>${e.http_host || e.host || ""}</td>
      <td>${e.path || ""}</td><td>${e.length ?? ""}</td><td>${(e.info || "").replace(/</g, "&lt;")}</td></tr>`;
  }).join("") || `<tr><td colspan="6" class="muted">Нет WS-фреймов — включите MITM и откройте WebSocket.</td></tr>`;
  if (meta) meta.textContent = `${frames.length} фрейм(ов)`;
  body.querySelectorAll("tr[data-id]").forEach((row) => {
    row.onclick = () => {
      state.selectedWs = row.dataset.id;
      body.querySelectorAll("tr").forEach((r) => r.classList.toggle("selected", r === row));
      const ev = frames.find((x) => x.event_id === row.dataset.id) || {};
      const detail = $("wsFrameDetail");
      if (detail) {
        detail.hidden = false;
        const text = typeof ev.payload === "string" ? ev.payload : JSON.stringify(ev.payload || "", null, 0);
        detail.textContent = `${ev.info || ""}\n\n${text}`.slice(0, 12000);
      }
    };
  });
}

function selectWorkspaceTab(wsName) {
  if (!wsName) return;
  const root = $("tab-pentest");
  if (!root) return;
  state.activeWorkspaceTab = wsName;
  root.querySelectorAll(".ws-tabs button[data-ws]").forEach((b) => {
    b.classList.toggle("active", b.dataset.ws === wsName);
  });
  root.querySelectorAll(".ws-panel").forEach((p) => {
    const on = p.id === `ws-${wsName}`;
    p.classList.toggle("active", on);
    p.hidden = !on;
  });
  if (wsName === "target") {
    refreshTargetScope();
    renderLeakIntel().catch(() => {});
    refreshSitemap().catch(() => {});
  }
  if (wsName === "oast") {
    refreshOastStatus().then(() => refreshOastHits());
  }
  if (wsName === "ws") {
    refreshWsFrames().catch(() => {});
  }
  if (wsName === "repeater") {
    const repUrl = $("repUrl");
    if (repUrl && !repUrl.value.trim()) {
      let u = currentUrl();
      if (u && !/^https?:\/\//i.test(u)) u = `https://${u}`;
      repUrl.value = u;
    }
  }
  if (wsName === "intruder" && typeof wireIntruderSort === "function") wireIntruderSort();
  pushUiSnapshot(false);
}

function rememberOpenFindings() {
  if (state.selectedFindingKey) state.openFindings.add(state.selectedFindingKey);
}

function recordAction(text) {
  const line = `[${new Date().toLocaleTimeString()}] ${text}`;
  state.userActions.push(line);
  if (state.userActions.length > 80) state.userActions.shift();
}

function setNmapProgress(pct, text) {
  const bar = $("nmapProgressBar");
  const label = $("nmapProgressText");
  if (bar) bar.style.width = `${Math.max(0, Math.min(100, pct))}%`;
  if (label) label.textContent = text || "";
}

function renderFindingDetail(f) {
  const detail = $("findingDetail");
  if (!detail || !f) {
    if (detail) detail.hidden = true;
    return;
  }
  const t = trFinding(f);
  detail.hidden = false;
  detail.textContent = [
    `[${t.severity_ru}] ${t.category_ru}: ${t.title_ru}`,
    f.url,
    f.param ? `Параметр: ${f.param}` : "",
    f.confidence ? `Confidence: ${f.confidence}` : "",
    f.insertion_point ? `Insertion: ${f.insertion_point}` : "",
    f.payload ? `Payload: ${f.payload}` : "",
    f.evidence ? `Доказательство:\n${t.evidence_ru || f.evidence}` : "",
    f.request ? `Запрос:\n${f.request}` : "",
    f.response_snippet ? `Ответ:\n${f.response_snippet}` : "",
  ].filter(Boolean).join("\n\n");
}

function renderFindings(list, { preserveOpen = true } = {}) {
  const box = $("findings");
  if (!box) return;
  state.scanFindings = list;
  if (preserveOpen) rememberOpenFindings();
  const scrollTop = box.scrollTop;
  const lockScroll = state.findingsHover || state.findingsScrollLock;
  if (!list.length) {
    box.innerHTML = "<p class=\"muted\">Находок пока нет</p>";
    renderFindingDetail(null);
    return;
  }
  const rows = list.map((f) => {
    const t = trFinding(f);
    const key = findingKey(f);
    const { host, path } = findingHostPath(f);
    const ev = (t.evidence_ru || f.evidence || "").replace(/\s+/g, " ").slice(0, 100);
    const conf = f.confidence || "firm";
    const ins = f.insertion_point || "";
    const sel = state.selectedFindingKey === key || state.openFindings.has(key) ? " selected" : "";
    const sev = severityClass(f.severity);
    return `<tr data-key="${esc(key)}" class="sev-${sev}${sel}"><td><span class="sev-pill ${sev}">${esc(t.severity_ru)}</span></td><td>${esc(host)}</td><td class="path-cell" title="${esc(path)}">${esc(path.slice(0, 72))}${path.length > 72 ? "…" : ""}</td><td>${esc(t.category_ru)}</td><td>${esc(t.title_ru)}</td><td>${esc(conf)}</td><td>${esc(ins)}</td><td class="ev-cell" title="${esc(f.evidence || "")}">${esc(ev)}</td></tr>`;
  }).join("");
  box.innerHTML = `<div class="findings-table-wrap"><table class="findings-table"><thead><tr><th>Severity</th><th>Host</th><th>Path</th><th>Категория</th><th>Находка</th><th>Confidence</th><th>Insertion</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  box.querySelectorAll("tbody tr[data-key]").forEach((row) => {
    row.onclick = () => {
      const key = row.dataset.key;
      state.selectedFindingKey = key;
      const f = list.find((x) => findingKey(x) === key);
      box.querySelectorAll("tbody tr").forEach((r) => r.classList.toggle("selected", r.dataset.key === key));
      renderFindingDetail(f);
      if (key) state.openFindings.add(key);
    };
    row.addEventListener("dblclick", () => {
      const f = list.find((x) => findingKey(x) === row.dataset.key);
      if (f?.url) {
        $("urlInput").value = f.url;
        refreshTargetScope();
      }
    });
  });
  const active = list.find((x) => findingKey(x) === state.selectedFindingKey);
  if (active) renderFindingDetail(active);
  else if (!state.selectedFindingKey && list.length) renderFindingDetail(list[0]);
  requestAnimationFrame(() => { if (!lockScroll) box.scrollTop = scrollTop; });
}

function findingsPlainText(list = state.scanFindings) {
  return (list || []).map((f) => {
    const t = trFinding(f);
    const lines = [`[${t.severity_ru}] ${t.category_ru}: ${t.title_ru}`, `URL: ${f.url}`];
    if (f.param) lines.push(`Параметр: ${f.param}`);
    if (f.confidence) lines.push(`Confidence: ${f.confidence}`);
    if (f.insertion_point) lines.push(`Insertion: ${f.insertion_point}`);
    if (f.payload) lines.push(`Payload: ${f.payload}`);
    if (f.evidence) lines.push(`Доказательство: ${t.evidence_ru || f.evidence}`);
    if (f.request) lines.push(`Запрос: ${f.request}`);
    if (f.response_snippet) lines.push(`Ответ: ${f.response_snippet}`);
    return lines.join("\n");
  }).join("\n\n---\n\n");
}

function buildUiSnapshot() {
  const webTab = activeWebTabName();
  return {
    page: state.page,
    web_tab: webTab,
    workspace_tab: state.activeWorkspaceTab || "",
    url: currentUrl(),
    browser_url: (() => { try { return $("browserWebview")?.getURL?.() || ""; } catch { return ""; } })(),
    scan_job: state.scanJob || state.lastScanJob || "",
    scan_summary: $("scanSummary")?.textContent || "",
    scan_status: $("status")?.textContent || "",
    findings_count: state.scanFindings.length,
    findings_text: findingsPlainText(),
    nmap_text: $("nmapOut")?.textContent || "",
    nmap_job: state.nmapJob || "",
    nmap_progress: Number($("nmapProgressBar")?.style.width?.replace("%", "") || 0),
    user_actions: state.userActions.slice(-40),
    info_text: $("infoOut")?.textContent || "",
    guest_console: $("guestConsole")?.textContent || "",
    web_logs: $("logOut")?.textContent || "",
    help_text: $("helpOut")?.textContent || "",
    app_logs: $("appLogOut")?.textContent || "",
    global_status: $("globalStatus")?.textContent || "",
    ts: Date.now() / 1000,
  };
}

async function pushUiSnapshot(copy = false) {
  const snap = buildUiSnapshot();
  try {
    const r = await api("/api/ui/snapshot", jsonOpts(snap));
    state.uiSnapshotPath = r.path || "";
    if (copy) {
      try {
        await window.pnm.copyText(r.text || "");
      } catch (clipErr) {
        log(`Буфер обмена: ${clipErr.message || clipErr}`);
      }
      log(`Снимок для AI сохранён: ${r.path}\nCursor может читать agent_state.json и управлять через POST /api/agent/action`);
      recordAction("Снимок UI для AI");
    }
    return r;
  } catch (error) {
    if (copy) log(`Снимок UI: ${error.message || error}`);
    return null;
  }
}

function severityClass(value) {
  const s = String(value || "").toLowerCase();
  return ["critical", "high", "medium", "low", "info"].includes(s) ? s : "info";
}

async function runNmap() {
  let host;
  try { host = new URL(currentUrl()).hostname; } catch { return log("Неверный URL"); }
  recordAction(`Nmap старт: ${host}`);
  $("status").textContent = "скан портов…";
  selectWebTab("nmap");
  selectPage("web");
  let ports = $("nmapPorts").value;
  if (ports === "custom") ports = $("nmapCustom").value.trim();
  if (state.nmapPoll) clearInterval(state.nmapPoll);
  setNmapProgress(2, "Запуск nmap…");
  $("nmapOut").textContent = "";
  $("btnNmapStop").disabled = false;
  const start = await api("/api/nmap/start", jsonOpts({
    host, ports, service_detect: $("nmapServices").checked, os_detect: $("nmapOs").checked,
    udp: $("nmapUdp").checked, scripts: $("nmapScripts").value, timeout: ports === "all" ? 600 : 240,
  }));
  state.nmapJob = start.job_id;
  state.nmapPoll = setInterval(async () => {
    try {
      const s = await api(`/api/nmap/${start.job_id}`);
      setNmapProgress(s.progress || 0, s.progress_text || trStatus(s.status));
      if (s.stdout) $("nmapOut").textContent = s.report || s.stdout;
      $("status").textContent = s.progress_text || trStatus(s.status);
      pushUiSnapshot(false);
      if (!["running", "stopping"].includes(s.status)) {
        clearInterval(state.nmapPoll); state.nmapPoll = null; state.nmapJob = "";
        $("btnNmapStop").disabled = true;
        setNmapProgress(100, trStatus(s.status));
        log(`Nmap ${trStatus(s.status)}: ${s.ports || 0} портов`);
        recordAction(`Nmap завершён: ${s.ports || 0} портов`);
      }
    } catch {
      clearInterval(state.nmapPoll); state.nmapPoll = null; state.nmapJob = "";
      $("btnNmapStop").disabled = true;
    }
  }, 700);
}

async function stopNmap() {
  if (!state.nmapJob) return;
  recordAction("Nmap остановка");
  await api(`/api/nmap/${state.nmapJob}/stop`, { method: "POST" });
  $("status").textContent = "остановка nmap…";
}

function selectWebTab(tabName) {
  if (!tabName) return;
  const panel = $("panel");
  if (!panel) return;
  panel.querySelectorAll(".tabs button[data-tab]").forEach((x) => x.classList.toggle("active", x.dataset.tab === tabName));
  panel.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x.id === `tab-${tabName}`));
  state.activeWebTab = tabName;
  if (tabName === "network") refreshNetworkTab().catch(() => {});
  if (tabName === "pentest") {
    refreshTargetScope();
    const ws = state.activeWorkspaceTab || "target";
    selectWorkspaceTab(ws);
  }
  pushUiSnapshot(false);
}

window.pushUiSnapshot = pushUiSnapshot;
window.selectWorkspaceTab = selectWorkspaceTab;
window.refreshWsFrames = refreshWsFrames;
