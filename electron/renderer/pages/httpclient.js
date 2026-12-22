/* Built-in API Client (Postman-like) */
(function () {
  const $ = (id) => document.getElementById(id);
  const store = { collections: [], environments: [] };
  let abortRun = false;
  let running = false;
  const CONSOLE_MAX = 400_000;

  function parseHeaders() {
    try {
      const v = JSON.parse($("pmHeaders").value || "{}");
      return typeof v === "object" && v && !Array.isArray(v) ? v : {};
    } catch {
      return {};
    }
  }

  function nowStamp() {
    const d = new Date();
    return d.toLocaleTimeString("ru-RU", { hour12: false }) +
      "." + String(d.getMilliseconds()).padStart(3, "0");
  }

  function setMeta(text) {
    if ($("pmMeta")) $("pmMeta").textContent = text || "—";
  }

  function clearConsole() {
    if ($("pmResponse")) $("pmResponse").textContent = "";
  }

  function appendConsole(text, scroll = true) {
    const el = $("pmResponse");
    if (!el) return;
    const chunk = String(text ?? "");
    let next = (el.textContent || "") + (el.textContent ? "\n" : "") + chunk;
    if (next.length > CONSOLE_MAX) {
      next = "…(обрезано)\n" + next.slice(-CONSOLE_MAX);
    }
    el.textContent = next;
    if (scroll) el.scrollTop = el.scrollHeight;
  }

  function formatResponse(r, body) {
    const url = r.url || body?.url || "";
    return [
      `URL: ${url}`,
      `Status: ${r.status ?? "?"} ${r.reason || ""}`,
      `Time: ${r.elapsed_ms ?? "?"} ms · ${r.engine || ""}`,
      "",
      "--- headers ---",
      JSON.stringify(r.headers || {}, null, 2),
      "",
      "--- body ---",
      (r.body || r.error || "").slice(0, 120_000),
    ].join("\n");
  }

  function applyDraft(d) {
    if (!d) return;
    if ($("pmMethod")) $("pmMethod").value = d.method || "GET";
    if ($("pmUrl")) $("pmUrl").value = d.url || "";
    if ($("pmHeaders")) $("pmHeaders").value = JSON.stringify(d.headers || {}, null, 2);
    if ($("pmBody")) $("pmBody").value = d.body || "";
    if ((d.body || "").length) {
      document.querySelectorAll(".pm-tabs button").forEach((b) => {
        b.classList.toggle("active", b.dataset.pm === "body");
      });
      if ($("pmHeaders")) $("pmHeaders").style.display = "none";
      if ($("pmBody")) $("pmBody").style.display = "block";
    }
    appendConsole([
      `[${nowStamp()}] черновик`,
      d.event_id ? `источник: event ${d.event_id}` : "новый / из коллекции",
      `${d.method || "GET"} ${d.url || ""}`,
    ].join("\n"));
    setMeta("draft");
  }

  async function loadFromEventId(eventId, hint) {
    const eid = eventId || "";
    if (!eid) throw new Error("Не выбран запрос в Network / HTTP");
    const h = hint || {};
    const draftRes = await window.pnm.api("/api/httpclient/from-event", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        event_id: eid,
        host: h.host || h.http_host || "",
        path: h.path || "/",
        method: h.method || "GET",
        port: h.port || 0,
        proto: h.proto || "",
        payload_text: h.payload_text || "",
      }),
    });
    applyDraft(draftRes.draft || {});
    return draftRes.draft;
  }

  async function loadCollections() {
    try {
      const data = await window.pnm.api("/api/httpclient/collections");
      store.collections = data.collections || [];
      store.environments = data.environments || [];
      renderCollections();
    } catch (e) {
      console.warn(e);
    }
  }

  function renderCollections() {
    const box = $("pmCollections");
    if (!box) return;
    if (!store.collections.length) {
      box.innerHTML = '<div class="pm-empty">Коллекция пуста — Save сохранит текущий запрос</div>';
      return;
    }
    box.innerHTML = store.collections.map((c, ci) => {
      const items = (c.items || []).map((it, ii) =>
        `<button type="button" class="pm-item" data-c="${ci}" data-i="${ii}">${esc(it.method || "GET")} ${esc(it.name || it.url || "req")}</button>`
      ).join("");
      return `<div class="pm-col"><strong>${esc(c.name || "Collection")}</strong>${items}</div>`;
    }).join("");
    box.querySelectorAll(".pm-item").forEach((btn) => {
      btn.onclick = () => {
        const c = store.collections[Number(btn.dataset.c)];
        const it = c?.items?.[Number(btn.dataset.i)];
        if (!it) return;
        applyDraft(it);
      };
    });
  }

  function esc(s) {
    return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function readRepeatOpts() {
    let count = Number($("pmCount")?.value || 1);
    let delay = Number($("pmDelay")?.value || 0);
    if (!Number.isFinite(count) || count < 1) count = 1;
    if (count > 10000) count = 10000;
    if (!Number.isFinite(delay) || delay < 0) delay = 0;
    if (delay > 60000) delay = 60000;
    return { count, delay };
  }

  function setRunning(on) {
    running = on;
    abortRun = false;
    if ($("btnPmSend")) $("btnPmSend").disabled = on;
    if ($("btnPmStop")) $("btnPmStop").disabled = !on;
    if ($("pmCount")) $("pmCount").disabled = on;
    if ($("pmDelay")) $("pmDelay").disabled = on;
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async function sendOnceDirect() {
    const body = {
      method: $("pmMethod").value,
      url: $("pmUrl").value.trim(),
      headers: parseHeaders(),
      body: $("pmBody").value,
      via_mitm: $("pmViaMitm").checked,
    };
    const r = await window.pnm.api("/api/httpclient/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return { r, body };
  }

  async function sendOnceViaBrowser() {
    const webview = $("browserWebview");
    if (!webview || typeof webview.executeJavaScript !== "function") {
      throw new Error("Webview недоступен — откройте Web Lab или снимите «из браузера»");
    }
    const method = $("pmMethod").value;
    const url = $("pmUrl").value.trim();
    const headers = parseHeaders();
    const body = $("pmBody").value;
    const js = `
      (async () => {
        const init = { method: ${JSON.stringify(method)}, headers: ${JSON.stringify(headers)}, credentials: 'include' };
        if (!['GET','HEAD'].includes(init.method)) init.body = ${JSON.stringify(body)};
        const t0 = performance.now();
        const resp = await fetch(${JSON.stringify(url)}, init);
        const text = await resp.text();
        const hdrs = {};
        resp.headers.forEach((v, k) => { hdrs[k] = v; });
        return { status: resp.status, reason: resp.statusText, headers: hdrs, body: text.slice(0, 500000), elapsed_ms: Math.round(performance.now() - t0), url: resp.url, engine: 'browser-fetch' };
      })()
    `;
    const r = await webview.executeJavaScript(js, true);
    return { r, body: { url } };
  }

  async function sendOnce() {
    if ($("pmViaBrowser").checked) return sendOnceViaBrowser();
    return sendOnceDirect();
  }

  async function send() {
    if (running) return;
    const url = ($("pmUrl").value || "").trim();
    if (!url) {
      appendConsole(`[${nowStamp()}] ошибка: укажите URL`);
      return;
    }
    const { count, delay } = readRepeatOpts();
    setRunning(true);
    const tAll = performance.now();
    let ok = 0;
    let fail = 0;
    let lastStatus = "?";
    try {
      appendConsole(
        `\n════ ${nowStamp()} · ${$("pmMethod").value} ${url} · ×${count}` +
        (delay ? ` · пауза ${delay} мс` : "") + " ════"
      );
      for (let i = 1; i <= count; i++) {
        if (abortRun) {
          appendConsole(`[${nowStamp()}] остановлено на ${i - 1}/${count}`);
          break;
        }
        setMeta(`${i}/${count}…`);
        try {
          const { r, body } = await sendOnce();
          lastStatus = r.status ?? "?";
          const good = r.ok !== false && Number(r.status) < 400;
          if (good) ok += 1;
          else fail += 1;
          appendConsole(
            `\n── #${i}/${count} · ${nowStamp()} · ${r.status ?? "?"} · ${r.elapsed_ms ?? "?"} ms ──\n` +
            formatResponse(r, body)
          );
        } catch (e) {
          fail += 1;
          lastStatus = "err";
          appendConsole(`\n── #${i}/${count} · ${nowStamp()} · ERROR ──\n${e.message || e}`);
        }
        if (i < count && delay > 0 && !abortRun) await sleep(delay);
      }
      const totalMs = Math.round(performance.now() - tAll);
      setMeta(`${lastStatus} · ${ok} ok / ${fail} fail · ${totalMs} ms`);
      appendConsole(
        `\n──── итог: ${ok} ok, ${fail} fail, ${totalMs} ms ────`
      );
    } finally {
      setRunning(false);
    }
  }

  function stop() {
    if (!running) return;
    abortRun = true;
    setMeta("stopping…");
  }

  async function fromHttp() {
    const st = window.pnmUiState || {};
    const eid = st.selectedNet || st.selectedHttp;
    if (!eid) {
      appendConsole(`[${nowStamp()}] выберите запрос во вкладке Network или HTTP / MITM`);
      return;
    }
    const hint =
      (st.netEvents || []).find((e) => e.event_id === eid) ||
      (st.http || []).find((e) => e.event_id === eid) ||
      {};
    await loadFromEventId(eid, hint);
  }

  async function saveCurrent() {
    const name = ($("pmUrl").value || "request").slice(0, 80);
    const item = {
      name,
      method: $("pmMethod").value,
      url: $("pmUrl").value.trim(),
      headers: parseHeaders(),
      body: $("pmBody").value,
      via_mitm: $("pmViaMitm").checked,
    };
    if (!store.collections.length) store.collections.push({ name: "Default", items: [] });
    store.collections[0].items = store.collections[0].items || [];
    store.collections[0].items.unshift(item);
    await window.pnm.api("/api/httpclient/collections", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ collections: store.collections, environments: store.environments }),
    });
    renderCollections();
  }

  function clearForm() {
    if ($("pmMethod")) $("pmMethod").value = "GET";
    if ($("pmUrl")) $("pmUrl").value = "";
    if ($("pmHeaders")) $("pmHeaders").value = "{}";
    if ($("pmBody")) $("pmBody").value = "";
    if ($("pmCount")) $("pmCount").value = "1";
    if ($("pmDelay")) $("pmDelay").value = "0";
    appendConsole(`[${nowStamp()}] форма очищена — заполните Method / URL / Body`);
    setMeta("empty");
  }

  function toBrowser() {
    const url = $("pmUrl").value.trim();
    if (!url) return;
    selectPage("web");
    const input = $("urlInput");
    if (input) input.value = url;
    $("btnGo")?.click();
  }

  function toRule() {
    const host = (() => {
      try { return new URL($("pmUrl").value).hostname; } catch { return ""; }
    })();
    selectPage("rules");
    if ($("ruleHost")) $("ruleHost").value = host;
    if ($("rulePath")) {
      try { $("rulePath").value = new URL($("pmUrl").value).pathname; } catch { /* */ }
    }
    if ($("ruleAction")) $("ruleAction").value = "replace";
    if ($("ruleValue")) $("ruleValue").value = $("pmBody").value || "";
  }

  function wirePmTabs() {
    document.querySelectorAll(".pm-tabs button").forEach((btn) => {
      btn.onclick = () => {
        document.querySelectorAll(".pm-tabs button").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const mode = btn.dataset.pm;
        $("pmHeaders").style.display = mode === "headers" ? "block" : "none";
        $("pmBody").style.display = mode === "body" ? "block" : "none";
      };
    });
    $("pmBody").style.display = "none";
  }

  window.pnmHttpClient = {
    init() {
      if (!$("page-postman")) return;
      wirePmTabs();
      $("btnPmSend").onclick = () => send().catch((e) => {
        appendConsole(`[${nowStamp()}] ${e.message || e}`);
        setRunning(false);
      });
      if ($("btnPmStop")) $("btnPmStop").onclick = stop;
      if ($("btnPmConsoleClear")) $("btnPmConsoleClear").onclick = () => {
        clearConsole();
        setMeta("—");
      };
      $("btnPmFromHttp").onclick = () => fromHttp().catch((e) => {
        appendConsole(`[${nowStamp()}] ${e.message || e}`);
      });
      $("btnPmSave").onclick = () => saveCurrent().catch(console.warn);
      $("btnPmToBrowser").onclick = toBrowser;
      $("btnPmToRule").onclick = toRule;
      if ($("btnPmClear")) $("btnPmClear").onclick = clearForm;
      $("btnPmReloadCollections").onclick = loadCollections;
      $("btnPmNewCollection").onclick = () => {
        store.collections.push({ name: `Collection ${store.collections.length + 1}`, items: [] });
        renderCollections();
      };
      loadCollections();
    },
    applyDraft,
    loadFromEventId,
    fromHttp,
    clearForm,
    appendConsole,
    clearConsole,
    stop,
  };
})();
