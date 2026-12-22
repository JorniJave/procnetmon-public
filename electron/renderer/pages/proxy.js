/* page module — shares globals from app.js */
async function loadProxyConfig() {
  try {
    const c = await api("/api/proxy/config", { silent: true });
    if ($("upstreamProxy")) $("upstreamProxy").value = c.upstream_proxy || "";
  } catch { /* ignore */ }
}

async function saveUpstreamProxy() {
  const url = ($("upstreamProxy")?.value || "").trim();
  await api("/api/proxy/config", jsonOpts({ upstream_proxy: url }));
  log(`Upstream proxy: ${url || "(отключён)"}`);
  refreshHealth();
}

async function refreshProxy() {
  const data = await api("/api/proxy/events?limit=1000");
  $("proxyOut").textContent = (data.events || []).map((e) => {
    const cert = e.cert_cn ? `  CN=${e.cert_cn}` : "";
    return `${timeText(e.ts)}  ${e.kind || ""}  ${e.info || `${e.dir || ""} ${e.host || ""}`}${cert}`;
  }).join("\n");
  await refreshTlsSecrets();
}

async function refreshTlsSecrets() {
  try {
    const data = await api("/api/proxy/tls-secrets");
    const kl = data.keylog || {};
    $("tlsSecretsMeta").textContent = [
      `SSLKEYLOGFILE: ${kl.path || "—"}`,
      `Ключей в логе: ${kl.lines || 0}  (${kl.bytes || 0} bytes)`,
      kl.sample ? `Последняя строка: ${kl.sample}` : "Пока пусто — прогони HTTPS через MITM или запуск с галкой SSLKEYLOGFILE",
      "",
      kl.wireshark_hint || "",
      "",
      data.note || "",
    ].join("\n");
    const body = $("peerCertRows");
    const peers = data.peers || [];
    body.innerHTML = peers.length
      ? peers.map((p) => `<tr data-pem="${esc(p.pem_path || "")}">
          <td>${esc(p.host || p.cn || "")}${p.cn && p.host !== p.cn ? ` <span class="hint">(${esc(p.cn)})</span>` : ""}</td>
          <td>${esc((p.fp_short || p.fp || "").slice(0, 16))}</td>
          <td>${esc(p.source || "")}</td>
          <td>${p.pem_path ? "open" : "—"}</td>
        </tr>`).join("")
      : `<tr><td colspan="4" class="hint">Пока нет — после HTTPS handshake появятся CN/fp</td></tr>`;
    body.querySelectorAll("tr[data-pem]").forEach((row) => {
      row.onclick = () => {
        const pem = row.dataset.pem;
        if (pem) window.pnm.openExternal(`file:///${pem.replace(/\\/g, "/")}`);
      };
    });
  } catch (e) {
    $("tlsSecretsMeta").textContent = `TLS secrets: ${e.message || e}`;
  }
}
