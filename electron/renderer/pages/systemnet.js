/* System Net — TCPView-like owner-PID table (no MITM) */

async function refreshSystemNet() {
  if (!$("systemNetRows")) return;
  const q = ($("systemNetFilter")?.value || "").trim();
  const data = await api(
    `/api/monitor/system-net?q=${encodeURIComponent(q)}&limit=${UI_ROW_CAP}`,
  );
  const rows = data.endpoints || [];
  state.systemNet = rows;
  const body = $("systemNetRows");
  body.innerHTML = rows.map((r, i) => {
    const cls = [r.is_new ? "system-net-new" : "", state.systemNetSelected === i ? "selected" : ""]
      .filter(Boolean).join(" ");
    return `<tr data-index="${i}" class="${cls}"><td>${r.pid}</td><td>${esc(r.proc)}</td><td>${esc(r.proto)}</td><td>${esc(r.local)}</td><td>${esc(r.remote)}</td><td>${esc(r.state)}</td><td>${esc(r.svc)}</td></tr>`;
  }).join("") || `<tr><td colspan="7" class="muted">Нет строк (или GetExtendedTcpTable недоступна)</td></tr>`;
  const meta = $("systemNetMeta");
  if (meta) {
    meta.textContent = `${rows.length} endpoints · new ${data.new_count || 0}`;
  }
  body.querySelectorAll("tr[data-index]").forEach((row) => {
    row.onclick = () => {
      setSelectedRow(body, row);
      state.systemNetSelected = Number(row.dataset.index);
      const r = rows[state.systemNetSelected];
      if ($("systemNetPreview")) {
        $("systemNetPreview").textContent = r
          ? `${r.proc}[${r.pid}] ${r.proto} ${r.local} → ${r.remote} (${r.state})`
          : "";
      }
    };
    row.oncontextmenu = (e) => {
      e.preventDefault();
      const r = rows[Number(row.dataset.index)];
      if (!r) return;
      const ep = `${r.local} → ${r.remote}`;
      window.pnm.copyText(ep).then(() => log(`Copied: ${ep}`));
    };
  });
}

async function closeSystemNetRow() {
  const r = state.systemNet?.[state.systemNetSelected ?? -1];
  if (!r) return log("Выберите строку System Net");
  if (!r.closable) return log("Закрытие: только установленный IPv4 TCP");
  try {
    const out = await api("/api/monitor/system-net/close", jsonOpts({
      proto: r.proto,
      lip: r.lip,
      lport: r.lport,
      rip: r.rip,
      rport: r.rport,
    }));
    log(out.ok ? `Closed: ${out.message}` : `Close: ${out.message}`);
    await refreshSystemNet();
  } catch (e) {
    log(String(e.message || e));
  }
}

function copySystemNetEndpoint() {
  const r = state.systemNet?.[state.systemNetSelected ?? -1];
  if (!r) return log("Выберите строку");
  const ep = `${r.local} → ${r.remote}`;
  window.pnm.copyText(ep).then(() => log(`Copied: ${ep}`));
}

function wireSystemNet() {
  if ($("btnSystemNetRefresh")) $("btnSystemNetRefresh").onclick = () => refreshSystemNet();
  if ($("btnSystemNetCopy")) $("btnSystemNetCopy").onclick = copySystemNetEndpoint;
  if ($("btnSystemNetClose")) $("btnSystemNetClose").onclick = () => closeSystemNetRow();
  if ($("systemNetFilter")) {
    $("systemNetFilter").oninput = () => refreshSystemNet();
  }
}