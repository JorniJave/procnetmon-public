/* page module — shares globals from app.js */
function statRows(items) {
  return (items || []).map(([name, value]) => `<div class="stat-row"><span>${esc(name)}</span><b>${value}</b></div>`).join("");
}

async function refreshStats() {
  const s = await api("/api/stats");
  $("statsTotal").textContent = `Пакетов: ${s.total} · ${s.bytes} bytes · ${s.pps.toFixed(1)} pps · ${s.bytes_per_sec.toFixed(1)} B/s`;
  $("statProtocols").innerHTML = statRows(s.protocols);
  $("statConversations").innerHTML = statRows(s.conversations);
  $("statEndpoints").innerHTML = statRows(s.endpoints);
}

