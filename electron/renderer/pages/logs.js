/* page module — shares globals from app.js */
async function refreshAppLogs() {
  const data = await api("/api/logs");
  $("appLogOut").textContent = (data.logs || []).join("\n");
}

