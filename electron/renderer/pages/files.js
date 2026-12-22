/* page module — shares globals from app.js */
const WATCH_FILE_ACTIONS = new Set([
  "name_create", "create", "create_new_file", "write", "delete", "rename",
  "rename_path", "image_load", "image_unload",
]);

function watchRowClass(e) {
  if (e.src === "exe" && WATCH_FILE_ACTIONS.has(String(e.action || ""))) return "watch-exe-file";
  if (e.src === "exe") return "watch-exe";
  return "";
}

async function refreshWatch() {
  const data = await api("/api/watch?limit=1000");
  state.watch = data.events || [];
  let exeMeta = "";
  try {
    const exe = await api("/api/watch/exe?limit=200&file_only=true");
    state.watchExeNote = exe.note || "";
    exeMeta = [
      `ETW exe: ${exe.running ? "ON" : "off"}`,
      exe.note || data.exe_note || "",
      `file/image: ${(exe.events || []).length}`,
    ].filter(Boolean).join(" · ");
  } catch {
    exeMeta = data.exe_note || "";
  }
  if ($("watchExeMeta")) $("watchExeMeta").textContent = exeMeta || "ETW: —";
  $("watchDirs").innerHTML = (data.dirs || []).map((d) => `<span class="chip">DIR ${esc(d)}</span>`).join("")
    + (data.registry || []).map((d) => `<span class="chip">HKCU ${esc(d)}</span>`).join("");
  const body = $("watchRows");
  body.innerHTML = state.watch.slice().reverse().map((e) => {
    const cls = watchRowClass(e);
    return `<tr data-id="${esc(e.event_id)}" class="${cls}"><td>${timeText(e.ts)}</td><td>${esc(e.src)}</td><td>${esc(e.action)}</td><td>${esc(e.path)}</td></tr>`;
  }).join("");
  body.querySelectorAll("tr").forEach((row) => row.onclick = async () => {
    const e = state.watch.find((item) => item.event_id === row.dataset.id);
    if (!e?.path) return;
    const p = await api(`/api/watch/preview?path=${encodeURIComponent(e.path)}`);
    $("watchPreview").textContent = `${p.title}\n\n${p.text}`;
  });
}

