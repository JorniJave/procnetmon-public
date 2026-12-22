/* Monitor dock: show/hide, resize splitters, swap columns, pop-out windows */
const DOCK_KEY = "pnm.monitorDock.v2";
const DOCK_PANES = ["processes", "connections", "sites", "intel"];

const DEFAULT_DOCK = {
  visible: { processes: true, connections: true, sites: true, intel: true },
  undocked: {},
  leftRatio: 0.32,
  rightTopRatio: 0.55,
  bottomLeftRatio: 0.58,
  swapped: false,
};

function loadDockState() {
  try {
    const raw = JSON.parse(localStorage.getItem(DOCK_KEY) || "null");
    if (!raw || typeof raw !== "object") return { ...DEFAULT_DOCK, visible: { ...DEFAULT_DOCK.visible } };
    return {
      ...DEFAULT_DOCK,
      ...raw,
      visible: { ...DEFAULT_DOCK.visible, ...(raw.visible || {}) },
      undocked: { ...(raw.undocked || {}) },
    };
  } catch {
    return { ...DEFAULT_DOCK, visible: { ...DEFAULT_DOCK.visible } };
  }
}

function saveDockState() {
  try {
    localStorage.setItem(DOCK_KEY, JSON.stringify(state.dock || DEFAULT_DOCK));
  } catch { /* */ }
}

function applyDockLayout() {
  const dock = $("monitorDock");
  if (!dock || !state.dock) return;
  const d = state.dock;
  const left = Math.max(0.18, Math.min(0.55, Number(d.leftRatio) || 0.32));
  const top = Math.max(0.25, Math.min(0.75, Number(d.rightTopRatio) || 0.55));
  const bot = Math.max(0.3, Math.min(0.75, Number(d.bottomLeftRatio) || 0.58));
  dock.style.setProperty("--dock-left", `${(left * 100).toFixed(2)}%`);
  dock.style.setProperty("--dock-right-top", `${(top * 100).toFixed(2)}%`);
  dock.style.setProperty("--dock-bottom-left", `${(bot * 100).toFixed(2)}%`);
  dock.classList.toggle("dock-swapped", !!d.swapped);
  const leftOn = d.visible.processes !== false;
  const rightOn = ["connections", "sites", "intel"].some((p) => d.visible[p] !== false);
  dock.classList.toggle("dock-no-left", !leftOn);
  dock.classList.toggle("dock-no-right", !rightOn);

  DOCK_PANES.forEach((id) => {
    const pane = document.querySelector(`[data-pane="${id}"]`);
    if (!pane) return;
    const show = d.visible[id] !== false;
    const out = !!d.undocked[id];
    pane.hidden = !show;
    pane.classList.toggle("is-undocked", out);
    const msg = pane.querySelector(".dock-undocked-msg");
    if (msg) msg.hidden = !out;
    const bodyBits = pane.querySelectorAll(".table-wrap, .mini-tools, .dock-intel-body, .proc-tree-tools");
    bodyBits.forEach((el) => {
      if (out) el.setAttribute("hidden", "");
      else el.removeAttribute("hidden");
    });
  });

  syncViewMenuChecks();
}

function syncViewMenuChecks() {
  const menu = $("monitorViewMenu");
  if (!menu || !state.dock) return;
  menu.querySelectorAll("[data-view-toggle]").forEach((btn) => {
    const id = btn.dataset.viewToggle;
    const on = state.dock.visible[id] !== false;
    btn.setAttribute("aria-checked", on ? "true" : "false");
    btn.classList.toggle("is-on", on);
  });
}

function toggleDockPane(id) {
  if (!state.dock || !DOCK_PANES.includes(id)) return;
  state.dock.visible[id] = state.dock.visible[id] === false;
  // ensure at least one visible
  if (!DOCK_PANES.some((p) => state.dock.visible[p] !== false)) {
    state.dock.visible[id] = true;
  }
  saveDockState();
  applyDockLayout();
}

function resetDockLayout() {
  state.dock = {
    ...DEFAULT_DOCK,
    visible: { ...DEFAULT_DOCK.visible },
    undocked: {},
  };
  saveDockState();
  applyDockLayout();
  log("Dock: раскладка сброшена");
}

function swapDockColumns() {
  if (!state.dock) return;
  state.dock.swapped = !state.dock.swapped;
  saveDockState();
  applyDockLayout();
}

function wireDockSplitters() {
  const dock = $("monitorDock");
  if (!dock) return;

  const startDrag = (kind, e) => {
    e.preventDefault();
    const rect = dock.getBoundingClientRect();
    const onMove = (ev) => {
      if (!state.dock) return;
      if (kind === "v") {
        const x = (ev.clientX - rect.left) / rect.width;
        state.dock.leftRatio = Math.max(0.18, Math.min(0.55, state.dock.swapped ? 1 - x : x));
      } else if (kind === "h") {
        const right = dock.querySelector(".dock-col-right");
        if (!right) return;
        const rr = right.getBoundingClientRect();
        const y = (ev.clientY - rr.top) / rr.height;
        state.dock.rightTopRatio = Math.max(0.25, Math.min(0.75, y));
      } else if (kind === "inner") {
        const row = dock.querySelector(".dock-row-bottom");
        if (!row) return;
        const rr = row.getBoundingClientRect();
        const x = (ev.clientX - rr.left) / rr.width;
        state.dock.bottomLeftRatio = Math.max(0.3, Math.min(0.75, x));
      }
      applyDockLayout();
    };
    const onUp = () => {
      document.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerup", onUp);
      saveDockState();
    };
    document.addEventListener("pointermove", onMove);
    document.addEventListener("pointerup", onUp);
  };

  dock.querySelectorAll("[data-split]").forEach((el) => {
    el.addEventListener("pointerdown", (e) => startDrag(el.dataset.split, e));
  });
}

function wireDockViewMenu() {
  const btn = $("btnMonitorView");
  const menu = $("monitorViewMenu");
  if (!btn || !menu) return;

  const close = () => { menu.hidden = true; };
  btn.onclick = (e) => {
    e.stopPropagation();
    menu.hidden = !menu.hidden;
    syncViewMenuChecks();
  };
  document.addEventListener("click", (e) => {
    if (!menu.hidden && !menu.contains(e.target) && e.target !== btn) close();
  });

  menu.querySelectorAll("[data-view-toggle]").forEach((b) => {
    b.onclick = () => { toggleDockPane(b.dataset.viewToggle); };
  });
  menu.querySelectorAll("[data-view-action]").forEach((b) => {
    b.onclick = () => {
      const a = b.dataset.viewAction;
      if (a === "reset") resetDockLayout();
      if (a === "swap-left-right") swapDockColumns();
      close();
    };
  });
  menu.querySelectorAll("[data-view-pop]").forEach((b) => {
    b.onclick = () => {
      popOutDockPane(b.dataset.viewPop);
      close();
    };
  });

  document.querySelectorAll(".dock-pop[data-pop]").forEach((b) => {
    b.onclick = () => popOutDockPane(b.dataset.pop);
  });
  document.querySelectorAll(".dock-hide[data-hide]").forEach((b) => {
    b.onclick = () => toggleDockPane(b.dataset.hide);
  });
  document.querySelectorAll("[data-dock-return]").forEach((b) => {
    b.onclick = () => dockReturnPane(b.dataset.dockReturn);
  });
}

async function popOutDockPane(id) {
  if (!DOCK_PANES.includes(id)) return;
  if (!window.pnm || typeof window.pnm.openPaneWindow !== "function") {
    log("Pop-out недоступен (preload)");
    return;
  }
  try {
    await window.pnm.openPaneWindow(id);
    if (!state.dock) state.dock = loadDockState();
    state.dock.undocked[id] = true;
    saveDockState();
    applyDockLayout();
    log(`Dock: ${id} → отдельное окно`);
  } catch (e) {
    log(`Pop-out: ${e.message || e}`);
  }
}

function dockReturnPane(id) {
  if (!state.dock) return;
  delete state.dock.undocked[id];
  state.dock.visible[id] = true;
  saveDockState();
  applyDockLayout();
  if (window.pnm && typeof window.pnm.closePaneWindow === "function") {
    window.pnm.closePaneWindow(id).catch(() => {});
  }
}

function wireDockColumnDrag() {
  const left = document.querySelector(".dock-col-left");
  const handle = left?.querySelector(".dock-drag");
  if (handle) {
    handle.addEventListener("dragstart", (e) => {
      e.dataTransfer.setData("text/plain", "swap-cols");
      e.dataTransfer.effectAllowed = "move";
    });
  }
  const right = document.querySelector(".dock-col-right");
  if (right) {
    right.addEventListener("dragover", (e) => { e.preventDefault(); });
    right.addEventListener("drop", (e) => {
      e.preventDefault();
      if (e.dataTransfer.getData("text/plain") === "swap-cols") swapDockColumns();
    });
  }
}

/** Drag pane header outside → pop-out window */
function wirePaneUndockDrag() {
  document.querySelectorAll(".dock-pane-head").forEach((head) => {
    const pane = head.closest("[data-pane]");
    if (!pane || head._pnmUndock) return;
    head._pnmUndock = true;
    let start = null;
    head.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      if (e.target.closest("button, input, select, a")) return;
      start = { x: e.clientX, y: e.clientY, id: pane.dataset.pane };
      const onMove = (ev) => {
        if (!start) return;
        const dx = ev.clientX - start.x;
        const dy = ev.clientY - start.y;
        if (Math.hypot(dx, dy) > 48) {
          const id = start.id;
          start = null;
          document.removeEventListener("pointermove", onMove);
          document.removeEventListener("pointerup", onUp);
          popOutDockPane(id);
        }
      };
      const onUp = () => {
        start = null;
        document.removeEventListener("pointermove", onMove);
        document.removeEventListener("pointerup", onUp);
      };
      document.addEventListener("pointermove", onMove);
      document.addEventListener("pointerup", onUp);
    });
  });
}

function initMonitorDock() {
  const params = new URLSearchParams(location.search);
  const solo = params.get("solo") || "";
  if (solo && DOCK_PANES.includes(solo)) {
    document.documentElement.classList.add("solo-pane");
    document.body.classList.add("solo-pane", `solo-${solo}`);
    document.title = `ProcNetMon · ${solo}`;
    state.dock = {
      ...DEFAULT_DOCK,
      visible: Object.fromEntries(DOCK_PANES.map((p) => [p, p === solo])),
      undocked: {},
    };
    applyDockLayout();
    document.querySelectorAll(".dock-pane").forEach((p) => {
      const on = p.dataset.pane === solo;
      p.hidden = !on;
      p.classList.toggle("solo-active", on);
      p.classList.remove("is-undocked");
      p.querySelectorAll("[hidden]").forEach((el) => {
        if (el.classList.contains("dock-undocked-msg")) return;
        el.removeAttribute("hidden");
      });
      const msg = p.querySelector(".dock-undocked-msg");
      if (msg) msg.hidden = true;
      if (!on) return;
      // Frameless window controls on pane header (drag + close)
      const head = p.querySelector(".dock-pane-head");
      if (head && !head.querySelector(".solo-win-btns")) {
        const btns = document.createElement("div");
        btns.className = "solo-win-btns";
        btns.innerHTML =
          '<button type="button" class="solo-min" title="Свернуть">─</button>' +
          '<button type="button" class="solo-close" title="Закрыть">×</button>';
        head.appendChild(btns);
        btns.querySelector(".solo-min").onclick = () => {
          try { window.pnm?.minimizePaneWindow?.(solo); } catch { /* */ }
        };
        btns.querySelector(".solo-close").onclick = () => {
          try { window.pnm?.closePaneWindow?.(solo); } catch { window.close(); }
        };
      }
    });
    window.addEventListener("beforeunload", () => {
      try { window.pnm?.notifyPaneClosed?.(solo); } catch { /* */ }
    });
    return;
  }

  state.dock = loadDockState();
  // clear stale undocked flags if windows were killed
  state.dock.undocked = {};
  saveDockState();
  applyDockLayout();
  wireDockSplitters();
  wireDockViewMenu();
  wireDockColumnDrag();
  wirePaneUndockDrag();

  if (window.pnm && typeof window.pnm.onPaneClosed === "function") {
    window.pnm.onPaneClosed((id) => dockReturnPane(id));
  }
  if (window.pnm && typeof window.pnm.onViewCommand === "function") {
    window.pnm.onViewCommand((cmd) => {
      if (!cmd) return;
      if (cmd.action === "toggle" && cmd.pane) toggleDockPane(cmd.pane);
      if (cmd.action === "reset") resetDockLayout();
      if (cmd.action === "swap") swapDockColumns();
      if (cmd.action === "pop" && cmd.pane) popOutDockPane(cmd.pane);
      if (cmd.action === "chrome") {
        const chrome = $("monitorChrome");
        if (chrome) chrome.open = !chrome.open;
      }
    });
  }
}
