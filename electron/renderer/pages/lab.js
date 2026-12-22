/* Lab bypass panel — authorized stand only; wires CA / SSLKEYLOG / evasion APIs */

function syncLabFromMonitor() {
  if ($("labOptSslKeylog") && $("optSslKeylog")) $("labOptSslKeylog").checked = $("optSslKeylog").checked;
  if ($("labOptProxy") && $("launchProxy")) $("labOptProxy").checked = $("launchProxy").checked;
  if ($("labOptChildren") && $("optChildren")) $("labOptChildren").checked = $("optChildren").checked;
}

function applyLabToMonitor() {
  if ($("optSslKeylog") && $("labOptSslKeylog")) $("optSslKeylog").checked = $("labOptSslKeylog").checked;
  if ($("launchProxy") && $("labOptProxy")) $("launchProxy").checked = $("labOptProxy").checked;
  if ($("optChildren") && $("labOptChildren")) {
    $("optChildren").checked = $("labOptChildren").checked;
    api("/api/monitor/options", jsonOpts({ follow_children: $("optChildren").checked })).catch(() => {});
  }
}

async function refreshLabEvasion() {
  const rep = await refreshEvasion(false);
  const el = $("labEvasionOut");
  if (!el || !rep) return;
  const honesty = rep.honesty || "classify + SSLKEYLOG + pktmon/sniff — без unpinning";
  if ($("labHonestyText")) $("labHonestyText").textContent = honesty;
  el.textContent = [
    honesty,
    "",
    `mode: ${rep.mode}  confidence ${Math.round((rep.confidence || 0) * 100)}%`,
    rep.strategy?.message || "",
    (rep.signals || []).join("; ") || "",
  ].filter(Boolean).join("\n");
}

function wireLabPanel() {
  document.querySelectorAll("#labOptSslKeylog, #labOptProxy, #labOptChildren").forEach((el) => {
    if (!el) return;
    el.onchange = () => applyLabToMonitor();
  });
  if ($("btnLabInstallCa")) $("btnLabInstallCa").onclick = () => api("/api/proxy/install-ca", { method: "POST" }).then((r) => log(r.message || "CA"));
  if ($("btnLabCaStatus")) $("btnLabCaStatus").onclick = () => api("/api/proxy/ca-status").then((r) => log(`CA installed=${r.installed}\n${r.message}`));
  if ($("btnLabOpenKeylog")) {
    $("btnLabOpenKeylog").onclick = () => {
      const p = state.health?.sslkeylog;
      if (p) window.pnm.openExternal(`file:///${p.replace(/\\/g, "/")}`);
      else log("SSLKEYLOG path unknown — start API / refresh health");
    };
  }
  if ($("btnLabLeaf")) {
    $("btnLabLeaf").onclick = () => {
      const host = $("labLeafHost")?.value?.trim() || $("leafHost")?.value?.trim();
      if (!host) return log("host для leaf");
      api("/api/proxy/leaf", jsonOpts({ host })).then((r) => {
        log(`Leaf: ${r.cert}`);
        window.pnm.openExternal(`file:///${r.cert.replace(/\\/g, "/")}`);
      });
    };
  }
  if ($("btnLabEvasionAdapt")) $("btnLabEvasionAdapt").onclick = () => adaptEvasion().then(() => refreshLabEvasion());
  if ($("btnLabGotoProxy")) $("btnLabGotoProxy").onclick = () => selectPage("proxy");
}

function onTamperLabTab() {
  syncLabFromMonitor();
  refreshLabEvasion().catch(() => {});
}