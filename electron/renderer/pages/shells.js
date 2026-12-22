/* Stage C: Трафик / Подмена merged shells (internal sub-panels) */

function selectTrafficTab(tab) {
  const name = tab || state.trafficTab || "packets";
  state.trafficTab = name;
  const panels = { packets: "traffic-panel-packets", http: "traffic-panel-http" };
  Object.entries(panels).forEach(([key, id]) => {
    const el = $(id);
    if (!el) return;
    const on = key === name;
    el.classList.toggle("active", on);
    el.hidden = !on;
  });
  document.querySelectorAll("#trafficShellTabs button[data-traffic]").forEach((b) => {
    const on = b.dataset.traffic === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  if ($("trafficToolbarPackets")) $("trafficToolbarPackets").hidden = name !== "packets";
  if ($("trafficToolbarHttp")) $("trafficToolbarHttp").hidden = name !== "http";
  if (name === "packets") refreshPackets().catch(() => {});
  if (name === "http") refreshHttp().catch(() => {});
}

function selectTamperTab(tab) {
  const name = tab || state.tamperTab || "rules";
  state.tamperTab = name;
  const panels = {
    rules: "tamper-panel-rules",
    inject: "tamper-panel-inject",
    intercept: "tamper-panel-intercept",
    lab: "tamper-panel-lab",
  };
  Object.entries(panels).forEach(([key, id]) => {
    const el = $(id);
    if (!el) return;
    const on = key === name;
    el.classList.toggle("active", on);
    el.hidden = !on;
  });
  document.querySelectorAll("#tamperShellTabs button[data-tamper]").forEach((b) => {
    const on = b.dataset.tamper === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  if ($("tamperToolbarRules")) $("tamperToolbarRules").hidden = name !== "rules";
  if ($("tamperToolbarInject")) $("tamperToolbarInject").hidden = name !== "inject";
  if ($("tamperToolbarIntercept")) $("tamperToolbarIntercept").hidden = name !== "intercept";
  if ($("tamperToolbarLab")) $("tamperToolbarLab").hidden = name !== "lab";
  if (name === "rules") refreshRules().catch(() => {});
  if (name === "intercept") refreshInterceptor().catch(() => {});
  if (name === "lab" && typeof onTamperLabTab === "function") onTamperLabTab();
}

const PAGE_ALIASES = {
  packets: { page: "traffic", trafficTab: "packets" },
  http: { page: "traffic", trafficTab: "http" },
  rules: { page: "tamper", tamperTab: "rules" },
};