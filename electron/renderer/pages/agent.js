/* Agent / MCP panel */
(function () {
  const $ = (id) => document.getElementById(id);

  function mcpSnippet() {
    const root = (window.pnm?.toolRoot) || "D:\\\\Projects\\\\FromDesktop\\\\Programs\\\\tools\\\\ProcNetMon";
    return JSON.stringify({
      mcpServers: {
        ProcNetMon: {
          command: "python",
          args: ["-m", "pnm.mcp"],
          env: {
            PNM_API: "http://127.0.0.1:8765",
            PYTHONPATH: root.replace(/\\\\/g, "\\"),
          },
        },
      },
    }, null, 2);
  }

  async function refresh() {
    const state = await window.pnm.api("/api/agent/state");
    $("agentStateOut").textContent = JSON.stringify(state, null, 2);
    const actions = state.action_log || state.agent_log || [];
    $("agentActionsOut").textContent = actions.length
      ? actions.slice(-30).map((a) => typeof a === "string" ? a : JSON.stringify(a)).join("\n")
      : "—";
    if ($("agentMcpSnippet")) $("agentMcpSnippet").textContent = mcpSnippet();
  }

  window.pnmAgent = {
    init() {
      if (!$("page-agent")) return;
      $("agentMcpSnippet").textContent = mcpSnippet();
      $("btnAgentRefresh").onclick = () => refresh().catch((e) => { $("agentStateOut").textContent = String(e); });
      $("btnAgentSnapshot").onclick = () => {
        if (typeof window.pushUiSnapshot === "function") window.pushUiSnapshot(true);
        else refresh();
      };
      $("btnAgentCopyMcp").onclick = async () => {
        await window.pnm.copyText($("agentMcpSnippet").textContent);
      };
    },
    refresh,
  };
})();
