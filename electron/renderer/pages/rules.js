/* page module — shares globals from app.js */
async function refreshRules() {
  const data = await api("/api/rules");
  state.rules = data.rules || [];
  $("rulesJson").value = JSON.stringify(state.rules.map(({ index, hits, last_result, ...rule }) => rule), null, 2);
  const body = $("ruleRows");
  body.innerHTML = state.rules.map((r, i) => `<tr data-index="${i}"><td>${i + 1}</td><td>${r.enable ? "✓" : "—"}</td><td>${esc(r.name)}</td><td>${esc(r.direction)}</td><td>${esc(r.host)}</td><td>${esc(r.path)}</td><td>${esc(r.action)}</td><td>${r.hits || 0}</td></tr>`).join("");
  body.querySelectorAll("tr").forEach((row) => row.onclick = () => {
    setSelectedRow(body, row);
    state.selectedRule = Number(row.dataset.index);
    loadRuleForm(state.rules[state.selectedRule]);
  });
}

function cleanRule(rule) {
  const { index, hits, last_result, ...clean } = rule;
  return clean;
}

function syncRulesJson() {
  $("rulesJson").value = JSON.stringify(state.rules.map(cleanRule), null, 2);
}

function loadRuleForm(rule = {}) {
  $("ruleEnable").checked = rule.enable !== false; $("ruleName").value = rule.name || "";
  $("ruleDirection").value = rule.direction || "response"; $("ruleAction").value = rule.action || "replace";
  $("ruleHost").value = rule.host || ""; $("rulePath").value = rule.path || ""; $("ruleQuery").value = rule.query || "";
  $("ruleMethod").value = rule.method || ""; $("rulePattern").value = rule.pattern || ""; $("ruleValue").value = rule.value || "";
  $("ruleStatus").value = rule.status || 200; $("ruleReason").value = rule.reason || "OK"; $("ruleDelay").value = rule.delay_ms || 0;
  $("ruleJsonUpdates").value = JSON.stringify(rule.json_updates || {});
}

function ruleFromForm() {
  let updates = {};
  const rawJu = ($("ruleJsonUpdates").value || "").trim();
  try {
    const parsed = JSON.parse(rawJu || "{}");
    updates = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    log("Invalid JSON updates — сохраняю {}");
    updates = {};
  }
  return {
    enable: $("ruleEnable").checked, name: $("ruleName").value, direction: $("ruleDirection").value,
    host: $("ruleHost").value, path: $("rulePath").value, query: $("ruleQuery").value,
    method: $("ruleMethod").value.toUpperCase(), action: $("ruleAction").value,
    value: $("ruleValue").value, pattern: $("rulePattern").value, json_updates: updates,
    status: Number($("ruleStatus").value) || 200, reason: $("ruleReason").value,
    delay_ms: Number($("ruleDelay").value) || 0,
  };
}

function renderRuleDrafts() {
  syncRulesJson();
  $("ruleRows").innerHTML = state.rules.map((r, i) => `<tr data-index="${i}"><td>${i + 1}</td><td>${r.enable ? "✓" : "—"}</td><td>${esc(r.name)}</td><td>${esc(r.direction)}</td><td>${esc(r.host)}</td><td>${esc(r.path)}</td><td>${esc(r.action)}</td><td>${r.hits || 0}</td></tr>`).join("");
  $("ruleRows").querySelectorAll("tr").forEach((row) => row.onclick = () => {
    state.selectedRule = Number(row.dataset.index); loadRuleForm(state.rules[state.selectedRule]);
  });
}

async function saveRules() {
  // Always persist from in-memory drafts (not stale textarea alone)
  syncRulesJson();
  let rules;
  try { rules = JSON.parse($("rulesJson").value); }
  catch (e) { return log("Rules JSON: " + e.message); }
  if (!Array.isArray(rules)) return log("Rules JSON: ожидается массив");
  rules = rules.map((r) => {
    const ju = r && r.json_updates;
    if (ju && typeof ju === "object" && !Array.isArray(ju)) return r;
    return { ...r, json_updates: {} };
  });
  const dangerous = rules.filter((r) => r && r.enable && r.action === "drop" && !(r.host || "").trim());
  if (dangerous.length) {
    const ok = confirm(
      `Внимание: ${dangerous.length} включённых drop-правил без host — MITM будет отвечать 403 на ВЕСЬ трафик.\nСохранить всё равно?`
    );
    if (!ok) return;
  }
  try {
    await api("/api/rules", jsonOpts({ rules }, "PUT"));
    log(`Сохранено правил: ${rules.length}`);
    await refreshRules();
  } catch (e) {
    log(`Ошибка сохранения правил: ${e.message || e}`);
  }
}

