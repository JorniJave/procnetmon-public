(() => {
  const API = location.origin;
  const el = (id) => document.getElementById(id);

  let token = localStorage.getItem("pnm.click.token") || "";
  let user = localStorage.getItem("pnm.click.user") || "";
  let state = { coins: 0, power: 1, prestige: 0, role: "player", owned: {}, flags: [] };
  let shop = [];
  let pendingClicks = 0;
  let pendingGain = 0; // sum of per-click power at click time (rollback-safe)
  let flushTimer = null;

  function setStatus(t, ok) {
    el("netStatus").textContent = t;
    el("netStatus").style.color = ok ? "var(--good)" : "var(--warn)";
  }

  function render() {
    el("coins").textContent = fmt(state.coins);
    el("power").textContent = fmt(state.power);
    el("prestige").textContent = String(state.prestige || 0);
    el("role").textContent = state.role || "player";
    el("clickGain").textContent = "+" + fmt(state.power || 1);
    el("flags").textContent = (state.flags || []).join(" · ");
    renderShop();
  }

  function fmt(n) {
    n = Number(n) || 0;
    if (n >= 1e9) return (n / 1e9).toFixed(2) + "B";
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e4) return (n / 1e3).toFixed(1) + "K";
    return String(Math.floor(n));
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (token) headers["Authorization"] = `Bearer ${token}`;
    const r = await fetch(API + path, Object.assign({}, opts, { headers }));
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || j.hint || r.statusText);
    return j;
  }

  function applyState(s) {
    if (!s) return;
    state = Object.assign({}, state, s);
    render();
  }

  async function login() {
    const name = (el("userInput").value || "clicker").trim();
    try {
      const j = await api("/api/login", {
        method: "POST",
        body: JSON.stringify({ user: name, password: "anything" }),
      });
      token = j.token;
      user = j.user;
      localStorage.setItem("pnm.click.token", token);
      localStorage.setItem("pnm.click.user", user);
      applyState(j.state);
      setStatus("ok · " + user + " · …" + token.slice(-6), true);
      await loadShop();
      refreshBoard();
    } catch (e) {
      setStatus("login: " + e.message, false);
    }
  }

  async function logout() {
    try {
      if (token) await api("/api/logout", { method: "POST", body: "{}" });
    } catch (_) {}
    token = "";
    user = "";
    localStorage.removeItem("pnm.click.token");
    localStorage.removeItem("pnm.click.user");
    applyState({ coins: 0, power: 1, prestige: 0, role: "player", owned: {}, flags: [] });
    shop = [];
    renderShop();
    setStatus("logged out · ник свободен", true);
    refreshBoard();
  }

  async function loadShop() {
    try {
      const j = await api("/api/shop");
      shop = j.items || [];
      renderShop();
    } catch (_) {}
  }

  function renderShop() {
    const box = el("shop");
    if (!shop.length) {
      box.innerHTML = "<p class='sub'>Login → магазин</p>";
      return;
    }
    box.innerHTML = shop.map((it) => `
      <div class="shop-item">
        <div>
          <div class="name">${escapeHtml(it.name)} ×${it.owned}</div>
          <div class="meta">+${it.power}/клик · fair ${fmt(it.price)}</div>
        </div>
        <button type="button" data-buy="${escapeHtml(it.id)}">${fmt(it.price)}</button>
      </div>`).join("");
    box.querySelectorAll("[data-buy]").forEach((btn) => {
      btn.onclick = () => buy(btn.getAttribute("data-buy"));
    });
  }

  async function buy(itemId) {
    if (!token) return setStatus("login first", false);
    const it = shop.find((x) => x.id === itemId);
    try {
      // normal buy — fair price in body (MITM can change price=1)
      const j = await api("/api/buy", {
        method: "POST",
        body: JSON.stringify({ item: itemId, price: it ? it.price : 0, qty: 1 }),
      });
      applyState(j);
      setStatus(j.underpaid ? "bought UNDERPAID (hack?)" : "bought " + itemId, !j.underpaid);
      await loadShop();
      refreshBoard();
    } catch (e) {
      setStatus("buy fail: " + e.message, false);
    }
  }

  function onClick(ev) {
    if (!token) {
      setStatus("сначала Login", false);
      return;
    }
    const gain = Number(state.power) || 1;
    state.coins = (Number(state.coins) || 0) + gain;
    pendingClicks += 1;
    pendingGain += gain;
    render();
    const btn = el("btnClick");
    btn.classList.add("pulse");
    setTimeout(() => btn.classList.remove("pulse"), 80);
    popFloat(ev, "+" + fmt(gain));
    if (!flushTimer) flushTimer = setTimeout(flushClicks, 280);
  }

  function popFloat(ev, text) {
    const btn = el("btnClick");
    const rect = btn.getBoundingClientRect();
    const span = document.createElement("span");
    span.className = "float-pop";
    span.textContent = text;
    const x = (ev && ev.clientX != null) ? ev.clientX - rect.left : rect.width / 2;
    const y = (ev && ev.clientY != null) ? ev.clientY - rect.top : rect.height / 2;
    span.style.left = x + "px";
    span.style.top = y + "px";
    btn.appendChild(span);
    setTimeout(() => span.remove(), 700);
  }

  async function flushClicks() {
    flushTimer = null;
    const n = pendingClicks;
    const optimistic = pendingGain;
    pendingClicks = 0;
    pendingGain = 0;
    if (!n || !token) return;
    try {
      const j = await api("/api/click", {
        method: "POST",
        body: JSON.stringify({ n }),
      });
      state.coins = j.coins;
      const applied = Number(j.n != null ? j.n : n) || n;
      if (applied < n) {
        const dropped = n - applied;
        const avg = n ? Math.round(optimistic / n) : 1;
        pendingClicks += dropped;
        pendingGain += avg * dropped;
        setStatus("click ×" + applied + "/" + n + " (cap) → +" + fmt(j.gain) + " · rest queued", false);
        if (!flushTimer) flushTimer = setTimeout(flushClicks, 300);
      } else {
        setStatus("click ×" + n + " → +" + fmt(j.gain), true);
      }
      render();
    } catch (e) {
      pendingClicks += n;
      pendingGain += optimistic;
      state.coins = Math.max(0, (Number(state.coins) || 0) - optimistic);
      render();
      setStatus("click fail: " + e.message, false);
      if (!flushTimer) flushTimer = setTimeout(flushClicks, 600);
    }
  }

  async function syncState() {
    if (!token) return setStatus("login first", false);
    try {
      // sends whatever is on screen — MITM can inflate coins
      const j = await api("/api/sync", {
        method: "POST",
        body: JSON.stringify({
          coins: state.coins,
          power: state.power,
          prestige: state.prestige,
        }),
      });
      applyState(j.state);
      setStatus("synced (client-trusted)", true);
      refreshBoard();
    } catch (e) {
      setStatus("sync fail: " + e.message, false);
    }
  }

  async function redeem() {
    if (!token) return setStatus("login first", false);
    const code = (el("promoInput").value || "").trim();
    try {
      const j = await api("/api/promo", { method: "POST", body: JSON.stringify({ code }) });
      state.coins = j.coins;
      if (j.code) state.flags = (state.flags || []).concat(["promo:" + j.code]);
      render();
      setStatus("promo +" + fmt(j.granted), true);
      refreshBoard();
    } catch (e) {
      setStatus("promo fail: " + e.message, false);
    }
  }

  async function prestige() {
    if (!token) return setStatus("login first", false);
    try {
      const j = await api("/api/prestige", { method: "POST", body: "{}" });
      applyState(j.state);
      setStatus("prestige ok", true);
      await loadShop();
    } catch (e) {
      setStatus("prestige: " + e.message, false);
    }
  }

  async function refreshBoard() {
    try {
      const j = await api("/api/leaderboard");
      el("boardBody").innerHTML = (j.rows || []).slice(0, 10).map((r, i) =>
        `<tr><td>${i + 1}</td><td>${escapeHtml(r.user)}</td><td>${fmt(r.coins)}</td></tr>`
      ).join("") || "<tr><td colspan=3>empty</td></tr>";
    } catch (_) {}
  }

  el("btnClick").addEventListener("click", onClick);
  el("btnLogin").onclick = login;
  el("btnLogout").onclick = logout;
  el("btnSync").onclick = syncState;
  el("btnPromo").onclick = redeem;
  el("btnPrestige").onclick = prestige;
  el("btnRefresh").onclick = refreshBoard;

  if (user) {
    el("userInput").value = user;
  }
  if (token) {
    setStatus("session restored · …" + token.slice(-6), true);
    api("/api/me").then((j) => { applyState(j); loadShop(); }).catch(() => setStatus("session expired — login", false));
  }
  render();
  refreshBoard();
})();
