/* Custom dropdowns — native <select> popups on Windows can't be styled (blue OS highlight). */
(function () {
  function optionLabel(opt) {
    return (opt && (opt.textContent || opt.label || opt.value)) || "";
  }

  function closeAll(except) {
    document.querySelectorAll(".pnm-dd.open").forEach((dd) => {
      if (except && dd === except) return;
      dd.classList.remove("open");
      const menu = dd.querySelector(".pnm-dd-menu");
      if (menu) menu.hidden = true;
      const btn = dd.querySelector(".pnm-dd-btn");
      if (btn) btn.setAttribute("aria-expanded", "false");
    });
  }

  function syncButton(dd, select) {
    const btn = dd.querySelector(".pnm-dd-btn");
    const label = btn?.querySelector(".pnm-dd-label");
    if (!label) return;
    const opt = select.options[select.selectedIndex];
    label.textContent = optionLabel(opt) || select.value || "—";
  }

  function rebuildMenu(dd, select) {
    const menu = dd.querySelector(".pnm-dd-menu");
    if (!menu) return;
    menu.innerHTML = "";
    [...select.options].forEach((opt, index) => {
      if (opt.hidden) return;
      const item = document.createElement("button");
      item.type = "button";
      item.className = "pnm-dd-item" + (opt.selected ? " active" : "");
      item.textContent = optionLabel(opt);
      item.disabled = opt.disabled;
      item.dataset.index = String(index);
      item.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        select.selectedIndex = index;
        select.dispatchEvent(new Event("change", { bubbles: true }));
        select.dispatchEvent(new Event("input", { bubbles: true }));
        syncButton(dd, select);
        rebuildMenu(dd, select);
        closeAll();
      });
      menu.appendChild(item);
    });
  }

  function enhance(select) {
    if (!select || select.dataset.pnmSelect === "1") return;
    if (select.multiple || select.size > 1) return;
    select.dataset.pnmSelect = "1";

    const wrap = document.createElement("div");
    wrap.className = "pnm-dd";
    if (select.id === "pmMethod") wrap.classList.add("pnm-dd-mono");
    if (select.className) wrap.classList.add(...select.className.split(/\s+/).filter(Boolean));

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pnm-dd-btn";
    btn.setAttribute("aria-haspopup", "listbox");
    btn.setAttribute("aria-expanded", "false");
    if (select.title) btn.title = select.title;
    btn.innerHTML = '<span class="pnm-dd-label"></span><span class="pnm-dd-chev" aria-hidden="true"></span>';

    const menu = document.createElement("div");
    menu.className = "pnm-dd-menu";
    menu.hidden = true;
    menu.setAttribute("role", "listbox");

    select.classList.add("pnm-dd-native");
    select.parentNode.insertBefore(wrap, select);
    wrap.appendChild(btn);
    wrap.appendChild(menu);
    wrap.appendChild(select);

    const open = () => {
      closeAll(wrap);
      rebuildMenu(wrap, select);
      wrap.classList.add("open");
      menu.hidden = false;
      btn.setAttribute("aria-expanded", "true");
    };

    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (select.disabled) return;
      if (wrap.classList.contains("open")) closeAll();
      else open();
    });

    select.addEventListener("change", () => {
      syncButton(wrap, select);
      rebuildMenu(wrap, select);
    });

    const mo = new MutationObserver(() => {
      syncButton(wrap, select);
      if (wrap.classList.contains("open")) rebuildMenu(wrap, select);
    });
    mo.observe(select, { childList: true, subtree: true, attributes: true });

    syncButton(wrap, select);
  }

  function enhanceAll(root = document) {
    root.querySelectorAll("select").forEach(enhance);
  }

  document.addEventListener("click", () => closeAll());
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeAll();
  });

  window.pnmSelect = { enhance, enhanceAll, closeAll };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => enhanceAll());
  } else {
    enhanceAll();
  }
})();
