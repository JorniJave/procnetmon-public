(() => {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const finePointer = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
  const wideEnough = () => window.matchMedia("(min-width: 901px)").matches;

  const clamp = (n, min, max) => Math.min(max, Math.max(min, n));
  const lerp = (a, b, t) => a + (b - a) * t;

  /* Mobile nav */
  const toggle = document.querySelector(".nav-toggle");
  const menu = document.getElementById("mobile-menu");
  if (toggle && menu) {
    const setOpen = (open) => {
      menu.hidden = !open;
      menu.classList.toggle("is-open", open);
      toggle.setAttribute("aria-expanded", String(open));
    };
    toggle.addEventListener("click", () => setOpen(menu.hidden));
    menu.querySelectorAll("a").forEach((a) => a.addEventListener("click", () => setOpen(false)));
  }

  /* Close-look chips */
  const look = document.querySelector("[data-closelook]");
  if (look) {
    const img = document.getElementById("lookImg");
    const title = document.getElementById("lookTitle");
    const body = document.getElementById("lookBody");
    const chips = [...look.querySelectorAll(".chip")];
    chips.forEach((chip) => {
      chip.addEventListener("click", () => {
        chips.forEach((c) => {
          const on = c === chip;
          c.classList.toggle("is-active", on);
          c.setAttribute("aria-selected", String(on));
        });
        if (!img) return;
        img.classList.add("is-fade");
        window.setTimeout(() => {
          img.src = chip.dataset.src;
          img.alt = chip.dataset.title || "";
          if (title) title.textContent = chip.dataset.title || "";
          if (body) body.textContent = chip.dataset.body || "";
          img.classList.remove("is-fade");
        }, 180);
      });
    });
  }

  /* Smooth anchors (same-page only) */
  document.querySelectorAll('a[href^="#"]').forEach((a) => {
    a.addEventListener("click", (e) => {
      const id = a.getAttribute("href");
      if (!id || id === "#") return;
      const target = document.querySelector(id);
      if (!target) return;
      e.preventDefault();
      target.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    });
  });

  /* ——— Lightbox (always on) ——— */
  const zoomStages = [...document.querySelectorAll(".screen-stage")].filter((stage) =>
    stage.querySelector("img")
  );

  const lightbox = document.createElement("div");
  lightbox.className = "lightbox";
  lightbox.hidden = true;
  lightbox.innerHTML = `
    <div class="lightbox__panel" role="dialog" aria-modal="true" aria-label="Просмотр изображения">
      <button class="lightbox__close" type="button" aria-label="Закрыть">
        <svg width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden="true">
          <path d="M2 2l10 10M12 2L2 12" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>
        </svg>
      </button>
      <img class="lightbox__img" alt="" />
      <p class="lightbox__cap"></p>
    </div>
  `;
  document.body.appendChild(lightbox);

  const lbImg = lightbox.querySelector(".lightbox__img");
  const lbCap = lightbox.querySelector(".lightbox__cap");
  const lbClose = lightbox.querySelector(".lightbox__close");
  let lastFocus = null;

  const openLightbox = (src, alt) => {
    lastFocus = document.activeElement;
    lbImg.src = src;
    lbImg.alt = alt || "";
    lbCap.textContent = alt || "Полный кадр";
    lightbox.hidden = false;
    requestAnimationFrame(() => lightbox.classList.add("is-open"));
    document.documentElement.style.overflow = "hidden";
    lbClose.focus({ preventScroll: true });
  };

  const closeLightbox = () => {
    lightbox.classList.remove("is-open");
    document.documentElement.style.overflow = "";
    window.setTimeout(() => {
      if (!lightbox.classList.contains("is-open")) {
        lightbox.hidden = true;
        lbImg.removeAttribute("src");
      }
    }, reduce ? 0 : 280);
    if (lastFocus && typeof lastFocus.focus === "function") {
      lastFocus.focus({ preventScroll: true });
    }
  };

  lbClose.addEventListener("click", closeLightbox);
  lightbox.addEventListener("click", (e) => {
    if (e.target === lightbox) closeLightbox();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && lightbox.classList.contains("is-open")) {
      e.preventDefault();
      closeLightbox();
    }
  });

  zoomStages.forEach((stage) => {
    const img = stage.querySelector("img");
    if (!img) return;
    stage.setAttribute("data-zoom", "");
    stage.setAttribute("role", "button");
    stage.setAttribute("tabindex", "0");
    stage.setAttribute("aria-label", `Открыть: ${img.alt || "изображение"}`);

    const openFromStage = () => {
      const src = img.currentSrc || img.src;
      openLightbox(src, img.alt || "");
    };

    stage.addEventListener("click", (e) => {
      e.preventDefault();
      openFromStage();
    });
    stage.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openFromStage();
      }
    });
  });

  if (reduce) {
    document.documentElement.classList.add("reduced-motion");
    document.querySelectorAll("[data-reveal], [data-reveal-stagger]").forEach((el) => {
      el.classList.add("is-in");
    });
    return;
  }

  /* Scroll progress */
  const bar = document.createElement("div");
  bar.className = "scroll-progress";
  bar.setAttribute("aria-hidden", "true");
  document.body.appendChild(bar);

  /* Reveal */
  const reveals = [...document.querySelectorAll("[data-reveal], [data-reveal-stagger]")];
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add("is-in");
          io.unobserve(entry.target);
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -10% 0px" }
    );
    reveals.forEach((el) => io.observe(el));
  } else {
    reveals.forEach((el) => el.classList.add("is-in"));
  }

  /* Strong 3D tilt + float */
  const stages = [...document.querySelectorAll("[data-tilt]")];
  const state = new Map();

  stages.forEach((el) => {
    const baseRx = Number(el.dataset.rx || 10);
    const baseRy = Number(el.dataset.ry || -16);
    const intensity = Number(el.dataset.tiltIntensity || 16);
    state.set(el, {
      baseRx,
      baseRy,
      intensity,
      tx: 0,
      ty: 0,
      cx: 0,
      cy: 0,
      floatPhase: Math.random() * Math.PI * 2,
    });

    if (!finePointer) return;

    el.addEventListener("pointerenter", () => el.classList.add("is-tilting"));
    el.addEventListener("pointerleave", () => {
      el.classList.remove("is-tilting");
      const s = state.get(el);
      s.tx = 0;
      s.ty = 0;
    });
    el.addEventListener("pointermove", (e) => {
      const s = state.get(el);
      const rect = el.getBoundingClientRect();
      s.tx = clamp((e.clientX - rect.left) / rect.width - 0.5, -0.5, 0.5);
      s.ty = clamp((e.clientY - rect.top) / rect.height - 0.5, -0.5, 0.5);
    });
  });

  const hero = document.querySelector(".hero");
  const heroStage = document.querySelector(".hero__stage");
  const heroCopy = document.querySelectorAll(
    ".hero__lockup, .hero__headline, .hero__sub, .hero__purchase"
  );

  let start = performance.now();

  function frame(now) {
    const t = (now - start) / 1000;
    const max = document.documentElement.scrollHeight - window.innerHeight;
    const p = max > 0 ? window.scrollY / max : 0;
    bar.style.transform = `scaleX(${clamp(p, 0, 1)})`;

    if (hero && heroStage) {
      const rect = hero.getBoundingClientRect();
      const h = Math.max(1, hero.offsetHeight);
      const progress = clamp(-rect.top / (h * 0.65), 0, 1);
      heroCopy.forEach((el, i) => {
        el.style.transform = `translate3d(0, ${progress * (16 + i * 5)}px, 0)`;
        el.style.opacity = String(1 - progress * 0.8);
      });
    }

    stages.forEach((el) => {
      if (!wideEnough()) {
        el.style.transform = "";
        return;
      }
      const s = state.get(el);
      s.cx = lerp(s.cx, s.tx, 0.14);
      s.cy = lerp(s.cy, s.ty, 0.14);

      const floatY = Math.sin(t * 1.05 + s.floatPhase) * 10;
      const floatRx = Math.sin(t * 0.6 + s.floatPhase) * 2.2;
      const floatRy = Math.cos(t * 0.5 + s.floatPhase) * 2.8;

      const rect = el.getBoundingClientRect();
      const mid = rect.top + rect.height * 0.5;
      const view = window.innerHeight || 1;
      const parallax = clamp((mid - view * 0.5) / view, -1, 1);

      const rx = s.baseRx + -s.cy * s.intensity + floatRx + parallax * 5;
      const ry = s.baseRy + s.cx * s.intensity + floatRy;
      const rz = s.cx * 3.2;
      const tz = 36 + Math.abs(s.cx) * 28 + Math.abs(s.cy) * 18;

      el.style.transform = `translate3d(0, ${floatY + parallax * -22}px, 0) rotateX(${rx}deg) rotateY(${ry}deg) rotateZ(${rz}deg) translateZ(${tz}px)`;
    });

    /* Local nav */
    const sections = [...document.querySelectorAll("main section[id]")];
    const localLinks = [...document.querySelectorAll(".local-nav__links a")];
    if (sections.length && localLinks.length) {
      let current = "top";
      for (const sec of sections) {
        if (sec.getBoundingClientRect().top <= 130) current = sec.id;
      }
      const map = {
        top: "Обзор",
        monitor: "Модули",
        mitm: "Модули",
        capture: "Модули",
        lab: "Модули",
        agent: "Модули",
        specs: "Технические данные",
        download: "Скачать",
      };
      const label = map[current] || "Обзор";
      localLinks.forEach((a) => {
        a.classList.toggle("is-active", a.textContent.trim() === label);
      });
    }

    requestAnimationFrame(frame);
  }

  requestAnimationFrame(frame);
  document.querySelector(".hero")?.classList.add("hero--ready");

  /* Visit beacon — fail silently if API down */
  try {
    const body = JSON.stringify({ path: location.pathname + location.search });
    if (navigator.sendBeacon) {
      navigator.sendBeacon("/api/v1/visit", new Blob([body], { type: "application/json" }));
    } else {
      fetch("/api/v1/visit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
        keepalive: true,
        mode: "same-origin",
      }).catch(() => {});
    }
  } catch (_) {}
})();
