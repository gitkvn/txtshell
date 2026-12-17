// The homepage explainer (index.html section.ex; styles.css "HOMEPAGE EXPLAINER"). The animation is
// CSS, created only once this file arms it and paused by default; this file decides when it runs: while at least half of it is in view
// and the tab is visible, unless Pause is pressed. It plays once and holds on the end card, where
// Replay starts it over. With prefers-reduced-motion the CSS shows the static words and nothing runs.
// The end card's Start writing is wired in app.js, next to the hero's (dismissIntroOverlay).
(() => {
  const ex = document.querySelector(".ex");
  if (!ex) return;
  const end = ex.querySelector(".ex-end");
  const pause = ex.querySelector(".ex-pause");
  const replay = ex.querySelector(".ex-replay");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  let inView = false;
  let paused = false;
  let done = false;

  const update = () => {
    ex.classList.toggle("is-playing", ex.classList.contains("is-armed") && inView && !paused && !done && !document.hidden && !reduce.matches);
  };

  // The animations are created (styles.css, .is-armed) only after the homepage's first paint, so ~70 of
  // them never hold it up; until then the stage shows its opening frame. Where paint timing isn't
  // reported, after the load event.
  const arm = () => {
    if (ex.classList.contains("is-armed")) return;
    ex.classList.add("is-armed");
    update();
  };
  if (PerformanceObserver.supportedEntryTypes?.includes("paint")) {
    new PerformanceObserver((list, observer) => {
      if (!list.getEntries().some((entry) => entry.name === "first-contentful-paint")) return;
      observer.disconnect();
      setTimeout(arm, 0);
    }).observe({ type: "paint", buffered: true });
  } else if (document.readyState === "complete") arm();
  else window.addEventListener("load", arm, { once: true });

  new IntersectionObserver(
    (entries) => {
      for (const entry of entries) inView = entry.isIntersecting && entry.intersectionRatio >= 0.5;
      update();
    },
    { threshold: [0, 0.5] },
  ).observe(ex);

  // The end card's own animation is the last to finish: from then on it stays.
  end.addEventListener("animationend", (event) => {
    if (event.target !== end) return;
    done = true;
    const hadFocus = document.activeElement === pause;
    pause.hidden = true;
    replay.hidden = false;
    if (hadFocus) replay.focus();
    update();
  });

  pause.addEventListener("click", () => {
    paused = !paused;
    pause.setAttribute("aria-pressed", String(paused));
    update();
  });

  replay.addEventListener("click", () => {
    done = false;
    paused = false;
    pause.setAttribute("aria-pressed", "false");
    // Drop every animation for one style pass, so each starts again from 0.
    ex.classList.add("is-reset");
    void ex.offsetWidth;
    ex.classList.remove("is-reset");
    replay.hidden = true;
    pause.hidden = false;
    pause.focus();
    update();
  });

  document.addEventListener("visibilitychange", update);
  reduce.addEventListener("change", update);
})();
