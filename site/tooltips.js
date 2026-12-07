// tooltips.js - progressive enhancement for pure-CSS .term[data-tip] glossary
// tooltips. Keeps zero-JS CSS hover/focus working while clamping horizontal
// overflow to the viewport, flipping below when near the sticky masthead, and
// supporting tap-to-open/dismiss on touchscreens.
(() => {
  "use strict";

  const PAD = 16;
  const MAX_TIP_W = 320;
  let openTerm = null;

  function place(el) {
    const rect = el.getBoundingClientRect();
    const vw = document.documentElement.clientWidth || window.innerWidth;
    const tipW = Math.min(MAX_TIP_W, vw - PAD * 2);
    const center = rect.left + rect.width / 2;
    const leftEdge = center - tipW / 2;
    const rightEdge = center + tipW / 2;
    let shift = 0;
    if (leftEdge < PAD) shift = PAD - leftEdge;
    else if (rightEdge > vw - PAD) shift = (vw - PAD) - rightEdge;
    el.style.setProperty("--tip-shift", `${Math.round(shift)}px`);

    const nav = document.querySelector(".kf-nav");
    const navBottom = nav ? nav.getBoundingClientRect().bottom : 0;
    const inHero = !!el.closest(".hero");
    const needBelow = !inHero && (rect.top - navBottom < 120);
    el.classList.toggle("tip-below", needBelow);
  }

  function closeOpen() {
    if (!openTerm) return;
    openTerm.classList.remove("tip-open");
    openTerm = null;
  }

  document.addEventListener("pointerenter", (e) => {
    const el = e.target?.closest?.(".term[data-tip]");
    if (el) place(el);
  }, true);

  document.addEventListener("focusin", (e) => {
    const el = e.target?.closest?.(".term[data-tip]");
    if (el) place(el);
  });

  document.addEventListener("click", (e) => {
    const el = e.target?.closest?.(".term[data-tip]");
    if (!el) {
      closeOpen();
      return;
    }
    if (openTerm && openTerm !== el) closeOpen();
    place(el);
    const willOpen = !el.classList.contains("tip-open");
    el.classList.toggle("tip-open", willOpen);
    openTerm = willOpen ? el : null;
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeOpen();
      if (document.activeElement?.classList?.contains("term")) {
        document.activeElement.blur();
      }
    }
  });
})();
