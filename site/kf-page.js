// kf-page.js: shared behaviour for the landing page and feature pages.
// Touch scroll rail, quick-start tabs, copy buttons, and #id deep links that
// open <details>. Zero dependencies; every feature degrades to plain HTML.
(function () {
  "use strict";

  // Draggable scroll rail: reflects scroll position and lets a thumb slide the
  // page up/down. Shown only on coarse (touch) pointers via brand.css.
  (function () {
    var rail = document.getElementById("scrollrail");
    if (!rail || !window.PointerEvent) return;
    var thumb = rail.querySelector(".thumb");
    var doc = document.documentElement;
    var dragging = false;
    function maxScroll() { return Math.max(0, doc.scrollHeight - doc.clientHeight); }
    function layout() {
      var m = maxScroll();
      if (m <= 0) { rail.style.display = "none"; return; }
      rail.style.display = "";
      var trackH = rail.clientHeight;
      var th = Math.max(44, trackH * doc.clientHeight / doc.scrollHeight);
      thumb.style.height = th + "px";
      thumb.style.transform = "translateY(" + (window.scrollY / m) * (trackH - th) + "px)";
    }
    function scrollToPointer(clientY) {
      var trackH = rail.clientHeight, th = thumb.offsetHeight;
      var frac = (clientY - rail.getBoundingClientRect().top - th / 2) / (trackH - th);
      frac = frac < 0 ? 0 : frac > 1 ? 1 : frac;
      window.scrollTo(0, frac * maxScroll());
    }
    rail.addEventListener("pointerdown", function (e) {
      dragging = true; rail.classList.add("active");
      try { rail.setPointerCapture(e.pointerId); } catch (_) {}
      scrollToPointer(e.clientY); e.preventDefault();
    });
    rail.addEventListener("pointermove", function (e) { if (dragging) { scrollToPointer(e.clientY); e.preventDefault(); } });
    function end() { dragging = false; rail.classList.remove("active"); }
    rail.addEventListener("pointerup", end);
    rail.addEventListener("pointercancel", end);
    window.addEventListener("scroll", layout, { passive: true });
    window.addEventListener("resize", layout);
    window.addEventListener("load", layout);
    if (window.ResizeObserver) new ResizeObserver(layout).observe(document.body);
    layout();
  })();

  // Tabs (WAI-ARIA pattern), one independent group per [role=tablist].
  // Without JS every panel stays visible.
  document.querySelectorAll('[role="tablist"]').forEach(function (list) {
    var tabs = Array.prototype.slice.call(list.querySelectorAll('[role="tab"]'));
    if (!tabs.length) return;
    function select(tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.tabIndex = on ? 0 : -1;
        var panel = document.getElementById(t.getAttribute("aria-controls"));
        if (panel) panel.hidden = !on;
      });
      if (focus) tab.focus();
    }
    tabs.forEach(function (t, i) {
      t.addEventListener("click", function () { select(t, false); });
      t.addEventListener("keydown", function (e) {
        var next = null;
        if (e.key === "ArrowRight") next = tabs[(i + 1) % tabs.length];
        else if (e.key === "ArrowLeft") next = tabs[(i - 1 + tabs.length) % tabs.length];
        else if (e.key === "Home") next = tabs[0];
        else if (e.key === "End") next = tabs[tabs.length - 1];
        if (next) { e.preventDefault(); select(next, true); }
      });
    });
    var initial = tabs.filter(function (t) { return t.getAttribute("aria-selected") === "true"; })[0] || tabs[0];
    select(initial, false);
  });

  // Copy buttons: data-copy="literal text" or data-copy-target="<panel id>".
  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", "");
    ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
    return ok;
  }
  document.querySelectorAll(".copy").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.getAttribute("data-copy");
      if (!text) {
        var panel = document.getElementById(btn.getAttribute("data-copy-target") || "");
        var pre = panel && panel.querySelector("pre");
        text = pre ? pre.textContent : "";
      }
      if (!text) return;
      function done(ok) {
        btn.textContent = ok ? "Copied" : "Select";
        setTimeout(function () { btn.textContent = "Copy"; }, 1600);
      }
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallbackCopy(text)); });
      } else {
        done(fallbackCopy(text));
      }
    });
  });

  // #id deep links open a matching <details>, and a matching quick-start tab.
  function openTarget(id) {
    var el = id && document.getElementById(id);
    if (!el) return;
    if (el.tagName === "DETAILS") el.open = true;
    if (el.getAttribute("role") === "tabpanel") {
      var tab = document.querySelector('[role="tab"][aria-controls="' + id + '"]');
      if (tab) tab.click();
    }
  }
  function fromHash() {
    try { openTarget(decodeURIComponent(location.hash.slice(1))); } catch (_) {}
  }
  window.addEventListener("hashchange", fromHash);
  fromHash();
})();
