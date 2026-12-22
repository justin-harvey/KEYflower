// setup.js: "Mark as done" progress for the KEYflower setup portal.
// Progress is a list of task slugs in this browser's localStorage only; it is
// never sent anywhere. Without storage (private mode, blocked), the buttons
// still toggle for this page view.
(function () {
  "use strict";
  var KEY = "kf-setup-done";
  function load() {
    try { var v = JSON.parse(localStorage.getItem(KEY) || "[]"); return Array.isArray(v) ? v : []; }
    catch (_) { return []; }
  }
  var done = load();
  function save() { try { localStorage.setItem(KEY, JSON.stringify(done)); } catch (_) {} }
  function paint() {
    var tasks = {};
    document.querySelectorAll("li[data-task]").forEach(function (li) {
      var slug = li.getAttribute("data-task");
      li.setAttribute("data-done", done.indexOf(slug) >= 0 ? "true" : "false");
      if (li.getAttribute("data-count") === "true") tasks[slug] = true;
    });
    var total = Object.keys(tasks).length;
    var count = done.filter(function (s) { return tasks[s]; }).length;
    document.querySelectorAll("[data-setup-progress]").forEach(function (el) {
      if (total) el.textContent = count + " of " + total + " done";
    });
    document.querySelectorAll(".setup-done").forEach(function (btn) {
      var on = done.indexOf(btn.getAttribute("data-task")) >= 0;
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.textContent = on ? "Done \u2713" : "Mark as done";
    });
  }
  document.querySelectorAll(".setup-done").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var slug = btn.getAttribute("data-task");
      var at = done.indexOf(slug);
      if (at >= 0) done.splice(at, 1); else done.push(slug);
      save();
      paint();
    });
  });
  paint();
})();
