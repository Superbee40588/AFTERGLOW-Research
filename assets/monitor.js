/* Privacy-conscious error monitor.
   Records ONLY: script error summaries, failed internal link targets, and
   their page path + time. No keystrokes, no browsing history, no identifiers.
   Records stay in this browser's localStorage (max 20); nothing is sent
   anywhere. The report form can attach them to a GitHub issue the visitor
   chooses to open. */
(function () {
  var KEY = "afterglow-errors";
  function load() {
    try { return JSON.parse(localStorage.getItem(KEY) || "[]"); } catch (e) { return []; }
  }
  function push(rec) {
    try {
      var all = load();
      rec.time = new Date().toISOString();
      all.push(rec);
      localStorage.setItem(KEY, JSON.stringify(all.slice(-20)));
    } catch (e) {}
  }
  window.addEventListener("error", function (ev) {
    var t = ev.target;
    if (t && t.tagName && (t.tagName === "SCRIPT" || t.tagName === "LINK" || t.tagName === "IMG")) {
      push({ kind: "resource", url: location.pathname,
             detail: t.tagName.toLowerCase() + " " + (t.src || t.href || "") + " failed" });
      return;
    }
    push({ kind: "js-error", url: location.pathname,
           detail: (ev.message || "script error") + (ev.lineno ? (" line " + ev.lineno) : "")
             + " viewport " + window.innerWidth + "x" + window.innerHeight });
  }, true);
  window.addEventListener("unhandledrejection", function (ev) {
    var r = ev.reason;
    push({ kind: "promise", url: location.pathname,
           detail: (r && (r.message || String(r))) || "unhandled rejection" });
  });
  /* Internal link check: same-origin links only, at most 30, GET with a
     no-store cache mode. Results are local. */
  window.addEventListener("load", function () {
    /* Performance summary: timings only, no query text or identifiers. */
    try {
      var nav = performance.getEntriesByType && performance.getEntriesByType("navigation")[0];
      if (nav) {
        push({ kind: "perf", url: location.pathname,
               detail: "load " + Math.round(nav.loadEventEnd || 0) + "ms, dcl "
                 + Math.round(nav.domContentLoadedEventEnd || 0) + "ms" });
      }
    } catch (e) {}
    /* Search outcomes: the query text is never read or stored. */
    document.addEventListener("afterglow-search", function (ev) {
      if (ev.detail && ev.detail.results === 0) {
        push({ kind: "search", url: location.pathname, detail: "0 results" });
      }
    });
    var seen = {}, links = [];
    Array.prototype.forEach.call(document.querySelectorAll("a[href]"), function (a) {
      var h = a.getAttribute("href");
      if (!h || h[0] === "#" || h.indexOf("http") === 0 || h.indexOf("mailto:") === 0) return;
      if (seen[h] || links.length >= 30) return;
      seen[h] = 1;
      links.push(h);
    });
    links.forEach(function (h) {
      fetch(h, { method: "GET", cache: "no-store" }).then(function (r) {
        if (!r.ok) push({ kind: "link", url: location.pathname, detail: h + " -> HTTP " + r.status });
      }).catch(function () {
        push({ kind: "link", url: location.pathname, detail: h + " -> network error" });
      });
    });
  });
})();
