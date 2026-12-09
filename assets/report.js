/* Visitor problem reports.
   Nothing is collected or sent by this page. The form only builds a GitHub
   issue link; the visitor decides whether to submit it on GitHub.
   Categories cover: broken links, wrong/outdated info, display/mobile,
   search, missing content and general suggestions. */
(function () {
  var open = document.getElementById("report-open");
  var form = document.getElementById("report-form");
  if (!open || !form) return;
  var cat = document.getElementById("report-cat");
  var pageIn = document.getElementById("report-page");
  var desc = document.getElementById("report-desc");
  var send = document.getElementById("report-send");
  var preview = document.getElementById("report-preview");

  pageIn.value = location.pathname;
  open.addEventListener("click", function () {
    form.hidden = !form.hidden;
    open.setAttribute("aria-expanded", String(!form.hidden));
  });

  function build() {
    var title = "[report] " + cat.value + " on " + pageIn.value;
    var body = "**Category:** " + cat.value
      + "\n**Page:** " + pageIn.value
      + "\n**User agent:** " + navigator.userAgent
      + "\n\n**Description**\n" + (desc.value || "(no description)");
    return "https://github.com/Superbee40588/AFTERGLOW-Research/issues/new"
      + "?labels=report"
      + "&title=" + encodeURIComponent(title)
      + "&body=" + encodeURIComponent(body);
  }
  function refresh() {
    send.href = build();
    preview.textContent = send.href.length > 90 ? send.href.slice(0, 90) + "..." : send.href;
  }
  cat.addEventListener("change", refresh);
  desc.addEventListener("input", refresh);
  refresh();

  /* If monitor.js recorded errors on this page, offer them in the report. */
  try {
    var errs = JSON.parse(localStorage.getItem("afterglow-errors") || "[]");
    errs = errs.filter(function (e) { return e.url === location.pathname; });
    if (errs.length) {
      var note = document.getElementById("report-detected");
      if (note) {
        note.hidden = false;
        note.textContent = errs.length + " script/link problem(s) detected on this page - they will be attached to the report.";
        desc.value = (desc.value + "\n\nDetected:\n" + errs.map(function (e) { return "- " + e.kind + ": " + e.detail; }).join("\n")).trim();
        refresh();
      }
    }
  } catch (e) {}
})();
