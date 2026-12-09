/* Document search: filters the cards on docs.html by their data-search text.
   No dependencies, no network. */
(function () {
  var q = document.getElementById("q");
  if (!q) return;
  var cards = Array.prototype.slice.call(document.querySelectorAll("#docs .doc"));
  q.addEventListener("input", function () {
    var needle = q.value.toLowerCase().trim();
    var shown = 0;
    cards.forEach(function (c) {
      var hit = !needle || (c.getAttribute("data-search") || "").indexOf(needle) >= 0;
      c.style.display = hit ? "" : "none";
      if (hit) shown++;
    });
    var empty = document.getElementById("noresults");
    document.dispatchEvent(new CustomEvent("afterglow-search", { detail: { results: shown } }));
    if (!empty) {
      empty = document.createElement("p");
      empty.id = "noresults";
      empty.className = "muted";
      empty.textContent = "No documents match that search.";
      document.getElementById("docs").parentNode.insertBefore(empty, document.getElementById("docs"));
    }
    empty.style.display = shown ? "none" : "";
  });
})();
