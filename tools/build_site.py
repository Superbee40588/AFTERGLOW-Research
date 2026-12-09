#!/usr/bin/env python3
"""AFTERGLOW research site builder.

Reads the public-safe Markdown in docs/ plus CHANGELOG entries, renders
docs/*.html, and regenerates the portal pages. No external dependencies.

It never reads the private research tree: docs/ is the approved source set.
"""
import os, re, json, html, hashlib, datetime, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
OUT = ROOT
STATE = os.path.join(ROOT, ".publish-state.json")
INDEX = os.path.join(ROOT, "research-index.json")

AREAS = {
    "01": ("methodology", "Research methodology"),
    "02": ("kernel", "Kernel architecture and static analysis"),
    "03": ("memory", "Memory safety and reliability"),
    "04": ("status", "Research status"),
    "05": ("policy", "Publication policy"),
    "06": ("test", "Test results and validation"),
}
AREA_LABEL = {
    "methodology": "Research methodology",
    "kernel": "Kernel architecture and static analysis",
    "memory": "Memory safety and reliability",
    "webkit": "WebKit research",
    "copyio": "Copyin/copyout analysis",
    "firmware": "PS4 firmware research",
    "1404": "Firmware 14.04 investigation",
    "status": "Research status",
    "policy": "Publication policy",
    "test": "Test results and validation",
    "openq": "Unresolved questions",
    "research": "Research notes",
}
STATUS_LABEL = {
    "verified": "Verified (static evidence)",
    "in-progress": "In progress",
    "pending": "Pending validation",
    "unresolved": "Unresolved",
    "documented": "Documented",
}
STATUS_CLASS = {
    "verified": "ok", "in-progress": "warn", "pending": "warn",
    "unresolved": "bad", "documented": "dim",
}

# --------------------------------------------------------------------------
# tiny Markdown renderer (the subset the research docs actually use)
# --------------------------------------------------------------------------
def inline(s):
    s = html.escape(s, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", s)
    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', s)
    return s

def md(text):
    lines = text.splitlines()
    out, i = [], 0
    in_list = in_code = in_quote = False
    table = []
    def close():
        nonlocal in_list, in_quote, table
        if in_list: out.append("</ul>"); in_list = False
        if in_quote: out.append("</blockquote>"); in_quote = False
        if table:
            head = table[0]
            cells = [c.strip() for c in head.strip("|").split("|")]
            out.append("<table><thead><tr>" + "".join("<th>%s</th>" % inline(c) for c in cells) + "</tr></thead><tbody>")
            for row in table[2:]:
                cs = [c.strip() for c in row.strip("|").split("|")]
                out.append("<tr>" + "".join("<td>%s</td>" % inline(c) for c in cs) + "</tr>")
            out.append("</tbody></table>")
            table = []
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):
            close()
            if not in_code:
                out.append("<pre><code>"); in_code = True
            else:
                out.append("</code></pre>"); in_code = False
            i += 1; continue
        if in_code:
            out.append(html.escape(ln)); i += 1; continue
        if re.match(r"^\|.*\|", ln):
            if in_list: out.append("</ul>"); in_list = False
            table.append(ln); i += 1; continue
        else:
            if table: close()
        m = re.match(r"^(#{1,4})\s+(.*)", ln)
        if m:
            close()
            n = len(m.group(1))
            out.append("<h%d>%s</h%d>" % (n, inline(m.group(2)), n))
            i += 1; continue
        if re.match(r"^\s*[-*]\s+", ln):
            if in_quote: out.append("</blockquote>"); in_quote = False
            if not in_list: out.append("<ul>"); in_list = True
            out.append("<li>%s</li>" % inline(re.sub(r"^\s*[-*]\s+", "", ln)))
            i += 1; continue
        if in_list: out.append("</ul>"); in_list = False
        if ln.startswith(">"):
            if not in_quote: out.append("<blockquote>"); in_quote = True
            out.append("<p>%s</p>" % inline(ln[1:].strip()))
            i += 1; continue
        if in_quote: out.append("</blockquote>"); in_quote = False
        if re.match(r"^---+$", ln.strip()):
            out.append("<hr>"); i += 1; continue
        if not ln.strip():
            i += 1; continue
        para = [ln]
        while i + 1 < len(lines) and lines[i + 1].strip() and not re.match(r"^(#|\||\s*[-*]\s|>|```|---)", lines[i + 1]):
            i += 1
            para.append(lines[i])
        out.append("<p>%s</p>" % inline(" ".join(x.strip() for x in para)))
        i += 1
    close()
    return "\n".join(out)

# --------------------------------------------------------------------------
# front matter + doc metadata
# --------------------------------------------------------------------------
def parse_doc(path):
    raw = open(path, encoding="utf-8").read()
    meta = {}
    body = raw
    if raw.startswith("---"):
        end = raw.find("\n---", 3)
        if end > 0:
            head = raw[3:end]
            body = raw[end + 4:].lstrip("\n")
            for line in head.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip()
    name = os.path.basename(path)
    key = name.split("-")[0]
    area, _ = AREAS.get(key, ("research", ""))
    title = meta.get("title")
    if not title:
        m = re.search(r"^#\s+(.*)$", body, re.M)
        title = m.group(1).strip() if m else name
    summary = meta.get("summary", "")
    if not summary:
        paras = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip() and not p.strip().startswith("#")]
        summary = (paras[0][:180] + "...") if paras and len(paras[0]) > 180 else (paras[0] if paras else "")
    status = meta.get("status", "documented")
    date = meta.get("date", datetime.date.fromtimestamp(os.path.getmtime(path)).isoformat())
    return {
        "file": name, "slug": name[:-3], "title": title, "summary": summary,
        "area": meta.get("area", area), "status": status, "date": date,
        "body": body, "sha": hashlib.sha256(raw.encode()).hexdigest(),
    }

def load_docs():
    if not os.path.isdir(DOCS):
        return []
    items = [parse_doc(os.path.join(DOCS, n)) for n in sorted(os.listdir(DOCS))
             if n.endswith(".md")]
    items.sort(key=lambda d: d["slug"])
    return items

# --------------------------------------------------------------------------
# shared page shell
# --------------------------------------------------------------------------
NAV = [("index.html", "Home"), ("research.html", "Research"), ("dashboard.html", "Dashboard"),
       ("docs.html", "Documents"), ("docs/09-full-disclosure.html", "Disclosure"),
       ("webkit.html", "WebKit"), ("changelog.html", "Changelog"),
       ("about.html", "About"), ("lab.html", "Lab")]

def page(title, active, body, prefix=""):
    nav = "".join('<a href="%s%s"%s>%s</a>' % (prefix, h, ' class="on"' if h == active else "", t)
                  for h, t in NAV)
    # Site-wide status banner: appears on every tab, including generated docs.
    notice = ('<div class="notice"><strong>Site update 2026-12-09:</strong> full technical '
              'disclosure is published; operator IP and MAC addresses have been redacted at '
              'the operator\'s request. <a href="%sdocs/09-full-disclosure.html">Read the '
              'disclosure</a>. No kernel read/write, root or jailbreak is confirmed.</div>'
              % prefix)
    body = notice + body
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#090d0c">
<meta name="description" content="AFTERGLOW Research - independent console security research, firmware analysis and reproducible technical documentation.">
<title>%s - AFTERGLOW Research</title>
<link rel="stylesheet" href="%sassets/style.css">
</head>
<body>
<header><div class="wrap nav">
  <a class="brand" href="%sindex.html"><span class="mark">A</span>AFTERGLOW <span class="grn">RESEARCH</span></a>
  <nav class="links">%s<a class="gh" href="https://github.com/Superbee40588/AFTERGLOW-Research">GitHub &#8599;</a></nav>
</div></header>
<main class="wrap">
%s
</main>
<footer><div class="wrap foot">
  <span>&copy; 2026 AFTERGLOW Research</span>
  <span>Careful, reproducible technical research &middot; <a href="https://github.com/Superbee40588">GitHub profile</a></span>
</div></footer>
<footer><div class="wrap foot">
  <span>&copy; 2026 AFTERGLOW Research</span>
  <span>Careful, reproducible technical research &middot; <a href="https://github.com/Superbee40588">GitHub profile</a></span>
</div>
<div class="wrap report" id="report">
  <button id="report-open" class="btn small" type="button" aria-expanded="false">Report a problem</button>
  <form id="report-form" hidden>
    <label>Category
      <select id="report-cat">
        <option>broken documentation link</option>
        <option>incorrect or outdated information</option>
        <option>display / mobile layout</option>
        <option>search problem</option>
        <option>missing content</option>
        <option>general suggestion</option>
      </select>
    </label>
    <label>Page <input id="report-page" readonly></label>
    <label>Description <textarea id="report-desc" rows="3" placeholder="Optional details..."></textarea></label>
    <p id="report-detected" class="muted" hidden></p>
    <div class="report-actions">
      <a id="report-send" class="btn primary" href="#" target="_blank" rel="noopener">Open GitHub issue</a>
      <span class="muted" id="report-preview"></span>
    </div>
  </form>
</div>
</footer>
<script src="%sassets/report.js"></script>
<script src="%sassets/monitor.js"></script>
</body>
</html>
""" % (title, prefix, prefix, nav, body, prefix, prefix)

def hero(eyebrow, h1, lead, extra=""):
    return ('<section class="hero"><div class="eyebrow">%s</div><h1>%s</h1>'
            '<p class="lead">%s</p>%s</section>' % (eyebrow, h1, lead, extra))

def card(title, body, tag="", cls=""):
    return ('<article class="card %s">%s<h3>%s</h3>%s</article>'
            % (cls, ('<div class="num">%s</div>' % tag) if tag else "", title, body))

def pill(status):
    return '<span class="pill %s">%s</span>' % (STATUS_CLASS.get(status, "dim"),
                                                STATUS_LABEL.get(status, status))

# --------------------------------------------------------------------------
# pages
# --------------------------------------------------------------------------
def build_pages(docs):
    by_area = {}
    for d in docs:
        by_area.setdefault(d["area"], []).append(d)
    latest = sorted(docs, key=lambda d: (d["date"], d["slug"]), reverse=True)[:5]
    counts = {}
    for d in docs:
        counts[d["status"]] = counts.get(d["status"], 0) + 1

    # ---- homepage
    latest_cards = "".join(card('<a href="docs/%s.html">%s</a>' % (d["slug"], html.escape(d["title"])), "<p>%s</p>%s" % (inline(d["summary"]), pill(d["status"])),
                               "DOC") for d in latest) or card("No documents yet", "<p>Waiting for the first publication.</p>")
    areas = "".join(card(AREA_LABEL.get(a, a), "<p>%d document(s)</p>" % len(v), "AREA")
                    for a, v in sorted(by_area.items()))
    body = hero("Independent technical research / 2026", "Look deeper.<br><span class=\"grn\">Build carefully.</span>",
                "AFTERGLOW is an independent research workspace for console security research, "
                "firmware analysis, reverse engineering, and the tools that make technical "
                "investigations reproducible.",
                '<div class="actions"><a class="btn primary" href="research.html">Explore research</a>'
                '<a class="btn" href="docs/09-full-disclosure.html">Full disclosure</a>'
                '<a class="btn" href="https://github.com/Superbee40588/AFTERGLOW-Research">View repository &#8599;</a></div>')
    body += '<section class="strip">'
    body += '<div><b>%d</b><span>documents</span></div>' % len(docs)
    body += '<div><b>%d</b><span>research areas</span></div>' % len(by_area)
    body += '<div><b>%d</b><span>pending validation</span></div>' % counts.get("pending", 0)
    body += '<div><b>%d</b><span>unresolved questions</span></div>' % counts.get("unresolved", 0)
    body += '</section>'
    body += '<section><div class="head"><div><div class="eyebrow">01 / Latest</div><h2>Latest verified research</h2></div>' \
            '<p>Newest published documents. A document is not a confirmed exploit; statuses say what each one is.</p></div>' \
            '<div class="grid">%s</div></section>' % latest_cards
    body += '<section><div class="head"><div><div class="eyebrow">02 / Library</div><h2>Research areas</h2></div></div><div class="grid">%s</div></section>' % areas
    body += '<section><div class="notice"><strong>Research status notice:</strong> this site does not imply a working ' \
            'jailbreak, confirmed vulnerability or verified compatibility. Findings are published only when supported by evidence. Operator IP and MAC addresses were redacted on 2026-12-09; see the full technical disclosure.</div></section>'
    write("index.html", page("Home", "index.html", body))

    # ---- research library
    groups = ""
    for area, items in sorted(by_area.items()):
        lis = "".join('<li><a href="docs/%s.html">%s</a> %s <span class="date">%s</span></li>'
                      % (d["slug"], html.escape(d["title"]), pill(d["status"]), d["date"]) for d in items)
        groups += '<section class="lib"><h2>%s</h2><ul class="rows">%s</ul></section>' % (AREA_LABEL.get(area, area), lis)
    body = hero("Research library", "Organized research", "Only areas supported by actual source material appear here.")
    body += groups or '<p class="muted">No research documents yet.</p>'
    write("research.html", page("Research", "research.html", body))

    # ---- dashboard
    completed = counts.get("verified", 0) + counts.get("documented", 0)
    active = counts.get("in-progress", 0)
    pending = counts.get("pending", 0)
    unresolved = counts.get("unresolved", 0)
    def stat(n, label, cls=""):
        return '<div class="stat %s"><b>%d</b><span>%s</span></div>' % (cls, n, label)
    body = hero("Research dashboard", "Where the work stands",
                "Counts are derived from document statuses. No percentage or completion estimate is shown, "
                "because there is no measured total to divide by.")
    body += '<section class="stats">%s%s%s%s</section>' % (
        stat(completed, "completed investigations", "ok"), stat(active, "active investigations", "warn"),
        stat(pending, "pending validation", "warn"), stat(unresolved, "unresolved questions", "bad"))
    body += '<section><h2>Current phase</h2><p>Continuous offline kernel audit and publication. ' \
            'The entry-primitive question remains open; no kernel access is confirmed. Full technical disclosure is published; operator IP and MAC addresses were redacted at the operator request.</p></section>'
    body += '<section><h2>Latest updates</h2><ul class="rows">%s</ul></section>' % "".join(
        '<li><a href="docs/%s.html">%s</a> <span class="date">%s</span></li>' % (d["slug"], html.escape(d["title"]), d["date"])
        for d in latest)
    write("dashboard.html", page("Dashboard", "dashboard.html", body))

    # ---- docs index (searchable)
    cards = "".join(
        '<article class="card doc" data-search="%s"><div class="num">%s</div><h3><a href="docs/%s.html">%s</a></h3>'
        '<p>%s</p>%s</article>'
        % (html.escape((d["title"] + " " + d["summary"] + " " + AREA_LABEL.get(d["area"], d["area"])).lower()),
           AREA_LABEL.get(d["area"], d["area"]), d["slug"], html.escape(d["title"]), inline(d["summary"]), pill(d["status"]))
        for d in docs)
    body = hero("Documentation", "Research documents", "Every published document, with its status and area.")
    body += ('<div class="searchbar"><input id="q" type="search" placeholder="Search documents..." '
             'aria-label="Search documents"></div><div class="grid" id="docs">%s</div>' % cards)
    body += '<script src="assets/app.js"></script>'
    write("docs.html", page("Documents", "docs.html", body))

    # ---- changelog
    entries = changelog_entries()
    rows = "".join('<li><b>%s</b> &mdash; %s %s</li>' % (e["date"], e["text"], ('<span class="pill dim">%s</span>' % e["kind"]) if e.get("kind") else "")
                   for e in entries)
    body = hero("Changelog", "Research and site changes", "Chronological record of meaningful changes.")
    body += '<section><ul class="rows">%s</ul></section>' % rows
    write("changelog.html", page("Changelog", "changelog.html", body))

    # ---- about
    body = hero("About", "What AFTERGLOW is",
                "An independent research workspace for console security research, firmware analysis, "
                "reverse engineering and reproducible tooling.")
    body += '<section class="two">'
    body += card("What it investigates", "<p>PS4 firmware behaviour, kernel architecture and static analysis, "
                "memory-safety classes, WebKit behaviour, and the tooling that makes results reproducible.</p>")
    body += card("How findings are classified", "<p>Every result is one of: safe/fixed, safe/bounded, incomplete, "
                "suspicious, or confirmed defect. A suspicious pattern is never promoted without a demonstrated "
                "unsafe data flow.</p>")
    body += card("How results are validated", "<p>Instruction-level evidence against a verified image, independent "
                "cross-checks where possible, and a record when tools disagree. Crashes and memory errors are "
                "symptoms, never proof.</p>")
    body += card("What is not disclosed", "<p>Firmware images, exploit chain files, kernel addresses and patch "
                "tables, payloads, credentials, and console or personal identifiers. "
                "<b>Owner override 2026-12-09:</b> this policy was withdrawn and those categories are "
                "now published verbatim; see the <a href=\"docs/09-full-disclosure.html\">full technical "
                "disclosure</a>. This card is kept as the original record. Operator IP and MAC addresses were redacted on 2026-12-09.</p>")
    body += '</section>'
    body += '<section><h2>Published documents</h2><ul class="rows">%s</ul></section>' % "".join(
        '<li><a href="docs/%s.html">%s</a></li>' % (d["slug"], html.escape(d["title"])) for d in docs)
    write("about.html", page("About", "about.html", body))

    # ---- webkit research workbench
    wf = []
    wp = os.path.join(ROOT, "data", "webkit-findings.json")
    if os.path.exists(wp):
        try:
            wf = json.load(open(wp, encoding="utf-8"))
        except Exception:
            wf = []
    stages = {"fingerprint": "Browser fingerprinting", "non-destructive": "Non-destructive behaviour testing",
              "static": "Static vulnerability research", "runtime": "Runtime vulnerability confirmation",
              "kernel": "Kernel research", "recovery": "Recovery / chain state"}
    used = []
    for f in wf:
        if f.get("stage") and f["stage"] not in used:
            used.append(f["stage"])
    rows = "".join(
        "<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (html.escape(f.get("id", "")), html.escape(f.get("component", "")),
           html.escape(f.get("firmware", "")), html.escape(f.get("evidence", "")),
           html.escape(f.get("repro", "")), html.escape(f.get("mitigation", "")),
           html.escape(f.get("confidence", "")), html.escape(f.get("next", "")),
           html.escape(f.get("related", "")))
        for f in wf)
    legend = "".join('<span class="pill dim">%s</span> ' % stages[s] for s in used)
    body = hero("WebKit research", "The browser side, tracked",
                "What is known about PS4 WebKit on 14.04, with the evidence source and the next experiment for each item. "
                "A fingerprint is not a vulnerability; a static finding is not a runtime confirmation.")
    body += ('<section><div class="head"><div><div class="eyebrow">00 / Diagnostics</div><h2>Run WebKit diagnostics</h2></div>'
             '<p>Runs in the browser that opened this page. Results are real observations - never PS4 values on a PC.</p></div>'
             '<p id="wk-fw" class="muted">detecting...</p>'
             '<div class="lab"><ul id="wk-tests" class="wk-tests"></ul>'
             '<button id="wk-run-all" class="btn primary" type="button">Run full suite</button></div>'
             '<pre id="wk-out" class="console" aria-live="polite"></pre>'
             '<div id="wk-result" class="resultbox"><p class="muted">No run yet.</p></div>'
             '<div class="actions"><button id="wk-export" class="btn" type="button" disabled>Export JSON</button>'
             '<label class="btn" for="wk-import">Import JSON</label>'
             '<input id="wk-import" type="file" accept="application/json,.json" hidden>'
             '<span class="muted" id="wk-import-note"></span></div>'
             '<h3>History</h3><ul id="wk-history" class="rows"></ul>'
             '<script src="assets/webkit.js"></script></section>')
    body += ('<section><div class="head"><div><div class="eyebrow">00b / Host</div><h2>Console host</h2></div>'
             '<p>Open the WebKit host that runs on your network. The address stays in this browser - it is never published.</p></div>'
             '<div class="lab"><label class="labrow">Host URL '
             '<input id="host-url" placeholder="http://HOST:8080/launch.html" spellcheck="false"></label>'
             '<div class="actions"><button id="host-open" class="btn primary" type="button">Open host</button>'
             '<button id="host-save" class="btn" type="button">Save address</button>'
             '<span class="muted" id="host-note"></span></div>'
             '<p class="muted tiny">Only works while the host is running on your network. Nothing is sent anywhere until you tap Open.</p></div></section>')
    body += ('<section><div class="head"><div><div class="eyebrow">01 / Stages</div><h2>Evidence levels</h2></div></div><p>%s</p></section>' % legend)
    body += ('<section><div class="head"><div><div class="eyebrow">02 / Workbench</div><h2>Research findings</h2></div>'
             '<p>%d entries. Related kernel findings live in the <a href="docs/07-kernel-findings.html">kernel registry</a>.</p></div>'
             '<div class="tablewrap"><table class="bench"><thead><tr><th>ID</th><th>Component</th><th>Firmware</th>'
             '<th>Evidence source</th><th>Reproduction</th><th>Mitigation</th><th>Confidence</th><th>Next experiment</th>'
             '<th>Related</th></tr></thead><tbody>%s</tbody></table></div></section>') % (len(wf), rows)
    body += ('<section><div class="notice"><strong>Console evidence notice:</strong> entries marked pending need a run '
             'on the PS4 browser. Open the <a href="lab.html">Interactive Lab</a> on the console, run the named test, '
             'and export the JSON - results are never fabricated here.</div></section>')

    # ---- 14.04 reconstruction panel (research metadata, never executable)
    fp = os.path.join(ROOT, "data", "webkit-1404.json")
    if os.path.exists(fp):
        try:
            f14 = json.load(open(fp, encoding="utf-8"))
        except Exception:
            f14 = None
        if f14:
            cats = "".join(
                "<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                % (html.escape(c.get("id", "")), html.escape(c.get("name", "")),
                   html.escape(c.get("firmware", "")), html.escape(c.get("status", "")),
                   html.escape(c.get("detail", "")))
                for c in f14.get("categories", []))
            sec = ('<section><div class="head"><div><div class="eyebrow">03 / 14.04</div>'
                   '<h2>%s</h2></div><p>%s</p></div>'
                   '<div class="tablewrap"><table class="bench"><thead><tr><th>ID</th><th>Category</th>'
                   '<th>Firmware</th><th>Status</th><th>Detail</th></tr></thead><tbody>%s</tbody></table></div>'
                   '<p class="muted">Missing dependencies: %s</p>'
                   '<p class="muted">Open questions: %s</p></section>' % (
                       html.escape(f14.get("title", "14.04 reconstruction")),
                       html.escape(f14.get("note", "")), cats,
                       html.escape(", ".join(f14.get("missing_dependencies", [])) or "none"),
                       html.escape("; ".join(f14.get("open_questions", [])))))
            body += sec
            hist = "".join("<li><b>%s</b> &mdash; %s</li>" % (html.escape(h.get("date", "")), html.escape(h.get("event", "")))
                           for h in f14.get("history", []))
            if hist:
                body += ('<section><div class="head"><div><div class="eyebrow">04 / History</div>'
                         '<h2>Recovery timeline</h2></div></div><ul class="rows">%s</ul></section>' % hist)
            mx = f14.get("mechs")
            if mx:
                mods = "".join(
                    "<tr><td><b>%s</b></td><td>%d</td><td>%s</td><td>%s</td></tr>"
                    % (html.escape(m.get("name", "")), m.get("bytes", 0),
                       html.escape(m.get("status", "")), html.escape(m.get("note", "")))
                    for m in mx.get("modules", []))
                q = "".join("<li>%s</li>" % html.escape(x) for x in mx.get("quarantine", []))
                body += ('<section><div class="head"><div><div class="eyebrow">05 / MECHS</div>'
                         '<h2>%s</h2></div><p>%s</p></div>'
                         '<div class="strip"><div><b>%s</b><span>firmware coverage</span></div>'
                         '<div><b>%s</b><span>target</span></div>'
                         '<div><b>%s</b><span>last test</span></div></div>'
                         '<p class="muted">Research revision: %s</p>'
                         '<div class="tablewrap"><table class="bench"><thead><tr><th>Module</th>'
                         '<th>Bytes</th><th>Status</th><th>Note</th></tr></thead><tbody>%s</tbody></table></div>'
                         '<h3>Quarantine</h3><ul class="rows">%s</ul></section>'
                         % (html.escape(mx.get("project", "MECHS")), html.escape(mx.get("stage", "")),
                            html.escape(mx.get("firmwareCoverage", "")), html.escape(mx.get("target", "")),
                            html.escape(mx.get("lastTest", "")), html.escape(mx.get("researchRevision", "")),
                            mods, q))
    write("webkit.html", page("WebKit", "webkit.html", body))

    # ---- individual doc pages
    for d in docs:
        meta = '<div class="docmeta">%s <span class="date">%s</span> <span>%s</span></div>' % (
            pill(d["status"]), d["date"], AREA_LABEL.get(d["area"], d["area"]))
        body = '<article class="doc"><div class="crumb"><a href="../docs.html">Documents</a> / %s</div>%s%s</article>' % (
            html.escape(d["title"]), meta, md(d["body"]))
        write(os.path.join("docs", d["slug"] + ".html"),
              page(d["title"], "docs.html", body, prefix="../"))

    # ---- machine-readable index
    idx = [{"slug": d["slug"], "title": d["title"], "area": d["area"], "status": d["status"],
            "date": d["date"], "summary": d["summary"], "sha256": d["sha"]} for d in docs]
    as_of = max((d["date"] for d in docs), default="")
    open(INDEX, "w", encoding="utf-8", newline="\n").write(
        json.dumps({"as_of": as_of, "documents": idx}, indent=2))
    return idx

def changelog_entries():
    p = os.path.join(ROOT, "CHANGELOG.md")
    out = []
    if os.path.exists(p):
        for ln in open(p, encoding="utf-8"):
            m = re.match(r"^-\s+(\d{4}-\d{2}-\d{2})\s*[:\-]\s*(.*?)(?:\s*\[(\w+)\])?$", ln.strip())
            if m:
                out.append({"date": m.group(1), "text": m.group(2), "kind": m.group(3) or ""})
    out.reverse()
    return out

def write(rel, data):
    p = os.path.join(OUT, rel)
    if os.path.dirname(p):
        os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(data)
    for attempt in range(5):
        try:
            os.replace(tmp, p)
            return
        except OSError:
            import time
            time.sleep(0.5)
    # A process (indexer/AV) can hold the destination against rename/delete
    # while still allowing a truncating write. Fall back to that.
    try:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(data)
        os.remove(tmp)
    except OSError:
        raise OSError("could not write " + p)

# --------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------
def validate():
    errs = []
    pages = [os.path.join(dp, f) for dp, _, fs in os.walk(ROOT) for f in fs if f.endswith(".html")]
    for p in pages:
        t = open(p, encoding="utf-8").read()
        for tag in ("section", "article", "div", "ul", "table"):
            if t.count("<" + tag) != t.count("</" + tag + ">"):
                errs.append("%s: unbalanced <%s>" % (os.path.basename(p), tag))
        for ref in re.findall(r'(?:href|src)="([^"]+)"', t):
            if ref.startswith(("http", "mailto:", "#", "data:")):
                continue
            tgt = os.path.normpath(os.path.join(os.path.dirname(p), ref.split("#")[0]))
            if not os.path.exists(tgt):
                errs.append("%s: broken link %s" % (os.path.basename(p), ref))
        low = t.lower()
        for bad in ("ghp_", "gho_", "github_pat_", "begin rsa private", "api_key", "password="):
            if bad in low:
                errs.append("%s: possible secret marker %r" % (os.path.basename(p), bad))
    return errs

if __name__ == "__main__":
    docs = load_docs()
    idx = build_pages(docs)
    errs = validate()
    print("documents:", len(idx))
    print("pages:", sum(1 for dp, _, fs in os.walk(ROOT) for f in fs if f.endswith(".html")))
    if errs:
        print("VALIDATION FAILED")
        for e in errs:
            print("  " + e)
        sys.exit(1)
    print("validation: OK")
