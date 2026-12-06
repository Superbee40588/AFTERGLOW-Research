/* AFTERGLOW Interactive Lab
 *
 * Every primitive here is one of three kinds, and the UI always says which:
 *   browser-model  - runs the documented 14.04 arithmetic/validation in JS
 *   browser-native - performs a real operation in this browser (allocation)
 *   ps4-client     - cannot run in a browser; needs a result file from a
 *                    native client on a compatible console
 *
 * Nothing here pretends a model is a kernel test. Results carry the method.
 */
(function () {
  "use strict";

  var KERNEL_BASE_HI = 0xffffffff;
  var PRIMS = {
    "reg-capacity": {
      title: "Registry capacity and id split",
      kind: "browser-model",
      doc: "docs/02-14-04-kernel-audit.html",
      desc: "Applies the documented id-registry arithmetic: capacity = blocks << 7 (max 0x1000 entries), index = id & 0x1fff, block = index >> 7, slot = (index & 0x7f) * 0x30.",
      params: [
        { k: "blocks", label: "block count", def: 1, min: 1, max: 0x20 },
        { k: "id", label: "kid id (16-bit)", def: 0xfff, min: 0, max: 0xffff }
      ],
      run: function (p) {
        var cap = (p.blocks << 7) >>> 0;
        var index = p.id & 0x1fff;
        var block = index >> 7;
        var slot = (index & 0x7f) * 0x30;
        var inCap = index < cap;
        var blockOk = block < 0x20;
        var slotOk = slot + 0x30 <= 0x1800;
        var pass = (!inCap || (blockOk && slotOk));
        return {
          expected: "index " + hex(index) + (inCap ? " < capacity " + hex(cap) : " >= capacity " + hex(cap)) + " -> " + (inCap ? "indexes block<0x20 and slot fits 0x1800" : "rejected before indexing"),
          actual: "block=" + block + " slot=" + hex(slot) + " inCap=" + inCap + " blockOk=" + blockOk + " slotOk=" + slotOk,
          verdict: pass ? "PASS" : "FAIL",
          diag: "packed id = (generation << 13) | index; generation is 3 bits, so it wraps every 8 recycles (ABA returns a live object of the same type)."
        };
      }
    },
    "ipmi-len": {
      title: "ipmimgr dispatch length bound",
      kind: "browser-model",
      doc: "docs/02-14-04-kernel-audit.html",
      desc: "The dispatch copies uap[4] bytes into a 0x40 stack buffer only when len < 0x41; otherwise it copies 4 bytes out and returns.",
      params: [
        { k: "len", label: "uap[4] length", def: 0x40, min: 0, max: 0x200 }
      ],
      run: function (p) {
        var copyIn = p.len < 0x41;
        var fits = p.len <= 0x40;
        var pass = !copyIn || fits;
        return {
          expected: "len <= 0x40 when the copyin path is taken",
          actual: "copyin=" + copyIn + " len=" + hex(p.len) + " buffer=0x40",
          verdict: pass ? "PASS" : "FAIL",
          diag: "The bound is strict (<), so 0x41 takes the copyout-4 path, not the copyin."
        };
      }
    },
    "kevent-chunk": {
      title: "kevent changelist chunking",
      kind: "browser-model",
      doc: "docs/02-14-04-kernel-audit.html",
      desc: "Documented chunk formula: while nchanges >= 1, chunk = (nchanges < 9) ? nchanges : 8, len = chunk << 5, copied into a 0x100-byte buffer ending at the canary.",
      params: [
        { k: "nchanges", label: "nchanges (int32)", def: 16, min: -2147483648, max: 2147483647 }
      ],
      run: function (p) {
        var n = p.nchanges | 0;
        if (n < 1) {
          return {
            expected: "the kernel returns before the copy when nchanges < 1",
            actual: "nchanges=" + n + " -> no chunking loop",
            verdict: "INCONCLUSIVE",
            diag: "Both guards are signed jle, so a negative value never reaches the copy."
          };
        }
        var chunk = n < 9 ? n : 8;
        var len = chunk << 5;
        var pass = len <= 0x100;
        return {
          expected: "chunk = min(nchanges, 8); len = chunk << 5 <= 0x100",
          actual: "chunk=" + chunk + " len=" + hex(len),
          verdict: pass ? "PASS" : "FAIL",
          diag: "With nchanges = 8 the 0x100 buffer is exactly full (ends at rbp-0x31, canary at rbp-0x30)."
        };
      }
    },
    "ptr-class": {
      title: "Pointer class validation",
      kind: "browser-model",
      doc: "docs/02-14-04-kernel-audit.html",
      desc: "Classifies a 64-bit address against the documented 14.04 ranges: user pointers are below the kernel space; kernel text has hi >= 0xffffff00; kernel heap has 0xffff0000 <= hi < 0xffffff00.",
      params: [
        { k: "ptr", label: "address (hex)", def: "0xffffffffca688000", type: "hex" }
      ],
      run: function (p) {
        var hi = Math.floor(p.ptr / 4294967296) >>> 0;
        var cls;
        if (p.ptr < 0x800000000000) cls = "user";
        else if (hi >= 0xffffff00) cls = "kernel-text";
        else if (hi >= 0xffff0000) cls = "kernel-heap";
        else cls = "other";
        var pass = cls !== "other";
        return {
          expected: "one of user / kernel-text / kernel-heap for a valid pointer",
          actual: "hi=" + hex(hi) + " class=" + cls,
          verdict: pass ? "PASS" : "INCONCLUSIVE",
          diag: "Ranges are 14.04-specific; the heap range comes from observed heap pointers such as rootvnode's target."
        };
      }
    },
    "ab-alloc": {
      title: "Real browser allocation",
      kind: "browser-native",
      doc: "docs/03-webkit-memory-reliability.html",
      desc: "Allocates a real ArrayBuffer of the requested size in THIS browser, touches every page, and reports the measured time and whether it succeeded. This is actual execution, not a model.",
      params: [
        { k: "mb", label: "size (MiB)", def: 32, min: 1, max: 512 }
      ],
      run: function (p) {
        var bytes = p.mb * 1024 * 1024;
        var t0 = performance.now();
        var ab = null, err = "";
        try {
          ab = new ArrayBuffer(bytes);
          var u8 = new Uint8Array(ab);
          for (var i = 0; i < bytes; i += 4096) u8[i] = 1;
        } catch (e) {
          err = (e && e.name) || String(e);
        }
        var ms = Math.round(performance.now() - t0);
        var ok = !!ab;
        ab = null;
        return {
          expected: "a " + bytes + "-byte allocation either succeeds or fails cleanly",
          actual: ok ? ("allocated " + p.mb + " MiB and touched it in " + ms + " ms") : ("clean failure: " + err + " after " + ms + " ms"),
          verdict: ok ? "PASS" : "INCONCLUSIVE",
          diag: "This measures this browser build's real heap limit; PS4 WebKit has no heap API, so this is the only direct memory measurement the project has."
        };
      }
    },
    "kid-refcount": {
      title: "Kid refcount state machine",
      kind: "browser-model",
      doc: "docs/02-14-04-kernel-audit.html",
      desc: "Models the documented kid lifecycle: count starts at 1; inc/dec are serialized by the entry lock; a dec at zero panics; the id is released and the slot cleared before the free.",
      params: [
        { k: "seq", label: "operations (inc/dec)", def: "inc,dec,dec", type: "text" }
      ],
      run: function (p) {
        var ops = String(p.seq).split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        var n = 1, freed = 0, panic = -1;
        for (var i = 0; i < ops.length; i++) {
          if (ops[i] === "inc") n++;
          else if (ops[i] === "dec") {
            if (n === 0) { panic = i; break; }
            n--;
            if (n === 0) freed++;
          } else {
            return { expected: "only inc/dec", actual: "bad op " + ops[i], verdict: "FAIL", diag: "" };
          }
        }
        return {
          expected: "no decrement at zero",
          actual: panic >= 0 ? ("panic at op " + panic) : ("final count " + n + ", frees " + freed),
          verdict: panic >= 0 ? "FAIL" : "PASS",
          diag: "A duplicate release fails the lookup (state/generation) and panics instead of freeing twice."
        };
      }
    },
    "copyio-native": {
      title: "Copyin/copyout fault behaviour",
      kind: "ps4-client",
      doc: "docs/02-14-04-kernel-audit.html",
      desc: "Requires the native client: a kernel-mode copy with a faulting source and destination to observe the pcb_onfault EFAULT return on the actual console.",
      params: [],
      run: function () {
        return {
          expected: "n/a in a browser",
          actual: "not executed: a browser cannot run kernel copyin/copyout",
          verdict: "INCONCLUSIVE",
          diag: "Import a result JSON produced by the PS4 client to attach native evidence."
        };
      }
    }
  };

  function hex(n) { return "0x" + (n >>> 0).toString(16); }

  var history = loadHistory();

  function loadHistory() {
    try { return JSON.parse(localStorage.getItem("afterglow-lab-history") || "[]"); } catch (e) { return []; }
  }
  function saveHistory() {
    try { localStorage.setItem("afterglow-lab-history", JSON.stringify(history.slice(-50))); } catch (e) {}
  }
  function esc(s) { return String(s == null ? "" : s); }

  var el = {
    prim: document.getElementById("lab-prim"),
    title: document.getElementById("lab-title"),
    desc: document.getElementById("lab-desc"),
    kind: document.getElementById("lab-kind"),
    doc: document.getElementById("lab-doc"),
    params: document.getElementById("lab-params"),
    run: document.getElementById("lab-run"),
    out: document.getElementById("lab-out"),
    result: document.getElementById("lab-result"),
    hist: document.getElementById("lab-history"),
    exportBtn: document.getElementById("lab-export"),
    importFile: document.getElementById("lab-import"),
    importNote: document.getElementById("lab-import-note"),
    submit: document.getElementById("lab-submit")
  };
  var last = null;

  function opt(key) { return PRIMS[key]; }

  function fillPrims() {
    Object.keys(PRIMS).forEach(function (k) {
      var o = document.createElement("option");
      o.value = k;
      o.textContent = PRIMS[k].title;
      el.prim.appendChild(o);
    });
  }

  function currentParams() {
    var p = {};
    Array.prototype.forEach.call(el.params.querySelectorAll("input"), function (inp) {
      var k = inp.getAttribute("data-k");
      var v = inp.value;
      p[k] = inp.type === "number" ? (parseInt(v, 10) || 0) : v;
    });
    return p;
  }

  function show(key) {
    var pr = opt(key);
    el.title.textContent = pr.title;
    el.desc.textContent = pr.desc;
    el.kind.textContent = "method: " + pr.kind;
    el.kind.className = "pill " + (pr.kind === "ps4-client" ? "bad" : pr.kind === "browser-native" ? "warn" : "dim");
    el.doc.href = pr.doc;
    el.params.textContent = "";
    pr.params.forEach(function (pp) {
      var lab = document.createElement("label");
      lab.textContent = pp.label + " ";
      var inp = document.createElement("input");
      inp.type = pp.type === "hex" || pp.type === "text" ? "text" : "number";
      inp.value = pp.def;
      inp.setAttribute("data-k", pp.k);
      if (pp.min !== undefined) inp.min = pp.min;
      if (pp.max !== undefined) inp.max = pp.max;
      lab.appendChild(inp);
      el.params.appendChild(lab);
    });
  }

  function logLine(s) {
    var d = document.createElement("div");
    d.textContent = s;
    el.out.appendChild(d);
    el.out.scrollTop = el.out.scrollHeight;
  }

  function runTest() {
    var key = el.prim.value;
    var pr = opt(key);
    var p = currentParams();
    if (pr.params.some(function (pp) { return pp.type === "hex"; })) {
      Object.keys(p).forEach(function (k) {
        if (typeof p[k] === "string") p[k] = parseInt(p[k], 16) || 0;
      });
    }
    el.out.textContent = "";
    logLine("> primitive " + key + " (" + pr.kind + ")");
    logLine("> params " + JSON.stringify(p));
    var t0 = performance.now();
    var r;
    try {
      r = pr.run(p);
    } catch (e) {
      r = { expected: "no exception", actual: "exception: " + ((e && e.message) || e), verdict: "FAIL", diag: "" };
    }
    var ms = Math.round(performance.now() - t0);
    logLine("< expected: " + r.expected);
    logLine("< actual:   " + r.actual);
    logLine("< verdict:  " + r.verdict + "  (" + ms + " ms)");
    if (r.diag) logLine("< note:     " + r.diag);

    last = {
      testId: "T-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 6),
      primitive: key,
      title: pr.title,
      firmware: "14.04 arithmetic / this browser",
      method: pr.kind,
      inputs: p,
      expected: r.expected,
      actual: r.actual,
      verdict: r.verdict,
      timestamp: new Date().toISOString(),
      durationMs: ms,
      diagnostics: r.diag || "",
      limitations: pr.kind === "browser-model"
        ? "Model of documented kernel arithmetic - not a kernel execution."
        : pr.kind === "browser-native"
          ? "Real execution in this browser; not a PS4 kernel test."
          : "No execution: requires the native PS4 client."
    };
    history.push(last);
    saveHistory();
    renderResult(last);
    renderHistory();
  }

  function renderResult(r) {
    el.result.textContent = "";
    var dl = document.createElement("dl");
    [["Test", r.testId], ["Primitive", r.primitive], ["Firmware", r.firmware],
     ["Method", r.method], ["Inputs", JSON.stringify(r.inputs)], ["Expected", r.expected],
     ["Actual", r.actual], ["Verdict", r.verdict], ["Time", r.timestamp],
     ["Duration", r.durationMs + " ms"], ["Limitations", r.limitations]
    ].forEach(function (pair) {
      var dt = document.createElement("dt"); dt.textContent = pair[0];
      var dd = document.createElement("dd"); dd.textContent = pair[1];
      dl.appendChild(dt); dl.appendChild(dd);
    });
    el.result.appendChild(dl);
    el.exportBtn.disabled = false;
  }

  function renderHistory() {
    el.hist.textContent = "";
    history.slice().reverse().forEach(function (r) {
      var li = document.createElement("li");
      li.textContent = r.timestamp.replace("T", " ").slice(0, 19) + "  " + r.primitive + "  "
        + r.verdict + "  (" + r.method + ")";
      el.hist.appendChild(li);
    });
  }

  function download(name, text) {
    var blob = new Blob([text], { type: "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }

  function exportResult() {
    if (!last) return;
    download("afterglow-result-" + last.testId + ".json", JSON.stringify(last, null, 2));
  }

  var MAX_IMPORT = 256 * 1024;
  function importResult(file) {
    el.importNote.textContent = "";
    if (!file) return;
    if (file.size > MAX_IMPORT) { el.importNote.textContent = "Rejected: file is larger than 256 KB."; return; }
    if (!/\.json$/i.test(file.name)) { el.importNote.textContent = "Rejected: only .json files are accepted."; return; }
    var rd = new FileReader();
    rd.onload = function () {
      var r;
      try { r = JSON.parse(rd.result); } catch (e) { el.importNote.textContent = "Rejected: not valid JSON."; return; }
      var need = ["testId", "primitive", "verdict", "method", "timestamp"];
      var miss = need.filter(function (k) { return !(k in r); });
      if (miss.length) { el.importNote.textContent = "Rejected: missing field(s) " + miss.join(", ") + "."; return; }
      if (!opt(r.primitive)) { el.importNote.textContent = "Rejected: unknown primitive " + esc(r.primitive) + "."; return; }
      history.push(r);
      saveHistory();
      renderHistory();
      renderResult(r);
      el.importNote.textContent = "Imported " + r.testId + " as evidence (not published). Review it in the result panel.";
    };
    rd.readAsText(file);
  }

  function submit() {
    if (!last) return;
    var body = ["**Lab result submission**", "```json", JSON.stringify(last, null, 2), "```",
                "", "Submitted by a visitor from the AFTERGLOW Interactive Lab. This will be public on GitHub if you open the issue."].join("\n");
    var url = "https://github.com/Superbee40588/AFTERGLOW-Research/issues/new"
      + "?labels=lab-result&title=" + encodeURIComponent("[lab] " + last.primitive + " " + last.verdict)
      + "&body=" + encodeURIComponent(body.slice(0, 6000));
    window.open(url, "_blank", "noopener");
  }

  fillPrims();
  show(el.prim.value);
  el.prim.addEventListener("change", function () { show(el.prim.value); });
  el.run.addEventListener("click", runTest);
  el.exportBtn.addEventListener("click", exportResult);
  el.exportBtn.disabled = true;
  el.importFile.addEventListener("change", function () { importResult(el.importFile.files[0]); });
  el.submit.addEventListener("click", submit);
  renderHistory();

  /* Expose the engine for the automated test hook (tools/lab_selftest). */
  window.AFTERGLOW_LAB = {
    prims: PRIMS,
    run: function (key, params) {
      var pr = PRIMS[key];
      if (!pr) throw new Error("unknown primitive " + key);
      return pr.run(params || {});
    }
  };
})();
