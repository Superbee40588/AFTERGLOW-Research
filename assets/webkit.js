/* AFTERGLOW WebKit diagnostics workbench.
 * Runs non-destructive tests in the browser that opened it.
 * Results are real observations - no hardcoded outcomes, no PS4 values.
 * Export schema extends afterglow-lab-result/1 with versioned fields.
 */
(function () {
  "use strict";
  var SCHEMA = "afterglow-lab-result/2";
  var REV = "webkit-workbench-2026-12-06";
  var HIST = "afterglow-webkit-history";

  function now() { return new Date().toISOString(); }
  function esc(s) { return String(s == null ? "" : s); }
  function hex(n) { return "0x" + (n >>> 0).toString(16); }

  function firmware() {
    var ua = navigator.userAgent || "";
    var m = /PlayStation\s+4[\/ ](\d+)\.(\d+)/.exec(ua);
    var wk = /AppleWebKit\/([\d.]+)/.exec(ua);
    if (m) {
      return { firmware: m[1] + "." + m[2], confidence: "high", reason: "PS4 user-agent string",
               webkit: wk ? wk[1] : "unknown", platform: "PS4" };
    }
    return { firmware: "not a PS4", confidence: "low", reason: "no PlayStation 4 token in the UA",
             webkit: wk ? wk[1] : "unknown", platform: navigator.platform || "unknown" };
  }

  var FEATURES = [
    ["let/const", function () { try { new Function("let x=1;const y=2;return x+y")(); return true; } catch (e) { return false; } }],
    ["arrow functions", function () { try { return new Function("return (()=>1)()")() === 1; } catch (e) { return false; } }],
    ["class", function () { try { return new Function("class A{constructor(){this.x=1}} return new A().x")() === 1; } catch (e) { return false; } }],
    ["template literals", function () { try { return new Function("return `a${1}b`")() === "a1b"; } catch (e) { return false; } }],
    ["Promise", function () { return typeof Promise === "function"; }],
    ["async/await", function () { try { new Function("return async function(){}"); return true; } catch (e) { return false; } }],
    ["Proxy", function () { return typeof Proxy === "function"; }],
    ["Symbol", function () { return typeof Symbol === "function"; }],
    ["Map/Set", function () { return typeof Map === "function" && typeof Set === "function"; }],
    ["WeakMap", function () { return typeof WeakMap === "function"; }],
    ["BigInt", function () { return typeof BigInt === "function"; }],
    ["TypedArray", function () { return typeof Uint8Array === "function"; }],
    ["DataView", function () { return typeof DataView === "function"; }],
    ["ArrayBuffer", function () { return typeof ArrayBuffer === "function"; }],
    ["WebAssembly", function () { return typeof WebAssembly === "object"; }],
    ["SharedArrayBuffer", function () { return typeof SharedArrayBuffer !== "undefined"; }],
    ["Atomics", function () { return typeof Atomics === "object"; }],
    ["Worker", function () { return typeof Worker === "function"; }],
    ["fetch", function () { return typeof fetch === "function"; }],
    ["XMLHttpRequest", function () { return typeof XMLHttpRequest === "function"; }],
    ["localStorage", function () { try { return !!window.localStorage; } catch (e) { return false; } }],
    ["FileReader", function () { return typeof FileReader === "function"; }],
    ["Blob", function () { return typeof Blob === "function"; }],
    ["TextEncoder", function () { return typeof TextEncoder === "function"; }],
    ["performance.now", function () { return !!(window.performance && performance.now); }],
    ["URLSearchParams", function () { return typeof URLSearchParams === "function"; }],
    ["CustomEvent", function () { return typeof CustomEvent === "function"; }]
  ];

  var TESTS = {
    "firmware-id": {
      name: "Firmware identification", kind: "diagnostic",
      run: function () {
        var f = firmware();
        return { status: f.confidence === "high" ? "PASS" : "INCONCLUSIVE",
                 detail: "firmware=" + f.firmware + " webkit=" + f.webkit + " platform=" + f.platform + " (" + f.reason + ")",
                 measurements: { firmware: f.firmware, confidence: f.confidence, webkit: f.webkit },
                 errors: [] };
      }
    },
    "features": {
      name: "WebKit feature fingerprint", kind: "capability",
      run: function () {
        var map = {}, ok = 0, errs = [];
        FEATURES.forEach(function (f) {
          var v = false;
          try { v = !!f[1](); } catch (e) { errs.push(f[0] + ": " + ((e && e.message) || e)); }
          map[f[0]] = v;
          if (v) ok++;
        });
        return { status: "PASS", detail: ok + "/" + FEATURES.length + " features supported",
                 measurements: { supported: ok, total: FEATURES.length, features: map }, errors: errs };
      }
    },
    "typed-arrays": {
      name: "Typed array / ArrayBuffer behaviour", kind: "capability",
      run: function () {
        var errs = [], notes = [];
        var ab = new ArrayBuffer(0x100);
        var dv = new DataView(ab), u8 = new Uint8Array(ab), u32 = new Uint32Array(ab);
        dv.setUint32(0, 0xdeadbeef, true);
        notes.push("dv/u8/u32 share backing: " + (u8[0] === 0xef && u8[3] === 0xde && u32[0] === 0xdeadbeef));
        try { u8[0x100] = 1; } catch (e) { errs.push("out-of-range write threw: " + ((e && e.message) || e)); }
        notes.push("out-of-range write ignored: " + (u8[0x100] === undefined));
        notes.push("byteLength exact: " + (u8.byteLength === 0x100));
        return { status: errs.length ? "INCONCLUSIVE" : "PASS", detail: notes.join("; "),
                 measurements: { notes: notes }, errors: errs };
      }
    },
    "memory-ladder": {
      name: "Heap allocation ladder", kind: "measurement",
      run: function () {
        var steps = [1, 4, 16, 32, 64], rows = [], max = 0, stopped = false;
        for (var i = 0; i < steps.length && !stopped; i++) {
          var mb = steps[i], bytes = mb * 1024 * 1024, t0 = performance.now(), ok = false;
          try {
            var ab = new ArrayBuffer(bytes);
            var u = new Uint8Array(ab);
            for (var k = 0; k < bytes; k += 4096) u[k] = 1;
            ok = true;
            u = null;
            ab = null;
          } catch (e) { stopped = true; }
          rows.push({ mb: mb, ok: ok, ms: Math.round(performance.now() - t0) });
          if (ok) max = mb;
        }
        return { status: max >= 1 ? "PASS" : "INCONCLUSIVE",
                 detail: "max=" + max + "MiB | " + rows.map(function (r) { return r.mb + "MiB:" + (r.ok ? "ok" : "fail") + "/" + r.ms + "ms"; }).join(" "),
                 measurements: { maxMiB: max, steps: rows }, errors: [] };
      }
    },
    "timing": {
      name: "Timer resolution and speed", kind: "measurement",
      run: function () {
        var errs = [], t0 = performance.now(), last = t0, min = Infinity;
        for (var i = 0; i < 200; i++) {
          var t = performance.now();
          if (t !== last) { min = Math.min(min, t - last); last = t; }
        }
        var s = 0, b0 = performance.now();
        for (var j = 0; j < 1000000; j++) s += j;
        var ms = performance.now() - b0;
        if (!isFinite(min)) { errs.push("timer did not advance in 200 reads"); min = -1; }
        return { status: errs.length ? "INCONCLUSIVE" : "PASS",
                 detail: "min timer step=" + (min >= 0 ? min.toFixed(3) : "?") + "ms; 1e6 loop=" + ms.toFixed(2) + "ms; sum=" + s,
                 measurements: { minStepMs: min, loopMs: ms }, errors: errs };
      }
    }
  };
  var ORDER = ["firmware-id", "features", "typed-arrays", "memory-ladder", "timing"];

  function loadHistory() {
    try { return JSON.parse(localStorage.getItem(HIST) || "[]"); } catch (e) { return []; }
  }
  var history = loadHistory();
  function saveHistory() {
    try { localStorage.setItem(HIST, JSON.stringify(history.slice(-50))); } catch (e) {}
  }

  var el = {};
  function bind() {
    ["wk-fw", "wk-tests", "wk-run-all", "wk-out", "wk-result", "wk-history",
     "wk-export", "wk-import", "wk-import-note"].forEach(function (k) {
      el[k] = document.getElementById(k);
    });
  }

  function log(s) {
    var d = document.createElement("div");
    d.textContent = s;
    el["wk-out"].appendChild(d);
    el["wk-out"].scrollTop = el["wk-out"].scrollHeight;
  }

  function runOne(id) {
    var t = TESTS[id], t0 = performance.now(), r;
    try { r = t.run(); } catch (e) {
      r = { status: "FAIL", detail: "exception: " + ((e && e.message) || e), measurements: {}, errors: [String(e)] };
    }
    var ms = Math.round(performance.now() - t0);
    log("> " + id + " [" + r.status + "] " + r.detail + "  (" + ms + " ms)");
    if (r.errors && r.errors.length) r.errors.forEach(function (e) { log("  ! " + e); });
    return { test: id, name: t.name, kind: t.kind, status: r.status, detail: r.detail,
             measurements: r.measurements, errors: r.errors, durationMs: ms };
  }

  function record(results, mode) {
    var f = firmware();
    var rec = {
      schema: SCHEMA,
      labRevision: REV,
      testId: "W-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 6),
      primitive: "webkit-env",
      title: "WebKit diagnostics (" + mode + ")",
      firmware: f.firmware,
      firmwareConfidence: f.confidence,
      method: "browser-native",
      inputs: { mode: mode },
      expected: "each test reports its actual observation",
      actual: results.map(function (r) { return r.test + "=" + r.status; }).join(" "),
      verdict: results.some(function (r) { return r.status === "FAIL"; }) ? "FAIL" : "PASS",
      timestamp: now(),
      durationMs: results.reduce(function (s, r) { return s + r.durationMs; }, 0),
      diagnostics: results.map(function (r) { return r.test + ": " + r.detail; }).join(" | "),
      limitations: f.confidence === "high"
        ? "Real browser observation on the PS4 WebKit engine; not a kernel test."
        : "Real browser observation on a non-PS4 browser; NOT console evidence.",
      origin: "actual-browser-observation",
      userAgent: navigator.userAgent,
      tests: results
    };
    history.push(rec);
    saveHistory();
    renderResult(rec);
    renderHistory();
  }

  function renderResult(r) {
    el["wk-result"].textContent = "";
    var dl = document.createElement("dl");
    [["Test", r.testId], ["Firmware", r.firmware + " (" + r.firmwareConfidence + " confidence)"],
     ["Verdict", r.verdict], ["Origin", r.origin], ["Tests", r.actual],
     ["Timestamp", r.timestamp], ["Limitations", r.limitations]].forEach(function (p) {
      var dt = document.createElement("dt"); dt.textContent = p[0];
      var dd = document.createElement("dd"); dd.textContent = p[1];
      dl.appendChild(dt); dl.appendChild(dd);
    });
    el["wk-result"].appendChild(dl);
    el["wk-export"].disabled = false;
  }

  function renderHistory() {
    el["wk-history"].textContent = "";
    history.slice().reverse().forEach(function (r) {
      var li = document.createElement("li");
      li.textContent = r.timestamp.replace("T", " ").slice(0, 19) + "  " + r.testId + "  " + r.verdict + "  " + r.firmware;
      el["wk-history"].appendChild(li);
    });
  }

  function exportJson() {
    var r = history[history.length - 1];
    if (!r) return;
    var blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "afterglow-webkit-" + r.testId + ".json";
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }

  function importJson(file) {
    el["wk-import-note"].textContent = "";
    if (!file) return;
    if (file.size > 256 * 1024) { el["wk-import-note"].textContent = "Rejected: larger than 256 KB."; return; }
    if (!/\.json$/i.test(file.name)) { el["wk-import-note"].textContent = "Rejected: only .json."; return; }
    var rd = new FileReader();
    rd.onload = function () {
      var r;
      try { r = JSON.parse(rd.result); } catch (e) { el["wk-import-note"].textContent = "Rejected: not valid JSON."; return; }
      if (!r || typeof r !== "object" || Array.isArray(r)) { el["wk-import-note"].textContent = "Rejected: not an object."; return; }
      var need = ["testId", "verdict", "timestamp"];
      var miss = need.filter(function (k) { return typeof r[k] !== "string"; });
      if (miss.length) { el["wk-import-note"].textContent = "Rejected: missing " + miss.join(", ") + "."; return; }
      if (["PASS", "FAIL", "INCONCLUSIVE"].indexOf(r.verdict) < 0) { el["wk-import-note"].textContent = "Rejected: bad verdict."; return; }
      if (isNaN(Date.parse(r.timestamp))) { el["wk-import-note"].textContent = "Rejected: bad timestamp."; return; }
      var clean = { schema: SCHEMA, labRevision: String(r.labRevision || "").slice(0, 60),
        testId: String(r.testId).slice(0, 80), primitive: "webkit-env", title: String(r.title || "").slice(0, 120),
        firmware: String(r.firmware || "").slice(0, 60), firmwareConfidence: String(r.firmwareConfidence || "imported").slice(0, 20),
        method: "browser-native", inputs: {}, expected: String(r.expected || "").slice(0, 400),
        actual: String(r.actual || "").slice(0, 400), verdict: r.verdict, timestamp: r.timestamp,
        durationMs: Number(r.durationMs) || 0, diagnostics: String(r.diagnostics || "").slice(0, 800),
        limitations: String(r.limitations || "").slice(0, 300), origin: "imported-record",
        userAgent: String(r.userAgent || "").slice(0, 300), tests: Array.isArray(r.tests) ? r.tests.slice(0, 32) : [] };
      history.push(clean);
      saveHistory();
      renderHistory();
      renderResult(clean);
      el["wk-import-note"].textContent = "Imported " + clean.testId + " as " + clean.origin + ".";
    };
    rd.readAsText(file);
  }

  function runAll() {
    el["wk-out"].textContent = "";
    var results = [];
    ORDER.forEach(function (id) { results.push(runOne(id)); });
    log("< suite done: " + results.length + " tests");
    record(results, "suite");
  }

  window.AFTERGLOW_WEBKIT = {
    run: function (id) { return runOne(id); },
    runAll: function () { return ORDER.map(function (id) { return runOne(id); }); },
    firmware: firmware
  };

  /* Console host launcher: the address lives in this browser only. */
  var hostInput = document.getElementById("host-url");
  if (hostInput) {
    try { hostInput.value = localStorage.getItem("afterglow-host-url") || ""; } catch (e) {}
    document.getElementById("host-save").addEventListener("click", function () {
      try { localStorage.setItem("afterglow-host-url", hostInput.value.trim()); } catch (e) {}
      document.getElementById("host-note").textContent = "saved in this browser";
    });
    document.getElementById("host-open").addEventListener("click", function () {
      var v = hostInput.value.trim();
      if (!v) { document.getElementById("host-note").textContent = "enter the host address first"; return; }
      location.href = v;
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    bind();
    if (!el["wk-tests"]) return;
    var f = firmware();
    el["wk-fw"].textContent = "Firmware: " + f.firmware + "  |  WebKit: " + f.webkit
      + "  |  Platform: " + f.platform + "  |  Confidence: " + f.confidence;
    ORDER.forEach(function (id) {
      var li = document.createElement("li");
      var b = document.createElement("button");
      b.type = "button"; b.className = "btn small"; b.textContent = TESTS[id].name;
      b.addEventListener("click", function () { record([runOne(id)], "single"); });
      li.appendChild(b);
      el["wk-tests"].appendChild(li);
    });
    el["wk-run-all"].addEventListener("click", runAll);
    el["wk-export"].addEventListener("click", exportJson);
    el["wk-export"].disabled = true;
    el["wk-import"].addEventListener("change", function () { importJson(el["wk-import"].files[0]); });
    renderHistory();
  });
})();
