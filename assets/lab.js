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
      desc: "Applies the documented id-registry arithmetic: capacity = blocks << 7 (max 0x1000 entries), index = id & 0x1fff, block = index >> 7, slot = (index & 0x7f) * 0x30. A rejected index is never indexed.",
      params: [
        { k: "blocks", label: "block count", def: 1, min: 0, max: 0x20 },
        { k: "id", label: "kid id (16-bit)", def: 0xfff, min: 0, max: 0xffff }
      ],
      run: function (p) {
        var bad = intBad(p.blocks, 0, 0x20, "blocks") || intBad(p.id, 0, 0xffff, "id");
        if (bad) {
          return { expected: "integer blocks 0..0x20 and id 0..0xffff",
                   actual: "invalid parameter: " + bad + " - no arithmetic performed",
                   verdict: "FAIL", diag: "",
                   data: { invalid: true, permitted: false, indexed: false, inside: false } };
        }
        var cap = (p.blocks << 7) >>> 0;
        var index = p.id & 0x1fff;
        var inside = index < cap;                       /* bounds check only */
        var block = inside ? (index >> 7) : null;        /* computed only if permitted */
        var slot = inside ? ((index & 0x7f) * 0x30) : null;
        var blockOk = inside ? (block < 0x20) : null;
        var slotOk = inside ? (slot + 0x30 <= 0x1800) : null;
        var permitted = !!(inside && blockOk && slotOk);
        var indexed = inside;                           /* indexing was attempted */
        var pass = inside ? permitted : true;            /* rejection is the safe outcome */
        var lines = [
          "calculated: capacity=" + hex(cap) + " index=" + hex(index),
          "bounds: " + (inside ? "inside capacity" : "REJECTED before indexing"),
          inside ? ("indexed: block=" + block + " slot=" + hex(slot) + " blockOk=" + blockOk + " slotOk=" + slotOk)
                 : "indexed: no - block/slot not computed",
          "access: " + (permitted ? "permitted" : "not permitted")
        ];
        return {
          expected: "index is rejected when >= capacity; otherwise it stays within block < 0x20 and slot + 0x30 <= 0x1800",
          actual: lines.join(" | "),
          verdict: pass ? "PASS" : "FAIL",
          diag: "packed id = (generation << 13) | index; generation is 3 bits, so it wraps every 8 recycles (ABA returns a live object of the same type).",
          data: { capacity: cap, index: index, inside: inside, permitted: permitted,
                  indexed: indexed, invalid: false }
        };
      }
    },
    "reg-capacity-suite": {
      title: "Registry boundary suite (9 cases)",
      kind: "browser-model",
      doc: "docs/02-14-04-kernel-audit.html",
      desc: "Runs the documented registry arithmetic over the boundary cases: first/last valid index, first invalid, maximum documented index, zero blocks, maximum capacity, negative id, oversized id and an invalid parameter type. PASS only if every case matches its expected outcome.",
      params: [],
      run: function () {
        var cases = [
          { n: "first valid index", p: { blocks: 1, id: 0 }, want: "permitted" },
          { n: "last valid index", p: { blocks: 1, id: 0x7f }, want: "permitted" },
          { n: "first invalid index", p: { blocks: 1, id: 0x80 }, want: "rejected" },
          { n: "maximum documented index", p: { blocks: 0x20, id: 0xffff }, want: "rejected" },
          { n: "zero blocks", p: { blocks: 0, id: 0 }, want: "rejected" },
          { n: "maximum permitted capacity", p: { blocks: 0x20, id: 0xfff }, want: "permitted" },
          { n: "invalid negative id", p: { blocks: 1, id: -1 }, want: "invalid" },
          { n: "oversized id", p: { blocks: 0x20, id: 0x1ffff }, want: "invalid" },
          { n: "invalid parameter type", p: { blocks: "1", id: 127 }, want: "invalid" }
        ];
        var lines = [], bad = 0;
        cases.forEach(function (c) {
          var r = PRIMS["reg-capacity"].run(c.p);
          var got = r.data.invalid ? "invalid"
            : (r.data.permitted ? "permitted" : (r.data.inside ? "inside-not-permitted" : "rejected"));
          var ok = got === c.want;
          if (!ok) bad++;
          lines.push((ok ? "ok " : "BAD ") + c.n + ": want " + c.want + " got " + got);
        });
        return {
          expected: "all 9 boundary cases match the documented arithmetic",
          actual: (cases.length - bad) + "/" + cases.length + " cases matched",
          verdict: bad ? "FAIL" : "PASS",
          diag: lines.join(" | "),
          data: { cases: cases.length, failed: bad }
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
    "webkit-env": {
      title: "WebKit environment + heap ladder",
      kind: "browser-native",
      doc: "docs/03-webkit-memory-reliability.html",
      desc: "Reports the actual WebKit environment (UA, platform, cores, screen, DPR) and probes the real heap with a bounded allocation ladder (1, 4, 16, 32, 64 MiB), touching and releasing each step. Run it on the console to measure that device's WebKit limit - the only direct memory measurement this project has.",
      params: [],
      run: function () {
        var env = {
          ua: navigator.userAgent,
          platform: navigator.platform || "",
          cores: navigator.hardwareConcurrency || 0,
          devmem: navigator.deviceMemory || 0,
          screen: (screen.width || 0) + "x" + (screen.height || 0),
          dpr: window.devicePixelRatio || 1
        };
        var steps = [1, 4, 16, 32, 64], results = [], maxOk = 0, stopped = false;
        for (var s = 0; s < steps.length && !stopped; s++) {
          var mb = steps[s], bytes = mb * 1024 * 1024;
          var t0 = performance.now(), ok = false;
          try {
            var ab = new ArrayBuffer(bytes);
            var u = new Uint8Array(ab);
            for (var i = 0; i < bytes; i += 4096) u[i] = 1;
            ok = true;
            u = null;
            ab = null;
          } catch (e) { ok = false; stopped = true; }
          var ms = Math.round(performance.now() - t0);
          results.push(mb + "MiB:" + (ok ? "ok" : "fail") + "/" + ms + "ms");
          if (ok) maxOk = mb;
        }
        return {
          expected: "at least a 1 MiB allocation succeeds and the environment is reported",
          actual: "ua=" + env.ua + " | platform=" + env.platform + " cores=" + env.cores
            + " devmem=" + env.devmem + " screen=" + env.screen + " dpr=" + env.dpr
            + " | ladder " + results.join(" ") + " | max=" + maxOk + "MiB",
          verdict: maxOk >= 1 ? "PASS" : "INCONCLUSIVE",
          diag: "Heap figures are measured in this browser, not read from an API. A PS4 run gives that console's real WebKit limit; it does not test kernel allocation.",
          data: { env: env, maxMiB: maxOk, ladder: results }
        };
      }
    },
    "webkit-features": {
      title: "WebKit feature fingerprint",
      kind: "browser-native",
      doc: "docs/03-webkit-memory-reliability.html",
      desc: "Detects which JavaScript/WebKit features this engine actually supports (ES levels, typed arrays, WASM, Workers, SharedArrayBuffer, storage, async). Run it on the console to characterise its WebKit precisely - useful for knowing what the chain can rely on.",
      params: [],
      run: function () {
        var F = [
          ["let/const", function () { try { new Function("let x=1;const y=2;return x+y")(); return true; } catch (e) { return false; } }],
          ["arrow", function () { try { return new Function("return (()=>1)()")() === 1; } catch (e) { return false; } }],
          ["class", function () { try { return new Function("class A{constructor(){this.x=1}} return new A().x")() === 1; } catch (e) { return false; } }],
          ["template literal", function () { try { return new Function("return `a${1}b`")() === "a1b"; } catch (e) { return false; } }],
          ["Promise", function () { return typeof Promise === "function"; }],
          ["async/await", function () { try { new Function("return async function(){}"); return true; } catch (e) { return false; } }],
          ["Proxy", function () { return typeof Proxy === "function"; }],
          ["Symbol", function () { return typeof Symbol === "function"; }],
          ["Map/Set", function () { return typeof Map === "function" && typeof Set === "function"; }],
          ["WeakMap", function () { return typeof WeakMap === "function"; }],
          ["BigInt", function () { return typeof BigInt === "function"; }],
          ["Array.from", function () { return typeof Array.from === "function"; }],
          ["Object.assign", function () { return typeof Object.assign === "function"; }],
          ["String.padStart", function () { return typeof "".padStart === "function"; }],
          ["TypedArray", function () { return typeof Uint8Array === "function"; }],
          ["DataView", function () { return typeof DataView === "function"; }],
          ["ArrayBuffer", function () { return typeof ArrayBuffer === "function"; }],
          ["WebAssembly", function () { return typeof WebAssembly === "object"; }],
          ["SharedArrayBuffer", function () { return typeof SharedArrayBuffer !== "undefined"; }],
          ["Atomics", function () { return typeof Atomics === "object"; }],
          ["Worker", function () { return typeof Worker === "function"; }],
          ["fetch", function () { return typeof fetch === "function"; }],
          ["XMLHttpRequest", function () { return typeof XMLHttpRequest === "function"; }],
          ["URLSearchParams", function () { return typeof URLSearchParams === "function"; }],
          ["localStorage", function () { try { return !!window.localStorage; } catch (e) { return false; } }],
          ["FileReader", function () { return typeof FileReader === "function"; }],
          ["Blob", function () { return typeof Blob === "function"; }],
          ["TextEncoder", function () { return typeof TextEncoder === "function"; }],
          ["CustomEvent", function () { return typeof CustomEvent === "function"; }],
          ["performance.now", function () { return !!(window.performance && performance.now); }]
        ];
        var map = {}, ok = 0;
        F.forEach(function (f) { var v = false; try { v = !!f[1](); } catch (e) { v = false; } map[f[0]] = v; if (v) ok++; });
        var m = /PlayStation 4\/(\d+\.\d+)/.exec(navigator.userAgent || "");
        return {
          expected: "report what this engine supports (informational)",
          actual: (m ? ("PS4 firmware " + m[1] + " | ") : "not a PS4 UA | ")
            + ok + "/" + F.length + " features"
            + " | es6=" + (map["class"] && map["Promise"] && map["Symbol"] ? "yes" : "partial")
            + " wasm=" + (map["WebAssembly"] ? "yes" : "no")
            + " sab=" + (map["SharedArrayBuffer"] ? "yes" : "no")
            + " worker=" + (map["Worker"] ? "yes" : "no"),
          verdict: "PASS",
          diag: JSON.stringify(map),
          data: { firmware: m ? m[1] : "", features: map, supported: ok, total: F.length }
        };
      }
    },
    "memory-pressure": {
      title: "Memory pressure test (bounded)",
      kind: "browser-native",
      doc: "docs/03-webkit-memory-reliability.html",
      desc: "Allocates 16 MiB chunks until allocation fails or the cap is reached, records the peak, then releases everything. On the PS4 this deliberately drives WebKit to its memory limit - the system memory dialog is the expected terminal symptom. Nothing is written to the console.",
      params: [
        { k: "cap", label: "cap (MiB)", def: 256, min: 16, max: 1024 }
      ],
      run: function (p) {
        var bad = intBad(p.cap, 16, 1024, "cap");
        if (bad) {
          return { expected: "integer cap 16..1024 MiB", actual: "invalid parameter: " + bad,
                   verdict: "FAIL", diag: "", data: { peakMiB: 0 } };
        }
        var held = [], chunk = 16, total = 0, failed = false;
        var t0 = performance.now();
        while (total + chunk <= p.cap) {
          try {
            var ab = new ArrayBuffer(chunk * 1024 * 1024);
            var u = new Uint8Array(ab);
            for (var i = 0; i < u.length; i += 4096) u[i] = 1;
            held.push(ab);
            total += chunk;
          } catch (e) { failed = true; break; }
        }
        var ms = Math.round(performance.now() - t0);
        held.length = 0;
        return {
          expected: "record the peak allocation and release it",
          actual: "peak=" + total + "MiB" + (failed ? " (allocation failed)" : " (cap reached)")
            + " duration=" + ms + "ms released=true",
          verdict: total >= 16 ? "PASS" : "INCONCLUSIVE",
          diag: "Deliberately stresses the browser heap; the system memory dialog is the expected terminal symptom on PS4. No kernel interaction.",
          data: { peakMiB: total, capMiB: p.cap, failed: failed, ms: ms }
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
        var bad = intBad(p.mb, 1, 512, "mb");
        if (bad) {
          return { expected: "integer size 1..512 MiB", actual: "invalid parameter: " + bad,
                   verdict: "FAIL", diag: "", data: { ok: false } };
        }
        var bytes = p.mb * 1024 * 1024;
        var t0 = performance.now();
        var ab = null, u8 = null, err = "";
        try {
          ab = new ArrayBuffer(bytes);
          u8 = new Uint8Array(ab);
          for (var i = 0; i < bytes; i += 4096) u8[i] = 1;
        } catch (e) {
          err = (e && e.name) || String(e);
        }
        var ms = Math.round(performance.now() - t0);
        var ok = !!ab;
        /* cleanup: drop every reference; the buffer is GC-managed */
        u8 = null;
        ab = null;
        return {
          expected: "the " + bytes + "-byte allocation succeeds and is released",
          actual: "requested=" + bytes + " success=" + ok
            + (ok ? "" : " reason=" + err)
            + " cleanup=references dropped (GC-managed)"
            + " duration=" + ms + " ms method=browser-native",
          verdict: ok ? "PASS" : "INCONCLUSIVE",
          diag: "This measures this browser build's real heap limit; PS4 WebKit has no heap API, so this is the only direct memory measurement the project has. It does not test kernel allocation.",
          data: { requestedBytes: bytes, ok: ok, cleanup: "references dropped", ms: ms }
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

  /* Native tests run in the PS4 client, never in this browser. The browser
     only builds the configuration file and imports the client's result. */
  var NATIVE_TESTS = {
    "N01": { title: "Environment identification", primitive: "native-env", risk: "none", status: "supported",
      desc: "Reads the firmware string, pid/uid and kern.ostype via sysctl. Non-destructive baseline.", params: [] },
    "N02": { title: "Pointer class validation", primitive: "ptr-class", risk: "none", status: "supported",
      desc: "Maps one anonymous page, classifies its address, unmaps it.",
      params: [{ k: "pages", label: "pages", def: 1, min: 1, max: 16 }] },
    "N03": { title: "Allocation behaviour", primitive: "ab-alloc", risk: "none", status: "supported",
      desc: "Maps, touches and unmaps a bounded region; records the measured duration.",
      params: [{ k: "kb", label: "size KiB", def: 64, min: 4, max: 4096 }] },
    "N04": { title: "Kevent changelist chunking", primitive: "kevent-chunk", risk: "low", status: "supported",
      desc: "Creates kqueue + pipe, arms EVFILT_READ with a small changelist, drains, closes.",
      params: [{ k: "nchanges", label: "events", def: 2, min: 1, max: 8 }] },
    "N05": { title: "Registry capacity (dynlib view)", primitive: "reg-capacity", risk: "low", status: "needs-research",
      desc: "The 14.04 id registry is kernel-internal; the closest userland view is dynlib_get_list/get_info. Interface research required.", params: [] },
    "N06": { title: "Kid refcount transitions", primitive: "kid-refcount", risk: "high", status: "needs-research",
      desc: "No safe userland interface to observe kid refcounts was identified. Not offered for execution.", params: [] },
    "N07": { title: "Copyin/copyout fault behaviour", primitive: "copyio-native", risk: "high", status: "blocked",
      desc: "Requires a kernel-mode payload; not available from a sandboxed client. Not offered for execution.", params: [] }
  };

  function hex(n) { return "0x" + (n >>> 0).toString(16); }
  function intBad(v, lo, hi, name) {
    if (typeof v !== "number" || !isFinite(v) || Math.floor(v) !== v) return name + " is not an integer";
    if (v < lo || v > hi) return name + " is out of range " + lo + ".." + hi;
    return "";
  }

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
    compareBtn: document.getElementById("lab-compare"),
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
    var CLS = {
      "browser-native": "A - executable browser test",
      "browser-model": "B - documented arithmetic model",
      "ps4-client": "C - native PS4 client required"
    };
    el.title.textContent = pr.title;
    el.desc.textContent = pr.desc;
    el.kind.textContent = "method: " + (CLS[pr.kind] || pr.kind);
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
      schema: "afterglow-lab-result/1",
      labRevision: "2026-12-06",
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
    if (el.compareBtn) el.compareBtn.disabled = history.length < 2;
  }

  /* Field-by-field comparison of the two most recent runs. */
  function compareLastTwo() {
    if (history.length < 2) return;
    var a = history[history.length - 2], b = history[history.length - 1];
    var fields = ["primitive", "verdict", "method", "expected", "actual", "durationMs", "timestamp"];
    el.result.textContent = "";
    var h = document.createElement("p");
    h.textContent = "Comparing " + a.testId + " (older) with " + b.testId + " (newer)";
    el.result.appendChild(h);
    var dl = document.createElement("dl");
    fields.forEach(function (k) {
      var va = String(a[k] == null ? "" : a[k]), vb = String(b[k] == null ? "" : b[k]);
      var same = va === vb;
      var dt = document.createElement("dt");
      dt.textContent = k + (same ? " (same)" : " (changed)");
      var dd = document.createElement("dd");
      dd.textContent = same ? va : (va + "  ->  " + vb);
      if (!same) dd.className = "changed";
      dl.appendChild(dt);
      dl.appendChild(dd);
    });
    el.result.appendChild(dl);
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
  function validateResult(r) {
    if (!r || typeof r !== "object" || Array.isArray(r)) return "not a JSON object";
    var types = { testId: "string", primitive: "string", verdict: "string", method: "string", timestamp: "string" };
    for (var k in types) {
      if (typeof r[k] !== types[k]) return "field " + k + " must be a " + types[k];
    }
    if (!opt(r.primitive)) return "unknown primitive " + r.primitive;
    if (["PASS", "FAIL", "INCONCLUSIVE"].indexOf(r.verdict) < 0) return "verdict must be PASS, FAIL or INCONCLUSIVE";
    if (["browser-model", "browser-native", "ps4-client"].indexOf(r.method) < 0) return "unknown method " + r.method;
    if (isNaN(Date.parse(r.timestamp))) return "timestamp is not a date";
    if (JSON.stringify(r).length > 20000) return "record is too large";
    return "";
  }
  /* Keep only known fields, as strings with hard caps: an imported file must
     never be able to grow the history or carry markup into the page. */
  function sanitize(r) {
    return {
      schema: String(r.schema || "").slice(0, 60),
      labRevision: String(r.labRevision || "").slice(0, 60),
      testId: String(r.testId).slice(0, 80),
      primitive: String(r.primitive).slice(0, 60),
      title: String(r.title || "").slice(0, 120),
      firmware: String(r.firmware || "").slice(0, 120),
      method: r.method,
      inputs: (r.inputs && typeof r.inputs === "object") ? r.inputs : {},
      expected: String(r.expected || "").slice(0, 500),
      actual: String(r.actual || "").slice(0, 500),
      verdict: r.verdict,
      timestamp: r.timestamp,
      durationMs: Number(r.durationMs) || 0,
      diagnostics: String(r.diagnostics || "").slice(0, 800),
      limitations: String(r.limitations || "").slice(0, 300)
    };
  }
  function importResult(file) {
    el.importNote.textContent = "";
    if (!file) return;
    if (file.size > MAX_IMPORT) { el.importNote.textContent = "Rejected: file is larger than 256 KB."; return; }
    if (!/\.json$/i.test(file.name)) { el.importNote.textContent = "Rejected: only .json files are accepted."; return; }
    var rd = new FileReader();
    rd.onload = function () {
      var r;
      try { r = JSON.parse(rd.result); } catch (e) { el.importNote.textContent = "Rejected: not valid JSON."; return; }
      var why = validateResult(r);
      if (why) { el.importNote.textContent = "Rejected: " + why + "."; return; }
      var clean = sanitize(r);
      history.push(clean);
      saveHistory();
      renderHistory();
      renderResult(clean);
      el.importNote.textContent = "Imported " + clean.testId + " as evidence (not published). Review it in the result panel.";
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

  /* Native panel: build the configuration file for the PS4 client. */
  var natSel = document.getElementById("native-test");
  if (natSel) {
    Object.keys(NATIVE_TESTS).forEach(function (k) {
      var o = document.createElement("option");
      o.value = k;
      o.textContent = k + " - " + NATIVE_TESTS[k].title;
      natSel.appendChild(o);
    });
    var natShow = function () {
      var t = NATIVE_TESTS[natSel.value];
      document.getElementById("native-title").textContent = t.title;
      document.getElementById("native-desc").textContent = t.desc;
      var risk = document.getElementById("native-risk");
      risk.textContent = "risk: " + t.risk;
      risk.className = "pill " + (t.risk === "high" ? "bad" : t.risk === "low" ? "warn" : "dim");
      var st = document.getElementById("native-status");
      st.textContent = "status: " + t.status;
      st.className = "pill " + (t.status === "supported" ? "dim" : "bad");
    };
    natSel.addEventListener("change", natShow);
    document.getElementById("native-config").addEventListener("click", function () {
      var t = NATIVE_TESTS[natSel.value];
      var cfg = {
        schema: "afterglow-test-config/1",
        generated: new Date().toISOString(),
        execution: "ps4-client",
        test: { id: natSel.value, title: t.title, primitive: t.primitive, params: {} },
        client: { min: "afterglow-client/1.0" },
        note: "Run in the PS4 client, export the result JSON, import it back. No device data is uploaded automatically."
      };
      t.params.forEach(function (pp) { cfg.test.params[pp.k] = pp.def; });
      download("afterglow-test-" + natSel.value + ".json", JSON.stringify(cfg, null, 2));
    });
    natShow();
  }

  fillPrims();
  show(el.prim.value);
  var fwEl = document.getElementById("lab-fw");
  if (fwEl) {
    var m = /PlayStation 4\/(\d+\.\d+)/.exec(navigator.userAgent || "");
    fwEl.textContent = m
      ? ("Running on a PlayStation 4, firmware " + m[1] + " (WebKit " + (navigator.userAgent.match(/AppleWebKit\/([\d.]+)/) || ["", "?"])[1] + ")")
      : ("Running in a desktop/other browser - WebKit " + (navigator.userAgent.match(/AppleWebKit\/([\d.]+)/) || ["", "?"])[1] + ". Native-only entries are labelled.");
  }
  el.prim.addEventListener("change", function () { show(el.prim.value); });
  el.run.addEventListener("click", runTest);
  el.exportBtn.addEventListener("click", exportResult);
  el.exportBtn.disabled = true;
  if (el.compareBtn) el.compareBtn.addEventListener("click", compareLastTwo);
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
