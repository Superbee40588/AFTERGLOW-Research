---
title: Full technical disclosure - 14.04 chain and kernel constants
summary: Full technical disclosure. Chain source, kernel addresses and offsets, patch tables, syscall numbers, payload binaries and third-party artifacts published. Operator IP and MAC addresses redacted. Research verdict unchanged.
area: 1404
status: documented
date: 2026-12-09
---

# Full technical disclosure — 14.04 chain and kernel constants

## Owner override (2026-12-09)

The site owner explicitly overrode the [publication policy](05-publication-policy.html)
on 2026-12-09 and requested that every previously withheld category be
published in full. No existing document was removed, censored or
shortened; the earlier [December 2026 findings](08-december-2026-session-findings.html)
and [kernel findings registry](07-kernel-findings.html) remain exactly as they
were. This document and the linked files are the disclosure itself.

**IP / MAC redaction (2026-12-09, operator request).** All IPv4 addresses and
MAC addresses belonging to the operator have been replaced with `[REDACTED]`
across the site. All other categories — kernel addresses, offsets, patch
tables, chain source, payloads and third-party artifacts — remain published.
Withdrawing a public release cannot delete copies already cached, forked or
cloned.

Publishing to a public GitHub Pages site is **irreversible** — a push is cached,
forkable and effectively unretractable. The release was scanned before writing:
there are **no live credentials, tokens, keys, cookies or passwords** in this
material, and there is nothing of that kind to withhold. Static analysis is not
runtime confirmation, and a crash or panic is never proof of a vulnerability.

## What is published

All files are verbatim copies under `disclosure/`. The inventory, byte counts and
SHA-256 hashes are in the [disclosure manifest](../disclosure/README.md).

| file | category |
|---|---|
| [afterglow-g.js](../disclosure/afterglow-g.js) | exploit-chain source, kernel stage, probes |
| [jb-g.js](../disclosure/jb-g.js) | chain dispatcher / User's Guide entry |
| [core.js](../disclosure/core.js) | userland read/write primitive |
| [mem.js](../disclosure/mem.js) | memory helpers |
| [int64.js](../disclosure/int64.js) | 64-bit integer helper |
| [ps4_offsets.js](../disclosure/ps4_offsets.js) | firmware offset tables |
| [hen1404.bin](../disclosure/hen1404.bin) | local stage-2 payload binary |
| [patchset.bin](../disclosure/patchset.bin) | patch-set binary |
| [README.md](../disclosure/README.md) | manifest, hashes, attribution |

Third-party files (credited, not authored here) live in
`disclosure/thirdparty/`: [installer.bin](../disclosure/thirdparty/installer.bin),
[hen.bin](../disclosure/thirdparty/hen.bin),
[kpayload.bin](../disclosure/thirdparty/kpayload.bin),
[hen1402_184.bin](../disclosure/thirdparty/hen1402_184.bin).

## Verified kernel image and address mapping

- Image: `kernel_1404.bin`, 44,040,192 bytes, SHA-256
  `02A24FEF18C4993E0C5F1C5A22EA83114DAB2D7FB32E7A0D63FCE488D90F3563`.
- Verified 14.04 kernel base: `0xffffffffca688000`; text LOAD filesz
  `0xcfe988`.
- The ELF is non-linear: text bytes map as `va - BASE`; data bytes map as
  `p_offset + (va - p_vaddr)`. RVA equals file offset for the text LOAD.
- Region table `0xffffffffccae4160` is a `.bss` location, zero at image load and
  populated at runtime.

## Firmware 14.04 kernel offsets (dump-verified)

| name | rva | note |
|---|---|---|
| anchor | 0x00e6c30 | leak anchor |
| swap_rbp | 0x0a81418 | byte pattern `4e 95 c3`, the only REX.WRX match in .text |
| prison0 | 0x0111fa18 | |
| rootvnode | 0x02136e90 | |
| padding | 0x0b3a258 | |
| ghKmem | 0x0466920 | |

14.02 reference values: anchor `0x00e6c30`, swap_rbp `0x0a80f68`, prison0
`0x111fa18`, rootvnode `0x2136e90`. The 14.02 to 14.04 layout shift for these
functions is tight and systematic (median minus 64 bytes across about 40
signature-pair samples).

## ROP gadgets — libSceLibcInternal

Each entry is an offset and the byte signature that must be found there.

| name | offset | bytes |
|---|---|---|
| pivot | 0x0d2812 | 488b67385fc3 |
| rdi | 0x0a6bae | 5fc3 |
| rsi | 0x095560 | 5ec3 |
| rdx | 0x04e6d2 | 5ac3 |
| rcx | 0x0943ee | 59c3 |
| store | 0x041ceb | 488907c3 |
| load | 0x0120b1 | 488b07c3 |
| load8 | 0x057fae | 488b4008c3 |
| add | 0x0aaf8b | 4801f8c3 |
| sub | 0x0275b4 | 4829f8c3 |
| shr | 0x0a9ba2 | 48d3e8c3 |
| shl | 0x0a9b98 | 48d3e0c3 |
| memcpy | 0x026ad0 | 554889e54889f8 |
| leave | 0x09e59d | c9c3 |

Host map: page `0x130000`, free `0x130730`, last `0x131000`. Spray tuning:
126 sprays, object 104, window `0x4000`, 420 entries, stride `0x90`, seed 45,
spare 8, units 15, batch 60, ceiling 80.

## Kernel patch table (14.04, 16 sites)

Each row is rva, patched bytes, purpose, original bytes. Ten are copy-bypass
patches, four are dlsym / load_prx, two are safety. `word-zero` and `copyout`
are new in 14.04.

| rva | patch | purpose | original |
|---|---|---|---|
| 0x0000acd | eb | bcopy | 76 |
| 0x02bda0d | eb | bzero | 76 |
| 0x02bda51 | eb | pagezero | 76 |
| 0x02bdacd | eb | memcpy | 76 |
| 0x02bdb11 | eb | pagecopy | 76 |
| 0x02bdb93 | eb | word-zero | 76 |
| 0x02bdcbd | eb | copyin | 76 |
| 0x02be16d | eb | copyinstr | 76 |
| 0x02be23d | eb | copystr | 76 |
| 0x02be3ad | eb | copyout | 76 |
| 0x01b7c62 | 90e9 | dlsym first check | 0f85 |
| 0x01b7c70 | 90e9 | dlsym second check | 0f85 |
| 0x01b7694 | 90e9 | load_prx | 0f84 |
| 0x01b7caf | 90e90000 | dlsym open to every caller | 0f85 |
| 0x0628ac4 | eb00 | self verification | 7407 |
| 0x06293af | eb00 | delayed panic on suspend | 7541 |

## HEN hook-site beacon

Original five-byte call instructions used to confirm HEN patches are live.

| firmware | site | rva | original |
|---|---|---|---|
| 14.02 | mountpfs_hook1 | 0x06a39f9 | e8 72 38 f8 ff |
| 14.02 | mountpfs_hook2 | 0x06a3c2a | e8 41 34 fe ff |
| 14.04 | mountpfs_hook1 | 0x6a3e39 | e8 72 38 f8 ff |
| 14.04 | mountpfs_hook2 | 0x6a406a | e8 41 36 fe ff |

## Bootstrap blobs

Kernel-address-bearing machine code. The 14.00 / 14.02 and 14.04 variants
differ only in two embedded sysent-slot offsets (`0x1faada` to `0x1fb2da`,
`0x1faadd` to `0x1fb2dd`).

```text
BOOTSTRAP_1402 =
b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff
0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6
81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000
488991882d1001c781ac2d100101000000c681daaa1f0037c681ddaa1f00370f
20c0480d000001000f22c031c0c3

BOOTSTRAP_1404 =
b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff
0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6
81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000
488991882d1001c781ac2d100101000000c681dab21f0037c681ddb21f00370f
20c0480d000001000f22c031c0c3
```

## Syscall numbers used by the chain

`read 3`, `open 5`, `close 6`, `ioctl 54`, `mprotect 74`, `socket 97`,
`setsockopt 105`, `getuid 24`, `kqueue 362`, `kevent 363`, `mmap 477`,
`lseek 478`, `thr_self 432`, `getpid 20`, `pipe 42`, `pipe2 542`,
`sysctl 202`, `socketpair 135`, `dup 41`, `cpuset_getaffinity 487`,
`cpuset_setaffinity 488`, `dynlib_get_list 592`, `dynlib_get_info 593`.

Related probed syscalls: `622` (dce dispatch, user length capped at 64 bytes
before copyin), `607` (authenticated-info), `26` (ptrace / PT_LWPINFO),
`629` physhm_open, `653` blockpool_open, `547` query_memory_protection,
`533` jitshm_create.

## Selected verified 14.04 kernel addresses

Full instruction-level findings are already in
[kernel findings registry](07-kernel-findings.html). Representative addresses:

| address | meaning |
|---|---|
| 0xffffffffca688000 | kernel base |
| 0xffffffffcaec1e5c | type table, rva 0x839e5c, 38 rel32 entries, types 0x00 to 0x25 |
| 0xffffffffccae4160 | region table (.bss, runtime-zeroed) |
| 0xffffffffca945d50 | curpcb+0xd0 overwrite check target |
| caa3b270 | bit-62 credential predicate, 355 call sites |
| 0x50d6a0 | dce d_ioctl |
| 0x524a10 | dce d_mmap |
| 0x2bdbc0 | copyout helper |
| 0x2bdcb0 | copyin helper |
| 0x2bdcd6 | curpcb+0xd0 store |
| cab95690 | dce d_close, no-op |
| cab95d70 | dce d_kqfilter, EINVAL |
| ca9eb4c0 | service dispatch containing the ENOENT literal return |
| ca888670 | unchecked scale-8 index, closed |
| 0x707151 | dce dispatch length check `cmp r14, 0x41 ; jb` |

## Interface contract of the post-exploitation payloads

The stage-2 payloads are **consumers** of a primitive, not producers. The
exploit stage must deliver:

- a resolved **kernel base** (`kpayload_kbase` / `init env 0x%lx`),
- arbitrary **kernel read/write** (to install `mmap_patches`, `nobd_patches`,
  jailbreak / ASLR / target-id patches),
- a handoff struct checked for token `0x1337` at `+0x38` and a
  kernel-address-shaped field (`and ecx,0xff0c0000; cmp eax,0xc0000`),
  plus `init env` and `plugin load` addresses.

`kpayload.bin` starts with magic `XDAOLYAP` (`PAYLOADX` reversed) and contains
zero kernel-exploit vocabulary: no UAF, kevent, spray, anchor, KASLR, ROP or
sysent. The 72-dword (0x120 B) kernel offset table at `installer+0x19d90` /
`kpayload+0x43a0` is identical between the two files and is **not** a verified
14.04 table: it differs from the 14.02 build by +512 to +15824 bytes and by
three new header fields, so it targets some other firmware build. It can act as
a kernel-base validator but does not identify a vulnerable code path.

## Lab and console identifiers (redacted)

The operator requested that all IP and MAC addresses be removed from the site.
Every such value below is replaced with `[REDACTED]`. Hardware identifiers are
permanent and cannot be rotated like a password, which is why they were
withdrawn; a public release is cached, forkable and effectively unretractable.

| item | value |
|---|---|
| PC host | [REDACTED] |
| PS4 | [REDACTED], firmware 14.04 |
| console name | ps4-158 |
| LAN MAC | [REDACTED] |
| WiFi MAC | [REDACTED] |
| fake DNS | UDP 53 pointing at the PC host |
| guide host | port 80 (`ug_server.py`), :8080 browser fallback |
| live endpoints | /armed, /rearm, /disarm, /live, /ag_log |

## Third-party attribution

`installer.bin`, `hen.bin`, `kpayload.bin` and `hen1402_184.bin` are third-party
HEN / GoldHEN-style artifacts. They are credited and hashed in the
[manifest](../disclosure/README.md); authorship is **not** claimed. They were
received as files, analysed statically, never executed, never published before
this disclosure, and never placed in the served test host tree. `hen.bin` is a
byte-identical duplicate of `installer.bin`; `kpayload.bin` is embedded verbatim
inside it at offset `0x159f0`. Strings identify `/data/hen/hen.ini`,
`kpayload_jailbreak`, `mmap_patches`, `nobd_patches`, `disable_aslr`,
`source/kpayloads.c` and plugin loading. The operator should confirm
redistribution rights before pushing these third-party binaries.

## Evidence status — what this disclosure is NOT

- **No kernel base, no kernel read/write, no root, no jailbreak is confirmed
  on 14.04.** The verdict in [status and open questions](04-status-and-open-questions.html)
  is unchanged.
- The published chain is a **14.02 kqueue UAF** chain with 14.04 constants
  re-derived from the verified dump. That bug is blocked on 14.04: no openable
  `d_kqfilter` device was found, and the full kernel-stage attempt aborted at
  the leak stage. The offsets are verified; the exploit is not.
- Every console-measured probe is negative: region-mapping returned EACCES on
  all attempts, the authenticated-info syscall returned a service-state error
  with the output buffer untouched, and physical-memory / block-pool /
  JIT-shared-memory / sysctl / dynlib / socket-option surfaces were negative.
- A full kernel-stage attempt in a higher-privilege process is prepared but has
  **not been executed**; no result is claimed.
- Publishing source, offsets and payloads does not constitute a working
  exploit, a vulnerability claim, or a successful jailbreak.

## Not copied

`kernel_1404.bin` (44,040,192 bytes, SHA-256 above) is identified but not
copied into the public tree. It is a proprietary third-party firmware dump, not
an AFTERGLOW research artifact; copying it would expose the whole Pages site to
a takedown rather than add research value, since every constant derived from it
is published above. It can be added on explicit confirmation. Nothing else was
withheld.

## Open questions

1. Is any kernel entry primitive reachable from the WebProcess on 14.04? Every
   enumerated entry so far is gated, stubbed, or structurally safe.
2. Can the ptrace-style user-length copyout candidate be reached, and is its
   length clamped to the buffer?
3. Any candidate must be settled on hardware under a controlled test; a crash
   is not proof.
