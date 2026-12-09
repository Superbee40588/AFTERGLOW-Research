---
title: December 2026 session findings
summary: Console-measured negative results, a whole-kernel static census, a new buffer-initialisation audit class, and a firmware-attribution method. Verdict unchanged.
area: 1404
status: documented
date: 2026-12-09
---

# December 2026 session findings

## Evidence separation

Two kinds of evidence are kept strictly separate throughout:

- **Console measurements** — read-only probes run on the 14.04 console in the
  User's Guide WebProcess.
- **Static findings** — instruction-level analysis of the verified 14.04 kernel
  image. These are not runtime confirmations.

No console or personal identifiers are published. Kernel addresses, symbol
offsets, patch tables, syscall numbers, payloads, and exploit-chain source are
not published; see the [publication policy](05-publication-policy.html).

## Console measurements (all negative)

- The WebKit userland read/write primitive was reproduced in the User's Guide
  WebProcess: the primitive resolved and process bases were computed.
- **Region-mapping probe.** A region-create ioctl returned success and reported a
  slot offset and size. Mapping that slot both immediately after create and again
  after the two follow-up ioctls returned EACCES in every case. No mapping, no
  driver-page read, no kernel pointer. The two follow-up ioctls are therefore
  *not* the cause; the registration is not what the mapping path reads. This
  closes the device mapping route empirically.
- **Authenticated-info syscall probe.** The stub was resolvable from this
  process. All eight calls (five input variants plus three repeats with stack
  grooming) returned the same service-state error. The fixed-size output buffer
  remained 100% untouched and zero canonical kernel pointers were found. The
  conditional-uninitialised-copyout path was never reached.
- **Earlier full kernel-stage attempt** (browser process) aborted at the leak
  stage: no kernel write, no patch, no payload, console healthy, no reboot.
- Physical-memory, block-pool, JIT-shared-memory, memory-protection, sysctl,
  dynamic-library and socket-option surfaces remain negative from this sandbox.

## Static census of the verified 14.04 kernel image

Aggregate counts and classifications only:

- 680 syscall handlers resolved from the system call table.
- 19,949 function prologues enumerated in the text segment.
- 1,053 copyin/copyout call sites; 104 character-device operation tables;
  11 memset/bzero-family functions identified.
- A new audit class was applied: **buffer initialisation before copyout**,
  distinct from the earlier bounds-only copy-safety audit. A frame can be
  bounds-safe and still copy uninitialised stack residue. 568 raw candidates
  were reduced to 424 after a memset-coverage filter. The large majority are
  detector false positives (small fixed-size copyouts whose sources are
  explicitly stored). The remainder is a work queue, **not** a list of bugs.

## Leads closed and unverified candidates

- **Closed** — an unchecked scale-8 index into a kernel array. Its single caller
  walks a kernel-internal linked list; the index is a field of an internal node,
  not user-controlled. Not a reachable arbitrary read/write primitive.
- **Closed** — a credential-gated information syscall. Both copyouts sit behind
  a privilege predicate that returns EPERM in this context.
- **Confirmed (static)** — the ENOENT service error observed at runtime is a
  literal return inside the service dispatch, i.e. a service/credential-state
  gate, not a consequence of the probe's input.
- **UNVERIFIED STATIC** — a ptrace-style syscall appears to copy out a kernel
  stack buffer with a user-controlled length and no proven clamp. It is
  credential-gated and has not been probed at runtime. No leak or kernel
  read/write is claimed.
- **UNVERIFIED STATIC** — a fill helper for the authenticated-info syscall
  conditionally leaves bytes uninitialised before copyout. The runtime probe
  never reached that path.

## Firmware attribution method

A signature-pair test was built using two verified kernel images (14.02 and
14.04). For each changed entry of an offset table, a short code signature at the
old image's location was searched for in the other image. The 14.02 to 14.04
layout shift is tight and systematic (median minus 64 bytes across about 40
samples). A genuine 14.04 port of that table would therefore differ by tens of
bytes; the reviewed "updated" table differs by hundreds to thousands of bytes
and is not a 14.02 to 14.04 re-port. The method is published; the offsets are
not. This also yields a kernel-base validator: a future candidate base can be
checked against the expected prologues and patch sites.

## Third-party material handling

Three third-party binary artifacts were received and reviewed **statically
only**. They were classified as post-exploitation payload components (a
container blob, an embedded kernel payload, and a byte-identical duplicate).
They contain no kernel exploit: the kernel base is supplied to them by an
exploit stage, so they are **consumers** of a primitive, not producers. Their
interface contract sharpens the specification of what an exploit must deliver
(a resolved kernel base, arbitrary kernel read/write, and a handoff structure),
but does not identify any vulnerable kernel code. They were kept local, never
executed, never published, and no third-party content is copied here. Per the
publication policy, third-party material is credited, not copied.

## Status

- No kernel base, no kernel read/write, no root, no jailbreak is confirmed.
- Every runtime-probed surface remains negative; the kernel-entry blocker is
  unchanged. The verdict in [status and open questions](04-status-and-open-questions.html)
  is unchanged.
- A full kernel-stage attempt in a higher-privilege process is prepared but has
  not been executed; no result is claimed. A crash or panic would be a symptom,
  never proof of a vulnerability.

## Open questions

1. Is there any kernel entry primitive reachable from the WebProcess on 14.04?
   Every enumerated entry so far is gated, stubbed, or structurally safe.
2. Can the user-length copyout candidate be reached at all, and is its length
   clamped to the buffer?
3. Any candidate must be settled on hardware under a controlled test.

## Next steps

- Continue static audits of remaining reachable syscall surfaces.
- Treat the aggregate counts and classifications as a work queue; confirm or
  discard each candidate individually.
