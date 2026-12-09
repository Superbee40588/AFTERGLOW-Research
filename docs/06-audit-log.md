# Audit log - December 2026

Summary of the offline 14.04 kernel audits published so far. Addresses, syscall
numbers and kernel internals are not published; see the publication policy.

## Copy-safety inventory

- 14 unique copyin/copyout sites reachable from four IPC-manager operation
  entry points within two call levels; a three-level walk added none.
- Every length was a compile-time immediate and every buffer resolved into its
  stack frame: **13 safe/fixed, 1 safe/bounded, 0 suspicious, 0 confirmed
  defects**.
- The bounded site's alternate path copies to a NULL destination, which the
  copy primitive rejects as a fault.

## December 2026 whole-kernel census

Aggregate counts from a static sweep of the verified 14.04 kernel image.
Addresses, symbol offsets and patch tables are not published.

- 680 syscall handlers resolved from the system call table; 19,949 function
  prologues enumerated in the text segment.
- 1,053 copyin/copyout call sites and 104 character-device operation tables
  enumerated; 11 memset/bzero-family functions identified.
- A new audit class was applied: **buffer initialisation before copyout**,
  distinct from the bounds-only audit above. A frame can be bounds-safe and
  still copy uninitialised stack residue. 568 raw candidates reduced to 424
  after a memset-coverage filter; the large majority are detector false
  positives (small fixed-size copyouts with explicit stores). **0 confirmed
  defects.** The remainder is a work queue.
- Leads closed: an unchecked scale-8 array index (single caller walks a
  kernel-internal linked list; the index is not user-controlled), and a
  credential-gated information syscall (EPERM). The runtime ENOENT error was
  located as a literal return inside the service dispatch.
- One candidate remains **unverified static**: a ptrace-style syscall appears
  to copy out a kernel stack buffer with a user-controlled length and no proven
  clamp; credential-gated and not probed at runtime. No leak or defect claimed.
- A signature-pair firmware-attribution test against two verified kernel images
  showed the 14.02 to 14.04 layout shift is tight (median minus 64 bytes across
  about 40 samples), so a genuine 14.04 port of an offset table would differ by
  tens of bytes. The reviewed "updated" table differs by hundreds to thousands
  of bytes and is not a 14.02 to 14.04 re-port. Method published; offsets
  withheld.

## Further syscall surfaces

- 21 additional syscall handlers walked across two batches: **62 unique copy
  sites**.
- **47 safe/fixed, 15 safe/bounded, 0 suspicious, 0 confirmed defects.**
- The tightest dynamic-length site is a name copy bounded to 0x18 elements
  (0x60 bytes) into a 0x60-byte buffer ending exactly at the stack canary.

## Device kqueue audit

- **19 devices** with a real kqueue filter audited: **18 safe, 1 suspicious,
  0 confirmed defects**.
- The suspicious device has a bounded write-after-free on an error path; no
  user-controlled trigger was established.

## Patch-table cross-check

- **58 kernel patch sites** reconstructed from public patch material; all 58
  verified against the image; **0 mismatches**.

## Open questions

- Is the suspicious device error path reachable from the sandbox?
- Can the attach-vs-destructor race be won in practice?
- Does the copy primitive's fault handling cover a faulting destination store?
