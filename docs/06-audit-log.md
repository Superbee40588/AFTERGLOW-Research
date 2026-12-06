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
