# 14.04 kernel research track

Offline static analysis of a verified PS4 14.04 kernel image. No console was
used for this track; all results come from instruction-level inspection.

## Copy-safety audit

- The inventory was built by walking the call graph from four syscall entry
  points, with function boundaries derived from prologues rather than from
  linear guesses.
- **14 unique `copyin`/`copyout` sites** were reachable within two call levels.
  Extending the walk to three levels reached 176 functions and added **no**
  new sites.
- Every copy length was a compile-time immediate. Destination and source
  buffers resolved into their stack frames, including one copy that ends
  exactly at the stack canary.
- Results: **12 safe/fixed, 1 safe/bounded, 1 resolved safe/fixed by caller
  analysis, 0 suspicious, 0 confirmed defects.** The bounded site's
  destination is a stack buffer on every path that matters; its alternate
  path is a NULL destination, which the copy primitive rejects as a fault.

## Device kqueue audit

- **19 character devices** with a real kqueue filter were audited across
  their open, filter, close, private-data destructor and detach paths.
- Results: **18 safe, 1 confirmed static defect, 1 suspicious, 0 runtime-confirmed
  defects.**
- The confirmed-static defect is an attach-versus-destructor race on one
  device's kqueue filter path: a two-thread interleaving (attaching while the
  descriptor is closed) can read or write memory that was already freed. It was
  established by instruction-level interleaving analysis; it has **not** been
  demonstrated at runtime and no crash was observed.
- The suspicious item has an open-failure path that frees private data while a
  descriptor still references it, producing a bounded write-after-free at
  close. No user-controlled way to force that failure was established, and the
  possible double free depends on a cross-thread reallocation that was not
  demonstrated.

## IPC-manager handler decode

One large Sony IPC-manager syscall handler was decoded. Its dispatch bounds
the top-level user length into a fixed stack buffer, its internal copies are
of fixed size, and user-provided pointers are only ever handed to the
validated copy primitives. Its object lookups are by kernel ID and their
errors are checked before use.

## Patch-table cross-check

A publicly available 14.04 kernel patch table was reconstructed and every
site was verified against the image: original bytes matched the expected
instruction class at **58 of 58** sites. None of the patched functions
overlaps a function classified safe in this track.

## Limitations

- Static analysis only. No runtime confirmation is claimed.
- Absence of findings across an enumerated surface is not proof of absence
  in the whole kernel; the surface list is the boundary.
- Classifications are per-site and evidence-backed, not a whole-kernel proof.
