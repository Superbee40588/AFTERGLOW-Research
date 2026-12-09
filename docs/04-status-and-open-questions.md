# Status and open questions

## What is confirmed

- The WebKit userland primitive on this firmware family was reproduced in
  prior work. Its details are not published here.
- The 14.04 kernel image used for this research is a verified dump; all static
  conclusions are relative to it.
- The offline audits described in [the 14.04 track](02-14-04-kernel-audit.md)
  are complete for the surfaces they enumerate, with per-site evidence.

## What is NOT confirmed

- No kernel read/write primitive, kernel code execution, jailbreak or payload
  launch is confirmed on 14.04 by this work.
- No confirmed kernel memory-corruption defect was found. The one
  device-level suspicion is bounded and has no established user trigger.
- Compatibility with any payload or firmware outside the tested set is not
  claimed.

## Open questions

1. Is there a reachable kernel entry primitive from the WebProcess on 14.04?
   Every enumerated entry so far is gated, stubbed or structurally safe.
2. Can the suspicious device error path be triggered by a sandbox user?
3. Can the attach-vs-destructor race on that device be won in practice?
4. Does the copy primitive's fault handling cover a faulting destination
   store on this build?

## Honest odds

The residual probability of obtaining kernel access from userland on this
build is estimated at **under 15%, realistically 5-10%**. That is a judgment
from the negative results above, not a measurement.

## December 2026 session update

- A whole-kernel static census of the verified 14.04 image resolved 680 syscall
  handlers, 19,949 function prologues, 1,053 copy boundaries, 104 character-device
  operation tables and 11 memset-family functions. Counts only; no addresses.
- A new audit class (buffer initialisation before copyout) was applied. It
  produced a work queue of candidates, **0 confirmed defects**.
- Two console-measured read-only probes in the User's Guide WebProcess returned
  clean negatives: a region-mapping probe (all mappings refused) and an
  authenticated-info syscall probe (service-state error, output untouched, zero
  kernel pointers).
- Several static leads were closed (unchecked array index, credential-gated
  information syscall). One ptrace-style user-length copyout candidate remains
  **unverified and unprobed**; it is not a leak or a defect claim.
- A third-party payload set was reviewed statically and kept local; it contains
  no kernel exploit and is not published. It is a consumer of a primitive, not a
  producer.
- **Verdict unchanged:** no kernel base, no kernel read/write, no root, no
  jailbreak. A full kernel-stage attempt in a higher-privilege process is
  prepared but not executed; no result claimed. See
  [December 2026 session findings](08-december-2026-session-findings.html).

The "honest odds" estimate above is unchanged. Additional negative results
narrow the search space but do not constitute a measurement of success.

## Next steps

- Continue static audits of remaining reachable syscall surfaces.
- Any candidate must be settled on hardware under a controlled test; a crash
  or memory error alone is not proof of a vulnerability.
