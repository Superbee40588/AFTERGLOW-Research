# Method

AFTERGLOW notes follow one rule: an observation is not a conclusion.

## Evidence pipeline

1. **Enumerate.** Build the surface list from the actual artifact (a syscall
   table, a device-switch table, a call graph), not from memory.
2. **Trace.** For each candidate, follow the value in question to its source
   at instruction level: where it is produced, what validates it, and whether
   the validated value is the one used.
3. **Validate.** Prefer independent checks - two different derivations that
   must agree. When tools disagree, the disagreement is recorded, not
   resolved by picking the convenient answer.
4. **Classify.** Each result gets one of: safe/fixed, safe/bounded,
   incomplete, suspicious, confirmed defect. A suspicious pattern is never
   promoted to a confirmed defect without a demonstrated unsafe data flow.
5. **Record and repeat.** Negative results are kept. A candidate that cannot
   be resolved is marked incomplete with the exact missing evidence, and the
   audit moves on.

## Practical rules

- Addresses and offsets are always relative to a named, verified image.
- A disassembler is a tool, not an authority: branch direction, comparison
  signedness, integer width and instruction boundaries are checked by hand
  for every conclusion that matters.
- A crash, panic or memory error is never treated as proof of a
  vulnerability. It is a symptom until the mechanism is shown.
