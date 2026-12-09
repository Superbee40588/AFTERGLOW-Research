# WebKit memory reliability on PS4

## Symptom

Repeated probe loads in one browser session end in the system "not enough
memory" dialog. The page first shows a lagging loading indicator, then the
WebProcess is gone.

## What was observed

- The browser process is not restarted between navigations, and its heap is
  not fully returned. Every full page load re-runs the whole chain.
- Two avoidable multipliers were found in the project's own code:
  - **Duplicate module instances.** The same module was imported under two
    different URLs (one versioned, one bare), so the browser kept two complete
    copies with separate state.
  - **Double logging.** A synchronous log helper also triggered the async log
    path, so every line was sent twice, with the associated DOM and network
    churn.
- Long runs with no reboot show the failure sooner; a single attempt on a
  fresh boot shows it later.

## Mitigations that were applied

- One import specifier per module, so each module exists once.
- Batched logging with short batches and immediate flushing only for lines
  that must survive a crash.
- Bounded work per load (a fixed number of variants per page).
- Backoff between reloads, with a varied heap plan instead of an identical
  retry.
- Keeping a probe-ran marker so a page reload never re-enters a stage that may
  already have run.

## Measurement limits

PS4 WebKit does not expose a heap API, so memory use is inferred from process
lifetime, log cadence and the system dialog itself. No exact byte figures are
claimed. The terminal symptom is the system dialog, which is a console-level
event - a web page cannot dismiss it.
