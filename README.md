# AFTERGLOW Research

Independent PS4 firmware research, WebKit analysis, reverse engineering and
development tools - and the research portal that publishes them.

Live site: <https://superbee40588.github.io/AFTERGLOW-Research/>

## What is here

| Path | Contents |
|---|---|
| `index.html` | Homepage: mission, status, latest findings, research areas |
| `research.html` | Research library, grouped by area |
| `dashboard.html` | Evidence-backed status counts (no invented percentages) |
| `docs.html` | Searchable document index |
| `docs/*.md` | The published research documents (approved source set) |
| `docs/*.html` | Rendered document pages (generated) |
| `changelog.html` | Chronological record (from `CHANGELOG.md`) |
| `about.html` | What AFTERGLOW is, how findings are classified |
| `lab.html` | Interactive Lab: documented-arithmetic models, real browser allocation, native config builder |
| `native/` | PS4 client source and build notes (not built - no toolchain in this environment) |
| `research-index.json` | Machine-readable index of documents and hashes |
| `assets/` | Style and the document search |
| `tools/build_site.py` | Static site generator and validator |
| `tools/publish_hourly.py` | Hourly change detection, build, commit, push |
| `tools/run_hourly.ps1` | Wrapper used by Windows Task Scheduler |

## Publishing model

Only the approved public source set is ever read: `docs/*.md` and
`CHANGELOG.md`. The private research tree is not touched by the publisher.

Every hour, Task Scheduler runs `tools/run_hourly.ps1`:

1. take a lock (no overlapping runs);
2. hash the approved sources and compare with `.publish-state.json`;
3. if nothing changed, exit without a commit;
4. rebuild and validate the site (links, tags, secret markers);
5. `git pull --rebase`, commit, push `main` (max 3 retries);
6. check that the Pages URL answers.

Logs: `logs/publish-YYYYMM.log`. Markers: `logs/AUTH-REQUIRED`,
`logs/BUILD-FAILED`, `logs/PUSH-FAILED`.

### Pause / resume

```powershell
schtasks /Change /TN "AFTERGLOW Hourly Publish" /DISABLE   # pause
schtasks /Change /TN "AFTERGLOW Hourly Publish" /ENABLE    # resume
schtasks /Run    /TN "AFTERGLOW Hourly Publish"            # run once now
```

## Publication policy

Nothing private is published: no firmware images or dumps, no exploit chain
files, no kernel addresses or patch tables, no payloads, no credentials, no
console or personal identifiers. See `docs/05-publication-policy.md`.

## Status

Research in progress. Nothing here is a working jailbreak or a confirmed
vulnerability. See `docs/04-status-and-open-questions.md`.
