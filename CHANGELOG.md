# Changelog

- 2026-12-06: Redesigned the research portal (home, research library, dashboard, documents with search, changelog, about) and added the hourly publishing worker. [site]
- 2026-12-06: Published the sanitized research archive (README and five documents: method, 14.04 kernel audit, WebKit memory reliability, status, publication policy). [site]
- 2026-12-06: 14.04 kernel copy-safety audit completed: 14 unique copy sites, 13 safe/fixed, 1 safe/bounded, 0 suspicious, 0 confirmed defects. [research]
- 2026-12-06: kqfilter device audit completed: 19 devices, 18 safe, 1 suspicious (bounded write-after-free, no user trigger established), 0 confirmed defects. [research]
- 2026-12-06: 14.04 kernel patch table reconstructed from public patch material: 58 sites, all verified against the image, 0 mismatches. [research]
- 2026-12-06: WebKit memory-reliability work: eliminated duplicate module instances and double logging, batched diagnostics, added retry backoff. [research]
- 2026-12-06: Maintenance engine: richer diagnosis (severity score, reproduction steps, recommendations, history links), pre-repair backups with automatic rollback, accumulating approval queue, reliability alerts; monitoring adds resource errors, performance timings and search-failure counts with no personal data. [site]
- 2026-12-06: Interactive Lab added: seven primitives (documented-arithmetic models, a real browser allocation test, and a native-only entry), live console, structured results, JSON export/import validation and local history. [site]
- 2026-12-06: Lab engine hardening: rejected registry indexes are never indexed, boundary suite (9 cases), strict parameter and import validation, sanitized result fields, real allocation evidence with cleanup, and primitive method labels A/B/C. [site]
- 2026-12-06: Lab native workflow added (validated test-configuration download, native test matrix N01-N07) and the PS4 client source; native build is blocked in this environment (no toolchain, no compiler). [site]
- 2026-12-06: Published the kernel findings registry (classified findings) as docs/07-kernel-findings.md. [research]
