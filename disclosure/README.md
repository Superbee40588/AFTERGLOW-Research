# Disclosure manifest — 2026-12-09

Owner-directed full disclosure. Nothing here is redacted. Files are published
verbatim; hashes are SHA-256 of the exact bytes in this directory.

## AFTERGLOW research artifacts (14.04 investigation)

| file | bytes | sha256 | description |
|---|---|---|---|
| afterglow-g.js | 187055 | see research-index.json doc hashes | WebKit-to-kernel stage, probes, 14.04 constants |
| jb-g.js | 42849 | — | chain dispatcher / User's Guide entry |
| core.js | 44365 | — | userland read/write primitive core |
| mem.js | 26701 | — | memory helpers |
| int64.js | 2547 | — | 64-bit integer helper |
| ps4_offsets.js | 24426 | — | firmware offset tables |
| hen1404.bin | 293532 | 0aaccf0b5c605cfd8ae346245ce52c02569bcc8aead9f68aced240bd1e2883ac | local stage-2 payload |
| patchset.bin | 641 | — | patch-set blob |

## Third-party artifacts (credited, not authored by AFTERGLOW)

| file | bytes | sha256 | origin |
|---|---|---|---|
| installer.bin | 563008 | 9a4b69e6813c2c1bb66ea50f299399334aa2b1c3395dc8bfe6ea0a5807f4cfbc | received third-party blob |
| hen.bin | 563008 | 9a4b69e6813c2c1bb66ea50f299399334aa2b1c3395dc8bfe6ea0a5807f4cfbc | byte-identical duplicate of installer.bin |
| kpayload.bin | 34896 | 57201a4cb7c08b19f3829a9179119acc21b535565dc98476c72464e9224c98e9 | embedded verbatim in installer.bin at 0x159f0 |
| hen1402_184.bin | 764096 | 3be46ac549ce044354809d096b0368f88ad5c54e8495a6b59b276380ba284a62 | third-party 14.02 HEN build |

These are HEN / GoldHEN-style **post-exploitation** payloads. They were
received as files, analysed statically, and were never executed, never fed into
the live chain, and never served from the test host. Their strings and structure
are described in the [full disclosure document](../docs/09-full-disclosure.html).
They are third-party material: credit is given, authorship is not claimed, and
the operator is responsible for confirming redistribution rights before pushing.

## Not included

`kernel_1404.bin` — the 44,040,192-byte verified 14.04 firmware kernel image
(SHA-256 `02A24FEF18C4993E0C5F1C5A22EA83114DAB2D7FB32E7A0D63FCE488D90F3563`).
It is a proprietary third-party firmware dump, not an AFTERGLOW artifact. Every
constant derived from it is published in the full disclosure document.

## IP / MAC redaction (2026-12-09)

At the operator's request, every IPv4 address and MAC address belonging to the
operator was replaced with `[REDACTED]` across the site's documents, generated
pages and the host-URL placeholder. These binary artifacts are left **verbatim**:
they are third-party payloads whose embedded IP/MAC-shaped strings are generic
examples and defaults, not operator identifiers. Originals are preserved locally
and were never executed.

## Evidence status

No kernel base, no kernel read/write, no root, no jailbreak is confirmed. Static
analysis is not runtime confirmation. A crash or panic is not proof of a
vulnerability.
