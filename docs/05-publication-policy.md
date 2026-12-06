# Publication policy

AFTERGLOW publishes methodology, high-level results and status. It does not
publish material that would enable misuse or expose private data.

## Not published

| Category | Examples | Why |
|---|---|---|
| Firmware images and dumps | kernel images, module dumps, decrypted firmware | proprietary material; also the basis of every offset |
| Exploit chain source | chain modules, payload loaders, bootstrap blobs | operational material |
| Kernel addresses and tables | symbol offsets, patch tables, syscall tables, gadget addresses | enables exploitation |
| Payloads and binaries | HEN/GoldHEN builds, patched binaries | operational material |
| Credentials and keys | tokens, passwords, keys, cookies | private |
| Console and personal identifiers | serial numbers, MAC addresses, accounts, e-mail | private |

## Published

- Method and classification rules.
- Aggregate results: counts, classifications, and the reasoning behind them.
- Negative findings and unresolved questions.
- Status statements that clearly separate confirmed results from hypotheses.

## Rules

1. Every claim is either backed by recorded evidence or labelled as a
   hypothesis or estimate.
2. A crash, panic or memory error is never presented as proof of a
   vulnerability.
3. Third-party material is credited, not copied.
4. Nothing is published without a review pass for secrets and private data.
