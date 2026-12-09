# AFTERGLOW native client (PS4)

Console-side companion to the [Interactive Lab](../lab.html). It reads a test
configuration produced by the website, runs **one** selected non-destructive
test, and writes a result JSON that the website imports as evidence.

## Status: SOURCE ONLY - NOT BUILT, NOT RUN

Correction (2026-12-06): a standalone FSELF of this client was built on the
operator's PS4 build PC from the committed source `b41de92` (OpenOrbis SDK
`D:\OpenOrbis\PS4Toolchain`, clang/lld 23.1.6, target
`x86_64-pc-freebsd12-elf`). Reproducible artifact hashes reported:

| Artifact | Bytes | SHA-256 |
|---|---|---|
| eboot.bin (FSELF, magic 4f153d1d) | 71,808 | `0af981b2fc3a1ee586236fae69a815204f58d9b910a90a2b3751b6ea2c985e0f` |
| afterglow_client.elf | 89,832 | `d7ba1d8ca04e3b2d932044586f79d09076afd839168d848170f2ab8dffbae9b2` |
| afterglow_client.oelf | 93,768 | `d173f6d562cbb76373faaf1403cb1496b0142d99061e52ade13fe7c339364893` |

**NOT HARDWARE-TESTED**: no PS4 has executed it. The reported hashes were
produced on another machine and are not independently reproduced here.

The following environment limits still apply on the machine where this file
was authored:

- No compiler exists on the machine (verified: a recursive search of the usual
  install roots returned NO COMPILER FOUND).
- WSL: `wsl.exe` exists but no distribution is installed. `wsl --install -d
  Ubuntu` stalls at an elevation prompt (the `wslinstaller` process runs
  elevated and cannot be inspected or completed from this session), and the
  system drive has only ~0.4 GB free - far too little for a distro anyway.
- The official OpenOrbis toolchain is a 158 MB LLVM tarball aimed at Linux;
  without a working WSL distro it cannot be used here.
- The existing console-app sources on disk are OneDrive offline placeholders
  and cannot be read.
- No PS4 is connected to this session.

Do not report any native test as run until a real console execution produces
the result file.

## Test matrix

| ID | Test | Risk | Status |
|---|---|---|---|
| N01 | Environment identification (`getpid`, `getuid`, `kern.ostype`) | none | supported |
| N02 | Pointer class validation (mmap page, classify, unmap) | none | supported |
| N03 | Allocation behaviour (map/touch/unmap, timing) | none | supported |
| N04 | Kevent changelist chunking (kqueue + pipe, 2 events) | low | supported |
| N05 | Registry capacity (dynlib view) | low | needs research - no verified userland interface |
| N06 | Kid refcount transitions | high | needs research - no safe interface, not offered |
| N07 | Copyin/copyout fault behaviour | high | blocked - needs a kernel-mode payload |

A browser cannot execute any of these natively; the website labels native
tests `ps4-client` and never shows them as browser execution.

## Crash-aware evidence

Before a test runs, the client writes a manifest to
`/data/afterglow/staging/<id>.manifest` containing the test id and the kernel
boot time. The result is written to `/data/afterglow/results/<id>.json` and
only then is the manifest removed. On a later start, a manifest without a
result means the previous run died:

- same boot time -> `PROCESS_CRASH`
- different boot time -> `KERNEL_PANIC` (the console rebooted)

A crash is never reported as PASS. The client does not automatically repeat a
test that crashed.

## Build (once a toolchain exists)

```sh
export OO_PS4_TOOLCHAIN=/path/to/OpenOrbis/PS4Toolchain
make
```

`afterglow_client.elf` is the expected output. This Makefile follows the
OpenOrbis link recipe and is **unverified** - it has never been run.

## Use

1. In the lab, pick a native test and download its configuration JSON.
2. Copy it to the console (`/data/afterglow/inbox/`).
3. Run: `afterglow_client --run N01 --config /data/afterglow/inbox/afterglow-test-N01.json`
4. Copy `/data/afterglow/results/N01.json` back and import it in the lab.

Nothing is uploaded automatically; the user moves files.
