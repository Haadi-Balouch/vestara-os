# 0004. Licensing

- Status: Accepted
- Date: 2026-11-14

## Decision

- Kernel patches and anything else compiled into the kernel:
  **GPL-2.0-only**, which the Linux kernel's licence requires.
- Python code, live-build configuration, scripts and documentation:
  **GPL-3.0-or-later**, consistent with most of the DFIR tooling in the ISO.
- Every source file starts with an `SPDX-License-Identifier` line. Full
  texts live in [`LICENSES/`](../../LICENSES/).

## Consequences

Anyone who redistributes VESTARA must also provide the corresponding source.
That's easy to do, because the whole repository is the source.
