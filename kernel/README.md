# VESTARA Kernel (`6.12.117-vestara`)

`SPDX-License-Identifier: GPL-2.0-only`

This directory contains the pinned source metadata, configuration fragment, block-layer write-protection patch, build automation, and root bypass test suite for the custom **VESTARA Linux 6.12 LTS kernel** ([ADR 0002](../docs/adr/0002-kernel-source-debian-6.12.md), [ADR 0007](../docs/adr/0007-evidence-protection-is-a-software-control.md)).

## Contents

| Path | Purpose | Status |
| :--- | :--- | :--- |
| [`VERSION`](VERSION) | Pinned Debian 13 `linux` source version (`6.12.117-1`) and verified SHA-256 digests of `.dsc`, `.orig.tar.xz`, and `.debian.tar.xz` | Verified |
| [`config/vestara.fragment`](config/vestara.fragment) | Documented kernel `.config` fragment (`LOCALVERSION=-vestara`, `SECURITY_LOCKDOWN_LSM=y`, forensic filesystems, streamlined build options) | Verified |
| [`patches/0001-block-evidence-device-protection.patch`](patches/0001-block-evidence-device-protection.patch) | Unified diff implementing irreversible block-layer Evidence Device Protection (`GD_EVIDENCE_PROTECTED`) | Verified |
| [`patches/series`](patches/series) | Patch series manifest | Verified |
| [`scripts/fetch-source.sh`](scripts/fetch-source.sh) | Downloads Debian's `linux=6.12.117-1` source archives, verifies SHA-256 hashes against `VERSION`, and extracts `kernel/src/linux-6.12.117` | Verified |
| [`scripts/inspect-block-ro.sh`](scripts/inspect-block-ro.sh) | Inspects stock 6.12.117 block-layer read-only interfaces (`blk-core.c`, `ioctl.c`, `genhd.c`, `blkdev.h`) | Verified |
| [`scripts/apply-vestara-patch.py`](scripts/apply-vestara-patch.py) | Idempotently applies the VESTARA block-layer patch and regenerates `0001-block-evidence-device-protection.patch` | Verified |
| [`scripts/check-config.sh`](scripts/check-config.sh) | Verifies that every option in `config/vestara.fragment` survived `merge_config.sh` + `make olddefconfig` | Verified |
| [`scripts/build-kernel.sh`](scripts/build-kernel.sh) | Full build driver (`--prep-only` smoke-compiles `block/*.o`; full run builds `.deb` packages via `make bindeb-pkg`) | Verified |
| [`tests/ro_bypass_tester.c`](tests/ro_bypass_tester.c) | C test utility that attempts root `BLKROSET(0)`, `BLKDISCARD`, and `BLKZEROOUT` ioctls against a protected block device | Verified |
| [`tests/test-evidence-protection.sh`](tests/test-evidence-protection.sh) | Automated in-VM kernel test harness (`sudo make kernel-test`) verifying ioctl/sysfs/write rejection, `dmesg` audit logging, and SHA-256 preservation | Verified |

For the complete technical design and line-by-line block-layer analysis, see [`docs/kernel-evidence-protection.md`](../docs/kernel-evidence-protection.md) and the build proof in [`proof/v0.1/`](../proof/v0.1/README.md).
