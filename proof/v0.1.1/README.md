# VESTARA OS v0.1.1 — CLO-2 Proof of OS Customization & Hardened Kernel (`F1`–`F9`)

`SPDX-License-Identifier: GPL-3.0-or-later`

This directory contains the reproducible build and verification artefacts for **VESTARA OS v0.1.1** (`stabilization/0.1.1`), proving that the recompiled Debian 13 ("trixie") custom Linux `6.12.117-vestara` kernel and userland DFIR engine remediate all nine pre-`v0.2.0` audit findings (`F1`–`F9`) while preserving the `v0.1.0` baseline in [`../v0.1/`](../v0.1/README.md).

## 1. Artefact Inventory

| File | Description | SHA-256 |
| :--- | :--- | :--- |
| [`VERSION`](./VERSION) | Pinned Debian 13 (`6.12.117-1`) upstream kernel source hashes | `797a55891083ea804167c04a6dcfcb618b89a41b038c065735dcfd7a964370c4` |
| [`0001-block-evidence-device-protection.patch`](./0001-block-evidence-device-protection.patch) | 6-file custom kernel Evidence Device Protection patch (`include/linux/blkdev.h`, `block/blk-core.c`, `block/ioctl.c`, `block/genhd.c`, `drivers/scsi/scsi_ioctl.c`, `drivers/nvme/host/ioctl.c`) enforcing whole-disk + partition write blocking (`F2`) and SCSI/ATA/NVMe passthrough filtering (`F1`) | `f5e260a627c0cfaf57add16a9cfbbd7938df1e802962fd12958e19fdba5172ba` |
| [`vestara.fragment`](./vestara.fragment) | Kernel `.config` customization fragment (`LOCALVERSION=-vestara`, `SECURITY_LOCKDOWN_LSM`, `MODULE_SIG_FORCE`, forensic filesystems) | `a0f841525549d9ba3562d7ffb42d7b1bb4f964dfd84e59fd0fc9088a81f123b0` |
| [`config-6.12.117-vestara`](./config-6.12.117-vestara) | Full resolved kernel `.config` used to compile `6.12.117-vestara` | `4c50704cb7d197c032e4defe5f338e921995f609774873089b2ac554ba42b942` |
| [`kernel-debs.sha256`](./kernel-debs.sha256) | SHA-256 digests of compiled `linux-image-6.12.117-vestara` (`f45ca3c227731c70a1abaa5437d69ab5d16afe6378c3373d3bc5a3c027d2eab1`), `linux-headers-6.12.117-vestara`, and `linux-libc-dev` `.deb` packages | `722b762668437f79650db63fa7353d3bd5c72b8d814c88aac11ca4ce5aeccf58` |
| [`iso.sha256`](./iso.sha256) | SHA-256 of bootable hybrid Live ISO `vestara-os-0.1.1-custom-amd64.iso` (`3bb67b2b99ac4f687eee060c17724ad6f01bb64c99b61da749243d3499ec54a5`) | `d598bf28d3de25759c06ea9954b920630814e2794d4f485c3aa2c71d89056624` |
| [`vestara-os-0.1.1-custom-amd64.packages`](./vestara-os-0.1.1-custom-amd64.packages) | Complete Debian package manifest installed inside the VESTARA `v0.1.1` Live ISO | `271350b7436aa7e8212527d9588564298481fb18e9b5049521f1e53c873254a6` |
| [`uname-a.txt`](./uname-a.txt) & [`proc-version.txt`](./proc-version.txt) | Booted custom kernel version string (`Linux vestara 6.12.117-vestara #1vestara1 SMP PREEMPT_DYNAMIC`) | `58594d0c401e417b80fb00d0ed432699cd1f5053c4104287886c118b0eb80b94` |
| [`kernel-test-output.txt`](./kernel-test-output.txt) | Full transcript of `sudo make kernel-test` proving root `BLKROSET(0)`, `BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, `BLKPG`, `SG_IO` (`WRITE_10`, `FORMAT_UNIT`, `SYNCHRONIZE_CACHE`), `SCSI_IOCTL_SEND_COMMAND`, `O_DIRECT pwrite(4096)`, `mmap(PROT_WRITE, MAP_SHARED)`, sysfs unlock, and raw `dd` writes are rejected on both `/dev/loop0` (whole disk) and `/dev/loop0p1` (partition) | `abecad09f7018182bc07a1a163eb16c11ec9fe8e8ed6e322ae42aa843c6c3eb7` |
| [`dmesg-vestara.txt`](./dmesg-vestara.txt) | Kernel ring-buffer audit trail (`VESTARA-EVIDENCE-PROTECT`) recording blocked root write-unlock, passthrough, and destructive ioctl attempts across `/dev/loop0` and `/dev/loop0p1` | `59745e3e9d94f8210186ef064e9334845fd8ef3fee8ad3d4c0dad3fdb87a3036` |
| [`sample-case-report/`](./sample-case-report/) | Complete exported DFIR case report ([`report.html`](./sample-case-report/report.html)), [`summary.json`](./sample-case-report/summary.json), and Ed25519-signed [`manifest.json`](./sample-case-report/manifest.json) | Verified via `vestara manifest verify` |
