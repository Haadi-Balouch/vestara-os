# VESTARA OS v0.1 — CLO-2 Proof of OS Customization & Recompiled Kernel

`SPDX-License-Identifier: GPL-3.0-or-later`

This directory contains the complete, reproducible build and verification artefacts proving that **VESTARA OS** is a customized, recompiled Debian 13 ("trixie") operating system with a custom-patched Linux `6.12.117-vestara` kernel.

## 1. Artefact Inventory

| File | Description | SHA-256 |
| :--- | :--- | :--- |
| [`VERSION`](./VERSION) | Pinned Debian 13 (`6.12.117-1`) upstream kernel source hashes | `797a55891083ea804167c04a6dcfcb618b89a41b038c065735dcfd7a964370c4` |
| [`0001-block-evidence-device-protection.patch`](./0001-block-evidence-device-protection.patch) | Custom kernel block-layer Evidence Device Protection source patch (`include/linux/blkdev.h`, `block/blk-core.c`, `block/ioctl.c`, `block/genhd.c`) | `45a1ae36452f1a05bf2d462ea266c2c87f5b9be435f1653663c6e29df50907c5` |
| [`vestara.fragment`](./vestara.fragment) | Kernel `.config` customization fragment (`LOCALVERSION=-vestara`, `SECURITY_LOCKDOWN_LSM`, forensic filesystems) | `ac9c70024f941e8d91b4408bf9d3b749acb5ef055a5ba425e2784d1998cb3bbe` |
| [`config-6.12.117-vestara`](./config-6.12.117-vestara) | Full resolved kernel `.config` used to compile `6.12.117-vestara` | `4c50704cb7d197c032e4defe5f338e921995f609774873089b2ac554ba42b942` |
| [`kernel-debs.sha256`](./kernel-debs.sha256) | SHA-256 digests of compiled `linux-image-6.12.117-vestara`, `linux-headers-6.12.117-vestara`, and `linux-libc-dev` `.deb` packages | `6d24c9e4db15768bde6c5dcef74d0454d94f32473c31d8480c548c95ffe8de84` |
| [`iso.sha256`](./iso.sha256) | SHA-256 of bootable hybrid Live ISO `vestara-os-0.1.0-custom-amd64.iso` (`2378d77482108723194ca5eda43cdea64fb10515ab11bee853b4302722c3a5bb`) | `9f8104f23b56a95a9babb07d1f40d3df60b74d7e4b8a3822ab294cf9facdbfbc` |
| [`vestara-os-0.1.0-custom-amd64.packages`](./vestara-os-0.1.0-custom-amd64.packages) | Complete Debian package manifest installed inside the VESTARA Live ISO | `271350b7436aa7e8212527d9588564298481fb18e9b5049521f1e53c873254a6` |
| [`uname-a.txt`](./uname-a.txt) & [`proc-version.txt`](./proc-version.txt) | Booted custom kernel version string (`Linux vestara 6.12.117-vestara #1vestara1 SMP PREEMPT_DYNAMIC`) | `a32ade6cd0a49a8525848a1a2734574de668f51c6e545ea5c26c34d166be458d` |
| [`kernel-test-output.txt`](./kernel-test-output.txt) | Full transcript of `make kernel-test` proving root `BLKROSET(0)`, `BLKDISCARD`, `BLKZEROOUT`, sysfs unlock, and raw `dd` writes are rejected | `484f34000d05fbf119c467089cdf79d09075a9eb8c6e1c3cd9ac1109d4523b27` |
| [`dmesg-vestara.txt`](./dmesg-vestara.txt) | Kernel ring-buffer audit trail (`VESTARA-EVIDENCE-PROTECT`) recording blocked root write-unlock and destructive ioctl attempts | `03fd3e59d50d17de2111c54f8f1bc759ffcdee988133661e461b9f6dfa2c0ad2` |
| [`sample-case-report/`](./sample-case-report/) | Complete exported DFIR case report ([`report.html`](./sample-case-report/report.html)), [`summary.json`](./sample-case-report/summary.json), and Ed25519-signed [`manifest.json`](./sample-case-report/manifest.json) | Verified via `vestara manifest verify` |
