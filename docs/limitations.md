# Technical Scope & Limitations

`SPDX-License-Identifier: GPL-3.0-or-later`

This document states clearly what **VESTARA OS** does **not** do or guarantee. It is an integral part of the engineering deliverable ([ADR 0007](adr/0007-evidence-protection-is-a-software-control.md)).

---

## 1. Software Write Protection vs. Hardware Write Blockers

- **Kernel-Level Software Control:** VESTARA's Evidence Device Protection (`0001-block-evidence-device-protection.patch`) is a **software control inside the Linux 6.12.117-vestara kernel**. It is **not** a NIST CFTT-validated physical hardware write blocker, and it is not equivalent to one.
- **Session Boundary:** The kernel patch protects designated block devices only while the VESTARA kernel is running. It cannot protect media connected to another operating system before boot or after shutdown.
- **Hotplug-to-Designation Window:** Protection latches when `/sys/block/<disk>/vestara_protected` is set to `1` (automatically via `99-vestara-evidence-guard.rules` on hotplug or manually via `vestara evidence protect`). The block-layer interface analysis and threat model are documented in [`docs/kernel-evidence-protection.md`](kernel-evidence-protection.md).
- **Lower-Level Passthrough & Controller Firmware:** While the patch blocks `submit_bio_noacct` writes, `BLKROSET(0)`, `set_disk_ro(0)`, `BLKDISCARD`, `BLKSECDISCARD`, and `BLKZEROOUT`, internal SSD controller wear-levelling, firmware behaviour, or raw PCIe/DMA bus faults below the Linux block layer can only be prevented by a physical hardware write blocker.

## 2. Legal Standing & Cryptographic Custody

- **Tamper-Evidence, Not Legal Certification:** Dual SHA-256 + BLAKE2b digests, hash-linked custody journals, and RFC 8032 Ed25519 signatures provide mathematical tamper-evidence from the moment of acquisition onward. They do not by themselves constitute legal admissibility in court.
- **Key Custody:** Per-case Ed25519 signing keys are generated locally inside `<case_dir>/keys/`. If an attacker compromises the examiner's private key file, they could re-sign a modified database; for high-assurance archival, the examiner should export the public key (`*.ed25519.pub`) or signed `manifest.json` to separate write-once storage immediately after acquisition.

## 3. Collection Scope (Offline vs. Live Separation)

- **Offline Disk Triage (`OfflineCollector`):** Inspects static filesystem artefacts from a read-only mounted disk image or partition. It cannot recover volatile RAM, running processes, or active network sockets from a powered-off machine.
- **Live Remote Triage (`LiveSshCollector`):** Runs standard userland commands (`ps`, `ss`, `w`, `cat`) over SSH on a running target host ([ADR 0005](adr/0005-live-and-offline-collection-are-separate.md)). A kernel-level rootkit on the remote target can falsify those outputs; therefore, all live artefacts and findings are explicitly tagged `live`.

## 4. Boot & Reproducibility

- **UEFI Secure Boot:** Because `vmlinuz-6.12.117-vestara` is compiled locally from source and not signed by Microsoft/Debian UEFI Secure Boot keys, target machines must boot the ISO/USB with **Secure Boot disabled**.
- **Pinned Inputs & Verifiable Outputs:** Kernel source versions and SHA-256 digests are pinned in [`kernel/VERSION`](../kernel/VERSION), and compiled `.deb` and `.iso` SHA-256 hashes are recorded in [`proof/v0.1/`](../proof/v0.1/README.md).
