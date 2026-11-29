# Technical Scope & Limitations

`SPDX-License-Identifier: GPL-3.0-or-later`

This document states clearly what **VESTARA OS** does **not** do or guarantee. It is an integral part of the engineering deliverable ([ADR 0007](adr/0007-evidence-protection-is-a-software-control.md)).

---

## 1. Software Write Protection vs. Hardware Write Blockers

- **Kernel-Level Software Control:** VESTARA's Evidence Device Protection (`0001-block-evidence-device-protection.patch`) is a **software control inside the Linux 6.12.117-vestara kernel**. It is **not** a NIST CFTT-validated physical hardware write blocker, and it is not equivalent to one.
- **Session Boundary:** The kernel patch protects designated block devices only while the VESTARA kernel is running. It cannot protect media connected to another operating system before boot or after shutdown.
- **Hotplug-to-Designation Window:** Protection latches when `/sys/block/<disk>/vestara_protected` is set to `1` (automatically via `block.autoprotect=1` or `99-vestara-evidence-guard.rules` on hotplug, or manually via `vestara evidence protect`). The block-layer interface analysis and threat model are documented in [`docs/kernel-evidence-protection.md`](kernel-evidence-protection.md).
- **Lower-Level Passthrough & Controller Firmware:** While the patch blocks `submit_bio_noacct` writes, `BLKROSET(0)`, `set_disk_ro(0)`, `BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, `BLKPG`, destructive `SG_IO`/`SCSI_IOCTL_SEND_COMMAND`, and write/admin `NVMe` passthrough commands, internal SSD controller wear-levelling, firmware behaviour, or raw PCIe/DMA bus faults below the Linux block layer can only be prevented by a physical hardware write blocker.
- **Degraded Standard Read-Only Fallback:** When an operator explicitly passes both `--allow-standard-ro-fallback` and `--confirm-degraded-source-protection` on a non-VESTARA kernel, source protection is reduced to non-latched standard block read-only (`DEGRADED_STANDARD_RO_FALLBACK`), where another root process can clear read-only state via `BLKROSET(0)`.

## 2. E01 Acquisition, Isolated Verification & Container Boundaries (`v0.2.0`)

- **Epistemic Scope of Container Verification:** Successful post-acquisition E01 verification (`vestara evidence verify`) proves **only** that the stored E01 segments faithfully reconstruct the acquired logical stream recorded at acquisition time. It does **not** prove that the original physical source device remained unmodified throughout acquisition.
- **Threat Model Boundary (`T1`–`T3` vs. `T4`):** Production Mode 1 isolated verification (`PRIVILEGED_MODE1_MECHANISM_B`) confines `libewf` parsing against untrusted container inputs (`T1`), untrusted non-root local processes (`T2`–`T3`), and concurrent non-root mutation. A compromised host `root` user or compromised Linux kernel (`T4`) is outside the stated threat model.
- **EWF1 32-Bit `error2` Bad-Sector Ceiling (`2 TiB`):** The EnCase EWF1 (`LIBEWF_FORMAT_ENCASE6`) `error2` section stores 32-bit sector indices. Under `--error-policy zero-continue`, media exceeding `2^32` 512-byte sectors (`2 TiB`) cannot represent bad-sector ranges above `UINT32_MAX` in EWF1 `error2` metadata and fails closed.
- **Upstream Debian 13 `sleuthkit -i ewf` `SIGSEGV`:** Stock Debian 13 `sleuthkit` (`mmls`/`fsstat`/`fls`/`icat -i ewf`) can crash (`SIGSEGV`) due to an upstream Debian `libtsk`/`libbfio` linkage defect. Operators must expose E01 containers via `ewfmount` (`fuse3`) and run SleuthKit against `/tmp/mnt_ewf/ewf1` (documented in [`docs/e01-operations-guide.md`](e01-operations-guide.md)).
- **Calibrated `ext4` Capacity Envelope vs. Non-`ext4`/CoW Filesystems:** The six-term pre-acquisition E01 capacity planner is empirically calibrated for persistent `ext4` destinations. Copy-on-write filesystems (e.g., `btrfs`, `zfs`), thin-provisioned volumes, or network filesystems can exhibit different metadata overhead or space reclamation timing.
- **Live ISO Volatile `/cases`:** On a booted Live ISO, `/` and `/cases` are RAM-backed volatile OverlayFS until an investigator mounts a persistent filesystem at `/cases` and sets `VESTARA_KEY_STORE` to persistent storage. `vestara evidence acquire --format e01` refuses volatile destinations unless `--allow-volatile-destination` is explicitly specified.
- **Native Artifact Manifest Trust Boundary:** `/usr/share/vestara/native-artifacts.json` is an operational **integrity reference** for `vestara doctor` and packaging gates — **not** an independent cryptographic trust anchor (it shares the same root-owned package / SquashFS trust boundary as `/usr/lib/vestara/*`). Operators requiring external cryptographic pinning should pass `--expected-shim-sha256` and `--expected-launcher-sha256` from out-of-band release checksums.

## 3. Legal Standing & Cryptographic Custody

- **Tamper-Evidence, Not Legal Certification:** Dual SHA-256 + BLAKE2b digests, hash-linked custody journals, and RFC 8032 Ed25519 signatures provide mathematical tamper-evidence from the moment of acquisition onward. They do not by themselves constitute legal admissibility in court.
- **Key Custody:** Per-case Ed25519 private signing keys are stored outside `<case_dir>` in an isolated `0700` key store (`~/.config/vestara/keys` or `VESTARA_KEY_STORE`), while only `.ed25519.pub` resides in `<case_dir>/keys/`. If an attacker compromises the examiner's private key store, they could re-sign a modified database; for high-assurance archival, export the public key (`*.ed25519.pub`) or signed `manifest.json` to separate write-once storage immediately after acquisition.

## 4. Collection Scope (Offline vs. Live Separation)

- **Offline Disk Triage (`OfflineCollector`):** Inspects static filesystem artefacts from a read-only mounted disk image or partition without following symlinks outside the mounted root. It cannot recover volatile RAM, running processes, or active network sockets from a powered-off machine.
- **Live Remote Triage (`LiveSshCollector`):** Runs standard userland commands (`ps`, `ss`, `w`, `cat`) over SSH (`StrictHostKeyChecking=yes`) on a running target host ([ADR 0005](adr/0005-live-and-offline-collection-are-separate.md)). A kernel-level rootkit on the remote target can falsify those outputs; therefore, all live artefacts and findings are explicitly tagged `live`.

## 5. Boot & Reproducibility

- **UEFI Secure Boot:** Because `vmlinuz-6.12.117-vestara` is compiled locally from source and not signed by Microsoft/Debian UEFI Secure Boot keys, target machines must boot the ISO/USB with **Secure Boot disabled**.
- **Pinned Inputs & Cross-Date ISO Reproducibility:** Kernel source versions and SHA-256 digests are pinned in [`kernel/VERSION`](../kernel/VERSION), and `vestara-tools_0.2.0-1_amd64.deb` is verified for identical SHA-256 across consecutive clean rebuilds with fixed `SOURCE_DATE_EPOCH`. Full cross-date bit-for-bit Live ISO reproducibility depends on upstream Debian archive stability unless pinned to a `snapshot.debian.org` timestamp; each build records exact resolved package versions in `*.packages` and `proof/v0.2.0/`.
