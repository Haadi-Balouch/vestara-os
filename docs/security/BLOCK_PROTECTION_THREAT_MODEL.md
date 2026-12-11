# VESTARA OS — Block-Layer Evidence Protection Threat Model

`SPDX-License-Identifier: GPL-3.0-or-later`

This document defines the threat model, trust boundaries, covered vs. uncovered attack surfaces, and explicit security guarantees of VESTARA OS's kernel-level Evidence Device Protection mechanism.

---

## 1. Security Objective

Prevent accidental, automated, or privileged userspace modification of a designated suspect storage device while attached to a running VESTARA OS system, and produce a verifiable kernel audit trail (`VESTARA-EVIDENCE-PROTECT`) whenever a prohibited write or unlock operation is attempted.

---

## 2. Adversary & Failure Personas

| Persona / Scenario | Capabilities | In Scope for VESTARA Kernel Protection? |
| :--- | :--- | :--- |
| **P1: Automated OS / Desktop Daemons** | `systemd`, `udisks2`, `fstab` generators, `fsck`, or journal replay (`ext4`/`xfs`) attempting to mount, replay journals, or activate swap on attached drives. | **YES (Primary Target)** |
| **P2: Examiner Human Error (Root CLI)** | Examiner running as `root` (`CAP_SYS_ADMIN`) accidentally targeting the evidence disk with `dd`, `mkfs`, `fdisk`, `blkdiscard`, `blockdev --setrw`, or `mount -o rw`. | **YES (Primary Target)** |
| **P3: Compromised Userspace Tool (`CAP_SYS_ADMIN` / `CAP_SYS_RAWIO`)** | A malicious or buggy userspace binary attempting `BLKROSET(0)`, `BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, sysfs `0` writes, or raw `SG_IO`/`NVMe` passthrough commands. | **YES (With `v0.1.1` passthrough & lockdown fixes applied)** |
| **P4: Arbitrary Ring-0 Kernel Code Execution** | Attacker able to load arbitrary unsigned `.ko` kernel modules or overwrite kernel memory (`struct gendisk->state`) via `/dev/mem` or kernel exploit. | **PARTIAL:** Preventable for unsigned module loading / `/dev/mem` via `CONFIG_MODULE_SIG_FORCE=y` + `lockdown=integrity`, **not** preventable against a 0-day ring-0 kernel exploit. |
| **P5: Storage Controller / Drive Firmware / DMA Faults** | Internal SSD controller wear-levelling, autonomous garbage collection, USB-to-SATA bridge firmware bugs, or rogue PCIe DMA. | **NO (Out of Scope for Software):** Requires a physical NIST CFTT-validated hardware write blocker. |

---

## 3. Attack Surface Matrix (v0.1.0 Baseline vs. v0.1.1 Target)

| Vector | Entry Point | `v0.1.0` Status | `v0.1.1` / `v0.2.0` Target |
| :--- | :--- | :--- | :--- |
| Standard VFS / block writes (`write`, `pwrite`, `dd`) | `submit_bio_noacct` -> `bio_check_ro` | **Blocked (`-EROFS` / `-EIO`)** | Maintain + regression test |
| `O_DIRECT` & `mmap(MAP_SHARED)` writes | `blkdev_write_iter` / `blkdev_mmap` | **Blocked (`-EROFS` / `-EACCES`)** | Add automated C regression test |
| `ioctl(BLKROSET, 0)` unlock | `blkdev_roset` (`block/ioctl.c`) | **Blocked (`-EPERM`)** | Maintain + regression test |
| `ioctl(BLKDISCARD / BLKSECDISCARD / BLKZEROOUT)` | `blkdev_common_ioctl` (`block/ioctl.c`) | **Blocked (`-EPERM`)** | Add `BLKSECDISCARD` test in `ro_bypass_tester.c` |
| Sysfs `echo 0 > /sys/block/<disk>/vestara_protected` | `vestara_protected_store` (`block/genhd.c`) | **Blocked (`-EPERM`)** | Also propagate `BD_READ_ONLY` to existing child partition `bdev`s |
| Kernel `set_disk_ro(disk, 0)` | `set_disk_ro` (`block/genhd.c`) | **Blocked (Ignored + Logged)** | Maintain |
| Raw SCSI passthrough (`SG_IO`, `/dev/sgX`, `/dev/bsg/*`) | `scsi_ioctl`, `sg_ioctl`, `blk_execute_rq` | **UNPROTECTED in `v0.1.0`** | **Block in `v0.1.1`** (guard `scsi_ioctl` & `blk_execute_rq` on protected disks; disable `CONFIG_CHR_DEV_SG`) |
| Raw NVMe passthrough (`NVME_IOCTL_*_CMD`) | `drivers/nvme/host/ioctl.c` | **UNPROTECTED in `v0.1.0`** | **Block in `v0.1.1`** (reject write/format/sanitize admin & I/O passthrough on protected disks) |
| Hotplug window before manual designation | `device_add_disk` -> udev | **Manual in `v0.1.0`** | **Close in `v0.1.1`/`v0.2.0`** via udev auto-lock rule + `vestara.autoprotect=1` kernel param |
| Unsigned `.ko` module loading by `root` | `finit_module` / `init_module` | **Permitted in `v0.1.0`** | **Block in `v0.1.1`** via `CONFIG_MODULE_SIG_FORCE=y` + `lockdown=integrity` |
