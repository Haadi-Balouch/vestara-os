# VESTARA OS — Custom Kernel Security Audit (`6.12.117-vestara`)

`SPDX-License-Identifier: GPL-3.0-or-later`

This document reports the findings of the Phase 2 line-by-line security audit of [`kernel/patches/0001-block-evidence-device-protection.patch`](../../kernel/patches/0001-block-evidence-device-protection.patch) and [`proof/v0.1/config-6.12.117-vestara`](../../proof/v0.1/config-6.12.117-vestara) against Debian's Linux `6.12.117-1` source tree.

---

## 2.1 Audit of BIO Completion Correctness (`block/blk-core.c`)

### Inspected Code
In [`kernel/patches/0001-block-evidence-device-protection.patch`](../../kernel/patches/0001-block-evidence-device-protection.patch#L47-L87):

```c
static inline bool bio_check_ro(struct bio *bio)
{
	if (op_is_write(bio_op(bio)) && bdev_read_only(bio->bi_bdev)) {
		if (op_is_flush(bio->bi_opf) && !bio_sectors(bio))
			return false;

		if (disk_evidence_protected(bio->bi_bdev->bd_disk)) {
			pr_warn_ratelimited(
				"VESTARA-EVIDENCE-PROTECT: blocked write bio (op=0x%x) to protected device %pg by pid=%d comm=%s\n",
				(__force unsigned int)bio_op(bio), bio->bi_bdev,
				task_pid_nr(current), current->comm);
			return true;
		}
        ...
	}
	return false;
}
```

And in `submit_bio_noacct(struct bio *bio)` (`block/blk-core.c:785-805`):

```c
	if (should_fail_bio(bio))
		goto end_io;
	if (unlikely(bio_check_ro(bio)))
		goto end_io;
	if (!bio_flagged(bio, BIO_REMAPPED)) {
		if (unlikely(bio_check_eod(bio)))
			goto end_io;
		if (bio->bi_bdev->bd_partno &&
		    unlikely(blk_partition_remap(bio)))
			goto end_io;
	}
	...
	return;
end_io:
	bio_io_error(bio);
```

### Finding: PASS (No Double Completion)
1. **Control Flow Trace:** `bio_check_ro(bio)` does **not** call `bio_io_error(bio)` or `bio_endio(bio)`. It returns `true` to `submit_bio_noacct()`, which immediately executes `goto end_io;`.
2. **Completion Ownership:** `submit_bio_noacct()` owns completion at label `end_io:`, which calls `bio_io_error(bio)` (`bio->bi_status = BLK_STS_IOERR; bio_endio(bio);`) **exactly once**.
3. **Parity with Upstream Error Paths:** This control flow is identical to `should_fail_bio(bio)`, `bio_check_eod(bio)`, and `blk_partition_remap(bio)` in `submit_bio_noacct()`.
4. **Permitted Operations:** Pure reads (`!op_is_write(bio_op(bio))`) and empty flush operations (`op_is_flush(bio->bi_opf) && !bio_sectors(bio)`) return `false` and proceed through `submit_bio_noacct()` untouched.

---

## 2.2 Audit of All Write-Like Block Operations

In Linux `6.12.117`, `op_is_write(op)` (`include/linux/blk_types.h`) is defined as `((op) & 1)`, which evaluates to `true` for:
- `REQ_OP_WRITE` (`1`)
- `REQ_OP_DISCARD` (`3`)
- `REQ_OP_SECURE_ERASE` (`5`)
- `REQ_OP_WRITE_ZEROES` (`9`)
- `REQ_OP_ZONE_OPEN` (`11`), `REQ_OP_ZONE_CLOSE` (`13`), `REQ_OP_ZONE_FINISH` (`15`), `REQ_OP_ZONE_APPEND` (`17`), `REQ_OP_ZONE_RESET` (`19`), `REQ_OP_ZONE_RESET_ALL` (`21`)
- `REQ_OP_DRV_OUT` (`33`)

| Operation | Kernel Path in `6.12.117-vestara` | v0.1.0 Audit Status | Notes & Required Action |
| :--- | :--- | :--- | :--- |
| **Normal buffered/direct writes** | `blkdev_write_iter` / filesystem -> `submit_bio_noacct` -> `bio_check_ro` | **PROTECTED** (Tested) | Fails at `open(O_WRONLY)` (`-EROFS`) and at `bio_check_ro()` (`-EIO`). |
| **`BLKROSET(0)` ioctl** | `blkdev_roset()` (`block/ioctl.c:442`) | **PROTECTED** (Tested) | Explicitly blocked with `-EPERM` when `disk_evidence_protected()` is true. |
| **`BLKDISCARD` ioctl** | `blkdev_common_ioctl()` (`block/ioctl.c:578`) + `REQ_OP_DISCARD` in `bio_check_ro()` | **PROTECTED** (Tested) | Blocked at ioctl entry (`-EPERM`) even on `O_RDONLY` fd, and at `bio_check_ro()`. |
| **`BLKSECDISCARD` ioctl** | `blkdev_common_ioctl()` (`block/ioctl.c:584`) + `REQ_OP_SECURE_ERASE` in `bio_check_ro()` | **PROTECTED** (Code verified; needs C test case) | Blocked at ioctl entry (`-EPERM`) and at `bio_check_ro()`. Add explicit `BLKSECDISCARD` test in `ro_bypass_tester.c`. |
| **`BLKZEROOUT` ioctl** | `blkdev_common_ioctl()` (`block/ioctl.c:590`) + `REQ_OP_WRITE_ZEROES` in `bio_check_ro()` | **PROTECTED** (Tested) | Blocked at ioctl entry (`-EPERM`) and at `bio_check_ro()`. |
| **`fallocate()` (`FALLOC_FL_PUNCH_HOLE` / `ZERO_RANGE`)** | `blkdev_fallocate()` (`block/fops.c`) | **PROTECTED** (Needs regression test) | Requires `FMODE_WRITE` (blocked by `bdev_read_only()`) and emits `REQ_OP_WRITE_ZEROES`/`REQ_OP_DISCARD` BIOs (blocked by `bio_check_ro()`). |
| **Memory-mapped writes (`mmap(PROT_WRITE, MAP_SHARED)`)** | `blkdev_mmap()` / page fault writeback | **PROTECTED** (Needs regression test) | Shared writable `mmap` requires `FMODE_WRITE` fd (`-EACCES` on `O_RDONLY` fd); dirty page writeback submits `REQ_OP_WRITE` BIOs blocked by `bio_check_ro()`. |
| **Zoned block ioctls (`BLKRESETZONE`, `BLKOPENZONE`, `BLKCLOSEZONE`, `BLKFINISHZONE`)** | `blkdev_ioctl()` -> `blk_to_zoned_ops` (`block/blk-zoned.c`) | **PARTIAL GAP** | `blkdev_zone_mgmt_ioctl()` checks `!(mode & BLK_OPEN_WRITE)` and submits `REQ_OP_ZONE_*` BIOs (which `op_is_write()` catches in `bio_check_ro()`), **but** should also be explicitly guarded in `blkdev_common_ioctl()` for consistency with `BLKDISCARD`. |
| **Partition writes (`/dev/sdX1`)** | `bdev_read_only()` -> `get_disk_ro(bdev->bd_disk)` -> `disk_evidence_protected()` | **PROTECTED** (Minor sysfs gap — see §2.4) | `bio_check_ro()` checks `bio->bi_bdev->bd_disk`, which points to the parent `gendisk` for all partitions. |
| **Flush (`REQ_OP_FLUSH`, 0 sectors)** | `bio_check_ro()` line 51 | **PRESERVED** | Allowed (`if (op_is_flush(bio->bi_opf) && !bio_sectors(bio)) return false;`). |

---

## 2.3 Investigation of Raw Hardware Command Bypasses (CRITICAL FINDING)

A block-layer filter in `submit_bio_noacct()` and `block/ioctl.c` does **not** automatically intercept raw device-driver passthrough ioctls unless those paths either set `REQ_OP_DRV_OUT` on a `bio` targeting `disk->part0` **or** are explicitly filtered at their ioctl entry points.

| Passthrough Interface | Userspace Entry Point | Kernel Handler (`6.12.117`) | Current `v0.1.0` Behavior | Mitigation Required for `v0.1.1` / `v0.2.0` |
| :--- | :--- | :--- | :--- | :--- |
| **1. Block `SG_IO` & Legacy SCSI ioctls (`SG_IO`, `SCSI_IOCTL_SEND_COMMAND`)** | `ioctl(fd, SG_IO, ...)` on `/dev/sdX` or `/dev/srX` (works even on `O_RDONLY` fd for `CAP_SYS_RAWIO` / `CAP_SYS_ADMIN`!) | `scsi_ioctl()` (`drivers/scsi/scsi_ioctl.c`) -> `blk_rq_map_user()` (`REQ_OP_DRV_IN` or `REQ_OP_DRV_OUT`) -> `blk_execute_rq()` | **BYPASS RISK:** `blk_execute_rq()` inserts a `struct request` directly into `blk-mq` **without calling `submit_bio_noacct()`**! Thus `bio_check_ro()` is **never called** for `blk_execute_rq()` passthrough requests! | **HIGH PRIORITY FIX:** Patch `scsi_ioctl()` (or `blk_rq_is_passthrough` in `blk_mq_submit_bio` / `blk_execute_rq`) and `blkdev_ioctl()` to reject `SG_IO` / `SCSI_IOCTL_SEND_COMMAND` when `disk_evidence_protected()` is set (or block all non-read CDBs / all `SG_IO` writes on protected disks). |
| **2. Character SCSI Generic (`/dev/sgX`, `CONFIG_CHR_DEV_SG=m`)** | `write()` or `ioctl(SG_IO)` on `/dev/sg0` | `drivers/scsi/sg.c` (`sg_ioctl`, `sg_new_write`) -> `blk_execute_rq()` | **BYPASS RISK:** `/dev/sgX` is a character device (`c 21:*`), bypassing `block/ioctl.c` and `submit_bio_noacct()`. | **HIGH PRIORITY FIX:** Either (a) check `disk_evidence_protected()` in `scsi_cmd_allowed()` / `blk_execute_rq()` when `rq->q` belongs to a protected disk, AND/OR (b) blacklist/disable `sg` module (`CONFIG_CHR_DEV_SG=n`) in `vestara.fragment`. |
| **3. Block Layer SCSI Generic (`/dev/bsg/*`, `CONFIG_BLK_DEV_BSG=y`)** | `ioctl(SG_IO)` on `/dev/bsg/*` | `block/bsg.c` -> `blk_execute_rq()` | **BYPASS RISK:** Same as above: `blk_execute_rq()` bypasses `submit_bio_noacct()`. | **HIGH PRIORITY FIX:** Hooking `blk_execute_rq()` / `blk_rq_map_user_iov()` when `rq->q` is associated with a protected `gendisk` closes `SG_IO`, `bsg`, and `sg` at once! |
| **4. NVMe Passthrough (`NVME_IOCTL_ADMIN_CMD`, `NVME_IOCTL_IO_CMD`, `NVME_IOCTL_ADMIN64_CMD`, `NVME_IOCTL_IO64_CMD`)** | `ioctl()` on `/dev/nvme0` (char) or `/dev/nvme0n1` (block) | `drivers/nvme/host/ioctl.c` (`nvme_Block_ioctl`, `nvme_dev_uring_cmd`, `nvme_user_cmd`) -> `nvme_submit_user_cmd()` -> `blk_execute_rq()` | **BYPASS RISK:** `CAP_SYS_ADMIN` can issue NVMe Format NVM (`0x80`), Sanitize (`0x84`), or Write (`0x01`) via `NVME_IOCTL_*_CMD` even if `GD_EVIDENCE_PROTECTED` is set! | **HIGH PRIORITY FIX:** Patch `drivers/nvme/host/ioctl.c` (`nvme_user_cmd`, `nvme_user_cmd64`, `nvme_uring_cmd_io`) to reject write/destructive opcodes (`opcode & 1` or Admin Format/Sanitize) when the namespace disk (or any namespace on the controller) has `disk_evidence_protected()` set. |
| **5. ATA Passthrough (`HDIO_DRIVE_CMD`, `HDIO_DRIVE_TASK`, `HDIO_DRIVE_TASKFILE`)** | `ioctl()` on `/dev/sdX` | `drivers/ata/libata-scsi.c` | **BYPASS RISK:** Translates into SCSI passthrough requests executed via `blk_execute_rq()`. | Covered by blocking passthrough writes in `scsi_ioctl()` and `blk_execute_rq()`. |

> [!IMPORTANT]
> **Root-Cause Insight from Audit §2.3:** Why do `SG_IO`, `/dev/sgX`, `/dev/bsg/*`, and `NVME_IOCTL_*` bypass `bio_check_ro()`? Because `bio_check_ro()` sits in `submit_bio_noacct()`, whereas kernel passthrough ioctls allocate a `struct request` (`REQ_OP_DRV_IN` / `REQ_OP_DRV_OUT`) and submit it directly via `blk_execute_rq()` / `blk_execute_rq_nowait()` (`block/blk-mq.c`)! Checking `disk_evidence_protected()` in **both** `submit_bio_noacct()` AND the passthrough request execution / `scsi_ioctl` / `nvme_ioctl` paths closes this architectural gap.

---

## 2.4 Audit of Partition & Stacked-Device Behavior

1. **Individual Partitions (`/dev/sda1`, `/dev/loop0p1`, `/dev/nvme0n1p1`):**
   - **Defect Found in `vestara_protected_store()` (`block/genhd.c`):**
     Currently, when `1` is written to `/sys/block/<disk>/vestara_protected`, our patch executes:
     ```c
     set_bit(GD_READ_ONLY, &disk->state);
     bdev_set_flag(disk->part0, BD_READ_ONLY);
     ```
     Notice that it sets `BD_READ_ONLY` on `disk->part0` (the whole disk), and `get_disk_ro(disk)` returns `1` (so `bdev_read_only(part_bdev)` returns `1` for all partitions because `bdev_read_only()` checks `get_disk_ro(bdev->bd_disk)`). **However**, `/sys/block/sda/sda1/ro` (`part_ro_show` in `block/partitions/core.c`) reads `bdev_test_flag(bdev, BD_READ_ONLY)` on the partition `bdev` itself! Because `vestara/evidence/protection.py` checks `dev_ro = _read_sysfs_flag(dev_dir / "ro")`, if a partition `/dev/sda1` was scanned *before* `vestara_protected=1` was written to `/sys/block/sda/vestara_protected`, `/sys/block/sda/sda1/ro` can still read `0` even though `/sys/block/sda/ro` reads `1`!
   - **Fix for `v0.1.1`:** In `block/partitions/core.c` (`part_ro_show`), or in `bdev_test_flag` / `vestara_protected_store`, ensure `part_ro_show` uses `bdev_read_only(bdev)` (or iterate `disk->part_tbl` in `vestara_protected_store` to set `BD_READ_ONLY` on all existing partition `bdev`s and call `set_disk_ro(disk, true)`).
2. **Loop Devices & Device-Mapper (`dm-crypt`, `dm-linear`, LVM):**
   - If a loop device (`loop0`) is backed by a file on a protected disk, or if a `dm` target (`dm-0`) maps onto a protected underlying disk (`sda`), any write `bio` submitted to `dm-0` is remapped (`bio_set_dev(bio, underlying_bdev)`) and re-submitted via `submit_bio_noacct(bio)`. Because `bio_check_ro(bio)` runs **before** `if (!bio_flagged(bio, BIO_REMAPPED))`, `bio_check_ro(bio)` intercepts the remapped write `bio` as soon as it targets the protected underlying `bdev`!
3. **Device Removal & Reconnection:**
   - `GD_EVIDENCE_PROTECTED` is stored in `struct gendisk->state`. If a USB drive is physically unplugged and re-plugged, the kernel allocates a **new** `struct gendisk` with `state = 0`. Therefore, without automatic hotplug protection (udev rule or `vestara.autoprotect=1`), a disconnected and reconnected USB drive is unprotected until re-designated.

---

## 2.5 Review of Protection State & Sysfs Interface (`block/genhd.c`)

- **Permissions:** `DEVICE_ATTR(vestara_protected, 0644, ...)` is world-readable (`0444`) and owner-writable (`0200`), and `vestara_protected_store()` additionally checks `if (!capable(CAP_SYS_ADMIN)) return -EACCES;`. Unprivileged users cannot enable or disable it.
- **Atomicity & Concurrency:** Uses atomic bitops (`test_and_set_bit(GD_EVIDENCE_PROTECTED, &disk->state)` and `test_bit(GD_EVIDENCE_PROTECTED, &disk->state)`). Repeated writes of `1` are idempotent and return `count`.
- **Terminology Correction:** The flag is one-way for the lifetime of the `struct gendisk` in non-compromised userspace, **not** "irreversible" against a ring-0 attacker (`/dev/mem`, `/dev/kmem`, arbitrary `.ko` module loading, or `kexec`) or physical USB unplug/replug. All documentation must use **"session-latched block-layer protection"** rather than "irreversible".

---

## 2.6 Review of Kernel Module & Lockdown Security (`proof/v0.1/config-6.12.117-vestara`)

Inspection of the actual compiled config (`proof/v0.1/config-6.12.117-vestara`) shows:
- `CONFIG_MODULE_SIG=y` (Enabled)
- `CONFIG_MODULE_SIG_ALL=y` (Enabled — all `.ko` modules built during `make bindeb-pkg` are signed with `certs/signing_key.pem`)
- `CONFIG_MODULE_SIG_SHA256=y` (Enabled)
- `# CONFIG_MODULE_SIG_FORCE is not set` (**GAP:** `root` can still load unsigned `.ko` modules via `insmod`/`finit_module` unless `CONFIG_MODULE_SIG_FORCE=y` or kernel cmdline `module.sig_enforce=1` is set!)
- `CONFIG_SECURITY_LOCKDOWN_LSM=y` & `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y` (Enabled, **but** `live-build/auto/config` does not pass `lockdown=integrity` on `--bootappend-live` yet).
- **Fix for `v0.1.1`:** Enable `CONFIG_MODULE_SIG_FORCE=y` in `kernel/config/vestara.fragment` and add `module.sig_enforce=1 lockdown=integrity` to `--bootappend-live` in `live-build/auto/config` so even `root` cannot load an unsigned kernel module or modify running kernel memory to clear `GD_EVIDENCE_PROTECTED`.
