# Kernel Evidence Device Protection: Interface Investigation & Patch Design

- **Target kernel:** Debian `linux` `6.12.117-1` (`linux-6.12.117`, SHA-256 verified in [`kernel/VERSION`](../kernel/VERSION))
- **Status:** Interface investigation complete against the extracted `6.12.117-1` tree; patch design specified below.
- **Related ADR:** [ADR 0007](adr/0007-evidence-protection-is-a-software-control.md)

> [!IMPORTANT]
> **Honest scope statement:** VESTARA's Evidence Device Protection is a
> **software control inside a kernel we build and control**. It is **not**
> equivalent to a NIST CFTT-validated hardware write blocker, and it does not
> protect a device before the VESTARA kernel boots, after shutdown, or against
> drive-internal firmware operations.

---

## 1. Investigation of Stock Linux 6.12.117 Block-Device Interfaces

All file paths and line numbers below were inspected directly in the extracted
`linux-6.12.117` source tree (`make kernel-inspect`).

### 1.1 How `gendisk` and `block_device` represent read-only state

In `include/linux/blkdev.h:166-174`, whole-disk state bits live on
`struct gendisk`:

```c
unsigned long state;
#define GD_NEED_PART_SCAN           0
#define GD_READ_ONLY                1
#define GD_DEAD                     2
#define GD_NATIVE_CAPACITY          3
#define GD_ADDED                    4
#define GD_SUPPRESS_PART_SCAN       5
#define GD_OWNS_QUEUE               6
```

Per-`block_device` flags (where `disk->part0` is the whole-disk `block_device`
and each partition has its own `struct block_device`) are checked in
`include/linux/blkdev.h:823-832`:

```c
static inline int get_disk_ro(struct gendisk *disk)
{
    return bdev_test_flag(disk->part0, BD_READ_ONLY) ||
            test_bit(GD_READ_ONLY, &disk->state);
}

static inline int bdev_read_only(struct block_device *bdev)
{
    return bdev_test_flag(bdev, BD_READ_ONLY) || get_disk_ro(bdev->bd_disk);
}
```

**Findings:**
1. **Whole-disk vs. partition `BLKROSET` asymmetry:** Calling
   `blockdev --setro /dev/sdb1` sets `BD_READ_ONLY` on the `sdb1`
   `block_device` only; `/dev/sdb` (`disk->part0`) and `/dev/sdb2` remain
   read-write. Calling `blockdev --setro /dev/sdb` sets `BD_READ_ONLY` on
   `disk->part0`, which causes `get_disk_ro(disk)` (and therefore
   `bdev_read_only()` on every partition of `disk`) to return `1`.
2. **Reversibility by root (`BLKROSET 0`):** In `block/ioctl.c:571-572`,
   `BLKROSET` calls `blkdev_roset(bdev, cmd, arg)`. Any process with
   `CAP_SYS_ADMIN` (root, a misconfigured udev helper, an automated script, or
   an investigator typo) can call `ioctl(fd, BLKROSET, &zero)` (`blockdev --setrw`)
   at any time and silently clear `BD_READ_ONLY`.
3. **Driver resets (`set_disk_ro`):** Storage drivers call
   `set_disk_ro(struct gendisk *disk, bool read_only)` in `block/genhd.c`,
   which modifies `GD_READ_ONLY` on `disk->state`.

### 1.2 Critical finding: `bio_check_ro()` in 6.12.117 ONLY warns — it does NOT block writes

In `block/blk-core.c:516-534`:

```c
static inline void bio_check_ro(struct bio *bio)
{
    if (op_is_write(bio_op(bio)) && bdev_read_only(bio->bi_bdev)) {
        if (op_is_flush(bio->bi_opf) && !bio_sectors(bio))
            return;

        if (bdev_test_flag(bio->bi_bdev, BD_RO_WARNED))
            return;

        bdev_set_flag(bio->bi_bdev, BD_RO_WARNED);

        /*
         * Use ioctl to set underlying disk of raid/dm to read-only
         * will trigger this.
         */
        pr_warn("Trying to write to read-only block-device %pg\n",
                bio->bi_bdev);
    }
}
```

And in `submit_bio_noacct(struct bio *bio)` at `block/blk-core.c:786-795`:

```c
    if (should_fail_bio(bio))
        goto end_io;
    bio_check_ro(bio);
```

**Why this matters for forensics:**
- Standard Linux read-only enforcement happens at **open time**
  (`bdev_file_open_by_path` / `bdev_open` in `block/bdev.c:1054-1058`, returning
  `-EACCES` when `mode & BLK_OPEN_WRITE` and `bdev_read_only()` is true).
- However, at the actual **block I/O submission layer** (`submit_bio_noacct`),
  `bio_check_ro(bio)` returns `void`! It prints a single `pr_warn` once per
  `block_device` (`BD_RO_WARNED`) and **allows the write `bio` to proceed to
  the driver**.
- Consequently, any in-kernel consumer that already holds a reference or
  submits `bio`s directly (such as a stacked device-mapper/md target, an
  already-opened descriptor, or a filesystem replaying a journal) can still
  issue write `bio`s to a `BD_READ_ONLY` device in stock Linux 6.12.

### 1.3 Destructive block ioctls (`BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`)

In `block/ioctl.c:573-578`:
```c
    case BLKDISCARD:
        return blk_ioctl_discard(bdev, mode, arg);
    case BLKSECDISCARD:
        return blk_ioctl_secure_erase(bdev, mode, argp);
    case BLKZEROOUT:
        return blk_ioctl_zeroout(bdev, mode, arg);
```
All three check `mode & BLK_OPEN_WRITE`, and ultimately submit `REQ_OP_DISCARD`,
`REQ_OP_SECURE_ERASE`, or `REQ_OP_WRITE_ZEROES` `bio`s (all of which satisfy
`op_is_write(bio_op(bio))`). Blocking writes at both the ioctl entry point and
`submit_bio_noacct` stops all three even if an open descriptor existed prior to
designation.

### 1.4 Sysfs interface (`block/genhd.c:965-971, 1081`)

Currently `/sys/block/<disk>/ro` is mode `0444` (`DEVICE_ATTR(ro, 0444, disk_ro_show, NULL)`).
There is no sysfs attribute in stock Linux 6.12 to lock a disk into an
irreversible forensic evidence state.

---

## 2. Prior Art Comparison: Maxim Suhanov's `linux-write-blocker`

Maxim Suhanov's well-known *Linux write blocker* patch modifies the kernel so
newly attached block devices default to read-only (`set_disk_ro` / partition
flags) unless toggled via sysfs.

| Aspect | Stock Linux 6.12 (`blockdev --setro`) | Suhanov `linux-write-blocker` | VESTARA Evidence Device Protection |
|---|---|---|---|
| Can root flip the device back to RW during the session? | Yes (`BLKROSET 0`) | Yes (toggleable via sysfs) | **No — latching one-way state (`GD_EVIDENCE_PROTECTED`) for the boot session** |
| Partition coverage when designated on `/dev/sdX` or `/dev/sdX1` | Only if set on whole disk `part0` | Whole disk / partitions on attach | **Latching on any partition or whole disk locks the entire parent `gendisk` and all existing/future partitions** |
| Bio-level write blocking (`submit_bio_noacct`) | **No** (`bio_check_ro` only warns once) | Relies on open-time RO checks | **Yes — `bio_check_ro` actively fails write/discard/zeroout/zone-append `bio`s with `-EIO` (`BLK_STS_IOERR`)** |
| Audit logging of write / unlock attempts | One warning per device (`BD_RO_WARNED`) | Minimal | **Structured `VESTARA-EVIDENCE-PROTECT` kernel log on designation, every `BLKROSET(0)` attempt (with PID and `current->comm`), and rate-limited on rejected write `bio`s** |
| Userspace verification integration | None | Manual | **Evidence Engine (`vestara/evidence/protection.py`) verifies `/sys/block/<disk>/vestara_protected == 1` and `/sys/block/<disk>/ro == 1` and aborts acquisition if not set** |

---

## 3. Patch Design for `6.12.117-1`

The patch (`kernel/patches/0001-block-evidence-device-protection.patch`) is
kept intentionally small (~110 lines across 4 files) so it is easy to audit
and rebase across `6.12.y`:

1. **`include/linux/blkdev.h`:**
   - Add `#define GD_EVIDENCE_PROTECTED 7` to `struct gendisk::state`.
   - Add helper `static inline bool disk_evidence_protected(const struct gendisk *disk)`
     testing `test_bit(GD_EVIDENCE_PROTECTED, &disk->state)`.
   - Update `get_disk_ro(struct gendisk *disk)` so it returns `1` whenever
     `disk_evidence_protected(disk)` is true (guaranteeing `bdev_read_only(bdev)`
     is true for the whole disk and every partition on it).

2. **`block/genhd.c`:**
   - In `set_disk_ro(struct gendisk *disk, bool read_only)`: if
     `disk_evidence_protected(disk)` is true and `read_only` is `false`, log
     `pr_warn("VESTARA-EVIDENCE-PROTECT: blocked set_disk_ro(0) on protected disk %s\n", disk->disk_name)`
     and refuse to clear `GD_READ_ONLY`.
   - Add sysfs attribute `/sys/block/<disk>/vestara_protected` (`0644`):
     - `show`: returns `"1\n"` if `GD_EVIDENCE_PROTECTED` is set, else `"0\n"`.
     - `store`:
       - Writing `"1"`: sets `GD_EVIDENCE_PROTECTED` and `GD_READ_ONLY` on
         `disk->state`, sets `BD_READ_ONLY` on `disk->part0`, logs
         `pr_info("VESTARA-EVIDENCE-PROTECT: disk %s locked read-only for session by pid=%d comm=%s\n", ...)`,
         and returns success.
       - Writing `"0"` (or anything else) once `GD_EVIDENCE_PROTECTED` is set:
         logs `pr_warn("VESTARA-EVIDENCE-PROTECT: denied sysfs unlock attempt on disk %s by pid=%d comm=%s\n", ...)`
         and returns `-EPERM`.

3. **`block/ioctl.c`:**
   - In `blkdev_roset(struct block_device *bdev, unsigned int cmd, unsigned long arg)`:
     - When `n == 0` (attempt to set read-write) and
       `disk_evidence_protected(bdev->bd_disk)` is true: log
       `pr_warn("VESTARA-EVIDENCE-PROTECT: denied BLKROSET(0) on %pg (disk %s) by pid=%d comm=%s\n", bdev, bdev->bd_disk->disk_name, task_pid_nr(current), current->comm)`
       and return `-EPERM`.
   - In `blkdev_common_ioctl`: if `disk_evidence_protected(bdev->bd_disk)` is
     true and `cmd` is `BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, or
     `BLKRESETZONE`, log the denied command and return `-EPERM`.

4. **`block/blk-core.c`:**
   - Change `bio_check_ro(struct bio *bio)` from `void` to `bool` (returning
     `true` when the `bio` must be failed):
     - If `op_is_write(bio_op(bio))` and `disk_evidence_protected(bio->bi_bdev->bd_disk)`:
       log `pr_warn_ratelimited("VESTARA-EVIDENCE-PROTECT: blocked write bio (op=0x%x, sector=%llu) to protected device %pg by pid=%d comm=%s\n", ...)`
       and return `true`.
   - In `submit_bio_noacct(struct bio *bio)`:
     ```c
     if (bio_check_ro(bio))
         goto end_io;
     ```
     Since `status` is initialised to `BLK_STS_IOERR` at the top of
     `submit_bio_noacct`, jumping to `end_io` immediately completes the `bio`
     with `-EIO` before it ever reaches the partition remapper or device queue.

---

## 4. Threat Model & Remaining Bypass Paths (Documented Honestly)

| Vector | Mitigated by Patch? | Details |
|---|---|---|
| Accidental `mount -o rw`, `dd of=/dev/sdX`, `mkfs`, `fdisk` write | **Yes** | Blocked at `bdev_open` (`-EACCES`) and at `submit_bio_noacct` (`-EIO`). |
| Root or tool running `blockdev --setrw` (`BLKROSET 0`) | **Yes** | Blocked in `blkdev_roset` with `-EPERM` and logged with PID + process name. |
| Root writing `0` to `/sys/block/<disk>/vestara_protected` | **Yes** | One-way latch; returns `-EPERM` and logs attempt. |
| Partition-level bypass (`/dev/sdb1` vs `/dev/sdb`) | **Yes** | `GD_EVIDENCE_PROTECTED` lives on `struct gendisk`, covering `part0` and all partitions. |
| In-kernel write `bio` (dirty filesystem journal replay, dm/md, preexisting RW fd) | **Yes** | Blocked in `submit_bio_noacct` when `bio_check_ro(bio)` returns `true`. |
| `BLKDISCARD` / `BLKSECDISCARD` / `BLKZEROOUT` | **Yes** | Blocked at both `blkdev_common_ioctl` and `submit_bio_noacct`. |
| Window before designation | **Partial** | Between device plug-in and designation, udev rules (`99-vestara-evidence-guard.rules`) and `noswap` prevent automounting. An optional kernel boot parameter `vestara.protect_all_block=1` or udev auto-designation rule can close this further. |
| Raw SCSI generic (`/dev/sg*`, `SG_IO`) or NVMe admin/IO passthrough (`NVME_IOCTL_*`) | **Not in block layer** | Passthrough ioctls go directly to `drivers/scsi/sg.c` or `drivers/nvme/host/ioctl.c`. We document this limitation explicitly. |
| Root loading a malicious kernel module (`insmod`) or `/dev/mem` | **Out of scope** | A root attacker intentionally subverting the kernel can overwrite kernel memory. VESTARA protects against accidental writes, buggy tools, filesystem journal replay, and standard root `BLKROSET` resets. |
| Drive-internal firmware activity (SSD wear-levelling / garbage collection on power-on) | **Impossible in software (and hardware)** | Happens inside the SSD controller as soon as power is applied. |
