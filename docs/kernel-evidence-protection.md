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

## 3. Patch Design for `6.12.117-1` (`v0.2.0` Accepted Rev18)

The v0.2.0 kernel patch (`kernel/patches/0001-block-evidence-device-protection.patch`) spans **11 kernel source files** so that evidence write-protection holds across the block layer, partition ioctls, NVMe passthrough, SCSI disk/optical/generic (`/dev/sdX`, `/dev/srX`, `/dev/sgX`), and BSG (`/dev/bsg/*`) interfaces for both native 64-bit and 32-bit compat (`-m32`) userspace:

1. **Core Block & Request-Queue Latch (`include/linux/blkdev.h`, `block/genhd.c`, `block/blk-core.c`, `block/ioctl.c`):**
   - Adds `GD_EVIDENCE_PROTECTED` on `struct gendisk::state` AND `QUEUE_FLAG_VESTARA_PROTECTED = 13` on `struct request_queue::queue_flags` (propagated to `sdev->request_queue` so per-LUN SCSI/BSG paths enforce protection without cross-LUN collateral damage).
   - Exposes `/sys/block/<disk>/vestara_protected` (`0644`, one-way latch: writing `"1"` locks disk + partitions + queue for the session; writing `"0"` returns `-EPERM`) and optional boot parameter `block.autoprotect=1`.
   - Enforces `get_disk_ro()` / `set_disk_ro()` immutability, fails write/discard/zeroout `bio`s inside `submit_bio_noacct()` via `bio_check_ro()` (`BLK_STS_IOERR` / `-EIO`), and blocks `BLKROSET(0)`, `BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, `BLKRESETZONE`, and `BLKPG` (`-EPERM`) with structured `VESTARA-EVIDENCE-PROTECT` kernel audit logs.

2. **SCSI, Optical, Generic & BSG Passthrough Enforcement (`block/scsi_ioctl.c`, `drivers/scsi/sg.c`, `block/bsg-lib.c`, `drivers/cdrom/cdrom.c`, `drivers/scsi/sr.c`, `drivers/scsi/sr_ioctl.c`):**
   - Default-deny CDB allowlist (`14` safe read/inquiry/capacity opcodes) enforced on protected LUNs across `SG_IO` (v3 & v4), `SCSI_IOCTL_SEND_COMMAND`, `sg` legacy `write()`, BSG `write()`/`SG_IO`, and optical `CDROM_SEND_PACKET` / mutating `CDROM*` / `DVD_*` ioctls (preserving safe read-only optical baseline parity on `/dev/srX`).
   - Enforces identical checks on both native 64-bit and 32-bit compat (`compat_ioctl`) entry points.
   - Fails closed (`-EPERM`) when `vestara_protected` is set on the target LUN; unprotected sibling LUNs on the same SCSI host remain unaffected.

3. **NVMe Passthrough Enforcement (`drivers/nvme/host/ioctl.c`):**
   - Rejects destructive/mutating NVMe I/O and admin passthrough ioctls (`NVME_IOCTL_IO_CMD`, `NVME_IOCTL_ADMIN_CMD`, `NVME_IOCTL_IO64_CMD`, `NVME_IOCTL_ADMIN64_CMD`, `NVME_IOCTL_SUBMIT_IO`, `NVME_IOCTL_RESET`, `NVME_IOCTL_SUBSYS_RESET`, `NVME_IOCTL_RESCAN`) targeting protected namespaces with `-EPERM` and `VESTARA-EVIDENCE-PROTECT` audit logging.

---

## 4. Threat Model & Remaining Bypass Paths (Documented Honestly)

| Vector | Mitigated by Patch? | Details |
|---|---|---|
| Accidental `mount -o rw`, `dd of=/dev/sdX`, `mkfs`, `fdisk` write | **Yes** | Blocked at `bdev_open` (`-EACCES`) and at `submit_bio_noacct` (`-EIO`). |
| Root or tool running `blockdev --setrw` (`BLKROSET 0`) | **Yes** | Blocked in `blkdev_roset` with `-EPERM` and logged with PID + process name. |
| Root writing `0` to `/sys/block/<disk>/vestara_protected` | **Yes** | One-way latch; returns `-EPERM` and logs attempt. |
| Partition-level bypass (`/dev/sdb1` vs `/dev/sdb`) | **Yes** | `GD_EVIDENCE_PROTECTED` lives on `struct gendisk`, covering `part0` and all partitions. |
| In-kernel write `bio` (dirty filesystem journal replay, dm/md, preexisting RW fd) | **Yes** | Blocked in `submit_bio_noacct` when `bio_check_ro(bio)` returns `true`. |
| `BLKDISCARD` / `BLKSECDISCARD` / `BLKZEROOUT` / `BLKPG` | **Yes** | Blocked at both `blkdev_common_ioctl` and `submit_bio_noacct`. |
| Raw SCSI generic (`/dev/sg*`, `SG_IO`, `/dev/bsg/*`, `/dev/sr*`) & 32-bit compat | **Yes** | Per-LUN `QUEUE_FLAG_VESTARA_PROTECTED` + 14-opcode read-only CDB allowlist across `scsi_ioctl.c`, `sg.c`, `bsg-lib.c`, `cdrom.c`, `sr.c`, `sr_ioctl.c` (verified across 6,856 matrix checks on `6.12.117-vestara`). |
| NVMe admin/IO passthrough (`NVME_IOCTL_*`) | **Yes** | Blocked in `drivers/nvme/host/ioctl.c` for protected namespaces with `-EPERM`. |
| Window before designation | **Partial** | By default, `99-vestara-evidence-guard.rules` suppresses UDisks2 automounting only (so `/cases` destination disks remain writable) and `noswap` prevents swap activation. Operators designate evidence via `sudo vestara evidence protect /dev/<disk>` or optionally boot with `block.autoprotect=1`. |
| Root unbinding SCSI/NVMe drivers via sysfs (`sd`/`sr` unbind) or loading unsigned kernel modules / `/dev/mem` | **Out of scope** | `module.sig_enforce=1` and `lockdown=integrity` harden the live kernel, but an intentionally adversarial root user with driver-unbind control can detach/rebind a disk. VESTARA protects against accidental writes, buggy tools, filesystem journal replay, and standard/passthrough writes on protected devices. |
| Drive-internal firmware activity (SSD wear-levelling / garbage collection on power-on) | **Impossible in software (and hardware)** | Happens inside the SSD controller as soon as power is applied. |
