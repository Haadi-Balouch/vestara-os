#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply the VESTARA Evidence Device Protection patch (v0.2.0 F2 SCSI/BSG/Optical
hardened) to linux-6.12.x and emit
`kernel/patches/0001-block-evidence-device-protection.patch`.

Idempotent and timestamp-preserving:
- Keeps `.orig_vestara` backups of each modified kernel source file so a clean
  unified diff against stock Debian 6.12.117-1 can always be regenerated.
- Only writes to a target source file if its content actually changed, avoiding
  unnecessary header timestamp updates and allowing fast incremental builds.
"""

from __future__ import annotations

import difflib
from pathlib import Path
import shutil
import sys


def patch_blkdev_h(text: str) -> str:
    if "QUEUE_FLAG_VESTARA_PROTECTED" in text:
        return text

    # 1. Explicit header dependencies for is_power_of_2() and static_assert()
    inc_anchor = "#include <linux/blk_types.h>\n"
    if inc_anchor not in text:
        inc_anchor = "#include <linux/types.h>\n"
    if inc_anchor not in text:
        raise RuntimeError("Could not locate include anchor in include/linux/blkdev.h")
    extra_incs = ""
    if "#include <linux/log2.h>" not in text:
        extra_incs += "#include <linux/log2.h>\n"
    if "#include <linux/build_bug.h>" not in text:
        extra_incs += "#include <linux/build_bug.h>\n"
    if extra_incs:
        text = text.replace(inc_anchor, inc_anchor + extra_incs, 1)

    # 2. GD_EVIDENCE_PROTECTED gendisk state flag
    target_flags = "#define GD_OWNS_QUEUE\t\t\t6\n"
    replacement_flags = (
        "#define GD_OWNS_QUEUE\t\t\t6\n"
        "#define GD_EVIDENCE_PROTECTED\t\t7\n"
    )
    if target_flags not in text:
        raise RuntimeError("Could not locate GD_OWNS_QUEUE in include/linux/blkdev.h")
    text = text.replace(target_flags, replacement_flags, 1)

    # 3. Per-queue atomic denial counter right after queue_flags
    target_qflags = "\tunsigned long\t\tqueue_flags;\n"
    replacement_qflags = (
        "\tunsigned long\t\tqueue_flags;\n"
        "\tatomic64_t\t\tvestara_denied_count;\n"
    )
    if target_qflags not in text:
        raise RuntimeError("Could not locate queue_flags in include/linux/blkdev.h")
    text = text.replace(target_qflags, replacement_qflags, 1)

    # 4. QUEUE_FLAG_VESTARA_PROTECTED enum entry + static_assert + queue helpers
    target_qenum = (
        "\tQUEUE_FLAG_SQ_SCHED,\t\t/* single queue style io dispatch */\n"
        "\tQUEUE_FLAG_MAX\n"
        "};\n"
    )
    replacement_qenum = (
        "\tQUEUE_FLAG_SQ_SCHED,\t\t/* single queue style io dispatch */\n"
        "\tQUEUE_FLAG_VESTARA_PROTECTED,\t/* VESTARA evidence protected */\n"
        "\tQUEUE_FLAG_MAX\n"
        "};\n"
        "static_assert(QUEUE_FLAG_MAX <= BITS_PER_LONG);\n\n"
        "static inline bool blk_queue_evidence_protected(const struct request_queue *q)\n"
        "{\n"
        "\treturn q && test_bit(QUEUE_FLAG_VESTARA_PROTECTED, &q->queue_flags);\n"
        "}\n\n"
        "static inline void vestara_record_denial(struct request_queue *q)\n"
        "{\n"
        "\tif (q)\n"
        "\t\tatomic64_inc(&q->vestara_denied_count);\n"
        "}\n\n"
        "static inline unsigned int\n"
        "vestara_queue_logical_block_size(const struct request_queue *q)\n"
        "{\n"
        "\tunsigned int lbs;\n\n"
        "\tif (!q)\n"
        "\t\treturn 0;\n"
        "\tlbs = READ_ONCE(q->limits.logical_block_size);\n"
        "\tif (lbs < 512 || !is_power_of_2(lbs))\n"
        "\t\treturn 0;\n"
        "\treturn lbs;\n"
        "}\n"
    )
    if target_qenum not in text:
        raise RuntimeError("Could not locate QUEUE_FLAG_SQ_SCHED/QUEUE_FLAG_MAX in include/linux/blkdev.h")
    text = text.replace(target_qenum, replacement_qenum, 1)

    # 5. disk_evidence_protected() + get_disk_ro()
    target_ro = (
        "static inline int get_disk_ro(struct gendisk *disk)\n"
        "{\n"
        "\treturn bdev_test_flag(disk->part0, BD_READ_ONLY) ||\n"
        "\t\ttest_bit(GD_READ_ONLY, &disk->state);\n"
        "}\n"
    )
    replacement_ro = (
        "static inline bool disk_evidence_protected(const struct gendisk *disk)\n"
        "{\n"
        "\treturn test_bit(GD_EVIDENCE_PROTECTED, &disk->state);\n"
        "}\n\n"
        "static inline int get_disk_ro(struct gendisk *disk)\n"
        "{\n"
        "\treturn bdev_test_flag(disk->part0, BD_READ_ONLY) ||\n"
        "\t\ttest_bit(GD_READ_ONLY, &disk->state) ||\n"
        "\t\tdisk_evidence_protected(disk);\n"
        "}\n"
    )
    if target_ro not in text:
        raise RuntimeError("Could not locate get_disk_ro in include/linux/blkdev.h")
    return text.replace(target_ro, replacement_ro, 1)


def patch_blk_mq_debugfs_c(text: str) -> str:
    if "QUEUE_FLAG_NAME(VESTARA_PROTECTED)" in text:
        return text

    target = "\tQUEUE_FLAG_NAME(SQ_SCHED),\n};"
    replacement = (
        "\tQUEUE_FLAG_NAME(SQ_SCHED),\n"
        "\tQUEUE_FLAG_NAME(VESTARA_PROTECTED),\n"
        "};"
    )
    if target not in text:
        raise RuntimeError("Could not locate QUEUE_FLAG_NAME(SQ_SCHED) in block/blk-mq-debugfs.c")
    return text.replace(target, replacement, 1)


def patch_scsi_sg_h(text: str) -> str:
    if "vestara_scsi_cmd_is_read_safe" in text:
        return text

    validator_block = """
#if defined(__KERNEL__)
#include <linux/types.h>
#include <linux/overflow.h>

#define VESTARA_MAX_READ_SAFE_CDB_LEN 16U

enum vestara_scsi_xfer_dir {
	VESTARA_XFER_NONE = 0,     /* no data transfer; xfer_len MUST be 0 */
	VESTARA_XFER_FROM_DEV = 1, /* device-to-host data-in transfer only */
	VESTARA_XFER_UNSAFE = 2,   /* TO_DEV, TO_FROM_DEV, UNKNOWN, BIDI, or invalid */
};

static inline u16 vestara_be16(const unsigned char *p)
{
	return ((u16)p[0] << 8) | (u16)p[1];
}

static inline u32 vestara_be32(const unsigned char *p)
{
	return ((u32)p[0] << 24) | ((u32)p[1] << 16) |
	       ((u32)p[2] << 8) | (u32)p[3];
}

static inline enum vestara_scsi_xfer_dir
vestara_sg_dir_normalize(int dxfer_direction, unsigned int dxfer_len)
{
	switch (dxfer_direction) {
	case SG_DXFER_NONE:
		return (dxfer_len == 0) ? VESTARA_XFER_NONE : VESTARA_XFER_UNSAFE;
	case SG_DXFER_FROM_DEV:
		return VESTARA_XFER_FROM_DEV;
	case SG_DXFER_TO_DEV:
	case SG_DXFER_TO_FROM_DEV:
	case SG_DXFER_UNKNOWN:
	default:
		return VESTARA_XFER_UNSAFE;
	}
}

static inline bool
vestara_alloc_len_xfer_ok(u32 alloc_len, enum vestara_scsi_xfer_dir dir,
			  unsigned int xfer_len)
{
	if (alloc_len == 0)
		return dir == VESTARA_XFER_NONE && xfer_len == 0;
	return dir == VESTARA_XFER_FROM_DEV && (u64)xfer_len >= (u64)alloc_len;
}

static inline bool
vestara_block_read_xfer_ok(u32 blocks, enum vestara_scsi_xfer_dir dir,
			   unsigned int xfer_len,
			   unsigned int logical_block_size)
{
	u64 expected_bytes;

	if (blocks == 0)
		return dir == VESTARA_XFER_NONE && xfer_len == 0;
	if (logical_block_size == 0 || dir != VESTARA_XFER_FROM_DEV)
		return false;
	if (check_mul_overflow((u64)blocks, (u64)logical_block_size,
			       &expected_bytes))
		return false;
	return (u64)xfer_len >= expected_bytes;
}

static inline bool vestara_zbc_report_option_ok(u8 ro)
{
	return ro <= 0x07 || ro == 0x10 || ro == 0x11 || ro == 0x3f;
}

static inline bool vestara_bytes_zero(const unsigned char *p, unsigned int len)
{
	unsigned int i;

	for (i = 0; i < len; i++) {
		if (p[i] != 0)
			return false;
	}
	return true;
}

static inline bool
vestara_scsi_cmd_is_read_safe(const unsigned char *cdb,
			      unsigned int cmd_len,
			      enum vestara_scsi_xfer_dir dir,
			      unsigned int xfer_len,
			      unsigned int logical_block_size)
{
	if (!cdb)
		return false;
	if (dir == VESTARA_XFER_UNSAFE)
		return false;
	if (dir == VESTARA_XFER_NONE && xfer_len != 0)
		return false;
	if (cmd_len < 6 || cmd_len > VESTARA_MAX_READ_SAFE_CDB_LEN)
		return false;
	if (cdb[cmd_len - 1] != 0x00)
		return false;

	switch (cdb[0]) {
	case 0x00: /* TEST_UNIT_READY */
		if (cmd_len != 6 || !vestara_bytes_zero(&cdb[1], 4))
			return false;
		return dir == VESTARA_XFER_NONE && xfer_len == 0;

	case 0x03: /* REQUEST_SENSE */
		if (cmd_len != 6 || (cdb[1] & 0xfe) != 0 ||
		    cdb[2] != 0 || cdb[3] != 0)
			return false;
		return vestara_alloc_len_xfer_ok(cdb[4], dir, xfer_len);

	case 0x08: /* READ_6 (cdb[4] == 0 denotes 256 blocks in SBC) */
		if (cmd_len != 6 || (cdb[1] & 0xe0) != 0)
			return false;
		return vestara_block_read_xfer_ok(
			cdb[4] ? (u32)cdb[4] : 256U,
			dir, xfer_len, logical_block_size);

	case 0x12: /* INQUIRY (strict 8-bit alloc len in cdb[4], reserved cdb[3] == 0) */
		if (cmd_len != 6 || (cdb[1] & 0xfe) != 0 || cdb[3] != 0)
			return false;
		if ((cdb[1] & 0x01) == 0 && cdb[2] != 0)
			return false;
		return vestara_alloc_len_xfer_ok(cdb[4], dir, xfer_len);

	case 0x1a: /* MODE_SENSE(6) */
		if (cmd_len != 6 || (cdb[1] & 0xf7) != 0)
			return false;
		return vestara_alloc_len_xfer_ok(cdb[4], dir, xfer_len);

	case 0x25: /* READ_CAPACITY(10) */
		if (cmd_len != 10 || cdb[1] != 0 || cdb[6] != 0 ||
		    cdb[7] != 0 || (cdb[8] & 0xfe) != 0)
			return false;
		if ((cdb[8] & 0x01) == 0 && !vestara_bytes_zero(&cdb[2], 4))
			return false;
		return dir == VESTARA_XFER_FROM_DEV && xfer_len >= 8;

	case 0x28: /* READ_10 */
		if (cmd_len != 10 || (cdb[1] & 0xe7) != 0 ||
		    (cdb[6] & 0xe0) != 0)
			return false;
		return vestara_block_read_xfer_ok(
			vestara_be16(&cdb[7]), dir, xfer_len, logical_block_size);

	case 0x4d: /* LOG_SENSE */
		if (cmd_len != 10 || cdb[1] != 0 || cdb[4] != 0)
			return false;
		return vestara_alloc_len_xfer_ok(
			vestara_be16(&cdb[7]), dir, xfer_len);

	case 0x5a: /* MODE_SENSE(10) */
		if (cmd_len != 10 || (cdb[1] & 0xe7) != 0 ||
		    !vestara_bytes_zero(&cdb[4], 3))
			return false;
		return vestara_alloc_len_xfer_ok(
			vestara_be16(&cdb[7]), dir, xfer_len);

	case 0x88: /* READ_16 */
		if (cmd_len != 16 || (cdb[1] & 0xe7) != 0 ||
		    (cdb[14] & 0xe0) != 0)
			return false;
		return vestara_block_read_xfer_ok(
			vestara_be32(&cdb[10]), dir, xfer_len, logical_block_size);

	case 0x95: /* ZBC_IN (REPORT_ZONES only) */
		if (cmd_len != 16 || cdb[1] != 0x00 || (cdb[14] & 0x40) != 0)
			return false;
		if (!vestara_zbc_report_option_ok(cdb[14] & 0x3f))
			return false;
		return vestara_alloc_len_xfer_ok(
			vestara_be32(&cdb[10]), dir, xfer_len);

	case 0x9e: /* SERVICE_ACTION_IN(16) */
		if (cmd_len != 16)
			return false;
		switch (cdb[1]) {
		case 0x10: /* SAI_READ_CAPACITY_16 */
			if ((cdb[14] & 0xfe) != 0)
				return false;
			if ((cdb[14] & 0x01) == 0 &&
			    !vestara_bytes_zero(&cdb[2], 8))
				return false;
			break;
		case 0x12: /* SAI_GET_LBA_STATUS */
			if (cdb[14] != 0)
				return false;
			break;
		case 0x13: /* SAI_REPORT_REFERRALS */
			if ((cdb[14] & 0xfe) != 0)
				return false;
			break;
		default:
			return false;
		}
		return vestara_alloc_len_xfer_ok(
			vestara_be32(&cdb[10]), dir, xfer_len);

	case 0xa0: /* REPORT_LUNS */
		if (cmd_len != 12 || cdb[1] != 0 ||
		    !vestara_bytes_zero(&cdb[3], 3) || cdb[10] != 0)
			return false;
		if (!(cdb[2] <= 0x02 || (cdb[2] >= 0x10 && cdb[2] <= 0x12)))
			return false;
		return vestara_alloc_len_xfer_ok(
			vestara_be32(&cdb[6]), dir, xfer_len);

	case 0xa8: /* READ_12 */
		if (cmd_len != 12 || (cdb[1] & 0xe7) != 0 ||
		    (cdb[10] & 0xe0) != 0)
			return false;
		return vestara_block_read_xfer_ok(
			vestara_be32(&cdb[6]), dir, xfer_len, logical_block_size);

	default:
		return false;
	}
}
#endif
"""

    idx = text.rfind("#endif")
    if idx < 0:
        raise RuntimeError("Could not locate closing #endif in include/scsi/sg.h")
    return text[:idx] + validator_block + "\n" + text[idx:]


def patch_blk_core_c(text: str) -> str:
    if "VESTARA-EVIDENCE-PROTECT" in text:
        return text

    target_bio = (
        "static inline void bio_check_ro(struct bio *bio)\n"
        "{\n"
        "\tif (op_is_write(bio_op(bio)) && bdev_read_only(bio->bi_bdev)) {\n"
        "\t\tif (op_is_flush(bio->bi_opf) && !bio_sectors(bio))\n"
        "\t\t\treturn;\n"
        "\n"
        "\t\tif (bdev_test_flag(bio->bi_bdev, BD_RO_WARNED))\n"
        "\t\t\treturn;\n"
        "\n"
        "\t\tbdev_set_flag(bio->bi_bdev, BD_RO_WARNED);\n"
        "\n"
        "\t\t/*\n"
        "\t\t * Use ioctl to set underlying disk of raid/dm to read-only\n"
        "\t\t * will trigger this.\n"
        "\t\t */\n"
        '\t\tpr_warn("Trying to write to read-only block-device %pg\\n",\n'
        "\t\t\tbio->bi_bdev);\n"
        "\t}\n"
        "}\n"
    )
    replacement_bio = (
        "static inline bool bio_check_ro(struct bio *bio)\n"
        "{\n"
        "\tif (op_is_write(bio_op(bio)) && bdev_read_only(bio->bi_bdev)) {\n"
        "\t\tif (op_is_flush(bio->bi_opf) && !bio_sectors(bio))\n"
        "\t\t\treturn false;\n"
        "\n"
        "\t\tif (disk_evidence_protected(bio->bi_bdev->bd_disk)) {\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: blocked write bio (op=0x%x) to protected device %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\t(__force unsigned int)bio_op(bio), bio->bi_bdev,\n"
        "\t\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\t\treturn true;\n"
        "\t\t}\n"
        "\n"
        "\t\tif (bdev_test_flag(bio->bi_bdev, BD_RO_WARNED))\n"
        "\t\t\treturn false;\n"
        "\n"
        "\t\tbdev_set_flag(bio->bi_bdev, BD_RO_WARNED);\n"
        "\n"
        "\t\t/*\n"
        "\t\t * Use ioctl to set underlying disk of raid/dm to read-only\n"
        "\t\t * will trigger this.\n"
        "\t\t */\n"
        '\t\tpr_warn("Trying to write to read-only block-device %pg\\n",\n'
        "\t\t\tbio->bi_bdev);\n"
        "\t}\n"
        "\treturn false;\n"
        "}\n"
    )
    if target_bio not in text:
        raise RuntimeError("Could not locate bio_check_ro in block/blk-core.c")
    text = text.replace(target_bio, replacement_bio, 1)

    target_call = "\tif (should_fail_bio(bio))\n\t\tgoto end_io;\n\tbio_check_ro(bio);\n"
    replacement_call = (
        "\tif (should_fail_bio(bio))\n"
        "\t\tgoto end_io;\n"
        "\tif (unlikely(bio_check_ro(bio)))\n"
        "\t\tgoto end_io;\n"
    )
    if target_call not in text:
        raise RuntimeError("Could not locate bio_check_ro(bio) call in block/blk-core.c")
    return text.replace(target_call, replacement_call, 1)


def patch_ioctl_c(text: str) -> str:
    if "vestara_check_bdev_raw_ioctl_ro" in text:
        return text

    # 1. Include <linux/cdrom.h> and <scsi/sg.h> and add passthrough helpers
    target_inc = "#include <linux/blktrace_api.h>\n"
    replacement_inc = (
        "#include <linux/blktrace_api.h>\n"
        "#include <linux/cdrom.h>\n"
        "#include <scsi/sg.h>\n\n"
        "static int vestara_check_bdev_raw_ioctl_ro(struct block_device *bdev,\n"
        "\t\t\t\t\t   unsigned int cmd)\n"
        "{\n"
        "\tstruct request_queue *q = bdev_get_queue(bdev);\n\n"
        "\tswitch (cmd) {\n"
        "\t/* Legacy SCSI & ATA raw passthrough / state-mutating ioctls (10) */\n"
        "\tcase 1: /* SCSI_IOCTL_SEND_COMMAND */\n"
        "\tcase 3: /* SCSI_IOCTL_BENCHMARK_COMMAND */\n"
        "\tcase 4: /* SCSI_IOCTL_SYNC */\n"
        "\tcase 5: /* SCSI_IOCTL_START_UNIT */\n"
        "\tcase 6: /* SCSI_IOCTL_STOP_UNIT */\n"
        "\tcase 0x5380: /* SCSI_IOCTL_DOORLOCK */\n"
        "\tcase 0x5381: /* SCSI_IOCTL_DOORUNLOCK */\n"
        "\tcase 0x031f: /* HDIO_DRIVE_CMD */\n"
        "\tcase 0x031e: /* HDIO_DRIVE_TASK */\n"
        "\tcase 0x031d: /* HDIO_DRIVE_TASKFILE */\n"
        "\t/* Optical Category A: Raw packet & DVD write-struct submission (2) */\n"
        "\tcase CDROM_SEND_PACKET:   /* 0x5393 */\n"
        "\tcase DVD_WRITE_STRUCT:    /* 0x5391 */\n"
        "\t/* Optical Category B: Firmware / NVM / mode-page mutation (2) */\n"
        "\tcase DVD_AUTH:            /* 0x5392 (RPC-II NVM mutation) */\n"
        "\tcase CDROMVOLCTRL:        /* 0x530a (MODE SELECT page 0x0e) */\n"
        "\t/* Optical Category C: Physical drive / media / driver state changes (12) */\n"
        "\tcase CDROMRESET:          /* 0x5312 */\n"
        "\tcase CDROMEJECT:          /* 0x5309 */\n"
        "\tcase CDROMCLOSETRAY:      /* 0x5319 */\n"
        "\tcase CDROMSTART:          /* 0x5308 */\n"
        "\tcase CDROMSTOP:           /* 0x5307 */\n"
        "\tcase CDROMEJECT_SW:       /* 0x530f */\n"
        "\tcase CDROM_LOCKDOOR:      /* 0x5329 */\n"
        "\tcase CDROM_SELECT_SPEED:  /* 0x5322 */\n"
        "\tcase CDROM_SELECT_DISC:   /* 0x5323 */\n"
        "\tcase CDROM_SET_OPTIONS:   /* 0x5320 */\n"
        "\tcase CDROM_CLEAR_OPTIONS: /* 0x5321 */\n"
        "\tcase CDROM_DEBUG:         /* 0x5330 */\n"
        "\t/* Optical Category D: Playback state changes (5) */\n"
        "\tcase CDROMPLAYMSF:        /* 0x5303 */\n"
        "\tcase CDROMPLAYBLK:        /* 0x5317 */\n"
        "\tcase CDROMPLAYTRKIND:     /* 0x5304 */\n"
        "\tcase CDROMPAUSE:          /* 0x5301 */\n"
        "\tcase CDROMRESUME:         /* 0x5302 */\n"
        "\t\tvestara_record_denial(q);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied raw/mutating passthrough ioctl 0x%x on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\tcmd, bdev, task_pid_nr(current), current->comm);\n"
        "\t\treturn -EPERM;\n"
        "\tdefault:\n"
        "\t\t/* Preserves Category E on /dev/srX only, direct scsi_ioctl() metadata/TUR, & SG_SCSI_RESET */\n"
        "\t\treturn 0;\n"
        "\t}\n"
        "}\n\n"
        "static int vestara_check_bdev_passthrough_ro(struct block_device *bdev,\n"
        "\t\t\t\t\t     unsigned int cmd,\n"
        "\t\t\t\t\t     void __user *argp)\n"
        "{\n"
        "\tstruct request_queue *q = bdev_get_queue(bdev);\n\n"
        "\tif (cmd == SG_IO) {\n"
        "\t\tstruct sg_io_hdr hdr;\n"
        "\t\tunsigned char cdb[VESTARA_MAX_READ_SAFE_CDB_LEN];\n"
        "\t\tenum vestara_scsi_xfer_dir dir;\n\n"
        "\t\tif (!argp)\n"
        "\t\t\treturn -EINVAL;\n"
        "\t\tif (copy_from_user(&hdr, argp, sizeof(hdr)))\n"
        "\t\t\treturn -EFAULT;\n"
        "\t\tif (hdr.interface_id != 'S')\n"
        "\t\t\treturn -EINVAL;\n"
        "\t\tdir = vestara_sg_dir_normalize(hdr.dxfer_direction, hdr.dxfer_len);\n"
        "\t\tif (dir == VESTARA_XFER_UNSAFE) {\n"
        "\t\t\tvestara_record_denial(q);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied SG_IO unsafe transfer (dir=%d len=%u) on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\thdr.dxfer_direction, hdr.dxfer_len, bdev,\n"
        "\t\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\tif (hdr.cmd_len < 6)\n"
        "\t\t\treturn -EMSGSIZE;\n"
        "\t\tif (!hdr.cmdp)\n"
        "\t\t\treturn -EFAULT;\n"
        "\t\tif (hdr.cmd_len > VESTARA_MAX_READ_SAFE_CDB_LEN) {\n"
        "\t\t\tvestara_record_denial(q);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied oversized SG_IO CDB len=%u on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\thdr.cmd_len, bdev, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\tif (copy_from_user(cdb, hdr.cmdp, hdr.cmd_len))\n"
        "\t\t\treturn -EFAULT;\n"
        "\t\tif (!vestara_scsi_cmd_is_read_safe(\n"
        "\t\t\t\tcdb, hdr.cmd_len, dir, hdr.dxfer_len,\n"
        "\t\t\t\tvestara_queue_logical_block_size(q))) {\n"
        "\t\t\tvestara_record_denial(q);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied SG_IO CDB 0x%02x (len=%u dir=%d xfer=%u) on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\tcdb[0], hdr.cmd_len, hdr.dxfer_direction, hdr.dxfer_len, bdev,\n"
        "\t\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\treturn 0;\n"
        "\t}\n"
        "\treturn vestara_check_bdev_raw_ioctl_ro(bdev, cmd);\n"
        "}\n"
    )
    if target_inc not in text:
        raise RuntimeError("Could not locate #include <linux/blktrace_api.h> in block/ioctl.c")
    text = text.replace(target_inc, replacement_inc, 1)

    # 2. Guard BLKROSET in blkdev_roset
    marker = (
        "static int blkdev_roset(struct block_device *bdev, unsigned cmd,\n"
        "\t\tunsigned long arg)\n"
        "{\n"
        "\tint ret, n;\n\n"
        "\tif (!capable(CAP_SYS_ADMIN))\n"
        "\t\treturn -EACCES;\n\n"
        "\tif (get_user(n, (int __user *)arg))\n"
        "\t\treturn -EFAULT;\n"
    )
    replacement_marker = (
        marker
        + "\tif (!n && disk_evidence_protected(bdev->bd_disk)) {\n"
        + '\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied BLKROSET(0) on %pg (disk %s) by pid=%d comm=%s\\n",\n'
        + "\t\t\tbdev, bdev->bd_disk->disk_name,\n"
        + "\t\t\ttask_pid_nr(current), current->comm);\n"
        + "\t\treturn -EPERM;\n"
        + "\t}\n"
    )
    if marker not in text:
        raise RuntimeError("Could not locate blkdev_roset header in block/ioctl.c")
    text = text.replace(marker, replacement_marker, 1)

    # 3. Guard BLKDISCARD / BLKSECDISCARD / BLKZEROOUT / BLK*ZONE in blkdev_common_ioctl
    target_cases = (
        "\tcase BLKDISCARD:\n"
        "\t\treturn blk_ioctl_discard(bdev, mode, arg);\n"
        "\tcase BLKSECDISCARD:\n"
        "\t\treturn blk_ioctl_secure_erase(bdev, mode, argp);\n"
        "\tcase BLKZEROOUT:\n"
        "\t\treturn blk_ioctl_zeroout(bdev, mode, arg);\n"
        "\tcase BLKGETDISKSEQ:\n"
        "\t\treturn put_u64(argp, bdev->bd_disk->diskseq);\n"
        "\tcase BLKREPORTZONE:\n"
        "\t\treturn blkdev_report_zones_ioctl(bdev, cmd, arg);\n"
        "\tcase BLKRESETZONE:\n"
        "\tcase BLKOPENZONE:\n"
        "\tcase BLKCLOSEZONE:\n"
        "\tcase BLKFINISHZONE:\n"
        "\t\treturn blkdev_zone_mgmt_ioctl(bdev, mode, cmd, arg);\n"
    )
    replacement_cases = (
        "\tcase BLKDISCARD:\n"
        "\t\tif (disk_evidence_protected(bdev->bd_disk)) {\n"
        '\t\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied BLKDISCARD on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\tbdev, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\treturn blk_ioctl_discard(bdev, mode, arg);\n"
        "\tcase BLKSECDISCARD:\n"
        "\t\tif (disk_evidence_protected(bdev->bd_disk)) {\n"
        '\t\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied BLKSECDISCARD on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\tbdev, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\treturn blk_ioctl_secure_erase(bdev, mode, argp);\n"
        "\tcase BLKZEROOUT:\n"
        "\t\tif (disk_evidence_protected(bdev->bd_disk)) {\n"
        '\t\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied BLKZEROOUT on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\tbdev, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\treturn blk_ioctl_zeroout(bdev, mode, arg);\n"
        "\tcase BLKGETDISKSEQ:\n"
        "\t\treturn put_u64(argp, bdev->bd_disk->diskseq);\n"
        "\tcase BLKREPORTZONE:\n"
        "\t\treturn blkdev_report_zones_ioctl(bdev, cmd, arg);\n"
        "\tcase BLKRESETZONE:\n"
        "\tcase BLKOPENZONE:\n"
        "\tcase BLKCLOSEZONE:\n"
        "\tcase BLKFINISHZONE:\n"
        "\t\tif (disk_evidence_protected(bdev->bd_disk)) {\n"
        '\t\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied zone management ioctl 0x%x on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\tcmd, bdev, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\treturn blkdev_zone_mgmt_ioctl(bdev, mode, cmd, arg);\n"
    )
    if target_cases not in text:
        raise RuntimeError("Could not locate BLKDISCARD..BLKFINISHZONE cases in block/ioctl.c")
    text = text.replace(target_cases, replacement_cases, 1)

    # 4. Guard BLKPG and native driver fops->ioctl passthrough in blkdev_ioctl
    target_blkpg = (
        "\tcase BLKPG:\n"
        "\t\treturn blkpg_ioctl(bdev, argp);\n"
    )
    replacement_blkpg = (
        "\tcase BLKPG:\n"
        "\t\tif (disk_evidence_protected(bdev->bd_disk)) {\n"
        '\t\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied BLKPG on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\tbdev, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\treturn blkpg_ioctl(bdev, argp);\n"
    )
    if target_blkpg not in text:
        raise RuntimeError("Could not locate case BLKPG in block/ioctl.c")
    text = text.replace(target_blkpg, replacement_blkpg, 1)

    target_fops = (
        "\tret = blkdev_common_ioctl(bdev, mode, cmd, arg, argp);\n"
        "\tif (ret != -ENOIOCTLCMD)\n"
        "\t\treturn ret;\n\n"
        "\tif (!bdev->bd_disk->fops->ioctl)\n"
        "\t\treturn -ENOTTY;\n"
        "\treturn bdev->bd_disk->fops->ioctl(bdev, mode, cmd, arg);\n"
    )
    replacement_fops = (
        "\tret = blkdev_common_ioctl(bdev, mode, cmd, arg, argp);\n"
        "\tif (ret != -ENOIOCTLCMD)\n"
        "\t\treturn ret;\n\n"
        "\tif (disk_evidence_protected(bdev->bd_disk)) {\n"
        "\t\tret = vestara_check_bdev_passthrough_ro(bdev, cmd, argp);\n"
        "\t\tif (ret)\n"
        "\t\t\treturn ret;\n"
        "\t\tmode &= ~BLK_OPEN_WRITE;\n"
        "\t}\n\n"
        "\tif (!bdev->bd_disk->fops->ioctl)\n"
        "\t\treturn -ENOTTY;\n"
        "\treturn bdev->bd_disk->fops->ioctl(bdev, mode, cmd, arg);\n"
    )
    if target_fops not in text:
        raise RuntimeError("Could not locate fops->ioctl dispatch in block/ioctl.c")
    text = text.replace(target_fops, replacement_fops, 1)

    # 5. Guard 32-bit compat driver fops->compat_ioctl in compat_blkdev_ioctl
    target_compat = (
        "\tret = blkdev_common_ioctl(bdev, mode, cmd, arg, argp);\n"
        "\tif (ret == -ENOIOCTLCMD && disk->fops->compat_ioctl)\n"
        "\t\tret = disk->fops->compat_ioctl(bdev, mode, cmd, arg);\n"
    )
    replacement_compat = (
        "\tret = blkdev_common_ioctl(bdev, mode, cmd, arg, argp);\n"
        "\tif (ret == -ENOIOCTLCMD && disk_evidence_protected(disk)) {\n"
        "\t\tret = vestara_check_bdev_raw_ioctl_ro(bdev, cmd);\n"
        "\t\tif (ret)\n"
        "\t\t\treturn ret;\n"
        "\t\tmode &= ~BLK_OPEN_WRITE;\n"
        "\t\tret = -ENOIOCTLCMD;\n"
        "\t}\n"
        "\tif (ret == -ENOIOCTLCMD && disk->fops->compat_ioctl)\n"
        "\t\tret = disk->fops->compat_ioctl(bdev, mode, cmd, arg);\n"
    )
    if target_compat not in text:
        raise RuntimeError("Could not locate compat_blkdev_ioctl dispatch in block/ioctl.c")
    return text.replace(target_compat, replacement_compat, 1)


def patch_genhd_c(text: str) -> str:
    if "vestara_denied_count_show" in text:
        return text

    # 1. Forward declaration of vestara_lock_disk_protected() above device_add_disk()
    target_add_sig = "int __must_check device_add_disk(struct device *parent, struct gendisk *disk,\n"
    replacement_add_sig = (
        "static void vestara_lock_disk_protected(struct gendisk *disk, const char *reason);\n\n"
        + target_add_sig
    )
    if target_add_sig not in text:
        raise RuntimeError("Could not locate device_add_disk() signature in block/genhd.c")
    text = text.replace(target_add_sig, replacement_add_sig, 1)

    # 2. Inherit queue protection before device_add(ddev) (defeats sd unbind/rebind)
    target_add_disk = (
        "\tif (!(disk->flags & GENHD_FL_HIDDEN))\n"
        "\t\tddev->devt = MKDEV(disk->major, disk->first_minor);\n"
        "\tret = device_add(ddev);\n"
    )
    replacement_add_disk = (
        "\tif (!(disk->flags & GENHD_FL_HIDDEN))\n"
        "\t\tddev->devt = MKDEV(disk->major, disk->first_minor);\n"
        "\tif (disk->queue && blk_queue_evidence_protected(disk->queue) &&\n"
        "\t    !disk_evidence_protected(disk)) {\n"
        '\t\tvestara_lock_disk_protected(disk, "queue-inherited");\n'
        "\t} else if (disk_evidence_protected(disk) && disk->queue) {\n"
        "\t\tset_bit(QUEUE_FLAG_VESTARA_PROTECTED, &disk->queue->queue_flags);\n"
        "\t}\n"
        "\tret = device_add(ddev);\n"
    )
    if target_add_disk not in text:
        raise RuntimeError("Could not locate device_add(ddev) in block/genhd.c")
    text = text.replace(target_add_disk, replacement_add_disk, 1)

    # 3. Add vestara_autoprotect, vestara_lock_disk_protected, vestara_protected, & vestara_denied_count
    target_ro_show = (
        "static ssize_t disk_ro_show(struct device *dev,\n"
        "\t\t\t\t   struct device_attribute *attr, char *buf)\n"
        "{\n"
        "\tstruct gendisk *disk = dev_to_disk(dev);\n"
        "\n"
        '\treturn sprintf(buf, "%d\\n", get_disk_ro(disk) ? 1 : 0);\n'
        "}\n"
    )
    replacement_ro_show = (
        target_ro_show
        + "\n"
        + "static bool vestara_autoprotect;\n"
        + "module_param_named(autoprotect, vestara_autoprotect, bool, 0644);\n"
        + 'MODULE_PARM_DESC(autoprotect, "Automatically lock newly attached block devices read-only (VESTARA)");\n\n'
        + "static void vestara_lock_disk_protected(struct gendisk *disk, const char *reason)\n"
        + "{\n"
        + "\tstruct block_device *part;\n"
        + "\tunsigned long idx;\n\n"
        + "\tif (disk->queue)\n"
        + "\t\tset_bit(QUEUE_FLAG_VESTARA_PROTECTED, &disk->queue->queue_flags);\n"
        + "\tset_bit(GD_READ_ONLY, &disk->state);\n"
        + "\tbdev_set_flag(disk->part0, BD_READ_ONLY);\n"
        + "\trcu_read_lock();\n"
        + "\txa_for_each(&disk->part_tbl, idx, part) {\n"
        + "\t\tbdev_set_flag(part, BD_READ_ONLY);\n"
        + "\t}\n"
        + "\trcu_read_unlock();\n"
        + "\tif (!test_and_set_bit(GD_EVIDENCE_PROTECTED, &disk->state)) {\n"
        + '\t\tpr_info("VESTARA-EVIDENCE-PROTECT: disk %s locked read-only for session (%s) by pid=%d comm=%s\\n",\n'
        + "\t\t\tdisk->disk_name, reason, task_pid_nr(current), current->comm);\n"
        + "\t}\n"
        + "}\n\n"
        + "static ssize_t vestara_protected_show(struct device *dev,\n"
        + "\t\t\t\t      struct device_attribute *attr, char *buf)\n"
        + "{\n"
        + "\tstruct gendisk *disk = dev_to_disk(dev);\n"
        + "\n"
        + '\treturn sprintf(buf, "%d\\n", disk_evidence_protected(disk) ? 1 : 0);\n'
        + "}\n\n"
        + "static ssize_t vestara_protected_store(struct device *dev,\n"
        + "\t\t\t\t       struct device_attribute *attr,\n"
        + "\t\t\t\t       const char *buf, size_t count)\n"
        + "{\n"
        + "\tstruct gendisk *disk = dev_to_disk(dev);\n"
        + "\tint val;\n\n"
        + "\tif (!capable(CAP_SYS_ADMIN))\n"
        + "\t\treturn -EACCES;\n"
        + "\tif (kstrtoint(buf, 10, &val))\n"
        + "\t\treturn -EINVAL;\n"
        + "\tif (val != 1) {\n"
        + "\t\tif (disk_evidence_protected(disk)) {\n"
        + '\t\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied sysfs unlock attempt (val=%d) on disk %s by pid=%d comm=%s\\n",\n'
        + "\t\t\t\tval, disk->disk_name,\n"
        + "\t\t\t\ttask_pid_nr(current), current->comm);\n"
        + "\t\t\treturn -EPERM;\n"
        + "\t\t}\n"
        + "\t\treturn -EINVAL;\n"
        + "\t}\n"
        + '\tvestara_lock_disk_protected(disk, "sysfs");\n'
        + "\treturn count;\n"
        + "}\n\n"
        + "static ssize_t vestara_denied_count_show(struct device *dev,\n"
        + "\t\t\t\t\t struct device_attribute *attr, char *buf)\n"
        + "{\n"
        + "\tstruct gendisk *disk = dev_to_disk(dev);\n"
        + "\tlong long count = disk->queue ?\n"
        + "\t\t(long long)atomic64_read(&disk->queue->vestara_denied_count) : 0LL;\n\n"
        + '\treturn sprintf(buf, "%lld\\n", count);\n'
        + "}\n"
    )
    if target_ro_show not in text:
        raise RuntimeError("Could not locate disk_ro_show in block/genhd.c")
    text = text.replace(target_ro_show, replacement_ro_show, 1)

    # 4. Declare DEVICE_ATTR(vestara_protected, ...) & DEVICE_ATTR(vestara_denied_count, ...)
    target_attr = "static DEVICE_ATTR(ro, 0444, disk_ro_show, NULL);\n"
    replacement_attr = (
        target_attr
        + "static DEVICE_ATTR(vestara_protected, 0644, vestara_protected_show, vestara_protected_store);\n"
        + "static DEVICE_ATTR(vestara_denied_count, 0444, vestara_denied_count_show, NULL);\n"
    )
    if target_attr not in text:
        raise RuntimeError("Could not locate DEVICE_ATTR(ro) in block/genhd.c")
    text = text.replace(target_attr, replacement_attr, 1)

    # 5. Register attributes in disk_attrs
    target_list = "\t&dev_attr_ro.attr,\n"
    replacement_list = (
        "\t&dev_attr_ro.attr,\n"
        "\t&dev_attr_vestara_protected.attr,\n"
        "\t&dev_attr_vestara_denied_count.attr,\n"
    )
    if target_list not in text:
        raise RuntimeError("Could not locate &dev_attr_ro.attr in block/genhd.c")
    text = text.replace(target_list, replacement_list, 1)

    # 6. Guard set_disk_ro against clearing read-only on a protected disk, and support vestara_autoprotect
    target_set_ro = "void set_disk_ro(struct gendisk *disk, bool read_only)\n{\n"
    replacement_set_ro = (
        "void set_disk_ro(struct gendisk *disk, bool read_only)\n"
        "{\n"
        '\tif (vestara_autoprotect && strncmp(disk->disk_name, "ram", 3) != 0 &&\n'
        '\t    strncmp(disk->disk_name, "zram", 4) != 0) {\n'
        '\t\tvestara_lock_disk_protected(disk, "autoprotect");\n'
        "\t\tread_only = true;\n"
        "\t}\n"
        "\tif (!read_only && disk_evidence_protected(disk)) {\n"
        '\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied set_disk_ro(0) on protected disk %s\\n",\n'
        "\t\t\tdisk->disk_name);\n"
        "\t\treturn;\n"
        "\t}\n"
    )
    if target_set_ro not in text:
        raise RuntimeError("Could not locate set_disk_ro in block/genhd.c")
    return text.replace(target_set_ro, replacement_set_ro, 1)


def patch_scsi_ioctl_c(text: str) -> str:
    if "VESTARA-EVIDENCE-PROTECT" in text:
        return text

    # 1. scsi_fill_sghdr_rq(): pre-copy NULL/oversized guard + post-copy validator before scsi_cmd_allowed()
    target_fill = (
        "\tif (hdr->cmd_len < 6)\n"
        "\t\treturn -EMSGSIZE;\n"
        "\tif (copy_from_user(scmd->cmnd, hdr->cmdp, hdr->cmd_len))\n"
        "\t\treturn -EFAULT;\n"
        "\tif (!scsi_cmd_allowed(scmd->cmnd, open_for_write))\n"
        "\t\treturn -EPERM;\n"
    )
    replacement_fill = (
        "\tif (hdr->cmd_len < 6)\n"
        "\t\treturn -EMSGSIZE;\n"
        "\tif (blk_queue_evidence_protected(sdev->request_queue)) {\n"
        "\t\tif (!hdr->cmdp)\n"
        "\t\t\treturn -EFAULT;\n"
        "\t\tif (hdr->cmd_len > VESTARA_MAX_READ_SAFE_CDB_LEN) {\n"
        "\t\t\tvestara_record_denial(sdev->request_queue);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied oversized SCSI SG_IO CDB len=%u by pid=%d comm=%s\\n",\n'
        "\t\t\t\thdr->cmd_len, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t}\n"
        "\tif (copy_from_user(scmd->cmnd, hdr->cmdp, hdr->cmd_len))\n"
        "\t\treturn -EFAULT;\n"
        "\tif (blk_queue_evidence_protected(sdev->request_queue) &&\n"
        "\t    !vestara_scsi_cmd_is_read_safe(\n"
        "\t\t\tscmd->cmnd, hdr->cmd_len,\n"
        "\t\t\tvestara_sg_dir_normalize(hdr->dxfer_direction, hdr->dxfer_len),\n"
        "\t\t\thdr->dxfer_len,\n"
        "\t\t\tvestara_queue_logical_block_size(sdev->request_queue))) {\n"
        "\t\tvestara_record_denial(sdev->request_queue);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied SCSI SG_IO CDB 0x%02x (len=%u dir=%d xfer=%u) by pid=%d comm=%s\\n",\n'
        "\t\t\tscmd->cmnd[0], hdr->cmd_len, hdr->dxfer_direction, hdr->dxfer_len,\n"
        "\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\tif (!scsi_cmd_allowed(scmd->cmnd, open_for_write))\n"
        "\t\treturn -EPERM;\n"
    )
    if target_fill not in text:
        raise RuntimeError("Could not locate scsi_fill_sghdr_rq in drivers/scsi/scsi_ioctl.c")
    text = text.replace(target_fill, replacement_fill, 1)

    # 2. sg_io(): direction & pre-copy structural precedence for direct callers (/dev/srX, compat)
    target_sgio = (
        "\tif (hdr->dxfer_len > (queue_max_hw_sectors(sdev->request_queue) << 9))\n"
        "\t\treturn -EIO;\n\n"
        "\tif (hdr->dxfer_len)\n"
    )
    replacement_sgio = (
        "\tif (hdr->dxfer_len > (queue_max_hw_sectors(sdev->request_queue) << 9))\n"
        "\t\treturn -EIO;\n\n"
        "\tif (blk_queue_evidence_protected(sdev->request_queue)) {\n"
        "\t\tif (vestara_sg_dir_normalize(hdr->dxfer_direction, hdr->dxfer_len) ==\n"
        "\t\t    VESTARA_XFER_UNSAFE) {\n"
        "\t\t\tvestara_record_denial(sdev->request_queue);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied SCSI SG_IO unsafe transfer (dir=%d len=%u) by pid=%d comm=%s\\n",\n'
        "\t\t\t\thdr->dxfer_direction, hdr->dxfer_len,\n"
        "\t\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\tif (hdr->cmd_len < 6)\n"
        "\t\t\treturn -EMSGSIZE;\n"
        "\t\tif (!hdr->cmdp)\n"
        "\t\t\treturn -EFAULT;\n"
        "\t\tif (hdr->cmd_len > VESTARA_MAX_READ_SAFE_CDB_LEN) {\n"
        "\t\t\tvestara_record_denial(sdev->request_queue);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied oversized SCSI SG_IO CDB len=%u by pid=%d comm=%s\\n",\n'
        "\t\t\t\thdr->cmd_len, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t}\n\n"
        "\tif (hdr->dxfer_len)\n"
    )
    if target_sgio not in text:
        raise RuntimeError("Could not locate sg_io dxfer_len check in drivers/scsi/scsi_ioctl.c")
    text = text.replace(target_sgio, replacement_sgio, 1)

    # 3. sg_scsi_ioctl(): unconditionally deny legacy SCSI_IOCTL_SEND_COMMAND on protected queues
    target_sg_scsi = (
        "\tif (!sic)\n"
        "\t\treturn -EINVAL;\n"
    )
    replacement_sg_scsi = (
        "\tif (blk_queue_evidence_protected(q)) {\n"
        "\t\tvestara_record_denial(q);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied SCSI_IOCTL_SEND_COMMAND by pid=%d comm=%s\\n",\n'
        "\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n\n"
        "\tif (!sic)\n"
        "\t\treturn -EINVAL;\n"
    )
    if target_sg_scsi not in text:
        raise RuntimeError("Could not locate sg_scsi_ioctl entry in drivers/scsi/scsi_ioctl.c")
    text = text.replace(target_sg_scsi, replacement_sg_scsi, 1)

    # 4. scsi_ioctl(): deny mutating/raw direct cases before switch + fail-closed hostt->ioctl/compat_ioctl
    target_switch = (
        "\tswitch (cmd) {\n"
        "\tcase SG_GET_VERSION_NUM:\n"
    )
    replacement_switch = (
        "\tif (blk_queue_evidence_protected(q)) {\n"
        "\t\tswitch (cmd) {\n"
        "\t\tcase SCSI_IOCTL_BENCHMARK_COMMAND:\n"
        "\t\tcase SCSI_IOCTL_SYNC:\n"
        "\t\tcase CDROM_SEND_PACKET:\n"
        "\t\tcase CDROMCLOSETRAY:\n"
        "\t\tcase CDROMEJECT:\n"
        "\t\tcase SCSI_IOCTL_DOORLOCK:\n"
        "\t\tcase SCSI_IOCTL_DOORUNLOCK:\n"
        "\t\tcase SCSI_IOCTL_START_UNIT:\n"
        "\t\tcase SCSI_IOCTL_STOP_UNIT:\n"
        "\t\t\tvestara_record_denial(q);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied scsi_ioctl cmd=0x%x by pid=%d comm=%s\\n",\n'
        "\t\t\t\tcmd, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\tcase DVD_READ_STRUCT:\n"
        "\t\t\t/*\n"
        "\t\t\t * Reached only when cdrom_ioctl() returned -ENOSYS (non-DVD /dev/srX\n"
        "\t\t\t * lacking CDC_DVD) or on non-optical /dev/sdX and /dev/sgX. Return\n"
        "\t\t\t * -EINVAL directly without invoking hostt->ioctl so non-DVD /dev/srX\n"
        "\t\t\t * preserves exact upstream unsupported behavior (delta == 0) while\n"
        "\t\t\t * keeping hostt->ioctl/compat_ioctl strictly fail-closed.\n"
        "\t\t\t */\n"
        "\t\t\treturn -EINVAL;\n"
        "\t\tdefault:\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t}\n\n"
        + target_switch
    )
    if target_switch not in text:
        raise RuntimeError("Could not locate scsi_ioctl main switch in drivers/scsi/scsi_ioctl.c")
    text = text.replace(target_switch, replacement_switch, 1)

    target_hostt = (
        "#ifdef CONFIG_COMPAT\n"
        "\tif (in_compat_syscall()) {\n"
        "\t\tif (!sdev->host->hostt->compat_ioctl)\n"
        "\t\t\treturn -EINVAL;\n"
        "\t\treturn sdev->host->hostt->compat_ioctl(sdev, cmd, arg);\n"
        "\t}\n"
        "#endif\n"
        "\tif (!sdev->host->hostt->ioctl)\n"
        "\t\treturn -EINVAL;\n"
        "\treturn sdev->host->hostt->ioctl(sdev, cmd, arg);\n"
    )
    replacement_hostt = (
        "#ifdef CONFIG_COMPAT\n"
        "\tif (in_compat_syscall()) {\n"
        "\t\tif (!sdev->host->hostt->compat_ioctl)\n"
        "\t\t\treturn -EINVAL;\n"
        "\t\tif (blk_queue_evidence_protected(q)) {\n"
        "\t\t\tvestara_record_denial(q);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied host compat_ioctl cmd=0x%x by pid=%d comm=%s\\n",\n'
        "\t\t\t\tcmd, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\treturn sdev->host->hostt->compat_ioctl(sdev, cmd, arg);\n"
        "\t}\n"
        "#endif\n"
        "\tif (!sdev->host->hostt->ioctl)\n"
        "\t\treturn -EINVAL;\n"
        "\tif (blk_queue_evidence_protected(q)) {\n"
        "\t\tvestara_record_denial(q);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied host ioctl cmd=0x%x by pid=%d comm=%s\\n",\n'
        "\t\t\tcmd, task_pid_nr(current), current->comm);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\treturn sdev->host->hostt->ioctl(sdev, cmd, arg);\n"
    )
    if target_hostt not in text:
        raise RuntimeError("Could not locate hostt->ioctl fallback in drivers/scsi/scsi_ioctl.c")
    return text.replace(target_hostt, replacement_hostt, 1)


def patch_sg_c(text: str) -> str:
    if "VESTARA-EVIDENCE-PROTECT" in text:
        return text

    # 1. sg_write() (legacy v2): pre-copy CDB length bound before copy_from_user()
    target_v2 = (
        "\thp->usr_ptr = NULL;\n"
        "\tif (copy_from_user(cmnd, buf, cmd_size)) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EFAULT;\n"
        "\t}\n"
    )
    replacement_v2 = (
        "\thp->usr_ptr = NULL;\n"
        "\tif (blk_queue_evidence_protected(sdp->device->request_queue) &&\n"
        "\t    (cmd_size < 6 || cmd_size > VESTARA_MAX_READ_SAFE_CDB_LEN)) {\n"
        "\t\tvestara_record_denial(sdp->device->request_queue);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied sg v2 CDB len=%d on %s by pid=%d comm=%s\\n",\n'
        "\t\t\tcmd_size, sdp->name, task_pid_nr(current), current->comm);\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\tif (copy_from_user(cmnd, buf, cmd_size)) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EFAULT;\n"
        "\t}\n"
    )
    if target_v2 not in text:
        raise RuntimeError("Could not locate sg_write() copy_from_user in drivers/scsi/sg.c")
    text = text.replace(target_v2, replacement_v2, 1)

    # 2. sg_new_write(): pre-copy bound + post-copy validator strictly BEFORE sg_allow_access()
    target_new = (
        "\tif ((!hp->cmdp) || (hp->cmd_len < 6) || (hp->cmd_len > sizeof (cmnd))) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EMSGSIZE;\n"
        "\t}\n"
        "\tif (copy_from_user(cmnd, hp->cmdp, hp->cmd_len)) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EFAULT;\n"
        "\t}\n"
        "\tif (read_only && sg_allow_access(file, cmnd)) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\tk = sg_common_write(sfp, srp, cmnd, timeout, blocking);\n"
    )
    replacement_new = (
        "\tif ((!hp->cmdp) || (hp->cmd_len < 6)) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EMSGSIZE;\n"
        "\t}\n"
        "\tif (blk_queue_evidence_protected(sfp->parentdp->device->request_queue) &&\n"
        "\t    hp->cmd_len > VESTARA_MAX_READ_SAFE_CDB_LEN) {\n"
        "\t\tvestara_record_denial(sfp->parentdp->device->request_queue);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied oversized sg CDB len=%u on %s by pid=%d comm=%s\\n",\n'
        "\t\t\thp->cmd_len, sfp->parentdp->name,\n"
        "\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\tif (hp->cmd_len > sizeof (cmnd)) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EMSGSIZE;\n"
        "\t}\n"
        "\tif (copy_from_user(cmnd, hp->cmdp, hp->cmd_len)) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EFAULT;\n"
        "\t}\n"
        "\tif (blk_queue_evidence_protected(sfp->parentdp->device->request_queue) &&\n"
        "\t    !vestara_scsi_cmd_is_read_safe(\n"
        "\t\t\tcmnd, hp->cmd_len,\n"
        "\t\t\tvestara_sg_dir_normalize(hp->dxfer_direction, hp->dxfer_len),\n"
        "\t\t\thp->dxfer_len,\n"
        "\t\t\tvestara_queue_logical_block_size(sfp->parentdp->device->request_queue))) {\n"
        "\t\tvestara_record_denial(sfp->parentdp->device->request_queue);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied sg CDB 0x%02x (len=%u dir=%d xfer=%u) on %s by pid=%d comm=%s\\n",\n'
        "\t\t\tcmnd[0], hp->cmd_len, hp->dxfer_direction, hp->dxfer_len,\n"
        "\t\t\tsfp->parentdp->name, task_pid_nr(current), current->comm);\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\tif (read_only && sg_allow_access(file, cmnd)) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\tk = sg_common_write(sfp, srp, cmnd, timeout, blocking);\n"
    )
    if target_new not in text:
        raise RuntimeError("Could not locate sg_new_write() block in drivers/scsi/sg.c")
    text = text.replace(target_new, replacement_new, 1)

    # 3. sg_common_write(): legacy v2 + concurrent-latch defense before sg_start_req()
    target_common = (
        "\tif (hp->dxfer_len >= SZ_256M) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EINVAL;\n"
        "\t}\n\n"
        "\tk = sg_start_req(srp, cmnd);\n"
    )
    replacement_common = (
        "\tif (hp->dxfer_len >= SZ_256M) {\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EINVAL;\n"
        "\t}\n\n"
        "\tif (blk_queue_evidence_protected(sdp->device->request_queue) &&\n"
        "\t    !vestara_scsi_cmd_is_read_safe(\n"
        "\t\t\tcmnd, hp->cmd_len,\n"
        "\t\t\tvestara_sg_dir_normalize(hp->dxfer_direction, hp->dxfer_len),\n"
        "\t\t\thp->dxfer_len,\n"
        "\t\t\tvestara_queue_logical_block_size(sdp->device->request_queue))) {\n"
        "\t\tvestara_record_denial(sdp->device->request_queue);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied sg CDB 0x%02x (len=%u dir=%d xfer=%u) on %s by pid=%d comm=%s\\n",\n'
        "\t\t\tcmnd[0], hp->cmd_len, hp->dxfer_direction, hp->dxfer_len,\n"
        "\t\t\tsdp->name, task_pid_nr(current), current->comm);\n"
        "\t\tsg_remove_request(sfp, srp);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n\n"
        "\tk = sg_start_req(srp, cmnd);\n"
    )
    if target_common not in text:
        raise RuntimeError("Could not locate sg_common_write() sg_start_req in drivers/scsi/sg.c")
    return text.replace(target_common, replacement_common, 1)


def patch_scsi_bsg_c(text: str) -> str:
    if "VESTARA-EVIDENCE-PROTECT" in text:
        return text

    # Ensure <scsi/sg.h> is explicitly included
    if "#include <scsi/sg.h>" not in text:
        bsg_inc = "#include <linux/bsg.h>\n"
        if bsg_inc not in text:
            raise RuntimeError("Could not locate #include <linux/bsg.h> in drivers/scsi/scsi_bsg.c")
        text = text.replace(bsg_inc, bsg_inc + "#include <scsi/sg.h>\n", 1)

    # Site 1: deny dout_xfer_len > 0 before upstream BIDI -EOPNOTSUPP
    target_s1 = (
        "\tif (hdr->protocol != BSG_PROTOCOL_SCSI  ||\n"
        "\t    hdr->subprotocol != BSG_SUB_PROTOCOL_SCSI_CMD)\n"
        "\t\treturn -EINVAL;\n"
        "\tif (hdr->dout_xfer_len && hdr->din_xfer_len) {\n"
    )
    replacement_s1 = (
        "\tif (hdr->protocol != BSG_PROTOCOL_SCSI  ||\n"
        "\t    hdr->subprotocol != BSG_SUB_PROTOCOL_SCSI_CMD)\n"
        "\t\treturn -EINVAL;\n"
        "\tif (blk_queue_evidence_protected(q) && hdr->dout_xfer_len) {\n"
        "\t\tvestara_record_denial(q);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied BSG SG_IO v4 data-out transfer (dout=%u din=%u) by pid=%d comm=%s\\n",\n'
        "\t\t\thdr->dout_xfer_len, hdr->din_xfer_len,\n"
        "\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\tif (hdr->dout_xfer_len && hdr->din_xfer_len) {\n"
    )
    if target_s1 not in text:
        raise RuntimeError("Could not locate Site 1 in drivers/scsi/scsi_bsg.c")
    text = text.replace(target_s1, replacement_s1, 1)

    # Site 2: NULL request & full 32-bit request_len check before unsigned short narrowing & copy_from_user
    target_s2 = (
        "\tscmd = blk_mq_rq_to_pdu(rq);\n"
        "\tscmd->cmd_len = hdr->request_len;\n"
    )
    replacement_s2 = (
        "\tscmd = blk_mq_rq_to_pdu(rq);\n"
        "\tif (blk_queue_evidence_protected(q)) {\n"
        "\t\tif (!hdr->request) {\n"
        "\t\t\tret = -EFAULT;\n"
        "\t\t\tgoto out_put_request;\n"
        "\t\t}\n"
        "\t\tif (hdr->request_len < 6 ||\n"
        "\t\t    hdr->request_len > VESTARA_MAX_READ_SAFE_CDB_LEN) {\n"
        "\t\t\tvestara_record_denial(q);\n"
        "\t\t\tpr_warn_ratelimited(\n"
        '\t\t\t\t"VESTARA-EVIDENCE-PROTECT: denied BSG SG_IO v4 CDB len=%u by pid=%d comm=%s\\n",\n'
        "\t\t\t\thdr->request_len, task_pid_nr(current), current->comm);\n"
        "\t\t\tret = -EPERM;\n"
        "\t\t\tgoto out_put_request;\n"
        "\t\t}\n"
        "\t}\n"
        "\tscmd->cmd_len = hdr->request_len;\n"
    )
    if target_s2 not in text:
        raise RuntimeError("Could not locate Site 2 in drivers/scsi/scsi_bsg.c")
    text = text.replace(target_s2, replacement_s2, 1)

    # Site 3: post-copy validator strictly before scsi_cmd_allowed()
    target_s3 = (
        "\tret = -EFAULT;\n"
        "\tif (copy_from_user(scmd->cmnd, uptr64(hdr->request), scmd->cmd_len))\n"
        "\t\tgoto out_put_request;\n"
        "\tret = -EPERM;\n"
        "\tif (!scsi_cmd_allowed(scmd->cmnd, open_for_write))\n"
        "\t\tgoto out_put_request;\n"
    )
    replacement_s3 = (
        "\tret = -EFAULT;\n"
        "\tif (copy_from_user(scmd->cmnd, uptr64(hdr->request), scmd->cmd_len))\n"
        "\t\tgoto out_put_request;\n"
        "\tif (blk_queue_evidence_protected(q) &&\n"
        "\t    !vestara_scsi_cmd_is_read_safe(\n"
        "\t\t\tscmd->cmnd, scmd->cmd_len,\n"
        "\t\t\thdr->din_xfer_len ? VESTARA_XFER_FROM_DEV : VESTARA_XFER_NONE,\n"
        "\t\t\thdr->din_xfer_len,\n"
        "\t\t\tvestara_queue_logical_block_size(q))) {\n"
        "\t\tvestara_record_denial(q);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied BSG SG_IO v4 CDB 0x%02x (len=%u din=%u) by pid=%d comm=%s\\n",\n'
        "\t\t\tscmd->cmnd[0], scmd->cmd_len, hdr->din_xfer_len,\n"
        "\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\tret = -EPERM;\n"
        "\t\tgoto out_put_request;\n"
        "\t}\n"
        "\tret = -EPERM;\n"
        "\tif (!scsi_cmd_allowed(scmd->cmnd, open_for_write))\n"
        "\t\tgoto out_put_request;\n"
    )
    if target_s3 not in text:
        raise RuntimeError("Could not locate Site 3 in drivers/scsi/scsi_bsg.c")
    return text.replace(target_s3, replacement_s3, 1)


def patch_scsi_error_c(text: str) -> str:
    if "VESTARA-EVIDENCE-PROTECT" in text:
        return text

    target = (
        "\terror = get_user(val, arg);\n"
        "\tif (error)\n"
        "\t\treturn error;\n\n"
        "\tif (scsi_autopm_get_host(shost) < 0)\n"
        "\t\treturn -EIO;\n"
    )
    replacement = (
        "\terror = get_user(val, arg);\n"
        "\tif (error)\n"
        "\t\treturn error;\n\n"
        "\tif (blk_queue_evidence_protected(dev->request_queue)) {\n"
        "\t\tif (val == SG_SCSI_RESET_NOTHING)\n"
        "\t\t\treturn 0;\n"
        "\t\tvestara_record_denial(dev->request_queue);\n"
        "\t\tpr_warn_ratelimited(\n"
        '\t\t\t"VESTARA-EVIDENCE-PROTECT: denied SG_SCSI_RESET (val=0x%x) on %s by pid=%d comm=%s\\n",\n'
        "\t\t\tval, dev_name(&dev->sdev_gendev),\n"
        "\t\t\ttask_pid_nr(current), current->comm);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n\n"
        "\tif (scsi_autopm_get_host(shost) < 0)\n"
        "\t\treturn -EIO;\n"
    )
    if target not in text:
        raise RuntimeError("Could not locate scsi_ioctl_reset() in drivers/scsi/scsi_error.c")
    return text.replace(target, replacement, 1)


def patch_nvme_ioctl_c(text: str) -> str:
    if "VESTARA-EVIDENCE-PROTECT" in text:
        return text

    target_allowed = (
        "static bool nvme_cmd_allowed(struct nvme_ctrl *ctrl, struct nvme_ns *ns,\n"
        "\t\t\t     struct nvme_command *c, unsigned int flags,\n"
        "\t\t\t     bool open_for_write)\n"
        "{\n"
    )
    replacement_allowed = (
        "static bool vestara_nvme_ctrl_protected(struct nvme_ctrl *ctrl)\n"
        "{\n"
        "\tstruct nvme_ns *ns;\n"
        "\tint srcu_idx;\n"
        "\tbool protected = false;\n\n"
        "\tif (!ctrl)\n"
        "\t\treturn false;\n"
        "\tsrcu_idx = srcu_read_lock(&ctrl->srcu);\n"
        "\tlist_for_each_entry_srcu(ns, &ctrl->namespaces, list,\n"
        "\t\t\t\t srcu_read_lock_held(&ctrl->srcu)) {\n"
        "\t\tif (ns->disk && disk_evidence_protected(ns->disk)) {\n"
        "\t\t\tprotected = true;\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t}\n"
        "\tsrcu_read_unlock(&ctrl->srcu, srcu_idx);\n"
        "\treturn protected;\n"
        "}\n\n"
        "static bool nvme_cmd_allowed(struct nvme_ctrl *ctrl, struct nvme_ns *ns,\n"
        "\t\t\t     struct nvme_command *c, unsigned int flags,\n"
        "\t\t\t     bool open_for_write)\n"
        "{\n"
        "\tif ((ns && ns->disk && disk_evidence_protected(ns->disk)) ||\n"
        "\t    vestara_nvme_ctrl_protected(ctrl)) {\n"
        "\t\tif (nvme_is_write(c)) {\n"
        '\t\t\tpr_warn_ratelimited("VESTARA-EVIDENCE-PROTECT: denied NVMe write passthrough opcode 0x%02x by pid=%d comm=%s\\n",\n'
        "\t\t\t\t\t    c->common.opcode, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn false;\n"
        "\t\t}\n"
        "\t\tif (!ns) {\n"
        "\t\t\tif (c->common.opcode != nvme_admin_identify &&\n"
        "\t\t\t    c->common.opcode != nvme_admin_get_log_page &&\n"
        "\t\t\t    c->common.opcode != nvme_admin_get_features) {\n"
        '\t\t\t\tpr_warn_ratelimited("VESTARA-EVIDENCE-PROTECT: denied NVMe admin passthrough opcode 0x%02x on protected controller by pid=%d comm=%s\\n",\n'
        "\t\t\t\t\t\t    c->common.opcode, task_pid_nr(current), current->comm);\n"
        "\t\t\t\treturn false;\n"
        "\t\t\t}\n"
        "\t\t} else if (c->common.opcode != nvme_cmd_read) {\n"
        '\t\t\tpr_warn_ratelimited("VESTARA-EVIDENCE-PROTECT: denied NVMe I/O passthrough opcode 0x%02x on protected disk %s by pid=%d comm=%s\\n",\n'
        "\t\t\t\t\t    c->common.opcode, ns->disk->disk_name,\n"
        "\t\t\t\t\t    task_pid_nr(current), current->comm);\n"
        "\t\t\treturn false;\n"
        "\t\t}\n"
        "\t}\n"
    )
    if target_allowed not in text:
        raise RuntimeError("Could not locate nvme_cmd_allowed in drivers/nvme/host/ioctl.c")
    return text.replace(target_allowed, replacement_allowed, 1)


def main() -> int:
    if len(sys.argv) < 3:
        print(
            f"Usage: {sys.argv[0]} <linux-src-dir> <output-patch-path>",
            file=sys.stderr,
        )
        return 1

    src_dir = Path(sys.argv[1]).resolve()
    patch_out = Path(sys.argv[2]).resolve()

    targets = [
        ("include/linux/blkdev.h", patch_blkdev_h),
        ("include/scsi/sg.h", patch_scsi_sg_h),
        ("block/blk-core.c", patch_blk_core_c),
        ("block/blk-mq-debugfs.c", patch_blk_mq_debugfs_c),
        ("block/ioctl.c", patch_ioctl_c),
        ("block/genhd.c", patch_genhd_c),
        ("drivers/scsi/scsi_ioctl.c", patch_scsi_ioctl_c),
        ("drivers/scsi/sg.c", patch_sg_c),
        ("drivers/scsi/scsi_bsg.c", patch_scsi_bsg_c),
        ("drivers/scsi/scsi_error.c", patch_scsi_error_c),
        ("drivers/nvme/host/ioctl.c", patch_nvme_ioctl_c),
    ]

    header_lines = [
        "From: Abdul Haadi <haadi.baloch.2004@gmail.com>\n",
        "Subject: [PATCH] block,scsi,nvme: VESTARA Evidence Device Protection (v0.2.0 F2)\n",
        "SPDX-License-Identifier: GPL-2.0-only\n",
        "\n",
        "Adds session-latched Evidence Device Protection (GD_EVIDENCE_PROTECTED /\n",
        "QUEUE_FLAG_VESTARA_PROTECTED) exposed at /sys/block/<disk>/vestara_protected,\n",
        "/sys/block/<disk>/vestara_denied_count, and module param\n",
        "/sys/module/block/parameters/autoprotect. Once set to 1:\n",
        "  - get_disk_ro() and bdev_read_only() return 1 for the disk and all partitions,\n",
        "    and BD_READ_ONLY is propagated across disk->part_tbl\n",
        "  - device_add_disk() inherits QUEUE_FLAG_VESTARA_PROTECTED across sd unbind/rebind\n",
        "  - BLKROSET(0), set_disk_ro(0), and sysfs unlock attempts are rejected (-EPERM)\n",
        "  - BLKDISCARD, BLKSECDISCARD, BLKZEROOUT, BLK*ZONE, and BLKPG are rejected (-EPERM)\n",
        "  - Strict 14-opcode read-only SCSI CDB & transfer validator enforced with pre-copy\n",
        "    CDB length bounds across /dev/sdX, /dev/srX, /dev/sgX (v2/v3), and /dev/bsg/* (v4)\n",
        "  - Legacy SCSI_IOCTL_*, HDIO_DRIVE_*, CDROM_SEND_PACKET, and all 21 Category A-D\n",
        "    optical ioctls denied (native & 32-bit compat); Category E preserved on /dev/srX\n",
        "  - SG_SCSI_RESET returns 0 immediately on NOTHING and denies all other values (-EPERM)\n",
        "  - NVMe passthrough write/destructive commands rejected across block and char paths\n",
        "  - bio_check_ro() actively fails write bios in submit_bio_noacct() with -EIO\n",
        "---\n",
    ]
    diff_chunks: list[str] = list(header_lines)

    for rel_path, transform in targets:
        file_path = src_dir / rel_path
        orig_backup = src_dir / f"{rel_path}.orig_vestara"
        if not file_path.is_file():
            raise FileNotFoundError(f"Missing kernel source file: {file_path}")
        if not orig_backup.is_file():
            shutil.copyfile(file_path, orig_backup)

        orig_text = orig_backup.read_text(encoding="utf-8")
        new_text = transform(orig_text)
        current_text = file_path.read_text(encoding="utf-8")
        if current_text != new_text:
            file_path.write_text(new_text, encoding="utf-8")
            print(f"    Updated {rel_path}")
        else:
            print(f"    Unchanged {rel_path} (preserving timestamp)")

        diff = difflib.unified_diff(
            orig_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=3,
        )
        diff_chunks.extend(diff)

    patch_out.parent.mkdir(parents=True, exist_ok=True)
    patch_out.write_text("".join(diff_chunks), encoding="utf-8", newline="\n")
    series_file = patch_out.parent / "series"
    desired_series = f"{patch_out.name}\n"
    if not series_file.is_file() or series_file.read_text(encoding="utf-8") != desired_series:
        series_file.write_text(desired_series, encoding="utf-8", newline="\n")
    print(f"==> Applied VESTARA kernel patch and wrote {patch_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
