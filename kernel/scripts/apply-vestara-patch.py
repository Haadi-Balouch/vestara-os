#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply the VESTARA Evidence Device Protection patch (v0.1.1 F1+F2 hardened)
to linux-6.12.x and emit `kernel/patches/0001-block-evidence-device-protection.patch`.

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
    if "GD_EVIDENCE_PROTECTED" in text:
        return text

    target_flags = "#define GD_OWNS_QUEUE\t\t\t6\n"
    replacement_flags = (
        "#define GD_OWNS_QUEUE\t\t\t6\n"
        "#define GD_EVIDENCE_PROTECTED\t\t7\n"
    )
    if target_flags not in text:
        raise RuntimeError("Could not locate GD_OWNS_QUEUE in include/linux/blkdev.h")
    text = text.replace(target_flags, replacement_flags, 1)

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
    if "vestara_check_bdev_passthrough_ro" in text:
        return text

    # 1. Include <scsi/sg.h> and add passthrough helper at top of block/ioctl.c
    target_inc = "#include <linux/blktrace_api.h>\n"
    replacement_inc = (
        "#include <linux/blktrace_api.h>\n"
        "#include <scsi/sg.h>\n\n"
        "static bool vestara_bdev_cdb_read_safe(unsigned char opcode)\n"
        "{\n"
        "\tswitch (opcode) {\n"
        "\tcase 0x00: /* TEST_UNIT_READY */\n"
        "\tcase 0x03: /* REQUEST_SENSE */\n"
        "\tcase 0x08: /* READ_6 */\n"
        "\tcase 0x12: /* INQUIRY */\n"
        "\tcase 0x1a: /* MODE_SENSE */\n"
        "\tcase 0x25: /* READ_CAPACITY */\n"
        "\tcase 0x28: /* READ_10 */\n"
        "\tcase 0x2f: /* VERIFY_10 */\n"
        "\tcase 0x3c: /* READ_BUFFER */\n"
        "\tcase 0x43: /* READ_TOC */\n"
        "\tcase 0x4d: /* LOG_SENSE */\n"
        "\tcase 0x5a: /* MODE_SENSE_10 */\n"
        "\tcase 0x88: /* READ_16 */\n"
        "\tcase 0x8f: /* VERIFY_16 */\n"
        "\tcase 0x9e: /* SERVICE_ACTION_IN_16 */\n"
        "\tcase 0xa0: /* REPORT_LUNS */\n"
        "\tcase 0xa8: /* READ_12 */\n"
        "\t\treturn true;\n"
        "\tdefault:\n"
        "\t\treturn false;\n"
        "\t}\n"
        "}\n\n"
        "static int vestara_check_bdev_passthrough_ro(struct block_device *bdev,\n"
        "\t\t\t\t\t     unsigned int cmd,\n"
        "\t\t\t\t\t     void __user *argp)\n"
        "{\n"
        "\tif (cmd == SG_IO) {\n"
        "\t\tstruct sg_io_hdr hdr;\n"
        "\t\tunsigned char cdb0 = 0xff;\n\n"
        "\t\tif (!argp)\n"
        "\t\t\treturn -EINVAL;\n"
        "\t\tif (copy_from_user(&hdr, argp, sizeof(hdr)))\n"
        "\t\t\treturn -EFAULT;\n"
        "\t\tif (hdr.dxfer_len > 0 && hdr.dxfer_direction == SG_DXFER_TO_DEV) {\n"
        '\t\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied SG_IO write transfer (TO_DEV) on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\tbdev, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\tif (!hdr.cmdp || hdr.cmd_len < 6 ||\n"
        "\t\t    copy_from_user(&cdb0, hdr.cmdp, 1))\n"
        "\t\t\treturn -EFAULT;\n"
        "\t\tif (!vestara_bdev_cdb_read_safe(cdb0)) {\n"
        '\t\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied SG_IO CDB 0x%02x on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\t\tcdb0, bdev, task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t\treturn 0;\n"
        "\t}\n"
        "\tif (cmd == 1 /* SCSI_IOCTL_SEND_COMMAND */ ||\n"
        "\t    cmd == 0x031f /* HDIO_DRIVE_CMD */ ||\n"
        "\t    cmd == 0x031e /* HDIO_DRIVE_TASK */ ||\n"
        "\t    cmd == 0x031d /* HDIO_DRIVE_TASKFILE */) {\n"
        '\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied raw passthrough ioctl 0x%x on %pg by pid=%d comm=%s\\n",\n'
        "\t\t\tcmd, bdev, task_pid_nr(current), current->comm);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
        "\treturn 0;\n"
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

    # 3. Guard BLKDISCARD / BLKSECDISCARD / BLKZEROOUT / BLK*ZONE / IOC_PR_* in blkdev_common_ioctl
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

    # 4. Guard BLKPG and driver fops->ioctl passthrough in blkdev_ioctl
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
    return text.replace(target_fops, replacement_fops, 1)


def patch_genhd_c(text: str) -> str:
    if "vestara_lock_disk_protected" in text:
        return text

    # 1. Hook device_add_disk for vestara_autoprotect before device_add(ddev)
    target_add_disk = (
        "\tif (!(disk->flags & GENHD_FL_HIDDEN))\n"
        "\t\tddev->devt = MKDEV(disk->major, disk->first_minor);\n"
        "\tret = device_add(ddev);\n"
    )
    replacement_add_disk = (
        "\tif (!(disk->flags & GENHD_FL_HIDDEN))\n"
        "\t\tddev->devt = MKDEV(disk->major, disk->first_minor);\n"
        "\tif (disk_evidence_protected(disk) && disk->queue)\n"
        "\t\tset_bit(28, &disk->queue->queue_flags);\n"
        "\tret = device_add(ddev);\n"
    )
    if target_add_disk not in text:
        raise RuntimeError("Could not locate device_add(ddev) in block/genhd.c")
    text = text.replace(target_add_disk, replacement_add_disk, 1)

    # 2. Add vestara_autoprotect module param, vestara_lock_disk_protected (propagating BD_READ_ONLY
    #    to all partitions in disk->part_tbl for F2), and sysfs show/store functions right after disk_ro_show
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
        + "\t\tset_bit(28, &disk->queue->queue_flags);\n"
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
        + "}\n"
    )
    if target_ro_show not in text:
        raise RuntimeError("Could not locate disk_ro_show in block/genhd.c")
    text = text.replace(target_ro_show, replacement_ro_show, 1)

    # 3. Declare DEVICE_ATTR(vestara_protected, ...)
    target_attr = "static DEVICE_ATTR(ro, 0444, disk_ro_show, NULL);\n"
    replacement_attr = (
        target_attr
        + "static DEVICE_ATTR(vestara_protected, 0644, vestara_protected_show, vestara_protected_store);\n"
    )
    if target_attr not in text:
        raise RuntimeError("Could not locate DEVICE_ATTR(ro) in block/genhd.c")
    text = text.replace(target_attr, replacement_attr, 1)

    # 4. Register &dev_attr_vestara_protected.attr in disk_attrs
    target_list = "\t&dev_attr_ro.attr,\n"
    replacement_list = (
        "\t&dev_attr_ro.attr,\n"
        "\t&dev_attr_vestara_protected.attr,\n"
    )
    if target_list not in text:
        raise RuntimeError("Could not locate &dev_attr_ro.attr in block/genhd.c")
    text = text.replace(target_list, replacement_list, 1)

    # 5. Guard set_disk_ro against clearing read-only on a protected disk, and support vestara_autoprotect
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

    # 1. Add vestara_scsi_cdb_read_safe helper right before scsi_fill_sghdr_rq
    target_fill = (
        "static int scsi_fill_sghdr_rq(struct scsi_device *sdev, struct request *rq,\n"
        "\t\tstruct sg_io_hdr *hdr, bool open_for_write)\n"
        "{\n"
        "\tstruct scsi_cmnd *scmd = blk_mq_rq_to_pdu(rq);\n\n"
        "\tif (hdr->cmd_len < 6)\n"
        "\t\treturn -EMSGSIZE;\n"
        "\tif (copy_from_user(scmd->cmnd, hdr->cmdp, hdr->cmd_len))\n"
        "\t\treturn -EFAULT;\n"
        "\tif (!scsi_cmd_allowed(scmd->cmnd, open_for_write))\n"
        "\t\treturn -EPERM;\n"
    )
    replacement_fill = (
        "static bool vestara_scsi_cdb_read_safe(unsigned char opcode)\n"
        "{\n"
        "\tswitch (opcode) {\n"
        "\tcase TEST_UNIT_READY:\n"
        "\tcase REQUEST_SENSE:\n"
        "\tcase READ_6:\n"
        "\tcase READ_10:\n"
        "\tcase READ_12:\n"
        "\tcase READ_16:\n"
        "\tcase READ_BUFFER:\n"
        "\tcase READ_DEFECT_DATA:\n"
        "\tcase READ_CAPACITY:\n"
        "\tcase INQUIRY:\n"
        "\tcase MODE_SENSE:\n"
        "\tcase MODE_SENSE_10:\n"
        "\tcase LOG_SENSE:\n"
        "\tcase GPCMD_VERIFY_10:\n"
        "\tcase VERIFY_16:\n"
        "\tcase REPORT_LUNS:\n"
        "\tcase SERVICE_ACTION_IN_16:\n"
        "\tcase RECEIVE_DIAGNOSTIC:\n"
        "\tcase ZBC_IN:\n"
        "\t\treturn true;\n"
        "\tdefault:\n"
        "\t\treturn false;\n"
        "\t}\n"
        "}\n\n"
        "static int scsi_fill_sghdr_rq(struct scsi_device *sdev, struct request *rq,\n"
        "\t\tstruct sg_io_hdr *hdr, bool open_for_write)\n"
        "{\n"
        "\tstruct scsi_cmnd *scmd = blk_mq_rq_to_pdu(rq);\n\n"
        "\tif (hdr->cmd_len < 6)\n"
        "\t\treturn -EMSGSIZE;\n"
        "\tif (copy_from_user(scmd->cmnd, hdr->cmdp, hdr->cmd_len))\n"
        "\t\treturn -EFAULT;\n"
        "\tif (sdev->request_queue && test_bit(28, &sdev->request_queue->queue_flags)) {\n"
        "\t\tif ((hdr->dxfer_len > 0 && hdr->dxfer_direction == SG_DXFER_TO_DEV) ||\n"
        "\t\t    !vestara_scsi_cdb_read_safe(scmd->cmnd[0])) {\n"
        '\t\t\tpr_warn_ratelimited("VESTARA-EVIDENCE-PROTECT: denied SCSI SG_IO CDB 0x%02x by pid=%d comm=%s\\n",\n'
        "\t\t\t\t\t    scmd->cmnd[0], task_pid_nr(current), current->comm);\n"
        "\t\t\treturn -EPERM;\n"
        "\t\t}\n"
        "\t}\n"
        "\tif (!scsi_cmd_allowed(scmd->cmnd, open_for_write))\n"
        "\t\treturn -EPERM;\n"
    )
    if target_fill not in text:
        raise RuntimeError("Could not locate scsi_fill_sghdr_rq in drivers/scsi/scsi_ioctl.c")
    text = text.replace(target_fill, replacement_fill, 1)

    # 2. Guard sg_scsi_ioctl (legacy SCSI_IOCTL_SEND_COMMAND)
    target_sg_scsi = (
        "\tif (get_user(opcode, &sic->data[0]))\n"
        "\t\treturn -EFAULT;\n"
    )
    replacement_sg_scsi = (
        "\tif (get_user(opcode, &sic->data[0]))\n"
        "\t\treturn -EFAULT;\n"
        "\tif (q && test_bit(28, &q->queue_flags) &&\n"
        "\t    (in_len > 0 || !vestara_scsi_cdb_read_safe(opcode))) {\n"
        '\t\tpr_warn_ratelimited("VESTARA-EVIDENCE-PROTECT: denied SCSI_IOCTL_SEND_COMMAND CDB 0x%02x by pid=%d comm=%s\\n",\n'
        "\t\t\t\t    opcode, task_pid_nr(current), current->comm);\n"
        "\t\treturn -EPERM;\n"
        "\t}\n"
    )
    if target_sg_scsi not in text:
        raise RuntimeError("Could not locate sg_scsi_ioctl opcode check in drivers/scsi/scsi_ioctl.c")
    return text.replace(target_sg_scsi, replacement_sg_scsi, 1)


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
        ("block/blk-core.c", patch_blk_core_c),
        ("block/ioctl.c", patch_ioctl_c),
        ("block/genhd.c", patch_genhd_c),
        ("drivers/scsi/scsi_ioctl.c", patch_scsi_ioctl_c),
        ("drivers/nvme/host/ioctl.c", patch_nvme_ioctl_c),
    ]

    header_lines = [
        "From: Abdul Haadi <haadi.baloch.2004@gmail.com>\n",
        "Subject: [PATCH] block,scsi,nvme: VESTARA Evidence Device Protection (v0.1.1 F1+F2)\n",
        "SPDX-License-Identifier: GPL-2.0-only\n",
        "\n",
        "Adds session-latched Evidence Device Protection (GD_EVIDENCE_PROTECTED)\n",
        "exposed at /sys/block/<disk>/vestara_protected and module param\n",
        "/sys/module/block/parameters/autoprotect. Once set to 1:\n",
        "  - get_disk_ro() and bdev_read_only() return 1 for the disk and all partitions,\n",
        "    and BD_READ_ONLY is propagated across disk->part_tbl (F2)\n",
        "  - BLKROSET(0), set_disk_ro(0), and sysfs unlock attempts are rejected (-EPERM)\n",
        "  - BLKDISCARD, BLKSECDISCARD, BLKZEROOUT, BLK*ZONE, and BLKPG are rejected (-EPERM)\n",
        "  - SG_IO, SCSI_IOCTL_SEND_COMMAND, HDIO_DRIVE_*, and NVMe passthrough write\n",
        "    and destructive commands are rejected across block and char paths (F1)\n",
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
    patch_out.write_text("".join(diff_chunks), encoding="utf-8")
    series_file = patch_out.parent / "series"
    series_file.write_text(f"{patch_out.name}\n", encoding="utf-8")
    print(f"==> Applied VESTARA kernel patch and wrote {patch_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
