#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply the VESTARA Evidence Device Protection patch to linux-6.12.x and emit
`kernel/patches/0001-block-evidence-device-protection.patch`.

Idempotent: safe to run on an already-patched tree. Keeps `.orig_vestara`
backups of the four modified files so a clean unified diff can always be
regenerated.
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
    if "VESTARA-EVIDENCE-PROTECT" in text:
        return text

    # 1. Guard BLKROSET in blkdev_roset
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

    # 2. Guard BLKDISCARD / BLKSECDISCARD / BLKZEROOUT in blkdev_common_ioctl
    target_cases = (
        "\tcase BLKDISCARD:\n"
        "\t\treturn blk_ioctl_discard(bdev, mode, arg);\n"
        "\tcase BLKSECDISCARD:\n"
        "\t\treturn blk_ioctl_secure_erase(bdev, mode, argp);\n"
        "\tcase BLKZEROOUT:\n"
        "\t\treturn blk_ioctl_zeroout(bdev, mode, arg);\n"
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
    )
    if target_cases not in text:
        raise RuntimeError("Could not locate BLKDISCARD/BLKZEROOUT cases in block/ioctl.c")
    return text.replace(target_cases, replacement_cases, 1)


def patch_genhd_c(text: str) -> str:
    if "vestara_protected_show" in text:
        return text

    # 1. Guard set_disk_ro against clearing read-only on a protected disk
    target_set_ro = "void set_disk_ro(struct gendisk *disk, bool read_only)\n{\n"
    replacement_set_ro = (
        "void set_disk_ro(struct gendisk *disk, bool read_only)\n"
        "{\n"
        "\tif (!read_only && disk_evidence_protected(disk)) {\n"
        '\t\tpr_warn("VESTARA-EVIDENCE-PROTECT: denied set_disk_ro(0) on protected disk %s\\n",\n'
        "\t\t\tdisk->disk_name);\n"
        "\t\treturn;\n"
        "\t}\n"
    )
    if target_set_ro not in text:
        raise RuntimeError("Could not locate set_disk_ro in block/genhd.c")
    text = text.replace(target_set_ro, replacement_set_ro, 1)

    # 2. Add sysfs show/store functions right after disk_ro_show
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
        + "\tif (!test_and_set_bit(GD_EVIDENCE_PROTECTED, &disk->state)) {\n"
        + "\t\tset_bit(GD_READ_ONLY, &disk->state);\n"
        + "\t\tbdev_set_flag(disk->part0, BD_READ_ONLY);\n"
        + '\t\tpr_info("VESTARA-EVIDENCE-PROTECT: disk %s locked read-only for session by pid=%d comm=%s\\n",\n'
        + "\t\t\tdisk->disk_name, task_pid_nr(current), current->comm);\n"
        + "\t}\n"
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

    # 4. Register &dev_attr_vestara_protected.attr in disk_static_attrs
    target_list = "\t&dev_attr_ro.attr,\n"
    replacement_list = (
        "\t&dev_attr_ro.attr,\n"
        "\t&dev_attr_vestara_protected.attr,\n"
    )
    if target_list not in text:
        raise RuntimeError("Could not locate &dev_attr_ro.attr in block/genhd.c")
    return text.replace(target_list, replacement_list, 1)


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
    ]

    header_lines = [
        "From: Abdul Haadi <haadi.baloch.2004@gmail.com>\n",
        "Subject: [PATCH] block: add VESTARA irreversible Evidence Device Protection\n",
        "SPDX-License-Identifier: GPL-2.0-only\n",
        "\n",
        "Adds a one-way per-session evidence protection latch (GD_EVIDENCE_PROTECTED)\n",
        "exposed at /sys/block/<disk>/vestara_protected. Once set to 1:\n",
        "  - get_disk_ro() and bdev_read_only() return 1 for the disk and all partitions\n",
        "  - BLKROSET(0), set_disk_ro(0), and sysfs unlock attempts are rejected (-EPERM)\n",
        "    and logged with VESTARA-EVIDENCE-PROTECT\n",
        "  - BLKDISCARD, BLKSECDISCARD, and BLKZEROOUT are rejected (-EPERM)\n",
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
        file_path.write_text(new_text, encoding="utf-8")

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
