#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Inspect the block-layer read-only interfaces in the extracted Debian 6.12
# kernel tree so the Evidence Device Protection patch is designed against the
# exact kernel source rather than memory.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=/dev/null
source "${KERNEL_DIR}/VERSION"

TREE="${KERNEL_DIR}/src/linux-${UPSTREAM_VERSION}"
if [[ ! -d "${TREE}" ]]; then
    "${SCRIPT_DIR}/fetch-source.sh"
fi

echo "===== VESTARA 6.12 BLOCK-LAYER INTERFACE INSPECTION (${DEBIAN_SOURCE_VERSION}) ====="

section() {
    printf '\n--- %s ---\n' "$1"
}

section "1. include/linux/blkdev.h: gendisk & block_device structures / flags"
grep -n -C 25 "GD_READ_ONLY" "${TREE}/include/linux/blkdev.h" || true

section "2. block/bdev.c: bdev_read_only & set_disk_ro"
grep -n -C 25 "bdev_read_only" "${TREE}/block/bdev.c" "${TREE}/block/genhd.c" 2>/dev/null || true

section "3. block/ioctl.c: BLKROSET / blkdev_roset"
grep -n -C 25 "BLKROSET" "${TREE}/block/ioctl.c" || true

section "4. block/blk-core.c: bio_check_ro & submit_bio_noacct"
grep -n -C 30 "bio_check_ro" "${TREE}/block/blk-core.c" || true

section "5. block/genhd.c: disk_ro_show & sysfs attributes"
grep -n -C 30 "disk_ro_show" "${TREE}/block/genhd.c" || true

section "6. block/partitions/core.c: partition read-only policy"
grep -n -C 20 "bdev_set_flag.*BD_READ_ONLY\|GD_READ_ONLY" "${TREE}/block/partitions/core.c" "${TREE}/block/bdev.c" 2>/dev/null || true

echo "===== END OF INSPECTION ====="
