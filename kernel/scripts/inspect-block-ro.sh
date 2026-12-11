#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Inspect the block-layer, partition, and SCSI/SG/BSG/Optical/NVMe passthrough
# interfaces in the extracted Debian 6.12 kernel tree so the Evidence Device
# Protection patch (including F2 SCSI/BSG/Optical hardening) is verified against
# the exact pinned kernel source rather than memory.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=/dev/null
source "${KERNEL_DIR}/VERSION"

TREE="${KERNEL_DIR}/src/linux-${UPSTREAM_VERSION}"
if [[ ! -d "${TREE}" ]]; then
    "${SCRIPT_DIR}/fetch-source.sh"
fi

echo "===== VESTARA 6.12 PASSTHROUGH & PARTITION INTERFACE INSPECTION (${DEBIAN_SOURCE_VERSION}) ====="

section() {
    printf '\n--- %s ---\n' "$1"
}

section "1. include/linux/blkdev.h: queue_flags & QUEUE_FLAG_* enum"
sed -n '455,470p' "${TREE}/include/linux/blkdev.h" | nl -ba -v 455
echo "---"
sed -n '595,625p' "${TREE}/include/linux/blkdev.h" | nl -ba -v 595

section "2. block/blk-mq-debugfs.c: blk_queue_flag_name[]"
sed -n '80,110p' "${TREE}/block/blk-mq-debugfs.c" | nl -ba -v 80

section "3. include/scsi/sg.h: SG_DXFER_* & kernel-internal tail"
sed -n '95,120p' "${TREE}/include/scsi/sg.h" | nl -ba -v 95
echo "---"
tail -n 30 "${TREE}/include/scsi/sg.h"

section "4. block/partitions/core.c: part_ro_show & add_partition"
grep -n -C 25 "part_ro_show\|DEVICE_ATTR.*ro\|bdev_set_flag" "${TREE}/block/partitions/core.c" || true

section "5. block/ioctl.c: blkdev_common_ioctl, blkdev_ioctl & compat_blkdev_ioctl"
sed -n '560,760p' "${TREE}/block/ioctl.c" | nl -ba -v 560

section "6. drivers/scsi/scsi_ioctl.c: scsi_fill_sghdr_rq, sg_io, scsi_cdrom_send_packet, scsi_ioctl"
grep -n -C 25 "scsi_fill_sghdr_rq\|static int sg_io(\|scsi_cdrom_send_packet\|int scsi_ioctl(\|int sg_scsi_ioctl(" "${TREE}/drivers/scsi/scsi_ioctl.c" || true

section "7. drivers/scsi/sg.c: sg_write, sg_new_write & sg_common_write"
sed -n '660,835p' "${TREE}/drivers/scsi/sg.c" | nl -ba -v 660

section "8. drivers/scsi/scsi_bsg.c & block/bsg.c: scsi_bsg_sg_io_fn & bsg_ioctl"
nl -ba "${TREE}/drivers/scsi/scsi_bsg.c"
echo "---"
sed -n '100,170p' "${TREE}/block/bsg.c" | nl -ba -v 100

section "9. drivers/scsi/scsi_error.c: scsi_ioctl_reset"
sed -n '2488,2595p' "${TREE}/drivers/scsi/scsi_error.c" | nl -ba -v 2488

section "10. drivers/nvme/host/ioctl.c: nvme_bdev_ioctl, nvme_user_cmd, nvme_user_cmd64, nvme_dev_ioctl"
grep -n -C 25 "nvme_bdev_ioctl\|nvme_user_cmd(\|nvme_user_cmd64(\|nvme_dev_ioctl(" "${TREE}/drivers/nvme/host/ioctl.c" || true

section "11. block/genhd.c: device_add_disk & set_disk_ro"
sed -n '415,570p' "${TREE}/block/genhd.c" | nl -ba -v 415
echo "---"
sed -n '1480,1540p' "${TREE}/block/genhd.c" | nl -ba -v 1480

echo "===== END OF INSPECTION ====="
