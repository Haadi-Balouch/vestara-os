#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Inspect the block-layer, partition, and SCSI/NVMe passthrough interfaces in
# the extracted Debian 6.12 kernel tree so the Evidence Device Protection patch
# (including F1 passthrough and F2 partition hardening) is designed against the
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

echo "===== VESTARA 6.12 PASSTHROUGH & PARTITION INTERFACE INSPECTION (${DEBIAN_SOURCE_VERSION}) ====="

section() {
    printf '\n--- %s ---\n' "$1"
}

section "1. block/partitions/core.c: part_ro_show & add_partition"
grep -n -C 25 "part_ro_show\|DEVICE_ATTR.*ro\|bdev_set_flag" "${TREE}/block/partitions/core.c" || true

section "2. block/ioctl.c: blkdev_common_ioctl & blkdev_ioctl (lines 560-720)"
sed -n '560,720p' "${TREE}/block/ioctl.c" | nl -ba -v 560

section "3. drivers/scsi/scsi_ioctl.c: scsi_ioctl, sg_scsi_ioctl, scsi_cmd_ioctl"
grep -n -C 30 "int scsi_ioctl(\|int sg_scsi_ioctl(\|int scsi_cmd_ioctl(" "${TREE}/drivers/scsi/scsi_ioctl.c" || true

section "4. drivers/nvme/host/ioctl.c: nvme_bdev_ioctl, nvme_user_cmd, nvme_user_cmd64, nvme_dev_ioctl"
grep -n -C 25 "nvme_bdev_ioctl\|nvme_user_cmd(\|nvme_user_cmd64(\|nvme_dev_ioctl(" "${TREE}/drivers/nvme/host/ioctl.c" || true

section "5. block/genhd.c: device_add_disk & set_disk_ro (lines 400-560, 1480-1540)"
sed -n '400,520p' "${TREE}/block/genhd.c" | nl -ba -v 400
echo "---"
sed -n '1480,1540p' "${TREE}/block/genhd.c" | nl -ba -v 1480

echo "===== END OF INSPECTION ====="
