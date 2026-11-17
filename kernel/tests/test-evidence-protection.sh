#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# In-VM verification test for the VESTARA Evidence Device Protection kernel patch
# (v0.1.1 F1 passthrough + F2 partition + autoprotect verification).
# Must be run under the booted `-vestara` kernel with sudo/root privileges.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/vestara-ktest.XXXXXX)"
LOOP_DEV=""
LOOP_DEV2=""

cleanup() {
    sudo sh -c "echo N > /sys/module/block/parameters/autoprotect" 2>/dev/null || true
    if [[ -n "${LOOP_DEV}" ]]; then
        sudo losetup -d "${LOOP_DEV}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${LOOP_DEV2}" ]]; then
        sudo losetup -d "${LOOP_DEV2}" >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> Running kernel: $(uname -r)"
cc -O2 -Wall -Wextra "${SCRIPT_DIR}/ro_bypass_tester.c" -o "${WORK_DIR}/ro_bypass_tester"

IMG="${WORK_DIR}/evidence.img"
dd if=/dev/urandom of="${IMG}" bs=1M count=8 status=none
# Create a partition table (1 partition from sector 2048 to end) on the synthetic disk
printf 'label: dos\n2048,,L\n' | /sbin/sfdisk --quiet "${IMG}"

BEFORE_SHA="$(sha256sum "${IMG}" | awk '{print $1}')"
echo "==> Created 8 MiB partitioned synthetic evidence disk (SHA-256: ${BEFORE_SHA})"

LOOP_DEV="$(sudo losetup -P --find --show "${IMG}")"
LOOP_NAME="$(basename "${LOOP_DEV}")"
PART_DEV="${LOOP_DEV}p1"
PART_NAME="${LOOP_NAME}p1"
echo "==> Attached partitioned loop device: ${LOOP_DEV} (partition: ${PART_DEV})"

SYSFS_PROT="/sys/block/${LOOP_NAME}/vestara_protected"
if [[ ! -f "${SYSFS_PROT}" ]]; then
    echo "ERROR: ${SYSFS_PROT} does not exist. Boot into the custom -vestara kernel first." >&2
    exit 1
fi

echo "==> Designating ${LOOP_DEV} as protected evidence via vestara CLI"
sudo env VESTARA_ALLOW_TEST_CRYPTO=1 PYTHONPATH="${REPO_ROOT}/vestara/src" \
    python3 -m vestara.cli.main evidence protect "${LOOP_DEV}"

echo "==> Verifying F2 partition protection status on ${PART_DEV}"
sudo env VESTARA_ALLOW_TEST_CRYPTO=1 PYTHONPATH="${REPO_ROOT}/vestara/src" \
    python3 -m vestara.cli.main evidence check-protection "${PART_DEV}"

echo "==> Testing root bypass & passthrough attempts on whole disk (${LOOP_DEV})"
sudo "${WORK_DIR}/ro_bypass_tester" "${LOOP_DEV}"

echo "==> Testing root bypass & passthrough attempts on partition (${PART_DEV})"
sudo "${WORK_DIR}/ro_bypass_tester" "${PART_DEV}"

echo "==> Testing sysfs unlock attempt (writing 0 to ${SYSFS_PROT})"
if sudo sh -c "echo 0 > '${SYSFS_PROT}'" 2>/dev/null; then
    echo "FAIL: writing 0 to ${SYSFS_PROT} succeeded!" >&2
    exit 1
else
    echo "PASS: writing 0 to ${SYSFS_PROT} was rejected (-EPERM)"
fi

echo "==> Testing direct dd write attempts to ${LOOP_DEV} and ${PART_DEV}"
if sudo dd if=/dev/zero of="${LOOP_DEV}" bs=512 count=1 status=none 2>/dev/null; then
    echo "FAIL: dd write to ${LOOP_DEV} succeeded!" >&2
    exit 1
else
    echo "PASS: dd write to ${LOOP_DEV} was rejected"
fi
if sudo dd if=/dev/zero of="${PART_DEV}" bs=512 count=1 status=none 2>/dev/null; then
    echo "FAIL: dd write to ${PART_DEV} succeeded!" >&2
    exit 1
else
    echo "PASS: dd write to ${PART_DEV} was rejected"
fi

if [[ -f /sys/module/block/parameters/autoprotect ]]; then
    echo "==> Testing kernel-enforced hotplug/attach auto-protection (block.autoprotect=1)"
    sudo sh -c "echo Y > /sys/module/block/parameters/autoprotect"
    IMG2="${WORK_DIR}/hotplug.img"
    dd if=/dev/urandom of="${IMG2}" bs=1M count=2 status=none
    LOOP_DEV2="$(sudo losetup --find --show "${IMG2}")"
    LOOP_NAME2="$(basename "${LOOP_DEV2}")"
    sudo sh -c "echo N > /sys/module/block/parameters/autoprotect"
    AUTO_LOCKED="$(cat "/sys/block/${LOOP_NAME2}/vestara_protected")"
    AUTO_RO="$(cat "/sys/block/${LOOP_NAME2}/ro")"
    if [[ "${AUTO_LOCKED}" != "1" || "${AUTO_RO}" != "1" ]]; then
        echo "FAIL: Kernel autoprotect did not lock ${LOOP_DEV2} on attach (vestara_protected=${AUTO_LOCKED}, ro=${AUTO_RO})" >&2
        exit 1
    fi
    echo "PASS: Kernel autoprotect automatically locked ${LOOP_DEV2} on attach (vestara_protected=1, ro=1)"
    sudo losetup -d "${LOOP_DEV2}"
    LOOP_DEV2=""
fi

sudo losetup -d "${LOOP_DEV}"
LOOP_DEV=""

AFTER_SHA="$(sha256sum "${IMG}" | awk '{print $1}')"
echo "==> Post-attack SHA-256: ${AFTER_SHA}"
if [[ "${BEFORE_SHA}" != "${AFTER_SHA}" ]]; then
    echo "FAIL: Evidence image hash changed!" >&2
    exit 1
fi
echo "PASS: Partitioned evidence image SHA-256 is 100% identical before and after all root bypass attempts."

echo ""
echo "==> Recent VESTARA-EVIDENCE-PROTECT kernel log entries:"
sudo dmesg | grep "VESTARA-EVIDENCE-PROTECT" | tail -n 20
