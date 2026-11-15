#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# In-VM verification test for the VESTARA Evidence Device Protection kernel patch.
# Must be run under the booted `-vestara` kernel with sudo/root privileges.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/vestara-ktest.XXXXXX)"
LOOP_DEV=""

cleanup() {
    if [[ -n "${LOOP_DEV}" ]]; then
        sudo losetup -d "${LOOP_DEV}" >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> Running kernel: $(uname -r)"
cc -O2 -Wall -Wextra "${SCRIPT_DIR}/ro_bypass_tester.c" -o "${WORK_DIR}/ro_bypass_tester"

IMG="${WORK_DIR}/evidence.img"
dd if=/dev/urandom of="${IMG}" bs=1M count=8 status=none
BEFORE_SHA="$(sha256sum "${IMG}" | awk '{print $1}')"
echo "==> Created 8 MiB synthetic evidence disk (SHA-256: ${BEFORE_SHA})"

LOOP_DEV="$(sudo losetup --find --show "${IMG}")"
LOOP_NAME="$(basename "${LOOP_DEV}")"
echo "==> Attached loop device: ${LOOP_DEV} (${LOOP_NAME})"

SYSFS_PROT="/sys/block/${LOOP_NAME}/vestara_protected"
if [[ ! -f "${SYSFS_PROT}" ]]; then
    echo "ERROR: ${SYSFS_PROT} does not exist. Boot into the custom -vestara kernel first." >&2
    exit 1
fi

echo "==> Designating ${LOOP_DEV} as protected evidence via vestara CLI"
sudo env PYTHONPATH="${REPO_ROOT}/vestara/src" python3 -m vestara.cli.main evidence protect "${LOOP_DEV}"

echo "==> Testing root bypass attempts on ${LOOP_DEV}"
sudo "${WORK_DIR}/ro_bypass_tester" "${LOOP_DEV}"

echo "==> Testing sysfs unlock attempt (writing 0 to ${SYSFS_PROT})"
if sudo sh -c "echo 0 > '${SYSFS_PROT}'" 2>/dev/null; then
    echo "FAIL: writing 0 to ${SYSFS_PROT} succeeded!" >&2
    exit 1
else
    echo "PASS: writing 0 to ${SYSFS_PROT} was rejected (-EPERM)"
fi

echo "==> Testing direct dd write attempt to ${LOOP_DEV}"
if sudo dd if=/dev/zero of="${LOOP_DEV}" bs=512 count=1 status=none 2>/dev/null; then
    echo "FAIL: dd write to ${LOOP_DEV} succeeded!" >&2
    exit 1
else
    echo "PASS: dd write to ${LOOP_DEV} was rejected"
fi

sudo losetup -d "${LOOP_DEV}"
LOOP_DEV=""

AFTER_SHA="$(sha256sum "${IMG}" | awk '{print $1}')"
echo "==> Post-attack SHA-256: ${AFTER_SHA}"
if [[ "${BEFORE_SHA}" != "${AFTER_SHA}" ]]; then
    echo "FAIL: Evidence image hash changed!" >&2
    exit 1
fi
echo "PASS: Evidence image SHA-256 is 100% identical before and after all root write attempts."

echo ""
echo "==> Recent VESTARA-EVIDENCE-PROTECT kernel log entries:"
sudo dmesg | grep "VESTARA-EVIDENCE-PROTECT" | tail -n 15
