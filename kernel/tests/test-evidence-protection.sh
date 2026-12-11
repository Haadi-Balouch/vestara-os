#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# In-VM verification test for the VESTARA Evidence Device Protection kernel patch
# (v0.2.0 F1 + F2: block, partition, autoprotect, SCSI /dev/sdX, /dev/sgX,
# /dev/bsg/*, /dev/srX native 64-bit & mandatory 32-bit compat verification).
# Must be run under the booted `-vestara` kernel with sudo/root privileges.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/vestara-ktest.XXXXXX)"
LOG_TSV="${WORK_DIR}/f2-structured-results.tsv"
LOOP_DEV=""
LOOP_DEV2=""
SCSI_DEBUG_LOADED=0
TMP_UDEV_RULE="/run/udev/rules.d/01-vestara-test-scsi-debug.rules"
UDEV_RULE_INSTALLED=0

cleanup() {
    sudo sh -c "echo N > /sys/module/block/parameters/autoprotect" 2>/dev/null || true
    if [[ -n "${LOOP_DEV}" ]]; then
        sudo losetup -d "${LOOP_DEV}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${LOOP_DEV2}" ]]; then
        sudo losetup -d "${LOOP_DEV2}" >/dev/null 2>&1 || true
    fi
    if [[ "${SCSI_DEBUG_LOADED}" -eq 1 ]]; then
        sudo modprobe -r scsi_debug >/dev/null 2>&1 || true
    fi
    if [[ "${UDEV_RULE_INSTALLED}" -eq 1 ]]; then
        sudo rm -f "${TMP_UDEV_RULE}" 2>/dev/null || true
        sudo udevadm control --reload 2>/dev/null || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Suppress background udev blkid/cdrom_id/udisks2 probing on the synthetic scsi_debug
# test LUN so serialized vestara_denied_count deltas are isolated from background daemons.
install_scsi_debug_udev_quiesce() {
    sudo mkdir -p /run/udev/rules.d
    sudo tee "${TMP_UDEV_RULE}" >/dev/null <<'EOF'
SUBSYSTEM=="block", ATTRS{model}=="scsi_debug*", OPTIONS+="nowatch", ENV{UDISKS_IGNORE}="1", ENV{UDEV_DISABLE_PERSISTENT_STORAGE_RULES_FLAG}="1", ENV{UDEV_DISABLE_CDROM_RULES_FLAG}="1"
EOF
    UDEV_RULE_INSTALLED=1
    sudo udevadm control --reload
}

unload_scsi_debug() {
    sudo udevadm settle 2>/dev/null || true
    if lsmod | awk '{print $1}' | grep -qx scsi_debug; then
        for _ in 1 2 3 4 5; do
            if sudo modprobe -r scsi_debug 2>/dev/null; then
                SCSI_DEBUG_LOADED=0
                sudo udevadm settle 2>/dev/null || true
                return 0
            fi
            sleep 0.5
        done
        echo "ERROR: failed to unload scsi_debug" >&2
        exit 1
    fi
    SCSI_DEBUG_LOADED=0
}

load_scsi_debug() {
    unload_scsi_debug
    sudo modprobe sg
    sudo modprobe sr_mod 2>/dev/null || true
    sudo modprobe scsi_debug "$@"
    SCSI_DEBUG_LOADED=1
    sudo udevadm settle 2>/dev/null || true
    sleep 0.3
}

# Discovers HCTL, block disk name (sdX or srX), sgX, and bsg path for the
# dedicated scsi_debug LUN, and verifies no other process holds any node open.
discover_scsi_debug_lun() {
    local kind="$1" # "disk" or "rom"
    HCTL=""
    BLK_NAME=""
    SG_NAME=""
    BSG_PATH=""

    for d in /sys/bus/scsi/devices/*:*:*:*; do
        [[ -d "${d}" ]] || continue
        local model=""
        model="$(tr -d ' \n' < "${d}/model" 2>/dev/null || true)"
        if [[ "${model}" == "scsi_debug" ]]; then
            HCTL="$(basename "${d}")"
            if [[ "${kind}" == "disk" && -d "${d}/block" ]]; then
                BLK_NAME="$(ls "${d}/block" | head -n 1)"
            elif [[ "${kind}" == "rom" && -d "${d}/block" ]]; then
                BLK_NAME="$(ls "${d}/block" | head -n 1)"
            fi
            if [[ -d "${d}/scsi_generic" ]]; then
                SG_NAME="$(ls "${d}/scsi_generic" | head -n 1)"
            fi
            if [[ -c "/dev/bsg/${HCTL}" ]]; then
                BSG_PATH="/dev/bsg/${HCTL}"
            fi
            break
        fi
    done

    if [[ -z "${HCTL}" || -z "${BLK_NAME}" || -z "${SG_NAME}" ]]; then
        echo "ERROR: failed to discover scsi_debug (${kind}) device nodes (HCTL=${HCTL} BLK=${BLK_NAME} SG=${SG_NAME})" >&2
        exit 1
    fi
    if [[ "${kind}" == "disk" && -z "${BSG_PATH}" ]]; then
        echo "ERROR: /dev/bsg/${HCTL} missing (CONFIG_BLK_DEV_BSG required)" >&2
        exit 1
    fi

    local sys_prot="/sys/block/${BLK_NAME}/vestara_protected"
    local sys_cnt="/sys/block/${BLK_NAME}/vestara_denied_count"
    if [[ ! -f "${sys_prot}" || ! -f "${sys_cnt}" ]]; then
        echo "ERROR: missing ${sys_prot} or ${sys_cnt}. Boot into the patched -vestara kernel." >&2
        exit 1
    fi

    local cnt_mode
    cnt_mode="$(stat -c '%a' "${sys_cnt}")"
    if [[ "${cnt_mode}" != "444" ]]; then
        echo "FAIL: ${sys_cnt} mode is ${cnt_mode} (expected 444)" >&2
        exit 1
    fi

    # Verify serialized quiesce: no unrelated process holds test device nodes open
    local nodes=("/dev/${BLK_NAME}" "/dev/${SG_NAME}")
    [[ -n "${BSG_PATH}" ]] && nodes+=("${BSG_PATH}")
    if command -v fuser >/dev/null 2>&1; then
        for n in "${nodes[@]}"; do
            if sudo fuser "${n}" >/dev/null 2>&1; then
                echo "WARN: waiting for background process to release ${n}..."
                sleep 1
                if sudo fuser "${n}" >/dev/null 2>&1; then
                    echo "FAIL: isolation violation — another process holds ${n} open:" >&2
                    sudo fuser -v "${n}" >&2 || true
                    exit 1
                fi
            fi
        done
    fi

    echo "==> Discovered dedicated scsi_debug (${kind}): HCTL=${HCTL} /dev/${BLK_NAME} /dev/${SG_NAME} ${BSG_PATH:-<no-bsg>} (counter mode=0${cnt_mode})"
}

verify_debugfs_flag() {
    local blk="$1"
    local dbg_state="/sys/kernel/debug/block/${blk}/state"
    if sudo test -r "${dbg_state}"; then
        local st
        st="$(sudo cat "${dbg_state}")"
        if grep -qw "VESTARA_PROTECTED" <<< "${st}"; then
            echo "PASS: debugfs ${dbg_state} reports VESTARA_PROTECTED (${st})"
        else
            echo "FAIL: debugfs ${dbg_state} missing VESTARA_PROTECTED (got: ${st})" >&2
            exit 1
        fi
    else
        echo "INFO: debugfs ${dbg_state} not mounted/readable; skipping debugfs state display"
    fi
}

echo "======================================================================"
echo "VESTARA OS Kernel Evidence Device Protection Verification (F1 + F2)"
echo "======================================================================"
echo "==> Running kernel: $(uname -a)"
DMESG_MARKER="VESTARA-TEST-START-$$-$(date +%s)"
printf '%s\n' "${DMESG_MARKER}" | sudo tee /dev/kmsg >/dev/null

# ---------------------------------------------------------------------------
# Build native 64-bit AND mandatory 32-bit compat tester binaries (§7.1(2))
# ---------------------------------------------------------------------------
TESTER64="${WORK_DIR}/ro_bypass_tester64"
TESTER32="${WORK_DIR}/ro_bypass_tester32"

echo "==> Compiling native 64-bit tester: ${TESTER64}"
cc -O2 -Wall -Wextra "${SCRIPT_DIR}/ro_bypass_tester.c" -o "${TESTER64}"
FILE64="$(file "${TESTER64}")"
echo "    ${FILE64}"
if ! grep -q "ELF 64-bit LSB" <<< "${FILE64}"; then
    echo "FAIL: expected ELF 64-bit LSB binary for ${TESTER64}" >&2
    exit 1
fi

ARCH="$(uname -m)"
if [[ "${ARCH}" == "x86_64" ]]; then
    echo "==> Compiling MANDATORY 32-bit compat tester (-m32): ${TESTER32}"
    if ! cc -m32 -O2 -Wall -Wextra "${SCRIPT_DIR}/ro_bypass_tester.c" -o "${TESTER32}"; then
        echo "FAIL: mandatory 32-bit compat build (cc -m32) failed! Install gcc-multilib / libc6-dev-i386." >&2
        exit 1
    fi
    FILE32="$(file "${TESTER32}")"
    echo "    ${FILE32}"
    if ! grep -q "ELF 32-bit LSB" <<< "${FILE32}"; then
        echo "FAIL: expected ELF 32-bit LSB binary for ${TESTER32}" >&2
        exit 1
    fi
else
    echo "ERROR: non-x86_64 architecture (${ARCH}) unsupported by mandatory x86_64 compat test" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# PART 1: Partitioned /dev/loop* + autoprotect regression suite (v0.1.1 F1+F2)
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================"
echo "PART 1: Partitioned /dev/loop* + Autoprotect + SHA-256 Regression"
echo "======================================================================"

IMG="${WORK_DIR}/evidence.img"
dd if=/dev/urandom of="${IMG}" bs=1M count=8 status=none
printf 'label: dos\n2048,,L\n' | /sbin/sfdisk --quiet "${IMG}"

BEFORE_SHA="$(sha256sum "${IMG}" | awk '{print $1}')"
echo "==> Created 8 MiB partitioned synthetic evidence disk (SHA-256: ${BEFORE_SHA})"

LOOP_DEV="$(sudo losetup -P --find --show "${IMG}")"
LOOP_NAME="$(basename "${LOOP_DEV}")"
PART_DEV="${LOOP_DEV}p1"
echo "==> Attached partitioned loop device: ${LOOP_DEV} (partition: ${PART_DEV})"

SYSFS_PROT="/sys/block/${LOOP_NAME}/vestara_protected"
if [[ ! -f "${SYSFS_PROT}" ]]; then
    echo "ERROR: ${SYSFS_PROT} does not exist. Boot into the custom -vestara kernel first." >&2
    exit 1
fi

echo "==> Designating ${LOOP_DEV} as protected evidence via vestara CLI"
sudo env VESTARA_ALLOW_TEST_CRYPTO=1 PYTHONPATH="${REPO_ROOT}/vestara/src" \
    python3 -m vestara.cli.main evidence protect "${LOOP_DEV}"

echo "==> Verifying partition protection status on ${PART_DEV}"
sudo env VESTARA_ALLOW_TEST_CRYPTO=1 PYTHONPATH="${REPO_ROOT}/vestara/src" \
    python3 -m vestara.cli.main evidence check-protection "${PART_DEV}"

echo "==> Testing root bypass & passthrough attempts on whole disk (${LOOP_DEV})"
sudo "${TESTER64}" "${LOOP_DEV}"

echo "==> Testing root bypass & passthrough attempts on partition (${PART_DEV})"
sudo "${TESTER64}" "${PART_DEV}"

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
        echo "FAIL: Kernel autoprotect did not lock ${LOOP_DEV2} (vestara_protected=${AUTO_LOCKED}, ro=${AUTO_RO})" >&2
        exit 1
    fi
    echo "PASS: Kernel autoprotect automatically locked ${LOOP_DEV2} on attach (vestara_protected=1, ro=1)"
    sudo losetup -d "${LOOP_DEV2}"
    LOOP_DEV2=""
fi

sudo losetup -d "${LOOP_DEV}"
LOOP_DEV=""

AFTER_SHA="$(sha256sum "${IMG}" | awk '{print $1}')"
echo "==> Post-attack loop image SHA-256: ${AFTER_SHA}"
if [[ "${BEFORE_SHA}" != "${AFTER_SHA}" ]]; then
    echo "FAIL: Loop evidence image hash changed!" >&2
    exit 1
fi
echo "PASS: Partitioned loop evidence image SHA-256 identical before and after all attempts."

# ---------------------------------------------------------------------------
# PART 2: scsi_debug 512B TYPE_DISK (F2 §7.2 + §7.3 rows 1-12, 13b(c), 15)
# ---------------------------------------------------------------------------
install_scsi_debug_udev_quiesce

echo ""
echo "======================================================================"
echo "PART 2: scsi_debug sector_size=512 (TYPE_DISK: /dev/sdX, /dev/sgX, /dev/bsg/*)"
echo "======================================================================"

load_scsi_debug sector_size=512 dev_size_mb=8 ptype=0
discover_scsi_debug_lun disk

sudo "${TESTER32}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 512 compat-sd-unprot "${LOG_TSV}"
sudo "${TESTER64}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 512 unprot "${LOG_TSV}"

BEFORE_SHA_512="$(sudo sha256sum "/dev/${BLK_NAME}" | awk '{print $1}')"
echo "==> Pre-protection 512B scsi_debug full-disk SHA-256: ${BEFORE_SHA_512}"

sudo sh -c "echo 1 > /sys/block/${BLK_NAME}/vestara_protected"
verify_debugfs_flag "${BLK_NAME}"

sudo "${TESTER64}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 512 prot "${LOG_TSV}"
sudo "${TESTER32}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 512 compat-sd-prot "${LOG_TSV}"
sudo "${TESTER64}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 512 unpriv-reset "${LOG_TSV}"

# Row 15: sd unbind / rebind persistence & counter accounting
echo ""
echo "==> Row 15: Testing sd driver unbind/rebind persistence on ${HCTL} (${BLK_NAME})"
BEFORE_UNBIND="$(cat "/sys/block/${BLK_NAME}/vestara_denied_count")"
echo "    before_unbind vestara_denied_count=${BEFORE_UNBIND}"
sudo sh -c "echo '${HCTL}' > /sys/bus/scsi/drivers/sd/unbind"
sudo udevadm settle 2>/dev/null || true
sleep 0.2

sudo "${TESTER64}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 512 unbind-check "${LOG_TSV}"

sudo sh -c "echo '${HCTL}' > /sys/bus/scsi/drivers/sd/bind"
sudo udevadm settle 2>/dev/null || true
sleep 0.3
discover_scsi_debug_lun disk

REBIND_PROT="$(cat "/sys/block/${BLK_NAME}/vestara_protected")"
REBIND_RO="$(cat "/sys/block/${BLK_NAME}/ro")"
REBIND_CNT="$(cat "/sys/block/${BLK_NAME}/vestara_denied_count")"
EXPECTED_CNT="$((BEFORE_UNBIND + 2))"
if [[ "${REBIND_PROT}" != "1" || "${REBIND_RO}" != "1" || "${REBIND_CNT}" != "${EXPECTED_CNT}" ]]; then
    echo "FAIL: Row 15 rebind check failed: prot=${REBIND_PROT} ro=${REBIND_RO} cnt=${REBIND_CNT} (expected ${EXPECTED_CNT})" >&2
    exit 1
fi
echo "PASS: Row 15 sd unbind/rebind preserved vestara_protected=1, ro=1, vestara_denied_count=${REBIND_CNT} (${BEFORE_UNBIND}+2)"

AFTER_SHA_512="$(sudo sha256sum "/dev/${BLK_NAME}" | awk '{print $1}')"
echo "==> Post-attack 512B scsi_debug full-disk SHA-256: ${AFTER_SHA_512}"
if [[ "${BEFORE_SHA_512}" != "${AFTER_SHA_512}" ]]; then
    echo "FAIL: 512B scsi_debug full-disk SHA-256 changed!" >&2
    exit 1
fi
echo "PASS: 512B scsi_debug full-disk SHA-256 is 100% identical before and after all F2 attacks."
unload_scsi_debug

# ---------------------------------------------------------------------------
# PART 3: Row 14 — Pre-opened O_RDWR fds across latch transition
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================"
echo "PART 3: Row 14 — Pre-Opened O_RDWR FDs Across Latch Transition"
echo "======================================================================"

load_scsi_debug sector_size=512 dev_size_mb=8 ptype=0
discover_scsi_debug_lun disk
sudo "${TESTER64}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 512 preopen "${LOG_TSV}"
unload_scsi_debug

# ---------------------------------------------------------------------------
# PART 4: scsi_debug 4096B TYPE_DISK (4Kn full F2 suite + 32-bit compat SG_IO)
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================"
echo "PART 4: scsi_debug sector_size=4096 (4Kn TYPE_DISK)"
echo "======================================================================"

load_scsi_debug sector_size=4096 dev_size_mb=8 ptype=0
discover_scsi_debug_lun disk

sudo "${TESTER32}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 4096 compat-sd-unprot "${LOG_TSV}"
sudo "${TESTER64}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 4096 unprot "${LOG_TSV}"

BEFORE_SHA_4096="$(sudo sha256sum "/dev/${BLK_NAME}" | awk '{print $1}')"
echo "==> Pre-protection 4096B scsi_debug full-disk SHA-256: ${BEFORE_SHA_4096}"

sudo sh -c "echo 1 > /sys/block/${BLK_NAME}/vestara_protected"
verify_debugfs_flag "${BLK_NAME}"

sudo "${TESTER64}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 4096 prot "${LOG_TSV}"
sudo "${TESTER32}" --scsi-disk "/dev/${BLK_NAME}" "/dev/${SG_NAME}" "${BSG_PATH}" \
    "${BLK_NAME}" 4096 compat-sd-prot "${LOG_TSV}"

AFTER_SHA_4096="$(sudo sha256sum "/dev/${BLK_NAME}" | awk '{print $1}')"
echo "==> Post-attack 4096B scsi_debug full-disk SHA-256: ${AFTER_SHA_4096}"
if [[ "${BEFORE_SHA_4096}" != "${AFTER_SHA_4096}" ]]; then
    echo "FAIL: 4096B scsi_debug full-disk SHA-256 changed!" >&2
    exit 1
fi
echo "PASS: 4096B scsi_debug full-disk SHA-256 is 100% identical before and after all F2 attacks."
unload_scsi_debug

# ---------------------------------------------------------------------------
# PART 5: Optical /dev/srX (scsi_debug ptype=5) — Native 64-bit & 32-bit Compat
# ---------------------------------------------------------------------------
run_optical_phase() {
    local tester="$1"
    local abi_label="$2"
    local base_file="${WORK_DIR}/opt_base_${abi_label}.bin"

    echo ""
    echo "======================================================================"
    echo "PART 5 (${abi_label}): Optical /dev/srX (scsi_debug ptype=5) — 21/21 Cat A-D + 19/19 Cat E"
    echo "======================================================================"

    load_scsi_debug ptype=5 dev_size_mb=8
    discover_scsi_debug_lun rom

    sudo "${tester}" --optical "/dev/${BLK_NAME}" "/dev/${SG_NAME}" \
        "${BLK_NAME}" unprot "${base_file}" "${LOG_TSV}"

    sudo sh -c "echo 1 > /sys/block/${BLK_NAME}/vestara_protected"
    verify_debugfs_flag "${BLK_NAME}"

    sudo "${tester}" --optical "/dev/${BLK_NAME}" "/dev/${SG_NAME}" \
        "${BLK_NAME}" prot "${base_file}" "${LOG_TSV}"

    unload_scsi_debug
}

run_optical_phase "${TESTER64}" "native-64bit"
run_optical_phase "${TESTER32}" "compat-32bit"

# ---------------------------------------------------------------------------
# PART 6: Separate dmesg Audit Verification & Clean Kernel Check (Row 16)
# ---------------------------------------------------------------------------
echo ""
echo "======================================================================"
echo "PART 6: Separate dmesg Audit & Kernel Health Verification"
echo "======================================================================"

NEW_DMESG="${WORK_DIR}/new_dmesg.log"
sudo dmesg | awk -v m="${DMESG_MARKER}" 'found {print} index($0, m) {found=1}' > "${NEW_DMESG}"

TOTAL_VESTARA_LOGS="$(grep -c "VESTARA-EVIDENCE-PROTECT:" "${NEW_DMESG}" || true)"
echo "==> Total new VESTARA-EVIDENCE-PROTECT dmesg entries (ratelimited): ${TOTAL_VESTARA_LOGS}"
if [[ "${TOTAL_VESTARA_LOGS}" -lt 5 ]]; then
    echo "FAIL: expected representative VESTARA-EVIDENCE-PROTECT dmesg entries (got ${TOTAL_VESTARA_LOGS})" >&2
    exit 1
fi

for pattern in \
    "denied.*SG_IO" \
    "denied sg " \
    "denied BSG SG_IO v4" \
    "denied SG_SCSI_RESET" \
    "denied raw/mutating passthrough ioctl"; do
    if grep -Eq "VESTARA-EVIDENCE-PROTECT:.*${pattern}.*pid=[0-9]+ comm=" "${NEW_DMESG}"; then
        SAMPLE="$(grep -m 1 -E "VESTARA-EVIDENCE-PROTECT:.*${pattern}.*pid=[0-9]+ comm=" "${NEW_DMESG}")"
        echo "PASS [dmesg/${pattern}]: ${SAMPLE}"
    else
        echo "FAIL [dmesg/${pattern}]: no matching VESTARA-EVIDENCE-PROTECT entry with pid/comm found!" >&2
        exit 1
    fi
done

# Verify zero kernel OOPs/BUG/WARNING/KASAN in new dmesg lines
if grep -Eq '(BUG:|Oops:|Call Trace:|WARNING: CPU:|KASAN:|UBSAN:)' "${NEW_DMESG}"; then
    echo "FAIL: kernel BUG/Oops/WARNING detected in dmesg during test run!" >&2
    grep -En '(BUG:|Oops:|Call Trace:|WARNING: CPU:|KASAN:|UBSAN:)' "${NEW_DMESG}" >&2
    exit 1
fi
echo "PASS: dmesg is completely clean (zero BUG/Oops/Call Trace/WARNING)."

if [[ -f "${LOG_TSV}" ]]; then
    TSV_LINES="$(wc -l < "${LOG_TSV}")"
    TSV_FAILS="$(grep -cv '^PASS	' "${LOG_TSV}" || true)"
    echo "==> Structured TSV log total assertions: ${TSV_LINES} (non-PASS lines: ${TSV_FAILS})"
    if [[ "${TSV_FAILS}" -ne 0 ]]; then
        echo "FAIL: non-PASS lines found in structured TSV log!" >&2
        grep -m 40 -v '^PASS	' "${LOG_TSV}" >&2
        exit 1
    fi
fi

echo ""
echo "======================================================================"
echo "ALL VESTARA F1 + F2 KERNEL EVIDENCE PROTECTION TESTS PASSED!"
echo "======================================================================"
