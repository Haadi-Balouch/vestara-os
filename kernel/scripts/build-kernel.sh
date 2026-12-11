#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fetch/verify Debian's 6.12 kernel source, apply the VESTARA Evidence Device
# Protection patch + config fragment, verify the resulting .config, and compile
# `linux-image-*vestara*.deb` via `make bindeb-pkg`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=/dev/null
source "${KERNEL_DIR}/VERSION"

TREE="${KERNEL_DIR}/src/linux-${UPSTREAM_VERSION}"
OUT_DIR="${KERNEL_DIR}/out"
PATCH_FILE="${KERNEL_DIR}/patches/0001-block-evidence-device-protection.patch"
FRAGMENT="${KERNEL_DIR}/config/vestara.fragment"

mkdir -p "${OUT_DIR}"

if [[ ! -d "${TREE}" ]]; then
    "${SCRIPT_DIR}/fetch-source.sh"
fi

echo "==> Applying VESTARA Evidence Device Protection patch to ${TREE}"
python3 "${SCRIPT_DIR}/apply-vestara-patch.py" "${TREE}" "${PATCH_FILE}"

if [[ -f "${TREE}/.config" ]] && "${SCRIPT_DIR}/check-config.sh" "${TREE}/.config" "${FRAGMENT}" >/dev/null 2>&1; then
    echo "==> Existing ${TREE}/.config already satisfies ${FRAGMENT} (preserving timestamps for incremental build)"
else
    echo "==> Preparing kernel .config from Debian trixie amd64 base + vestara.fragment"
    BASE_CONFIG="$(ls -1 /boot/config-6.12*amd64 2>/dev/null | sort -V | tail -n1 || true)"
    if [[ -z "${BASE_CONFIG}" || ! -f "${BASE_CONFIG}" ]]; then
        BASE_CONFIG="/boot/config-$(uname -r)"
    fi
    echo "    Using base config: ${BASE_CONFIG}"

    cp -f "${BASE_CONFIG}" "${TREE}/.config"

    (
        cd "${TREE}"
        if [[ -x scripts/kconfig/merge_config.sh ]]; then
            scripts/kconfig/merge_config.sh -m .config "${FRAGMENT}"
        else
            cat "${FRAGMENT}" >> .config
        fi
        if [[ -x scripts/config ]]; then
            ./scripts/config \
                --disable DEBUG_INFO \
                --enable  DEBUG_INFO_NONE \
                --disable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT \
                --disable DEBUG_INFO_DWARF4 \
                --disable DEBUG_INFO_DWARF5 \
                --disable DEBUG_INFO_BTF \
                --disable GDB_SCRIPTS \
                --disable SYSTEM_REVOCATION_LIST \
                --set-str SYSTEM_TRUSTED_KEYS "" \
                --set-str SYSTEM_REVOCATION_KEYS "" \
                --disable STAGING \
                --disable INFINIBAND \
                --disable MEDIA_SUPPORT \
                --disable SOUND \
                --disable IIO \
                --disable ISDN \
                --disable CAN \
                --disable HAMRADIO \
                --disable BT \
                --disable FIREWIRE \
                --disable PCCARD \
                --disable FPGA \
                --disable DRM_AMDGPU \
                --disable DRM_RADEON \
                --disable DRM_NOUVEAU \
                --disable DRM_XE
        fi
        make olddefconfig
    )
fi

echo "==> Verifying kernel .config against ${FRAGMENT}"
"${SCRIPT_DIR}/check-config.sh" "${TREE}/.config" "${FRAGMENT}"

cp -f "${TREE}/.config" "${OUT_DIR}/config-${UPSTREAM_VERSION}${LOCALVERSION}"

if [[ "${1:-}" == "--prep-only" ]]; then
    echo "==> Compiling patched block, SCSI, and NVMe objects (smoke check)"
    (
        cd "${TREE}"
        make -j"$(nproc)" prepare scripts
        make -j"$(nproc)" \
            block/blk-core.o \
            block/blk-mq-debugfs.o \
            block/ioctl.o \
            block/genhd.o \
            drivers/scsi/scsi_ioctl.o \
            drivers/scsi/sg.o \
            drivers/scsi/scsi_bsg.o \
            drivers/scsi/scsi_error.o \
            drivers/nvme/host/ioctl.o
    )
    echo "==> --prep-only succeeded: all patched block, SCSI, and NVMe objects compiled cleanly."
    exit 0
fi

JOBS="$(nproc)"
echo "==> Building VESTARA kernel .deb packages with -j${JOBS}"
(
    cd "${TREE}"
    nice -n 10 make -j"${JOBS}" bindeb-pkg \
        LOCALVERSION="${LOCALVERSION}" \
        KDEB_PKGVERSION="${UPSTREAM_VERSION}-1vestara1"
)

echo "==> Collecting built .deb packages into ${OUT_DIR}"
rm -f "${OUT_DIR}/"*.deb
mv -v "${KERNEL_DIR}/src/"linux-*vestara*.deb "${OUT_DIR}/"
(
    cd "${OUT_DIR}"
    sha256sum *.deb "config-${UPSTREAM_VERSION}${LOCALVERSION}" | tee SHA256SUMS
)

echo "==> Kernel build complete. Packages in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
