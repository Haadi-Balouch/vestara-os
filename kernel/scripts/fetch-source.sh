#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fetch and verify the pinned Debian 13 (trixie) kernel source package defined
# in kernel/VERSION, extract it into kernel/src/linux-<UPSTREAM_VERSION>, and
# print or verify the SHA-256 checksums of the .dsc and tarballs.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERSION_FILE="${KERNEL_DIR}/VERSION"

# shellcheck source=/dev/null
source "${VERSION_FILE}"

SRC_ROOT="${KERNEL_DIR}/src"
DL_DIR="${SRC_ROOT}/downloads"
EXTRACT_DIR="${SRC_ROOT}/linux-${UPSTREAM_VERSION}"

mkdir -p "${DL_DIR}"

DSC_FILE="${DL_DIR}/linux_${DEBIAN_SOURCE_VERSION}.dsc"
ORIG_FILE="${DL_DIR}/linux_${UPSTREAM_VERSION}.orig.tar.xz"
DEBIAN_FILE="${DL_DIR}/linux_${DEBIAN_SOURCE_VERSION}.debian.tar.xz"

echo "==> Fetching ${DEBIAN_SOURCE_PACKAGE}=${DEBIAN_SOURCE_VERSION} into ${DL_DIR}"
(
    cd "${DL_DIR}"
    if [[ ! -f "${DSC_FILE}" || ! -f "${ORIG_FILE}" || ! -f "${DEBIAN_FILE}" ]]; then
        apt-get source --download-only "${DEBIAN_SOURCE_PACKAGE}=${DEBIAN_SOURCE_VERSION}"
    else
        echo "    Source archives already downloaded."
    fi
)

for f in "${DSC_FILE}" "${ORIG_FILE}" "${DEBIAN_FILE}"; do
    if [[ ! -f "${f}" ]]; then
        echo "ERROR: Expected source archive not found: ${f}" >&2
        exit 1
    fi
done

actual_dsc=$(sha256sum "${DSC_FILE}" | awk '{print $1}')
actual_orig=$(sha256sum "${ORIG_FILE}" | awk '{print $1}')
actual_deb=$(sha256sum "${DEBIAN_FILE}" | awk '{print $1}')

verify_or_record() {
    local name="$1" expected="$2" actual="$3"
    if [[ "${expected}" == "PENDING" || "${expected}" == "RECORDED_ON_FIRST_FETCH" ]]; then
        sed -i -E "s|^${name}=.*|${name}=${actual}|" "${VERSION_FILE}"
        echo "    Recorded ${name}=${actual} in kernel/VERSION"
    elif [[ "${expected}" != "${actual}" ]]; then
        echo "ERROR: ${name} mismatch!" >&2
        echo "  expected: ${expected}" >&2
        echo "  actual  : ${actual}" >&2
        exit 1
    else
        echo "    Verified ${name}=${actual}"
    fi
}

verify_or_record "DSC_SHA256" "${DSC_SHA256}" "${actual_dsc}"
verify_or_record "ORIG_TARBALL_SHA256" "${ORIG_TARBALL_SHA256}" "${actual_orig}"
verify_or_record "DEBIAN_TARBALL_SHA256" "${DEBIAN_TARBALL_SHA256}" "${actual_deb}"

if [[ ! -d "${EXTRACT_DIR}" ]]; then
    echo "==> Extracting kernel source with dpkg-source into ${EXTRACT_DIR}"
    (
        cd "${SRC_ROOT}"
        dpkg-source -x "${DSC_FILE}" "linux-${UPSTREAM_VERSION}"
    )
else
    echo "==> Source directory ${EXTRACT_DIR} already exists."
fi

echo ""
echo "----- kernel/VERSION -----"
cat "${VERSION_FILE}"
echo "--------------------------"
