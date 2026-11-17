#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Collect all CLO-2 Proof-of-OS-Customization artefacts into proof/<tag>/
# (defaults to proof/v0.1.1/; never overwrites the immutable proof/v0.1/ baseline).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROOF_TAG="${1:-v0.1.1}"
PROOF_DIR="${REPO_ROOT}/proof/${PROOF_TAG}"

mkdir -p "${PROOF_DIR}"

echo "==> Collecting CLO-2 Proof of OS Customization into ${PROOF_DIR}"

cp -vf "${REPO_ROOT}/kernel/VERSION" "${PROOF_DIR}/VERSION"
cp -vf "${REPO_ROOT}/kernel/config/vestara.fragment" "${PROOF_DIR}/vestara.fragment"

if [[ -f "${REPO_ROOT}/kernel/patches/0001-block-evidence-device-protection.patch" ]]; then
    cp -vf "${REPO_ROOT}/kernel/patches/0001-block-evidence-device-protection.patch" \
        "${PROOF_DIR}/0001-block-evidence-device-protection.patch"
fi

for cfg in "${REPO_ROOT}"/kernel/out/config-* /boot/config-*-vestara; do
    if [[ -f "${cfg}" ]]; then
        cp -vf "${cfg}" "${PROOF_DIR}/$(basename "${cfg}")"
        break
    fi
done

if compgen -G "${REPO_ROOT}/kernel/out/*.deb" >/dev/null 2>&1; then
    (
        cd "${REPO_ROOT}/kernel/out"
        sha256sum *.deb > "${PROOF_DIR}/kernel-debs.sha256"
    )
    echo "    Recorded kernel .deb SHA-256 digests in ${PROOF_DIR}/kernel-debs.sha256"
fi

if compgen -G "${REPO_ROOT}/out/vestara-os-0.1.1-*.iso" >/dev/null 2>&1; then
    (
        cd "${REPO_ROOT}/out"
        sha256sum vestara-os-0.1.1-*.iso > "${PROOF_DIR}/iso.sha256"
    )
    for pkglist in "${REPO_ROOT}"/out/vestara-os-0.1.1-*.packages; do
        if [[ -f "${pkglist}" ]]; then
            cp -vf "${pkglist}" "${PROOF_DIR}/$(basename "${pkglist}")"
        fi
    done
fi

uname -a > "${PROOF_DIR}/uname-a.txt"
cat /proc/version > "${PROOF_DIR}/proc-version.txt" 2>/dev/null || true

if [[ "$(uname -r)" == *-vestara* ]]; then
    echo "==> Capturing live kernel Evidence Device Protection test transcript"
    sudo bash "${REPO_ROOT}/kernel/tests/test-evidence-protection.sh" \
        > "${PROOF_DIR}/kernel-test-output.txt" 2>&1
fi

if dmesg 2>/dev/null | grep -i "VESTARA-EVIDENCE-PROTECT" | tail -n 40 > "${PROOF_DIR}/dmesg-vestara.txt"; then
    true
else
    sudo dmesg 2>/dev/null | grep -i "VESTARA-EVIDENCE-PROTECT" | tail -n 40 > "${PROOF_DIR}/dmesg-vestara.txt" || true
fi

(
    cd "${PROOF_DIR}"
    rm -f SHA256SUMS.txt
    sha256sum * > SHA256SUMS.txt
)

echo "==> Proof bundle ready in ${PROOF_DIR}:"
ls -lh "${PROOF_DIR}"
