#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Collect text-only Proof-of-OS-Customization and Phase 5 verification artefacts
# into proof/<tag>/ (defaults to proof/v0.2.0/; refuses to overwrite immutable
# proof/v0.1/ or proof/v0.1.1/ historical bundles).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROOF_TAG="${1:-v0.2.0}"
RELEASE_VER="${PROOF_TAG#v}"

case "${PROOF_TAG}" in
    v0.1|v0.1.0|v0.1.1)
        echo "ERROR: refusing to modify immutable historical proof bundle proof/${PROOF_TAG}/" >&2
        exit 1
        ;;
esac

PROOF_DIR="${REPO_ROOT}/proof/${PROOF_TAG}"
mkdir -p "${PROOF_DIR}"

echo "==> Collecting text-only proof bundle into ${PROOF_DIR}"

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

if compgen -G "${REPO_ROOT}/out/vestara-tools_${RELEASE_VER}-*.deb" >/dev/null 2>&1; then
    (
        cd "${REPO_ROOT}/out"
        sha256sum vestara-tools_"${RELEASE_VER}"-*.deb > "${PROOF_DIR}/vestara-tools-deb.sha256"
    )
    echo "    Recorded vestara-tools .deb SHA-256 digest in ${PROOF_DIR}/vestara-tools-deb.sha256"

    # Extract strictly the text native-artifacts.json manifest from the built .deb (never binaries).
    FIRST_DEB="$(ls -1 "${REPO_ROOT}"/out/vestara-tools_"${RELEASE_VER}"-*.deb | head -n 1)"
    TMP_EXT="$(mktemp -d)"
    trap 'rm -rf "${TMP_EXT}"' EXIT
    dpkg-deb -x "${FIRST_DEB}" "${TMP_EXT}"
    if [[ -f "${TMP_EXT}/usr/share/vestara/native-artifacts.json" ]]; then
        cp -vf "${TMP_EXT}/usr/share/vestara/native-artifacts.json" "${PROOF_DIR}/native-artifacts.json"
    fi
fi

if compgen -G "${REPO_ROOT}/out/vestara-os-${RELEASE_VER}-*.iso" >/dev/null 2>&1; then
    (
        cd "${REPO_ROOT}/out"
        sha256sum vestara-os-"${RELEASE_VER}"-*.iso > "${PROOF_DIR}/iso.sha256"
    )
    for pkglist in "${REPO_ROOT}"/out/vestara-os-"${RELEASE_VER}"-*.packages; do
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

# Guard against accidental binary artefacts inside proof/.
if find "${PROOF_DIR}" -maxdepth 2 -type f \( -name '*.iso' -o -name '*.deb' -o -name '*.so' -o -name '*.o' -o -name '*.E01' -o -name '*.img' \) | grep -q .; then
    echo "ERROR: forbidden binary file detected in ${PROOF_DIR}" >&2
    exit 1
fi

(
    cd "${PROOF_DIR}"
    rm -f SHA256SUMS.txt
    sha256sum * > SHA256SUMS.txt
)

echo "==> Proof bundle ready in ${PROOF_DIR}:"
ls -lh "${PROOF_DIR}"
