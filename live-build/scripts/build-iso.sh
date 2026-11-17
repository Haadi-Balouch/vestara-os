#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build the VESTARA OS v0.1.1 live ISO inside the Debian 13 build VM.
# - Stages the `vestara` Python toolkit into config/includes.chroot/
# - Copies any custom kernel .deb packages from kernel/out/ into
#   config/packages.chroot/
# - Updates chroot/ with the latest includes.chroot/ and custom kernel .deb,
#   regenerates binary/live/filesystem.squashfs, stages vmlinuz + initrd.img
#   into binary/live/, and produces out/vestara-os-0.1.1-custom-amd64.iso.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LB_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/out"
RELEASE_VER="0.1.1"

mkdir -p "${OUT_DIR}"

echo "==> Staging vestara Python toolkit into live-build includes.chroot"
PY_DEST="${LB_DIR}/config/includes.chroot/usr/lib/python3/dist-packages"
BIN_DEST="${LB_DIR}/config/includes.chroot/usr/local/bin"
DOC_DEST="${LB_DIR}/config/includes.chroot/usr/share/doc/vestara"
SHARE_DEST="${LB_DIR}/config/includes.chroot/usr/share/vestara"

rm -rf "${PY_DEST}/vestara" "${SHARE_DEST}"
mkdir -p "${PY_DEST}" "${BIN_DEST}" "${DOC_DEST}" "${SHARE_DEST}"
cp -a "${REPO_ROOT}/vestara/src/vestara" "${PY_DEST}/vestara"
cp -a "${REPO_ROOT}/vestara/playbooks" "${SHARE_DEST}/playbooks"
cp -a "${REPO_ROOT}/vestara/rules" "${SHARE_DEST}/rules"
cp -a "${REPO_ROOT}/testdata" "${SHARE_DEST}/testdata"
cp -a "${REPO_ROOT}/kernel/tests" "${SHARE_DEST}/kernel-tests"
cp -a "${REPO_ROOT}/docs/limitations.md" "${DOC_DEST}/limitations.md"

cat > "${BIN_DEST}/vestara" <<'EOF'
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import sys
from vestara.cli.main import main

if __name__ == "__main__":
    sys.exit(main())
EOF
chmod 0755 "${BIN_DEST}/vestara"

mkdir -p "${LB_DIR}/config/packages.chroot"
rm -f "${LB_DIR}/config/packages.chroot/"*.deb
if compgen -G "${REPO_ROOT}/kernel/out/linux-image-*vestara*.deb" >/dev/null 2>&1; then
    echo "==> Including custom VESTARA kernel .deb packages from kernel/out/"
    cp -v "${REPO_ROOT}/kernel/out/"linux-image-*vestara*.deb "${LB_DIR}/config/packages.chroot/"
    ISO_TAG="custom"
else
    echo "==> No custom kernel .deb in kernel/out/ yet; building baseline ISO with stock Debian 6.12 kernel"
    ISO_TAG="baseline"
fi

cd "${LB_DIR}"

if [[ -d "chroot/usr" ]] && compgen -G "chroot/boot/vmlinuz-*" >/dev/null 2>&1; then
    echo "==> Updating existing chroot with v${RELEASE_VER} vestara toolkit and custom kernel .deb"
    sudo cp -a "${LB_DIR}/config/includes.chroot/." chroot/
    if compgen -G "${LB_DIR}/config/packages.chroot/linux-image-*vestara*.deb" >/dev/null 2>&1; then
        sudo cp -f "${LB_DIR}/config/packages.chroot/"linux-image-*vestara*.deb chroot/tmp/
        sudo chroot chroot sh -c "dpkg -i /tmp/linux-image-*vestara*.deb && rm -f /tmp/linux-image-*vestara*.deb"
        sudo chroot chroot sh -s < "${LB_DIR}/config/hooks/live/0050-vestara-forensic-policy.hook.chroot"
    fi
    sudo rm -rf binary .build/binary*
    lb config
    sudo lb binary_chroot
    sudo lb binary_rootfs
    sudo lb binary_manifest
    sudo lb binary_package-lists
else
    sudo lb clean --purge
    lb config
    sudo lb bootstrap
    sudo lb chroot
    sudo lb installer
    sudo lb binary_chroot
    sudo lb binary_rootfs
    sudo lb binary_manifest
    sudo lb binary_package-lists
fi

echo "==> Staging kernel vmlinuz and initrd.img from chroot/boot/ into binary/live/"
sudo mkdir -p binary/live .build
sudo rm -f binary/live/vmlinuz* binary/live/initrd.img*
sudo cp -fv chroot/boot/vmlinuz-* binary/live/
sudo cp -fv chroot/boot/initrd.img-* binary/live/
sudo touch .build/binary_linux-image

sudo rm -f \
    .build/binary_memtest \
    .build/binary_grub* \
    .build/binary_loopback_cfg \
    .build/binary_syslinux \
    .build/binary_hdd \
    .build/binary_iso \
    .build/binary_netboot \
    .build/binary_tar \
    .build/binary_checksums \
    .build/binary

sudo lb binary

ISO_BUILT="$(ls -1 live-image-amd64.hybrid.iso 2>/dev/null || true)"
if [[ -z "${ISO_BUILT}" || ! -f "${ISO_BUILT}" ]]; then
    echo "ERROR: live-image-amd64.hybrid.iso was not produced. Check live-build/build.log." >&2
    exit 1
fi

ISO_NAME="vestara-os-${RELEASE_VER}-${ISO_TAG}-amd64.iso"
mv -f "${ISO_BUILT}" "${OUT_DIR}/${ISO_NAME}"
if [[ -f live-image-amd64.packages ]]; then
    cp -f live-image-amd64.packages "${OUT_DIR}/${ISO_NAME%.iso}.packages"
elif [[ -f chroot.packages.live ]]; then
    cp -f chroot.packages.live "${OUT_DIR}/${ISO_NAME%.iso}.packages"
fi
(
    cd "${OUT_DIR}"
    sha256sum "${ISO_NAME}" | tee "${ISO_NAME}.sha256"
)

echo ""
echo "==> ISO ready: ${OUT_DIR}/${ISO_NAME}"
cat "${OUT_DIR}/${ISO_NAME}.sha256"
