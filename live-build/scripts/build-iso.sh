#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build the VESTARA OS v0.3.0 graphical hybrid Live ISO inside the Debian 13 build VM.
# - Builds (or reuses via --use-existing-deb) out/vestara-tools_0.3.0-1_amd64.deb
# - Installs vestara-tools and linux-image-*vestara*.deb via packages.chroot/
# - Defaults to a clean `lb clean --purge` build (no stale chroot reuse)
# - Enforces all 8 post-chroot / pre-SquashFS security & graphical gates before lb binary
# - Atomically publishes out/vestara-os-0.3.0-<tag>-amd64.iso + .packages + .sha256

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LB_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/out"
RELEASE_VER="0.3.0"
DEB_VER="$(dpkg-parsechangelog -l "${REPO_ROOT}/packaging/debian/changelog" -S Version)"
VESTARA_DEB_NAME="vestara-tools_${DEB_VER}_amd64.deb"
USE_EXISTING_DEB=0

for arg in "$@"; do
    case "${arg}" in
        --use-existing-deb)
            USE_EXISTING_DEB=1
            ;;
        *)
            echo "ERROR: unknown argument: ${arg}" >&2
            echo "Usage: $0 [--use-existing-deb]" >&2
            exit 1
            ;;
    esac
done

die() {
    echo "ERROR: $*" >&2
    exit 1
}

mkdir -p "${OUT_DIR}"

# ---- Step 1: Ensure verified vestara-tools .deb exists -----------------------
if (( USE_EXISTING_DEB == 1 )); then
    [[ -f "${OUT_DIR}/${VESTARA_DEB_NAME}" ]] || die "missing ${OUT_DIR}/${VESTARA_DEB_NAME}"
    [[ -f "${OUT_DIR}/${VESTARA_DEB_NAME}.sha256" ]] || die "missing ${OUT_DIR}/${VESTARA_DEB_NAME}.sha256"
    echo "==> Verifying existing ${VESTARA_DEB_NAME} checksum"
    (cd "${OUT_DIR}" && sha256sum -c "${VESTARA_DEB_NAME}.sha256")
else
    echo "==> Building verified ${VESTARA_DEB_NAME} via packaging/scripts/build-deb.sh"
    bash "${REPO_ROOT}/packaging/scripts/build-deb.sh"
fi

# ---- Step 2: Ensure legacy raw includes.chroot/usr/ files are absent ---------
if [[ -e "${LB_DIR}/config/includes.chroot/usr" ]]; then
    echo "==> Removing legacy config/includes.chroot/usr/ staging directory"
    rm -rf "${LB_DIR}/config/includes.chroot/usr"
fi

# ---- Step 3: Stage Debian packages into config/packages.chroot/ --------------
mkdir -p "${LB_DIR}/config/packages.chroot"
rm -f "${LB_DIR}/config/packages.chroot/"*.deb
cp -fv "${OUT_DIR}/${VESTARA_DEB_NAME}" "${LB_DIR}/config/packages.chroot/${VESTARA_DEB_NAME}"

if compgen -G "${REPO_ROOT}/kernel/out/linux-image-*vestara*.deb" >/dev/null 2>&1; then
    echo "==> Including custom VESTARA kernel .deb packages from kernel/out/"
    cp -fv "${REPO_ROOT}/kernel/out/"linux-image-*vestara*.deb "${LB_DIR}/config/packages.chroot/"
    ISO_TAG="custom"
else
    echo "==> No custom kernel .deb in kernel/out/ yet; building baseline ISO with stock Debian 6.12 kernel"
    ISO_TAG="baseline"
fi

ISO_NAME="vestara-os-${RELEASE_VER}-${ISO_TAG}-amd64.iso"
TMP_ISO="${OUT_DIR}/.${ISO_NAME}.tmp.$$"

cleanup() {
    rm -f "${TMP_ISO}"
}
trap cleanup EXIT

# ---- Step 4: Clean live-build bootstrap + chroot -----------------------------
cd "${LB_DIR}"
echo "==> Running clean live-build bootstrap and chroot stages"
sudo lb clean --purge
lb config
sudo lb bootstrap
sudo lb chroot
sudo lb installer

# ---- Step 5: Mandatory 7 Post-Chroot / Pre-SquashFS Verification Gates -------
echo "==> Running mandatory post-chroot / pre-SquashFS verification gates"

HOST_LIBEWF2_VER="$(dpkg-query -W -f='${Version}' libewf2 2>/dev/null || true)"
CHROOT_LIBEWF2_VER="$(sudo chroot chroot dpkg-query -W -f='${Version}' libewf2 2>/dev/null || true)"
[[ -n "${HOST_LIBEWF2_VER}" ]] || die "Gate 1 FAIL: build-host libewf2 version unavailable"
[[ -n "${CHROOT_LIBEWF2_VER}" ]] || die "Gate 1 FAIL: chroot libewf2 version unavailable"
if [[ "${HOST_LIBEWF2_VER}" != "${CHROOT_LIBEWF2_VER}" ]]; then
    die "Gate 1 FAIL: libewf2 version drift (build-host=${HOST_LIBEWF2_VER} != chroot=${CHROOT_LIBEWF2_VER})"
fi
echo "    [Gate 1 PASS] libewf2 parity: host=${HOST_LIBEWF2_VER} == chroot=${CHROOT_LIBEWF2_VER}"

for forbidden_pkg in libewf-dev gcc libc6-dev make; do
    if sudo chroot chroot dpkg-query -W -f='${Status}\n' "${forbidden_pkg}" 2>/dev/null | grep -q "install ok installed"; then
        die "Gate 2 FAIL: forbidden build-only package installed in ISO chroot: ${forbidden_pkg}"
    fi
done
echo "    [Gate 2 PASS] libewf-dev, gcc, libc6-dev, make strictly absent from chroot"

CHROOT_VESTARA_VER="$(sudo chroot chroot dpkg-query -W -f='${Version}' vestara-tools 2>/dev/null || true)"
[[ "${CHROOT_VESTARA_VER}" == "${DEB_VER}" ]] || die "Gate 3 FAIL: chroot vestara-tools=${CHROOT_VESTARA_VER} != ${DEB_VER}"
for required_pkg in vestara-tools libewf2 ewf-tools fuse3 dmsetup python3-cryptography python3-yaml openssh-client sleuthkit; do
    if ! sudo chroot chroot dpkg-query -W -f='${Status}\n' "${required_pkg}" 2>/dev/null | grep -q "install ok installed"; then
        die "Gate 3 FAIL: required package missing in ISO chroot: ${required_pkg}"
    fi
done
echo "    [Gate 3 PASS] vestara-tools (${DEB_VER}) and all required runtime packages installed in chroot"

sudo PYTHONPATH="${REPO_ROOT}/vestara/src" python3 -S - "${LB_DIR}/chroot" "${CHROOT_LIBEWF2_VER}" <<'PYEOF'
import hashlib
import json
import os
import pathlib
import stat
import sys

from vestara.evidence._native.build_sandbox_launcher import verify_compiled_launcher
from vestara.evidence._native.build_shim import verify_compiled_shim

chroot = pathlib.Path(sys.argv[1])
chroot_libewf2 = sys.argv[2]

manifest_path = chroot / "usr/share/vestara/native-artifacts.json"
if not manifest_path.is_file() or manifest_path.is_symlink():
    raise SystemExit("Gate 4 FAIL: missing or symlinked native-artifacts.json in chroot")
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
if manifest.get("libewf2_dpkg_version") != chroot_libewf2:
    raise SystemExit(
        f"Gate 4 FAIL: native-artifacts.json libewf2 ({manifest.get('libewf2_dpkg_version')}) != chroot ({chroot_libewf2})"
    )

lib_dir = chroot / "usr/lib/vestara"
entries = sorted(p.name for p in lib_dir.iterdir())
expected = ["libvestara_ewf_shim.so", "vestara_ewf_sandbox_launcher"]
if entries != expected:
    raise SystemExit(f"Gate 4 FAIL: unexpected entries in chroot /usr/lib/vestara: {entries}")

shim_p = lib_dir / "libvestara_ewf_shim.so"
launch_p = lib_dir / "vestara_ewf_sandbox_launcher"
verify_compiled_shim(shim_p)
verify_compiled_launcher(launch_p)

for name, p in (("libvestara_ewf_shim.so", shim_p), ("vestara_ewf_sandbox_launcher", launch_p)):
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"Gate 4 FAIL: {p} is not a regular file")
    if st.st_uid != 0 or st.st_gid != 0:
        raise SystemExit(f"Gate 4 FAIL: {p} owner {st.st_uid}:{st.st_gid} != 0:0")
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o555:
        raise SystemExit(f"Gate 4 FAIL: {p} mode {oct(mode)} != 0o555")
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    if digest != manifest["artifacts"][name]["sha256"]:
        raise SystemExit(f"Gate 4 FAIL: {p} SHA-256 mismatch against native-artifacts.json")

print("    [Gate 4 PASS] chroot native binaries are 0:0 0555, pass ELF gates, and match native-artifacts.json")

py_root = chroot / "usr/share/vestara/python"
worker_found = False
for dirpath, dirnames, filenames in os.walk(py_root, followlinks=False):
    for item in dirnames + filenames:
        fp = os.path.join(dirpath, item)
        st = os.lstat(fp)
        if stat.S_ISLNK(st.st_mode):
            raise SystemExit(f"Gate 5 FAIL: symlink in chroot private Python tree: {fp}")
        if st.st_uid != 0 or st.st_gid != 0:
            raise SystemExit(f"Gate 5 FAIL: non-root entry in chroot private Python tree: {fp}")
        if (stat.S_IMODE(st.st_mode) & 0o022) != 0:
            raise SystemExit(f"Gate 5 FAIL: group/world write bit in chroot private Python tree: {fp}")
        if stat.S_ISREG(st.st_mode) and os.path.relpath(fp, py_root) == "vestara/evidence/ewf_verify_worker.py":
            worker_found = True

if not worker_found:
    raise SystemExit("Gate 5 FAIL: missing vestara/evidence/ewf_verify_worker.py in chroot")
print("    [Gate 5 PASS] chroot /usr/share/vestara/python/ verified symlink-free, 0:0, non-writable")
PYEOF

if [[ -e "${LB_DIR}/chroot/usr/local/bin/vestara" || -L "${LB_DIR}/chroot/usr/local/bin/vestara" ]]; then
    die "Gate 6 FAIL: legacy /usr/local/bin/vestara exists in chroot"
fi
if [[ -e "${LB_DIR}/chroot/usr/lib/python3/dist-packages/vestara" || -L "${LB_DIR}/chroot/usr/lib/python3/dist-packages/vestara" ]]; then
    die "Gate 6 FAIL: legacy /usr/lib/python3/dist-packages/vestara exists in chroot"
fi
echo "    [Gate 6 PASS] legacy /usr/local/bin/vestara and dist-packages/vestara absent from chroot"

CHROOT_CLI_VER="$(sudo chroot chroot /usr/bin/vestara --version)"
if [[ "${CHROOT_CLI_VER}" != *"${RELEASE_VER}"* ]]; then
    die "Gate 7 FAIL: chroot /usr/bin/vestara --version returned '${CHROOT_CLI_VER}' (expected ${RELEASE_VER})"
fi
echo "    [Gate 7 PASS] chroot /usr/bin/vestara --version -> ${CHROOT_CLI_VER}"

# Gate 8: Graphical Live Workstation stack, autostart wiring & strict automount prevention
for required_gui_pkg in xserver-xorg-core lightdm lightdm-gtk-greeter xfwm4 xfce4-session xfce4-panel xfce4-settings xfdesktop4 xfce4-terminal thunar firefox-esr zenity xclip dbus-user-session libpam-systemd polkitd; do
    if ! sudo chroot chroot dpkg-query -W -f='${Status}\n' "${required_gui_pkg}" 2>/dev/null | grep -q "install ok installed"; then
        die "Gate 8 FAIL: required graphical package missing in ISO chroot: ${required_gui_pkg}"
    fi
done
for forbidden_auto_pkg in udisks2 thunar-volman gvfs gvfs-daemons gvfs-backends gvfs-fuse usbmount autofs openssh-server; do
    if sudo chroot chroot dpkg-query -W -f='${Status}\n' "${forbidden_auto_pkg}" 2>/dev/null | grep -q "install ok installed"; then
        die "Gate 8 FAIL: forbidden automount/network package installed in ISO chroot: ${forbidden_auto_pkg}"
    fi
done
for required_cfg in \
    etc/lightdm/lightdm.conf.d/50-vestara-autologin.conf \
    etc/systemd/system/lightdm.service.d/10-after-live-config.conf \
    etc/polkit-1/rules.d/49-vestara-no-automount.rules \
    etc/udev/rules.d/99-vestara-evidence-guard.rules \
    etc/xdg/xfce4/xfconf/xfce-perchannel-xml/thunar-volman.xml \
    etc/xdg/xfce4/xfconf/xfce-perchannel-xml/thunar.xml \
    etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml \
    etc/xdg/autostart/vestara-workstation-autostart.desktop \
    etc/firefox-esr/policies/policies.json \
    usr/lib/systemd/user/vestara-workstation.service \
    usr/bin/vestara-workstation-session \
    usr/bin/vestara-workstation-token \
    etc/skel/Desktop/vestara-workstation.desktop \
    etc/skel/Desktop/vestara-workstation-token.desktop \
    etc/skel/Desktop/vestara-terminal.desktop; do
    if ! sudo test -f "${LB_DIR}/chroot/${required_cfg}"; then
        die "Gate 8 FAIL: missing graphical/automount config in chroot: /${required_cfg}"
    fi
done
if ! sudo test -L "${LB_DIR}/chroot/etc/systemd/user/default.target.wants/vestara-workstation.service"; then
    die "Gate 8 FAIL: vestara-workstation.service not enabled in /etc/systemd/user/default.target.wants/"
fi
echo "    [Gate 8 PASS] minimal XFCE4+LightDM+Firefox ESR stack, autostart wiring, and strict automount prevention verified in chroot"

# ---- Step 6: Build SquashFS rootfs and hybrid BIOS/UEFI ISO ------------------
sudo lb binary_chroot
sudo lb binary_rootfs
sudo lb binary_manifest
sudo lb binary_package-lists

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
    die "live-image-amd64.hybrid.iso was not produced. Check live-build/build.log."
fi

# ---- Step 7: Atomic ISO publication and checksum generation ------------------
mv -f "${ISO_BUILT}" "${TMP_ISO}"
if [[ -f live-image-amd64.packages ]]; then
    cp -f live-image-amd64.packages "${OUT_DIR}/${ISO_NAME%.iso}.packages"
elif [[ -f chroot.packages.live ]]; then
    cp -f chroot.packages.live "${OUT_DIR}/${ISO_NAME%.iso}.packages"
fi

mv -f "${TMP_ISO}" "${OUT_DIR}/${ISO_NAME}"
(
    cd "${OUT_DIR}"
    sha256sum "${ISO_NAME}" | tee "${ISO_NAME}.sha256"
)

echo ""
echo "==> ISO ready: ${OUT_DIR}/${ISO_NAME}"
cat "${OUT_DIR}/${ISO_NAME}.sha256"
