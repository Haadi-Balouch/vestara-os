#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Prepare a fresh Debian 13 "trixie" build VM for VESTARA OS v0.2.0.
# Run as your normal user from inside the cloned repo:
#     ./tools/vm-bootstrap.sh
# Safe to re-run. Ends with a summary block to paste back.

set -euo pipefail

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; WARNINGS+=("$*"); }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
WARNINGS=()

# ---- Pre-flight --------------------------------------------------------------
[[ ${EUID} -ne 0 ]] || die "run this as your normal user; it calls sudo itself"
command -v sudo >/dev/null 2>&1 || die "sudo is not installed. As root: apt install sudo && adduser ${USER} sudo, then log in again"
sudo -v

# shellcheck source=/dev/null
. /etc/os-release
[[ ${ID:-} == debian && ${VERSION_CODENAME:-} == trixie ]] \
    || die "expected Debian 13 (trixie), found: ${PRETTY_NAME:-unknown}"
[[ $(dpkg --print-architecture) == amd64 ]] || die "expected an amd64 system"

# ---- APT repositories (binary + source, needed if mirror was skipped) -------
log "Configuring Debian 13 (trixie) binary and source repositories"
if grep -qsE '^[[:space:]]*deb[[:space:]]+cdrom:' /etc/apt/sources.list 2>/dev/null; then
    sudo sed -i -E 's/^([[:space:]]*deb[[:space:]]+cdrom:)/# \1/' /etc/apt/sources.list
    echo "commented out cdrom: entry in /etc/apt/sources.list"
fi

has_bin=0
has_src=0
if grep -qsE '^[[:space:]]*deb[[:space:]]+https?://' /etc/apt/sources.list 2>/dev/null; then
    has_bin=1
fi
if grep -qsE '^[[:space:]]*deb-src[[:space:]]+https?://' /etc/apt/sources.list 2>/dev/null; then
    has_src=1
fi

if ((has_bin == 1 && has_src == 1)); then
    sudo rm -f /etc/apt/sources.list.d/vestara-deb-src.sources
    echo "deb and deb-src already present in /etc/apt/sources.list"
else
    signed_by=""
    for k in /usr/share/keyrings/debian-archive-keyring.pgp \
             /usr/share/keyrings/debian-archive-keyring.gpg; do
        if [[ -f $k ]]; then signed_by="Signed-By: $k"; break; fi
    done
    types_line="Types: deb-src"
    if ((has_bin == 0)); then
        types_line="Types: deb deb-src"
    fi
    sudo tee /etc/apt/sources.list.d/vestara-deb-src.sources >/dev/null <<EOF
# Managed by VESTARA tools/vm-bootstrap.sh: Debian 13 (trixie) archive + sources.
${types_line}
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
${signed_by}

${types_line}
URIs: http://security.debian.org/debian-security
Suites: trixie-security
Components: main
${signed_by}
EOF
    echo "configured /etc/apt/sources.list.d/vestara-deb-src.sources (${types_line})"
fi

# ---- System update ------------------------------------------------------------
log "Updating the system"
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get -y full-upgrade

# ---- Packages ---------------------------------------------------------------
PACKAGES=(
    # general
    git ca-certificates curl gnupg rsync make shellcheck zstd xz-utils
    # live-build / ISO
    live-build debootstrap squashfs-tools xorriso mtools dosfstools
    grub-pc-bin grub-efi-amd64-bin isolinux syslinux-common
    # kernel and vestara-tools native build (make bindeb-pkg & make deb)
    build-essential bc bison flex libssl-dev libelf-dev libncurses-dev
    libewf-dev dwarves cpio kmod fakeroot dpkg-dev debhelper devscripts
    openssl python3
    # Python development and tests (Debian-packaged only, see ADR 0006)
    python3-venv python3-pytest python3-cryptography python3-yaml
    # forensic tools used by integration tests (build/test VM only)
    sleuthkit dc3dd gddrescue ewf-tools fuse3 dmsetup qemu-utils parted exfatprogs
)

log "Checking package availability"
available=()
MISSING=()
for p in "${PACKAGES[@]}"; do
    if apt-cache show "$p" >/dev/null 2>&1; then
        available+=("$p")
    else
        MISSING+=("$p")
    fi
done
((${#MISSING[@]} == 0)) || warn "not available in this release, skipped: ${MISSING[*]}"

log "Installing ${#available[@]} packages"
sudo DEBIAN_FRONTEND=noninteractive apt-get -y install --no-install-recommends "${available[@]}"

# Keep the dynamically allocated VDI from growing forever.
sudo systemctl enable --now fstrim.timer >/dev/null 2>&1 || warn "could not enable fstrim.timer"

# ---- Resource checks ------------------------------------------------------------
cpus=$(nproc)
mem_gb=$(awk '/MemTotal/ {printf "%d", $2/1024/1024 + 0.5}' /proc/meminfo)
free_gb=$(df -BG --output=avail / | tail -n1 | tr -dc '0-9')
((cpus >= 4))     || warn "only ${cpus} vCPUs; kernel builds will be slow (4 recommended)"
((mem_gb >= 6))   || warn "only ${mem_gb} GB RAM; 8 GB recommended"
((free_gb >= 50)) || warn "only ${free_gb} GB free on /; about 50 GB needed for kernel + ISO builds"

if [[ -z $(git config --global user.name || true) ]]; then
    warn "git user.name not set: git config --global user.name 'Your Name'"
fi

# ---- Summary ------------------------------------------------------------------
log "Summary (paste everything below back into the chat)"
echo "----- vestara-build summary -----"
echo "debian_version : $(cat /etc/debian_version)"
echo "running kernel : $(uname -r)"
echo "virtualisation : $(systemd-detect-virt 2>/dev/null || echo unknown)"
echo "vCPUs          : ${cpus}"
echo "RAM            : ${mem_gb} GB"
echo "free on /      : ${free_gb} GB"
echo "live-build     : $(dpkg-query -W -f='${Version}' live-build 2>/dev/null || echo missing)"
echo "libewf2        : $(dpkg-query -W -f='${Version}' libewf2 2>/dev/null || echo missing)"
echo "libewf-dev     : $(dpkg-query -W -f='${Version}' libewf-dev 2>/dev/null || echo missing)"
echo "fuse3          : $(dpkg-query -W -f='${Version}' fuse3 2>/dev/null || echo missing)"
echo "dmsetup        : $(dpkg-query -W -f='${Version}' dmsetup 2>/dev/null || echo missing)"
echo "gcc            : $(gcc -dumpfullversion 2>/dev/null || echo missing)"
echo "python3        : $(python3 -c 'import sys; print(sys.version.split()[0])')"
echo "linux source versions available:"
apt-cache showsrc linux 2>/dev/null | awk '/^Version:/ {print "    " $2}' | sort -uV
echo "linux-image-amd64 candidate: $(apt-cache policy linux-image-amd64 | awk '/Candidate:/ {print $2}')"
if ((${#WARNINGS[@]})); then
    echo "warnings:"
    printf '    - %s\n' "${WARNINGS[@]}"
else
    echo "warnings       : none"
fi
echo "---------------------------------"
