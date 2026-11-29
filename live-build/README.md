# VESTARA Live-Build Configuration

`SPDX-License-Identifier: GPL-3.0-or-later`

Debian Live Build (`live-build`) configuration for producing the bootable hybrid BIOS/UEFI **VESTARA OS v0.2.0** ISO (`SquashFS` + `OverlayFS`) on Debian 13 ("trixie") amd64.

## Contents

| Path | Purpose |
| :--- | :--- |
| [`auto/config`](auto/config), [`auto/build`](auto/build), [`auto/clean`](auto/clean) | `lb config` entry points pinning `--distribution trixie`, `--architectures amd64`, `--binary-images iso-hybrid`, `--bootloaders syslinux,grub-efi`, `--apt-recommends false`, and forensic boot flags (`noswap ro noautologin module.sig_enforce=1 lockdown=integrity`) |
| [`config/package-lists/vestara-base.list.chroot`](config/package-lists/vestara-base.list.chroot) | Core live-boot, initramfs, systemd, `openssh-client`, and investigator shell utilities |
| [`config/package-lists/vestara-forensics.list.chroot`](config/package-lists/vestara-forensics.list.chroot) | DFIR & storage runtime (`libewf2`, `ewf-tools`, `fuse3`, `dmsetup`, `sleuthkit`, `gddrescue`, `yara`, `cryptsetup`, `lvm2`, `mdadm`, `nvme-cli`, `sqlite3`, `python3-cryptography`, `python3-yaml`). Build-only compilers (`gcc`, `libc6-dev`, `make`, `libewf-dev`) and unused Python packages (`python3-jinja2`, `python3-rich`) are excluded. |
| [`config/includes.chroot/etc/udev/rules.d/99-vestara-evidence-guard.rules`](config/includes.chroot/etc/udev/rules.d/99-vestara-evidence-guard.rules) | Inhibits desktop udisks2 automounting (`UDISKS_AUTO=0`) and sets read-only block posture on hotplugged drives |
| [`config/includes.chroot/etc/motd`](config/includes.chroot/etc/motd) | Investigator login banner with v0.2.0 E01 quick-reference commands and volatile `/cases` notice |
| [`config/hooks/live/0050-vestara-forensic-policy.hook.chroot`](config/hooks/live/0050-vestara-forensic-policy.hook.chroot) | Masks `swap.target`, creates `/cases`, updates `initramfs` for `6.12.117-vestara`, ensures the custom `-vestara` kernel is the sole boot kernel, and sanity-checks installed `/usr/lib/vestara/*` and `/usr/share/vestara/python/` |
| [`scripts/build-iso.sh`](scripts/build-iso.sh) | Builds `out/vestara-tools_0.2.0-1_amd64.deb` (or reuses via `--use-existing-deb`), stages `vestara-tools` + `linux-image-*vestara*.deb` via `config/packages.chroot/`, runs a clean `lb clean --purge` build, enforces all 7 post-chroot / pre-SquashFS verification gates, and atomically publishes `out/vestara-os-0.2.0-custom-amd64.iso` + `.packages` + `.sha256` |

## Building the ISO

Inside the Debian 13 build VM (`~/vestara`):

```bash
make iso
```

Or reuse a previously built and checksum-verified `out/vestara-tools_0.2.0-1_amd64.deb`:

```bash
bash live-build/scripts/build-iso.sh --use-existing-deb
```

The resulting hybrid ISO, installed package list, and SHA-256 digest are written atomically to `out/vestara-os-0.2.0-custom-amd64.iso`, `.packages`, and `.sha256`.
