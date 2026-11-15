# VESTARA Live-Build Configuration

`SPDX-License-Identifier: GPL-3.0-or-later`

Debian Live Build (`live-build`) configuration for producing the bootable hybrid BIOS/UEFI **VESTARA OS** ISO (`SquashFS` + `OverlayFS`) on Debian 13 ("trixie") amd64.

## Contents

| Path | Purpose |
| :--- | :--- |
| [`auto/config`](auto/config), [`auto/build`](auto/build), [`auto/clean`](auto/clean) | `lb config` entry points pinning `--distribution trixie`, `--architectures amd64`, `--binary-images iso-hybrid`, `--bootloaders syslinux,grub-efi`, and forensic boot flags (`noswap ro noautologin`) |
| [`config/package-lists/vestara-base.list.chroot`](config/package-lists/vestara-base.list.chroot) | Core live-boot, initramfs, systemd, SSH, and investigator shell utilities |
| [`config/package-lists/vestara-forensics.list.chroot`](config/package-lists/vestara-forensics.list.chroot) | DFIR & storage toolkit (`sleuthkit`, `gddrescue`, `ewf-tools`, `yara`, `cryptsetup`, `lvm2`, `mdadm`, `nvme-cli`, `sqlite3`, `python3-cryptography`, `python3-yaml`) |
| [`config/includes.chroot/etc/udev/rules.d/99-vestara-evidence-guard.rules`](config/includes.chroot/etc/udev/rules.d/99-vestara-evidence-guard.rules) | Inhibits desktop udisks2 automounting (`UDISKS_AUTO=0`) and sets read-only block posture on hotplugged drives |
| [`config/includes.chroot/etc/motd`](config/includes.chroot/etc/motd) | Investigator login banner with quick-reference `vestara` CLI commands |
| [`config/hooks/live/0050-vestara-forensic-policy.hook.chroot`](config/hooks/live/0050-vestara-forensic-policy.hook.chroot) | Masks `swap.target`, creates `/cases`, updates `initramfs` for `6.12.117-vestara`, and ensures the custom `-vestara` kernel is the default boot kernel |
| [`scripts/build-iso.sh`](scripts/build-iso.sh) | Stages the `vestara` Python engine, playbooks, rules, and `kernel/out/linux-image-*vestara*.deb` into the live chroot, runs `lb build`, and outputs `out/vestara-os-0.1.0-custom-amd64.iso` + `.sha256` |

## Building the ISO

Inside the Debian 13 build VM (`~/vestara`):

```bash
make iso
```

The resulting hybrid ISO and its SHA-256 digest are written to `out/vestara-os-0.1.0-custom-amd64.iso`.
