# VESTARA live-build configuration

Debian Live Build configuration for the VESTARA ISO (SquashFS + OverlayFS).

| Path | Purpose | Status |
|---|---|---|
| `auto/config`, `auto/build`, `auto/clean` | live-build entry points (the `lb config` options live here, in git) | next milestone |
| `config/package-lists/*.list.chroot` | base, forensics, python-deps, desktop | next milestone |
| `config/includes.chroot/` | udev rules, no-automount policy, systemd units, branding | next milestone |
| `config/hooks/live/` | chroot hooks (lock down automount, enable services) | next milestone |
| `config/bootloaders/` | GRUB/isolinux menus, boot parameters, branding | next milestone |
| `config/archives/` | snapshot.debian.org pin | next milestone |
| `config/packages.chroot/` | our kernel and `vestara-tools` `.deb`s, copied in at build time (git-ignored) | after the kernel milestone |
| `scripts/build-iso.sh` | inject our `.deb`s, run `lb build`, hash the ISO | next milestone |

The first ISO uses the **stock Debian kernel** to prove that live-build and
booting work before the kernel changes. The custom kernel replaces it after
that.
