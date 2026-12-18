# VESTARA OS v0.3.0 — Graphical Live Workstation Architecture & Operations Guide

`SPDX-License-Identifier: GPL-3.0-or-later`

## 1. Overview

**VESTARA OS v0.3.0** transforms the Debian 13 (`trixie`, `amd64`) DFIR Live ISO from a console-only image into a **minimal, security-hardened graphical forensic workstation** that boots directly into an unprivileged XFCE4 desktop session (`investigator`, UID `1000`) and automatically starts the existing local-only **VESTARA Forensic Workstation GUI** (`http://127.0.0.1:8484/`).

All v0.2.0 forensic and cryptographic guarantees are preserved unchanged:
- Custom `6.12.117-vestara` kernel (unchanged from v0.2.0 F2 Rev18) with latching block-layer Evidence Device Protection.
- Mode 1 namespace/seccomp-isolated E01 verification (`libvestara_ewf_shim.so`, `vestara_ewf_sandbox_launcher`).
- Fail-closed production `python3-cryptography` Ed25519 signing/verification, F8 read-only peer verification, F9 atomic exclusive key publication, and dual-layer local-user workstation authentication.
- Zero listening network daemons (`openssh-server` excluded; `ssh.service`/`ssh.socket` masked).

---

## 2. Graphical Stack Selection

VESTARA OS v0.3.0 selects **Xorg + LightDM + minimal XFCE4 + Firefox ESR**, installed with `--apt-recommends false`:

| Component | Packages | Rationale |
|---|---|---|
| Display Server | `xserver-xorg-core`, `xserver-xorg-input-libinput`, `xserver-xorg-video-{fbdev,vesa,vmware,qxl,intel,amdgpu}`, `xinit`, `x11-xserver-utils`, `xfonts-base`, `libgl1-mesa-dri`, `libglx-mesa0` | Broad VM (VirtualBox `vmsvga`, QEMU/KVM `qxl`, `fbdev`, `vesa`) and bare-metal compatibility without Wayland compositor edge cases |
| Session & Display Manager | `lightdm`, `lightdm-gtk-greeter`, `dbus-x11`, `dbus-user-session`, `libpam-systemd`, `polkitd` | Lightweight, deterministic autologin for unprivileged `investigator` (`UID 1000`) after `live-config.service`, with `XDG_RUNTIME_DIR` and `systemd --user` support |
| Minimal Desktop | `xfwm4`, `xfce4-session`, `xfce4-panel`, `xfce4-settings`, `xfdesktop4`, `xfce4-terminal`, `xfce4-notifyd`, `thunar`, `zenity`, `xclip`, fonts & icons | Familiar DFIR workspace with terminal, window management, clipboard, and desktop shortcuts, while avoiding office suites, media apps, or desktop automount services |
| Local GUI Browser | `firefox-esr` (offline-hardened via `/etc/firefox-esr/policies/policies.json` and `/etc/firefox-esr/vestara-forensic.js`) | Native client for the existing VESTARA Workstation web UI with telemetry, Pocket, Sync, captive-portal pings, DNS prefetch, and update checks disabled |

Because `live-build/auto/config` enforces `--apt-recommends false`, `udisks2`, `gvfs`, `gvfs-daemons`, `gvfs-backends`, `gvfs-fuse`, and `thunar-volman` are **never installed** into the ISO.

---

## 3. Automatic Workstation GUI Startup & Authentication Model

### Least-Privilege Startup Flow

1. **LightDM Autologin:** `/etc/systemd/system/lightdm.service.d/10-after-live-config.conf` orders LightDM strictly after `live-config.service`. `/etc/lightdm/lightdm.conf.d/50-vestara-autologin.conf` logs unprivileged `investigator` (`UID 1000`, never `root`) into `xfce`. Text consoles (`Ctrl+Alt+F2`..`F6`) remain password-protected (`investigator` / `live`) as a fallback path.
2. **Systemd User Backend Service:** `/usr/lib/systemd/user/vestara-workstation.service` (enabled in `/etc/systemd/user/default.target.wants/`) starts as `investigator`:
   ```text
   /usr/bin/vestara workstation --cases-root /cases --port 8484 --no-print-token
   ```
   - Hardened with `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `LockPersonality=yes`, and `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`.
   - Binds strictly to `127.0.0.1:8484`.
   - `--no-print-token` suppresses the raw 64-hex session token from `stdout` / `journald` logs; the token is written exclusively via `O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`) inside `$XDG_RUNTIME_DIR/vestara-workstation/` (`0700`, owned by `investigator`).
3. **Deterministic Readiness Orchestrator:** `/etc/xdg/autostart/vestara-workstation-autostart.desktop` runs `/usr/bin/vestara-workstation-session --autostart`:
   - Ensures `vestara-workstation.service` is running (falling back to a managed user process if `systemd --user` is unavailable).
   - Polls `GET http://127.0.0.1:8484/api/auth/status` until HTTP `200` confirms readiness (up to 20s).
   - **On failure:** displays a secret-free diagnostic dialog (`zenity` / terminal fallback) with `systemctl --user status` and recent journal output rather than an endless loading screen.
   - **On readiness:** launches `firefox-esr --new-window http://127.0.0.1:8484/` — plain URL only (**zero tokens in URLs, argv, logs, or shell history**).
4. **Signing Into the Workstation:**
   - The Workstation UI loads immediately and displays the **VESTARA Workstation Authentication** modal (`POST /api/auth/login` → `HttpOnly; SameSite=Strict` cookie + per-session `X-Vestara-Token` CSRF header, 30-minute sliding idle timeout, 8-hour absolute max lifetime).
   - Click the **VESTARA Session Token** desktop shortcut (or run `vestara-workstation-token` in a terminal) to read/copy the `0600` session token from `$XDG_RUNTIME_DIR/vestara-workstation/` cleanly into the X11 clipboard (via `xclip` stdin pipe, never argv).
5. **Manual Relaunch:** If Firefox ESR is closed, reopen the GUI anytime via the **VESTARA Forensic Workstation** desktop icon, the XFCE Applications menu, or by running `vestara-workstation-session`.
6. **Privileged Block/Kernel Operations:** Because the default desktop and `vestara-workstation.service` run unprivileged as `investigator`, read-only case/device/custody/report views work immediately without root. For privileged operations (`vestara evidence protect /dev/<disk>`, raw/E01 block acquisition, Mode 1 isolated E01 verification), either run `sudo -E vestara ...` in **Forensic Terminal** or stop the user service (`systemctl --user stop vestara-workstation.service`) and run `sudo -E vestara workstation --cases-root /cases --port 8484` (which honors `SUDO_UID=1000` so `investigator`'s Firefox ESR can authenticate while still blocking all other local OS users).

---

## 4. Defense-in-Depth Automount Prevention Policy

VESTARA OS v0.3.0 prevents silent mounting or desktop probing of removable storage through **seven independent layers**:

1. **Package Exclusion:** `udisks2`, `thunar-volman`, `gvfs`, `gvfs-daemons`, `gvfs-backends`, `gvfs-fuse`, `usbmount`, and `autofs` are excluded (`--apt-recommends false`) and verified absent by ISO build **Gate 8**.
2. **Systemd Masking:** `udisks2.service`, `swap.target`, and user units (`gvfs-daemon.service`, `gvfs-udisks2-volume-monitor.service`, `gvfs-gphoto2-volume-monitor.service`, `gvfs-mtp-volume-monitor.service`, `gvfs-afc-volume-monitor.service`, `gvfs-goa-volume-monitor.service`) are masked to `/dev/null`.
3. **udev Block Guard (`/etc/udev/rules.d/99-vestara-evidence-guard.rules`):** Sets `UDISKS_AUTO="0"`, `UDISKS_IGNORE="1"`, and `UDISKS_PRESENTATION_HIDE="1"` on all `SUBSYSTEM=="block"` devices.
4. **Polkit Rule (`/etc/polkit-1/rules.d/49-vestara-no-automount.rules`):** Unconditionally returns `polkit.Result.NO` for `org.freedesktop.udisks2.filesystem-mount*`, `encrypted-unlock*`, and `loop-setup*`.
5. **XFCE / Thunar / xfdesktop Policy (`/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/` & `/etc/skel/`):** Disables `thunar-volman` (`automount-drives`, `automount-media`, `autobrowse`, `autoopen`, `autorun`), disables `thunar` `misc-volume-management`, and hides all removable/fixed/filesystem icons on `xfdesktop4`.
6. **XDG Autostart Hardening:** Any stray `*volman*` or `*udisks*` desktop autostart entries are marked `Hidden=true`.
7. **Manual Mounting & F2 Preserved:** Intentional mounting by the investigator (`sudo mount -t ext4 /dev/sdX1 /cases` or read-only mounts) and explicit kernel Evidence Device Protection (`sudo vestara evidence protect /dev/<disk>`) remain fully functional.

---

## 5. Known Limitations & Honest Qualifications

- **Software Write-Protection Boundary:** Kernel Evidence Device Protection (`F2`) is a software control inside the running kernel, **not** a certified hardware write blocker. Explicit per-device locking (`sudo vestara evidence protect /dev/<disk>`) is required unless booted with `block.autoprotect=1`.
- **Unprivileged Default Workstation Service & Live-Mode `NOPASSWD` Sudo Qualification:** The auto-started `vestara-workstation.service`, XFCE4 desktop, and Firefox ESR run as unprivileged `investigator` (`UID 1000`) to reduce accidental privilege exposure and enforce loopback peer-UID, `0600` token, and CSRF boundaries. However, because Debian Live (`live-config`) grants `investigator` `NOPASSWD: ALL` `sudo` privileges in Live mode, **running the GUI/backend unprivileged does NOT isolate a compromised `investigator` desktop session from `root` privileges**—any code executing as `investigator` can elevate via `sudo`. Privileged kernel/block actions (`evidence protect`, raw/E01 block acquisition) therefore remain behind explicit `sudo` invocation for operational discipline rather than a hard security boundary against `investigator` itself.
- **No Automatic Browser Token Injection:** To preserve v0.2.0's authentication boundary (never placing tokens in URLs, argv, or logs), the investigator pastes the `0600` session token once per session using the `VESTARA Session Token` helper.
- **Volatile Live RAM Storage:** `/` and `/cases` remain volatile RAM OverlayFS until a persistent storage volume is explicitly mounted at `/cases`.
- **Text Console Fallback:** If Xorg/LightDM cannot initialize on exotic display hardware, switch to `Ctrl+Alt+F2`..`F6` or boot with `systemd.unit=multi-user.target` (login `investigator` / `live`).
