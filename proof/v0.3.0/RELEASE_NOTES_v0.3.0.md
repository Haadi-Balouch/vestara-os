# VESTARA OS v0.3.0 Release Notes — Graphical Live Workstation

**Release Tag (Proposed):** `v0.3.0`  
**Base Release:** `v0.2.0` (`ec8c2796e709151a2822e5c2efedfd430f5687de`)  
**Custom Kernel:** `6.12.117-vestara` (unchanged from accepted v0.2.0 F2 Rev18)

## 1. Highlights

VESTARA OS v0.3.0 turns the Debian 13 (`trixie`, `amd64`) DFIR Live ISO into a **minimal, automount-hardened graphical forensic workstation** while preserving every v0.2.0 kernel, cryptographic, E01 isolation, and authentication guarantee:

- **Minimal Graphical Stack:** Xorg + LightDM + minimal XFCE4 + offline-hardened Firefox ESR (`--apt-recommends false`; zero office/media suites, zero `openssh-server`, zero compilers).
- **Least-Privilege Autologin & Deterministic GUI Autostart:** LightDM logs unprivileged `investigator` (`UID 1000`, never `root`) into XFCE4 after `live-config.service`. Systemd user unit `vestara-workstation.service` starts `/usr/bin/vestara workstation --cases-root /cases --port 8484 --no-print-token` (loopback-only, zero raw token in journald), and `/usr/bin/vestara-workstation-session` verifies `GET /api/auth/status` readiness before opening Firefox ESR to plain `http://127.0.0.1:8484/` (or showing a secret-free diagnostic dialog on failure).
- **Secure Token Retrieval & Relaunch:** Desktop shortcuts provide one-click relaunch (`VESTARA Forensic Workstation`), secure `0600` token retrieval/clipboard copy (`VESTARA Session Token` via `vestara-workstation-token`), and `Forensic Terminal`, with `Ctrl+Alt+F2`..`F6` text console fallback.
- **7-Layer Automount Prevention:** Excludes `udisks2`, `thunar-volman`, `gvfs*`, `usbmount`, and `autofs` from the ISO (enforced by build **Gate 8**); masks `udisks2.service` and user `gvfs-*` units; enforces Polkit hard-deny (`49-vestara-no-automount.rules`), udev block guards (`UDISKS_AUTO=0`, `UDISKS_IGNORE=1`, `UDISKS_PRESENTATION_HIDE=1`), and XFCE/Thunar/xfdesktop automount-off policies. Verified live with a pre-formatted ext4 test disk remaining unmounted and byte-for-byte unchanged (`8d1ab21fa4...`) after graphical boot.
- **Workstation Hardening Polish:** Added `--no-print-token` CLI flag and `OverflowError` -> `ValueError` handling for huge-integer session timeout inputs.

## 2. Validated Release Artifacts & Checksums

| Artifact | Size | SHA-256 |
|---|---:|---|
| `vestara-tools_0.3.0-1_amd64.deb` | `268,068` bytes | `b89b06fa0c2a88aea3a06acef1f493588cc5b4def36a00f2e1a60168eb17ef39` |
| `vestara-os-0.3.0-custom-amd64.iso` | `606,076,928` bytes | `bb48f5d4f63213371ca4b0a5cb93cd0a3b57d9d8fe82b34c74437a927677e8ee` |
| `/usr/lib/vestara/libvestara_ewf_shim.so` (`0555`) | `30,560` bytes | `ffbcd399d2eee5735f461c8e9c37de71133496356fca17626d97efc7c21c8328` |
| `/usr/lib/vestara/vestara_ewf_sandbox_launcher` (`0555`) | `30,872` bytes | `2cb68302080bba0bad468b8e9bf20ad3d08d69a40d5778cf43a55e95d4f1ba6f` |

## 3. Validation Summary (Operator-Executed on Native Debian 13 & VirtualBox)

- **Native Debian 13 Unprivileged Suite (`VESTARA_ALLOW_TEST_CRYPTO` unset):** `283` discovered → `278` passed, `5` root-only skipped, `0` failed (`69.343s`), including `6/6` in `test_graphical_live_v030.py`.
- **Native Debian 13 Privileged Suites on Actual `6.12.117-vestara` Kernel (`VESTARA_ALLOW_TEST_CRYPTO` unset):**
  - `sudo make test-privileged` (`test_e01_acquisition_orchestration`, `6.12.117-vestara`): **`46/46` passed, `0` skipped, `0` failed** (`26.412s`), including `test_e01_t01_protected_loop_device_and_end_to_end_cli`. *(Retained environmental mismatch record: an earlier run on stock `6.12.118+deb13-amd64` recorded `45` passed / `1` error on `test_e01_t01` due to missing `/sys/block/loop0/vestara_protected` on stock Linux; see `v030_priv_e01.log`.)*
  - Combined privileged F4 + Mode 1 + Workstation GUI suite (`6.12.117-vestara`): **`49/49` passed, `0` skipped, `0` failed** (`54.257s`; `test_v011_security_regressions` `15/15` + `test_ewf_verify_sandbox` `27/27` + `test_workstation_gui` `7/7` including real `root` vs `UID 65534 nobody`).
  - Live F6 parent-`SIGKILL` proof against `vestara-tools_0.3.0-1_amd64.deb` launcher: `PASS` (`2.64 ms`, `ORPHAN_WORKERS=[]`).
  - *(Overlapping suites are reported separately and never summed; skipped tests are never counted as passes.)*
- **ISO Build & Booted Graphical Validation (`vestara-test`, 2 GB RAM, 2 vCPU, `6.12.117-vestara`):**
  - All `8/8` pre-SquashFS security & graphical gates passed.
  - Automatic LightDM → XFCE4 → `vestara-workstation.service` → Firefox ESR startup (`http://127.0.0.1:8484/`, zero token in URL/journald) verified visually and programmatically; close & manual reopen verified (`PASS`).
  - Pre-formatted ext4 test evidence disk remained unmounted (`EVID_MOUNTS=NONE`) and byte-for-byte unchanged (`8d1ab21fa4...`); F2 write-lock, manual `/cases` mount, E01 + Mode 1 verification, RAW + F8 read-only verification all passed.
  - Measured performance: `25.560s` total boot (`8.862s` kernel + `16.697s` userspace), `879 MiB` RAM used / `1,098 MiB` available with XFCE4 + Firefox ESR + Workstation backend (`37.7 MiB` RSS) active, `0` Swap.

## 4. Known Limitations & Security Qualifications

- **Software Write-Protection Boundary:** Kernel Evidence Device Protection (`F2`) is a software kernel control, **not** a certified hardware write blocker; explicit `sudo vestara evidence protect /dev/<disk>` is required per device unless booted with `block.autoprotect=1`.
- **Live-Mode `investigator` `NOPASSWD` Sudo Qualification:** Although XFCE4, Firefox ESR, and `vestara-workstation.service` run as unprivileged `investigator` (`UID 1000`) to reduce accidental exposure and enforce loopback peer-UID/token/CSRF controls, Debian Live grants `investigator` `NOPASSWD: ALL` `sudo` privileges in Live mode. Running the GUI/backend unprivileged therefore does **not** isolate a compromised `investigator` desktop session from `root` privileges.
- **Volatile Live Storage:** `/` and `/cases` remain volatile RAM OverlayFS until an investigator explicitly mounts persistent storage at `/cases`.
