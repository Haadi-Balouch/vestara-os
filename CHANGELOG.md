# Changelog

All notable changes to **VESTARA OS** are documented in this file.

---

## [0.3.0] — Unreleased Draft (Graphical Live Workstation Release)

- **Graphical Live Stack:** Minimal Xorg + LightDM + XFCE4 + offline-hardened Firefox ESR (`live-build/config/package-lists/vestara-desktop.list.chroot`, `--apt-recommends false`).
- **Deterministic Workstation GUI Autostart:**
  - Added least-privilege systemd user unit `/usr/lib/systemd/user/vestara-workstation.service` running `/usr/bin/vestara workstation --cases-root /cases --port 8484 --no-print-token` as unprivileged `investigator` (`UID 1000`).
  - Added `/usr/bin/vestara-workstation-session` (readiness probe against `GET /api/auth/status`, graphical/terminal startup diagnostics on failure, plain-URL Firefox ESR launch with zero tokens in URL/argv/logs) and `/etc/xdg/autostart/vestara-workstation-autostart.desktop`.
  - Added `/usr/bin/vestara-workstation-token` (strict `0700`/`0600`/non-symlink token reader + X11 clipboard helper via `xclip`) and `/etc/skel/Desktop/` shortcuts (`VESTARA Forensic Workstation`, `VESTARA Session Token`, `Forensic Terminal`).
- **7-Layer Automount Prevention:** Excluded `udisks2`, `gvfs*`, `thunar-volman`, `usbmount`, and `autofs` from the ISO; masked `udisks2.service` and user `gvfs-*` units; added Polkit hard-deny (`49-vestara-no-automount.rules`), extended udev block guard (`UDISKS_PRESENTATION_HIDE="1"`), disabled XFCE/Thunar/xfdesktop automount & removable icons, and enforced chroot verification in **Gate 8** (`live-build/scripts/build-iso.sh`).
- **Workstation CLI & API Polish:** Added `--no-print-token` to `vestara workstation`/`dashboard` so systemd journald never captures raw session tokens; handled huge-integer `OverflowError` consistently as `ValueError` in timeout validation (`server.py`).
- **Documentation & Tests:** Added [`docs/graphical-live-workstation.md`](docs/graphical-live-workstation.md), updated [`README.md`](README.md) and [`live-build/README.md`](live-build/README.md), and added `vestara/tests/unit/test_graphical_live_v030.py`.
- **Preserved Baseline:** Custom `6.12.117-vestara` F2 kernel (`kernel/`), F1–F9 security controls, dual-layer local-user workstation auth, and `v0.2.0` release tag/artifacts remain untouched.

---

## [0.2.0] — 2026-11-29 (E01 Acquisition, Mode 1 Isolated Verification & Debian Packaging Release)

- **Debian Package (`vestara-tools_0.2.0-1_amd64.deb`):** SHA-256 `43487c6fd82a095d59805db9a583a2d5f1874bbf7b15491ea0cf6eefc982b0d5` (offline reproducible build across consecutive clean builds, Stages 1–4 ELF & archive gates)
- **Live ISO (`vestara-os-0.2.0-custom-amd64.iso`):** SHA-256 `bc4ff6c5afde55901df5caf7ec70f870c3f9ba050b8d08c19ae88594b68871b2` (clean `lb clean --purge` build with `vestara-tools 0.2.0-1` + `6.12.117-vestara`, compiler-free chroot, verified booted on VirtualBox)
- **Proof Bundle:** [`proof/v0.2.0/`](proof/v0.2.0/README.md) (collected after booted Live ISO verification; [`proof/v0.1/`](proof/v0.1/README.md) and [`proof/v0.1.1/`](proof/v0.1.1/README.md) remain unchanged)

### Added & Hardened (Phases 2–5)
- **Phase 2 — Schema v3 & Atomic Migration (`vestara/case/db.py`, `vestara/case/migration.py`):**
  - Expanded SQLite case schema to Schema v3 (33-column `evidence_items`, 9-column `evidence_segments`, E01 metadata, bad-sector ranges, readable-extents digests) with single-transaction idempotent `vestara case migrate` from Schema v1/v2.
- **Phase 3b — Source Safety & Calibrated Capacity Planner (`source_safety.py`, `capacity.py`):**
  - Enforced 4-gate source safety (`BLKGETDISKSEQ` block identity, recursive holder/mount/swap rejection, source-destination collision checks) and calibrated 6-term `ext4` E01 capacity planning with volatile destination refusal (`UnsupportedDestinationError`).
- **Phase 3c — Crash-Durable Commit & 16-Row Recovery (`durability.py`, `commit_recovery.py`):**
  - Implemented `CaseLifecycleLock`, anchored `O_NOFOLLOW` directory operations, Barrier 5 single-transaction SQLite commit with permanent `COMMIT_INTENT.json`, and 7-source idempotent recovery (`vestara case recover`).
- **Phase 4a — Hardened C11 `libewf` Shim & Pass-1 Hashing (`_native/_ewf_shim.c`, `build_shim.py`, `ewf_shim.py`, `ewf_hashing.py`):**
  - Compiled `libvestara_ewf_shim.so` with strict ELF hardening (`DT_NEEDED == {libewf.so.2, libc.so.6}`, 7 exported symbols, Full RELRO, NX, mode `0555`), single-pass 4-way hashing, and `VESTARA-READABLE-EXTENTS-V1`.
- **Phase 4b — Mode 1 Isolated E01 Verification (`_native/_ewf_sandbox_launcher.c`, `ewf_seccomp.py`, `ewf_verify_worker.py`, `ewf_verify_snapshot.py`):**
  - Compiled `vestara_ewf_sandbox_launcher` (`PIE`, `DT_NEEDED == {libc.so.6}`, Full RELRO, NX, mode `0555`) enforcing 5 Linux namespaces, `open_tree(OPEN_TREE_CLONE)` + `move_mount()` + `pivot_root`, unprivileged `65534:65534` drop, zero capabilities, `PR_SET_NO_NEW_PRIVS=1`, W^X (`r-xp`), and `seccomp-bpf` `TSYNC`.
- **Phase 4c — End-to-End E01 Orchestration & CLI (`e01_acquire.py`, `e01_verify.py`, `cli/main.py`):**
  - Integrated 13-step E01 acquisition (`vestara evidence acquire --format e01`), Stages 0–5 post-acquisition verification (`vestara evidence verify`) with unconditional Stage 2b immutable SQLite baseline validation, and WAL writer-reservation three-valued audit persistence (`CONFIRMED_COMMITTED`, `CONFIRMED_ROLLED_BACK`, `INDETERMINATE_AUDIT_COMMIT`).
- **Phase 5 — Debian Packaging, Live ISO Integration, Read-Only Diagnostics & Operations Docs (`packaging/`, `live-build/`, `doctor.py`, `docs/e01-operations-guide.md`):**
  - Packaged `vestara-tools_0.2.0-1_amd64.deb` with isolated `/usr/share/vestara/python/vestara/`, deterministic `/usr/bin/vestara` (`-I` + containment check) and `vestara.pth` import precedence, 7-stage native artifact lifecycle with post-strip `/usr/share/vestara/native-artifacts.json`, and minimal audited runtime `Depends`.
  - Updated `live-build/scripts/build-iso.sh` to clean `lb clean --purge` builds installing `vestara-tools` via `packages.chroot/`, enforcing 7 post-chroot security gates, and excluding build-only compilers (`libewf-dev`, `gcc`, `libc6-dev`, `make`) and unused Python packages (`python3-rich`, `python3-jinja2`) from the Live ISO.
  - Extended `vestara doctor` strictly read-only to report native artifact integrity, isolated Python tree posture, `ewfverify`/`ewfmount`/`fusermount`/`fusermount3`/`dmsetup` paths, and non-destructive legacy path warnings.

---

## [0.1.1] — 2026-11-17 (Security & Stabilization Release)

- **Bootable Hybrid Live ISO (`vestara-os-0.1.1-custom-amd64.iso`):** SHA-256 `3bb67b2b99ac4f687eee060c17724ad6f01bb64c99b61da749243d3499ec54a5`
- **Custom Kernel Image (`linux-image-6.12.117-vestara_6.12.117-1vestara1_amd64.deb`):** SHA-256 `f45ca3c227731c70a1abaa5437d69ab5d16afe6378c3373d3bc5a3c027d2eab1`
- **Proof Bundle:** [`proof/v0.1.1/`](proof/v0.1.1/README.md) (while [`proof/v0.1/`](proof/v0.1/README.md) remains unchanged at `v0.1.0` commit `c7c2cbb`)

### Fixed & Hardened (`F1`–`F9`)
- **F1 — Kernel Passthrough Protection (`block/ioctl.c`, `drivers/scsi/scsi_ioctl.c`, `drivers/nvme/host/ioctl.c`):**
  - Intercepted `SG_IO` and legacy `SCSI_IOCTL_SEND_COMMAND` / `HDIO_DRIVE_*` ioctls at both the block layer (`blkdev_ioctl`) and the SCSI queue layer (`scsi_fill_sghdr_rq`, `sg_scsi_ioctl` via `QUEUE_FLAG_VESTARA_PROTECTED`), blocking `SG_DXFER_TO_DEV` transfers and non-read-safe SCSI CDBs (`WRITE_6/10/12/16`, `FORMAT_UNIT`, `SYNCHRONIZE_CACHE`, `UNMAP`, `WRITE_SAME`, `ERASE`, `MODE_SELECT`) even for `CAP_SYS_RAWIO` / `CAP_SYS_ADMIN` while preserving read-safe inspection CDBs (`INQUIRY`, `READ_CAPACITY`, `READ_10`, `MODE_SENSE`, `REPORT_LUNS`).
  - Guarded `nvme_cmd_allowed()` across `/dev/nvme*`, `/dev/ng*`, and `io_uring`, rejecting write/destructive I/O and Admin passthrough opcodes when any namespace on the controller is evidence-protected.
  - Blocked `BLKPG` partition-table mutation and `BLK*ZONE` zone-management ioctls on protected disks.
- **F2 — Partition Protection & Kernel Auto-Protect (`block/genhd.c`):**
  - Updated `vestara_lock_disk_protected()` to propagate `BD_READ_ONLY` across all existing partition `block_device`s in `disk->part_tbl` (`xa_for_each` under `rcu_read_lock()`).
  - Added kernel module parameter `/sys/module/block/parameters/autoprotect` (`block.autoprotect=1`) to lock newly attached disks/loops inside `device_add_disk()` / `set_disk_ro()` before userspace udev rules run.
- **WP2 — Module Signature Enforcement & Kernel Lockdown (`vestara.fragment`, `live-build/auto/config`):**
  - Enforced `CONFIG_MODULE_SIG=y`, `CONFIG_MODULE_SIG_ALL=y`, `CONFIG_SECURITY_LOCKDOWN_LSM=y`, and added `module.sig_enforce=1 lockdown=integrity` to Live ISO boot parameters.
- **F3 — Offline Collector Symlink Escape Prevention (`vestara/orchestrator/collectors/offline/collector.py`):**
  - Replaced symlink-following directory traversal with component-by-component inspection and `os.walk(..., followlinks=False)`. Symlinks (file symlinks, directory symlinks, broken symlinks, and intermediate path symlinks) are never dereferenced into the VESTARA host filesystem; instead, their raw link target (`os.readlink()`) and `lstat` metadata are recorded.
- **F4 — Private Signing Key Isolation (`vestara/common/ed25519.py`, `vestara/case/db.py`):**
  - Moved private Ed25519 signing keys (`<key_id>.ed25519.key`, mode `0600`) out of `<case_dir>/keys/` into an isolated `0700` key store (`~/.config/vestara/keys` or `VESTARA_KEY_STORE`). Only `.ed25519.pub` is stored inside `<case_dir>/keys/`.
- **F5 — Five-State Custody & Manifest Verification (`vestara/evidence/custody.py`, `vestara/evidence/manifest.py`):**
  - Added `TrustedKeyStore` (`vestara trust add/list/revoke`) and `--trusted-pubkey` verification, distinguishing `VALID_AND_TRUSTED`, `VALID_UNTRUSTED_KEY`, `MODIFIED_CUSTODY_CHAIN`, `UNCHECKPOINTED_TAIL` (rejecting uncheckpointed tail entries), and `MISSING_OR_INVALID_CHECKPOINT`.
- **F6 — Fail-Closed Production Cryptography (`vestara/common/ed25519.py`):**
  - Production signing and verification require `python3-cryptography` (OpenSSL C backend) and fail closed if absent unless `VESTARA_ALLOW_TEST_CRYPTO=1` is explicitly set for offline unit-test runners.
- **F7 — Atomic 10-Step `.part` Streaming Acquisition (`vestara/evidence/verify.py`):**
  - Replaced 3-pass copy with single-pass streaming + hashing into `<evidence_id>.raw.part`, `flush` + `os.fsync`, independent disk verification hash pass, and atomic rename to `<evidence_id>.raw`. Failed or interrupted acquisitions retain `.raw.incomplete` marked `INCOMPLETE_FAILED` and log `EVIDENCE_ACQUISITION_STARTED` + `EVIDENCE_ACQUISITION_FAILED` in `custody_journal`.
- **F8 — Live SSH Collector Hardening (`vestara/orchestrator/collectors/live_ssh/collector.py`):**
  - Defaulted to `StrictHostKeyChecking=yes` (no silent fallback to TOFU), added execution timeouts, deterministic child process cleanup (`terminate` + `kill` + `wait`), and bounded `max_stdout_bytes` / `max_stderr_bytes` with explicit truncation notices.
- **F9 — Dashboard DNS-Rebinding Defense & `vestara doctor` (`vestara/dashboard/server.py`, `vestara/diagnostics/doctor.py`):**
  - Added `Host` and `Origin` loopback header validation (`403 Forbidden` on spoofed headers) and `Content-Security-Policy` / `X-Frame-Options: DENY` headers.
  - Added read-only `vestara doctor` diagnostic subcommand.

---

## [0.1.0] — 2026-11-15 (Initial Baseline Prototype — Tag `v0.1.0`, Commit `c7c2cbb`)

- Initial custom Debian 13 ("trixie") amd64 live distribution with recompiled `6.12.117-vestara` kernel, Evidence Engine, Mode-Separated Playbooks, MITRE ATT&CK Correlation Engine (`VESTARA-RULE-001`–`008`), HTML Report exporter, and local-only (`127.0.0.1`) dashboard.
