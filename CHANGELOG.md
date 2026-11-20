# Changelog

All notable changes to **VESTARA OS** are documented in this file.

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
