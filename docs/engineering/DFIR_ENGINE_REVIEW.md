# VESTARA OS — DFIR Engine & Live OS Security Review (Phases 5 & 6)

`SPDX-License-Identifier: GPL-3.0-or-later`

This document records the line-by-line Phase 5 and Phase 6 audit findings across the VESTARA Live OS configuration (`live-build/`) and userspace DFIR engine (`vestara/src/vestara/`).

---

## 1. Phase 5 Audit: Live OS, Udev & Storage Safety

### 1.1 Udev Rules & Hotplug Protection Window (`99-vestara-evidence-guard.rules`)
- **Inspected file:** [`live-build/config/includes.chroot/etc/udev/rules.d/99-vestara-evidence-guard.rules`](../../live-build/config/includes.chroot/etc/udev/rules.d/99-vestara-evidence-guard.rules)
- **Current `v0.1.0` rule:**
  ```udev
  SUBSYSTEM=="block", ENV{UDISKS_AUTO}="0", ENV{UDISKS_IGNORE}="1"
  ```
- **Findings:**
  1. `UDISKS_AUTO="0"` and `UDISKS_IGNORE="1"` prevent desktop/UDisks2 automounting, and `0050-vestara-forensic-policy.hook.chroot` masks `swap.target` (`noswap` is also in `--bootappend-live`).
  2. **Gap 1 (No Automatic Kernel Lock in Udev):** In `v0.1.0`, the udev rule does not automatically set `/sys/block/%k/ro` or `/sys/block/%k/vestara_protected` when an external USB/SATA disk is attached; the examiner must run `vestara evidence protect /dev/sdX` manually.
  3. **Gap 2 (Pre-Udev Kernel Probe Window):** Between the kernel's `device_add_disk()` call and userspace `udevd` processing the `add` uevent, the device exists in the kernel without `GD_EVIDENCE_PROTECTED` set.
- **Required Fix (`v0.1.1` & `v0.2.0`):**
  - In `v0.1.1`: Update `99-vestara-evidence-guard.rules` so non-loop/non-ram/non-live-boot whole disks (`KERNEL=="sd*[!0-9]|nvme*n*|vd*[!0-9]|hd*[!0-9]"`) that do not carry the `VESTARA_LIVE` ISO label or `VESTARA_CASE_RW` label automatically trigger `ATTR{vestara_protected}="1"` on `add` events.
  - In `v0.2.0`: Implement the kernel boot parameter `vestara.autoprotect=1` inside `block/genhd.c` (`device_add_disk()`) to latch `GD_EVIDENCE_PROTECTED` synchronously inside the kernel before the block device is exposed to userspace.

### 1.2 System Diagnostics (`vestara doctor`)
- **Finding:** `v0.1.0` has `vestara evidence check-protection`, but lacks a comprehensive read-only system health and security posture check (`vestara doctor`).
- **Required Addition (`v0.1.1`):** Implement `vestara doctor` (`vestara/src/vestara/diagnostics/doctor.py`) to inspect and report (without modifying any evidence state):
  1. Running kernel release (`*-vestara`) and `/sys/block/*/vestara_protected` availability.
  2. Kernel lockdown state (`/sys/kernel/security/lockdown`) and module signature enforcement (`/sys/module/module/parameters/sig_enforce`).
  3. Swap status (`/proc/swaps` must have zero active devices).
  4. Udev guard rule presence (`/etc/udev/rules.d/99-vestara-evidence-guard.rules`).
  5. Production cryptographic backend (`python3-cryptography` installed and active).
  6. Attached block devices and their current protection posture.
  7. System clock UTC configuration and free disk space on `/cases` / `/tmp`.

---

## 2. Phase 6 Audit: Userspace DFIR Engine (`vestara/src/vestara/`)

### 2.1 Offline Collector Audit (`orchestrator/collectors/offline/collector.py`)
- **Inspected lines 26–49:**
  ```python
  rel = step.target.lstrip("/\\")
  target_path = (self.mounted_root / rel).resolve()
  if self.mounted_root not in target_path.parents and target_path != self.mounted_root:
      raise ValueError(...)
  if target_path.is_dir():
      for child in sorted(target_path.rglob("*")):
          if child.is_file():
              ...
              chunks.append(header + child.read_bytes() + b"\n")
  ```
- **Findings:**
  1. **CRITICAL SECURITY BUG (Symlink Escape Inside Mounted Evidence):**
     While `target_path` itself is checked with `.resolve()` against `self.mounted_root`, when `target_path` is a directory (or if a file inside a directory is a symlink on the suspect disk, e.g., `/mnt/evidence/etc/cron.d/backdoor -> /etc/shadow`), `child.is_file()` returns `True` for a symlink pointing to a regular file on the **VESTARA host filesystem**, and `child.read_bytes()` reads the host file! Similarly, if `step.target` is a direct symlink (`etc/passwd -> /etc/shadow`), `Path.resolve()` resolves the symlink target `/etc/shadow` (which fails the `self.mounted_root` check), **but** a relative symlink pointing within or outside `mounted_root` during `rglob("*")` is not checked per-child!
  2. **Missing Stat Metadata:** `OfflineCollector` currently captures only raw file bytes without recording file `size`, `mode`, `uid`, `gid`, `mtime_ns`, `ctime_ns`, or `inode`.
- **Required Fix (`v0.1.1`):**
  - Never follow symlinks outside `mounted_root`: check `child.is_symlink()` on both `self.mounted_root / rel` and every intermediate component / `rglob` child. If a symlink is encountered, record its link target string (`os.readlink()`) as forensic metadata rather than dereferencing it against the host filesystem, and verify `resolved_child.is_relative_to(self.mounted_root)` before reading any bytes.

### 2.2 Live SSH Collector Audit (`orchestrator/collectors/live_ssh/collector.py`)
- **Inspected lines 43–69:**
  ```python
  argv = [
      "ssh",
      "-o", "BatchMode=yes",
      "-o", "StrictHostKeyChecking=accept-new",
      "-p", str(self.ssh_port),
  ]
  ```
- **Findings:**
  1. **Host-Key Verification (`StrictHostKeyChecking=accept-new`):** In an active incident-response environment, `accept-new` silently trusts any host key on first connection (vulnerable to MITM on an untrusted segment). `LiveSshCollector` should default to `StrictHostKeyChecking=yes` (with an optional `--known-hosts-file` or explicit `--trust-tofu` flag that logs a high-visibility warning in the custody journal).
  2. **Unbounded Output Size:** `subprocess.run(..., capture_output=True)` buffers all remote `stdout` in memory. A malicious remote host replacing `/var/log/auth.log` with a symlink to `/dev/zero` would exhaust memory on VESTARA before the 30-second timeout fires.
- **Required Fix (`v0.1.1`):**
  - Enforce a strict `max_output_bytes` cap (e.g., 16 MiB default) when reading remote SSH stdout streams, log exact remote command + exit status + truncation flag in `ARTIFACT_COLLECTED` custody details, and default `StrictHostKeyChecking=yes`.

### 2.3 Timeline Engine Audit (`correlation/engine.py`)
- **Inspected lines 129–147 (`_normalise_log_timestamp`):**
  - Parses ISO-8601 (`2026-04-15T08:10:02Z` / `+05:00`) and traditional syslog (`Apr 15 08:10:02`) timestamps into UTC (`YYYY-MM-DDTHH:MM:SSZ`).
- **Findings:**
  1. **Raw Timestamp Preservation:** Currently, `attributes["raw"]` stores the entire raw log line, but `attributes` does not store a dedicated `raw_timestamp` field alongside the normalized UTC `timestamp`.
  2. **Syslog Year Rollover Edge Case:** When a syslog line has no year (`Dec 31 23:59:50`) and `collected_at` is `Jan 01 00:05:00`, using `parse_utc_iso(fallback_iso).year` can place the event ~1 year in the future unless checked against `collected_at`.
- **Required Fix (`v0.1.1`):**
  - Store `raw_timestamp` explicitly in `TimelineEvent.attributes` and handle syslog year rollover cleanly.

### 2.4 Correlation Engine Audit (`correlation/engine.py` & `vestara/rules/linux-compromise-rules.yaml`)
- **Inspected lines 250–596:**
  - All 8 rules (`VESTARA-RULE-001` through `VESTARA-RULE-008`) are deterministic and link every finding to `event_ids`, `artifact_ids`, and `provenance` (`artifact_sha256`).
- **Findings:**
  1. **Rule 1 (`VESTARA-RULE-001` — SSH Brute Force) State Reset & Ordering:** `failures_by_ip` accumulates all `SSH_AUTH_FAILURE` events for an IP across the timeline without resetting after a successful login or checking a time window.
  2. **Rule 5 (`VESTARA-RULE-005` — SSH Authorized Keys) False-Positive Context:** Flags any `SSH_AUTHORIZED_KEY` entry as `HIGH` severity even when no `command=` option or correlated suspicious login exists. Adding a `confidence` field (`HIGH` when `command=` or correlated with `sudo`/recent modification, `MEDIUM` for standard keys) will prevent alert fatigue on benign administrator keys.

### 2.5 Dashboard & Report Security Audit (`dashboard/server.py`, `reporting/report.py`)
- **Inspected files:** [`vestara/src/vestara/dashboard/server.py`](../../vestara/src/vestara/dashboard/server.py), [`vestara/src/vestara/reporting/report.py`](../../vestara/src/vestara/reporting/report.py)
- **Findings:**
  1. **HTML Escaping (`_esc`):** `render_html_report()` escapes all dynamic values via `html.escape(str(val), quote=True)` (preventing stored XSS from malicious process names or log lines).
  2. **Loopback Binding:** `create_dashboard_server()` enforces `host in ("127.0.0.1", "localhost", "::1")` and only supports read-only `do_GET` routes (no state-changing `POST`/`PUT`/`DELETE` endpoints exist, eliminating CSRF state mutation).
  3. **Missing HTTP Security Headers (DNS Rebinding Defense):** Because a malicious website opened in the same browser could attempt a DNS-rebinding attack against `127.0.0.1:8484` to read `/api/summary`, `_DashboardHandler` should validate the `Host` header (`Host` must be `127.0.0.1:<port>` or `localhost:<port>`) and send `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
