# VESTARA OS — System Architecture

`SPDX-License-Identifier: GPL-3.0-or-later`

This document describes the end-to-end architecture, SQLite case schema, cryptographic chain-of-custody protocol, and trust boundaries of **VESTARA OS**. Architectural decisions and their trade-offs are recorded in [`docs/adr/`](adr/README.md).

---

## 1. High-Level Component Diagram

```mermaid
flowchart TB
    subgraph OS["VESTARA OS Live Environment (Debian 13 'trixie' amd64)"]
        K["Custom Kernel 6.12.117-vestara<br/>GD_EVIDENCE_PROTECTED + bio_check_ro + ioctl/sysfs lock"]
        UDEV["Forensic Policy Layer<br/>99-vestara-evidence-guard.rules + noswap + swap.target masked"]
    end

    subgraph PY["vestara Python Package (src/vestara/)"]
        CLI["cli/main.py<br/>Unified CLI Entry Point"]
        CASE["case/db.py<br/>SQLite Case Workspace (case.sqlite)"]
        EV["evidence/<br/>devices, protection, acquire, verify, mount, custody, manifest"]
        OR["orchestrator/<br/>playbook.py + runner.py"]
        OFF["collectors/offline/<br/>Mounted Root Collector"]
        LIVE["collectors/live_ssh/<br/>Remote SSH Collector"]
        COR["correlation/engine.py<br/>UTC Timeline + MITRE ATT&CK Rules"]
        REP["reporting/report.py + dashboard/server.py<br/>HTML Report + Signed Manifest + 127.0.0.1 UI"]
    end

    DISK["Attached Evidence Disk<br/>(/dev/sdX, /dev/nvme0n1, /dev/loopX)"]
    TARGET["Running Target Host<br/>(Untrusted Live SSH)"]

    DISK --> K
    UDEV --> K
    CLI --> EV
    EV -- "Verify /sys/block/<disk>/vestara_protected == 1" --> K
    EV --> CASE
    CLI --> OR
    OR --> OFF
    OR --> LIVE
    LIVE --> TARGET
    OFF --> CASE
    LIVE --> CASE
    CASE --> COR
    COR --> CASE
    CASE --> REP
```

---

## 2. Core Subsystems

### 2.1 Kernel-Enforced Evidence Device Protection (`kernel/`)
- Patched into Debian's `6.12.117-1` kernel source (`0001-block-evidence-device-protection.patch`).
- Adds `GD_EVIDENCE_PROTECTED` to `struct gendisk` (`include/linux/blkdev.h`) and exposes `/sys/block/<disk>/vestara_protected` (`block/genhd.c`).
- Writing `1` sets `set_disk_ro(disk, 1)` and latches `GD_EVIDENCE_PROTECTED` for the entire boot session.
- Blocks `set_disk_ro(disk, 0)`, `BLKROSET(0)`, `BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, and sysfs `0` writes with `-EPERM`, and actively rejects write `bio`s at `submit_bio_noacct` (`bio_check_ro` returning `true` -> `BLK_STS_IOERR` / `-EIO`).
- See [`docs/kernel-evidence-protection.md`](kernel-evidence-protection.md) for line-by-line kernel analysis.

### 2.2 Evidence Engine (`vestara/src/vestara/evidence/`)
- **`protection.py`**: Queries `/sys/block/<disk>/ro` and `/sys/block/<disk>/vestara_protected` (resolving partition devices to their parent `gendisk`). Enforces the **Verify-Protection-or-Abort** gate before acquisition.
- **`acquire.py` & `verify.py`**: Streams raw disk images while computing simultaneous **SHA-256** and **BLAKE2b-256** digests in 1 MiB chunks (`common/hashing.py`). Re-verification detects single-byte modifications, updates SQLite status (`VERIFIED` vs. `TAMPERED`), and records the result in the custody journal.
- **`mount.py`**: Generates safe read-only mount plans (`ro,noexec,nodev,nosuid` plus filesystem-specific journal-replay inhibitors `noload` for `ext4` and `norecovery` for `xfs`).

### 2.3 SQLite Case Model & Cryptographic Chain-of-Custody (`case/db.py`, `evidence/custody.py`)
Every case workspace (`<case_dir>/case.sqlite`) contains 7 relational tables with `PRAGMA foreign_keys = ON`:
1. `case_metadata`: Case ID, title, examiner, UTC creation timestamp, and Ed25519 public key (`key_id`, `public_key_hex`).
2. `evidence_items`: Acquired disk images, dual hashes (`sha256`, `blake2b`), byte size, `acquisition_mode`, kernel `protection_state`, and `verification_status`.
3. `custody_journal`: Append-only hash chain where each entry's `entry_hash` is the SHA-256 of canonical JSON `(seq, timestamp, actor, action, evidence_id, details, prev_hash)` linked back to `GENESIS_PREV_HASH` (`"0" * 64`).
4. `custody_checkpoints`: **RFC 8032 Ed25519** signatures over `(domain, case_id, up_to_seq, entry_hash, timestamp, key_id)`.
5. `artifacts`: Playbook outputs stored under `<case_dir>/artifacts/<mode>/<playbook_id>/`, with dual hashes and `acquisition_mode` (`offline` or `live`).
6. `timeline_events`: Normalized UTC events linked by foreign key to `artifacts(artifact_id)` and `artifact_sha256`.
7. `correlation_findings`: Triggered MITRE ATT&CK findings with event IDs, artifact IDs, and SHA-256 provenance chains.

### 2.4 Mode-Separated Investigation Orchestrator (`orchestrator/`)
Per [ADR 0005](adr/0005-live-and-offline-collection-are-separate.md), VESTARA prohibits mixing offline disk-image reads and live remote SSH commands in the same collector or playbook:
- **`OfflineCollector` (`collectors/offline/collector.py`)**: Reads static files and directories strictly inside a read-only mounted root path, blocking `../` path traversal and never executing target binaries.
- **`LiveSshCollector` (`collectors/live_ssh/collector.py`)**: Collects volatile state (`ps auxww`, `ss -tulnp`, `w`, `/var/log/auth.log`, `/etc/crontab`, `authorized_keys`) from a running remote host over SSH (`BatchMode=yes`), tagging every artefact `acquisition_mode = 'live'`.

### 2.5 UTC Timeline & MITRE ATT&CK Correlation Engine (`correlation/engine.py`)
1. **Pre-Parse Integrity Gate**: Re-computes the SHA-256 of every collected artefact file on disk and verifies it against the `artifacts` table before parsing.
2. **UTC Normalization**: Converts ISO-8601 and syslog timestamps into canonical UTC (`YYYY-MM-DDTHH:MM:SSZ`).
3. **Rule Evaluation (`vestara/rules/linux-compromise-rules.yaml`)**: Evaluates 8 deterministic rules (`VESTARA-RULE-001` through `VESTARA-RULE-008`) mapping initial access (`T1110.001` -> `T1078`), privilege escalation (`T1548.003`), persistence (`T1136.001`, `T1053.003`, `T1098.004`), execution (`T1059.004`), and live C2 activity (`T1071`) into a multi-stage intrusion chain.

### 2.6 Reporting, Signed Manifests & Local Dashboard (`reporting/`, `dashboard/`)
- **`reporting/report.py`**: Produces a self-contained dark-mode HTML report (`report.html`), canonical `summary.json`, and an Ed25519-signed `manifest.json` verifiable offline via `vestara manifest verify`.
- **`dashboard/server.py`**: Serves the case report and REST JSON endpoints (`/api/summary`, `/api/case`, `/api/evidence`, `/api/artifacts`, `/api/findings`, `/api/timeline`, `/api/custody`) bound exclusively to `127.0.0.1` (rejecting non-loopback bind addresses).

---

## 3. Trust Boundaries

1. **Suspect Evidence Disk <-> VESTARA Kernel (`6.12.117-vestara`)**: Enforced by the kernel block-layer patch (`GD_EVIDENCE_PROTECTED`) and udev rules. Scope and hardware limitations are documented in [`docs/limitations.md`](limitations.md).
2. **VESTARA <-> Live Target Host (SSH)**: The remote target host is assumed compromised; outputs returned over SSH are untrusted telemetry and are permanently marked `live` in SQLite, timeline events, findings, and HTML reports.
3. **Case Workspace <-> External Verifier**: Protected by SHA-256 hash chaining and Ed25519 signatures over checkpoints and exported manifests.
4. **Local Web Dashboard <-> Browser**: Bound strictly to loopback (`127.0.0.1`); never exposed to external network interfaces.
