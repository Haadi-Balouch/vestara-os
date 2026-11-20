# VESTARA OS

**A Customized, Recompiled Debian 13 ("trixie") Live Linux Distribution for Digital Forensics and Incident Response (DFIR)**

![Version](https://img.shields.io/badge/version-0.1.1-blue)
![Base OS](https://img.shields.io/badge/base-Debian%2013%20(trixie)%20amd64-A81D33)
![Kernel](https://img.shields.io/badge/kernel-6.12.117--vestara-007ec6)
![Tests](https://img.shields.io/badge/tests-26%2F26%20passing-brightgreen)
![License](https://img.shields.io/badge/license-GPL--2.0%20%2F%20GPL--3.0-orange)

**VESTARA OS** is a purpose-built live forensic operating system developed for the university **Operating Systems Lab (CLO-2: *"Design and develop a customized, recompiled version of an open-source operating system"*)**. Rather than simply bundling existing forensic utilities onto a stock Linux kernel, VESTARA OS combines a **custom-patched Linux 6.12 LTS kernel** (`6.12.117-vestara`) that enforces irreversible block-layer read-only protection on designated evidence disks with an integrated **cryptographically verifiable DFIR engine** covering acquisition, chain-of-custody, mode-separated investigation playbooks, MITRE ATT&CK correlation, and offline-verifiable reporting.

---

## Key Capabilities & Differentiators

| Subsystem | What It Does | Implementation |
| :--- | :--- | :--- |
| **1. Kernel-Enforced Evidence Device Protection** | Latches `GD_EVIDENCE_PROTECTED` on `struct gendisk` via `/sys/block/<disk>/vestara_protected`. Once set to `1`, even `root` (`CAP_SYS_ADMIN`) cannot clear read-only state via `BLKROSET(0)`, `set_disk_ro(0)`, or sysfs (`-EPERM`), destructive ioctls (`BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`) are blocked, write `bio`s are rejected at `submit_bio_noacct` (`-EIO`), and every attempt is logged in `dmesg` with `VESTARA-EVIDENCE-PROTECT`. | [`kernel/patches/0001-block-evidence-device-protection.patch`](kernel/patches/0001-block-evidence-device-protection.patch), [`docs/kernel-evidence-protection.md`](docs/kernel-evidence-protection.md) |
| **2. Forensic Live ISO (`SquashFS` + `OverlayFS`)** | Hybrid BIOS/UEFI live image built with Debian `live-build`, booting `6.12.117-vestara` with `noswap`, masked `swap.target`, and udev rules (`99-vestara-evidence-guard.rules`) that inhibit desktop automounting and enforce read-only block posture on hot-plugged storage. | [`live-build/`](live-build/) |
| **3. Evidence Engine & Verify-or-Abort Gate** | Refuses to acquire any block device unless `/sys/block/<disk>/vestara_protected == 1` and `/ro == 1` (`KERNEL_EVIDENCE_LOCKED_RO`). Streams raw images while computing dual **SHA-256** and **BLAKE2b-256** hashes in a single pass, detects single-byte tampering on re-verification, and plans safe read-only mounts (`ro,noload,noexec,nodev,nosuid`). | [`vestara/src/vestara/evidence/`](vestara/src/vestara/evidence/) |
| **4. Hash-Linked Custody Journal & Ed25519 Signatures** | Every action (`CASE_INIT`, `EVIDENCE_ACQUIRED`, `EVIDENCE_VERIFIED`, `ARTIFACT_COLLECTED`, `CORRELATION_COMPLETED`, `REPORT_EXPORTED`) is recorded in a SHA-256 hash-linked SQLite journal with **RFC 8032 Ed25519** signed checkpoints and offline-verifiable JSON manifests. | [`vestara/src/vestara/evidence/custody.py`](vestara/src/vestara/evidence/custody.py), [`manifest.py`](vestara/src/vestara/evidence/manifest.py) |
| **5. Mode-Separated Investigation Orchestrator** | Enforces strict architectural separation ([ADR 0005](docs/adr/0005-live-and-offline-collection-are-separate.md)) between **Offline Disk Analysis** (`OfflineCollector` reading mounted filesystem trees) and **Live Remote Triage** (`LiveSshCollector` over SSH). Every collected artefact and timeline event is tagged with its `acquisition_mode` (`offline` vs. `live`). | [`vestara/src/vestara/orchestrator/`](vestara/src/vestara/orchestrator/), [`vestara/playbooks/`](vestara/playbooks/) |
| **6. UTC Timeline & MITRE ATT&CK Correlation** | Normalizes authentication logs, `/etc/passwd`, cron jobs, `authorized_keys`, shell histories, and live process/socket tables into a chronological UTC timeline and evaluates deterministic rules (`VESTARA-RULE-001` through `VESTARA-RULE-008`) with full SHA-256 artefact provenance. | [`vestara/src/vestara/correlation/engine.py`](vestara/src/vestara/correlation/engine.py), [`vestara/rules/linux-compromise-rules.yaml`](vestara/rules/linux-compromise-rules.yaml) |
| **7. Self-Contained HTML Report & Local Dashboard** | Exports dark-mode HTML case reports (`report.html`), canonical `summary.json`, and signed `manifest.json`, and serves a loopback-only (`127.0.0.1`) web dashboard. | [`vestara/src/vestara/reporting/report.py`](vestara/src/vestara/reporting/report.py), [`vestara/src/vestara/dashboard/server.py`](vestara/src/vestara/dashboard/server.py) |

---

## System Architecture

```mermaid
flowchart TB
    subgraph ISO["VESTARA OS Live ISO (Debian 13 'trixie' amd64)"]
        K["Custom Patched Kernel 6.12.117-vestara<br/>GD_EVIDENCE_PROTECTED + bio_check_ro + ioctl/sysfs lock"]
        UDEV["Forensic Policy Layer<br/>99-vestara-evidence-guard.rules + noswap + swap.target masked"]
    end

    subgraph ENGINE["vestara Python DFIR Engine"]
        CLI["vestara CLI"]
        EV["Evidence Engine<br/>Verify-or-Abort Gate + Dual SHA-256/BLAKE2b + RO Mount Planner"]
        CASE["SQLite Case Workspace (case.sqlite)<br/>Hash-Linked Custody Journal + RFC 8032 Ed25519 Checkpoints"]
        OFF["OfflineCollector<br/>(Mounted Read-Only Disk Root)"]
        LIVE["LiveSshCollector<br/>(Remote Volatile Triage over SSH)"]
        CORR["UTC Timeline & MITRE ATT&CK Correlation Engine<br/>(VESTARA-RULE-001 .. VESTARA-RULE-008)"]
        REP["HTML Report + Signed Manifest Exporter + 127.0.0.1 Dashboard"]
    end

    DISK["Suspect Evidence Disk<br/>(/dev/sdX, /dev/nvme0n1, /dev/loopX)"]
    TARGET["Running Target Host<br/>(Untrusted Live SSH)"]

    DISK --> K
    UDEV --> K
    CLI --> EV
    EV -- "Verify /sys/block/<disk>/vestara_protected == 1" --> K
    EV --> CASE
    CLI --> OFF
    CLI --> LIVE
    LIVE --> TARGET
    OFF --> CASE
    LIVE --> CASE
    CASE --> CORR
    CORR --> REP
```

---

## Verified Build & CLO-2 Proof Summary (`v0.1.1` & `v0.1.0`)

All proof-of-customization artefacts from compiling and testing `6.12.117-vestara` and building the Live ISO are preserved in [`proof/v0.1.1/`](proof/v0.1.1/README.md) (hardened maintenance release) and [`proof/v0.1/`](proof/v0.1/README.md) (immutable `v0.1.0` baseline at commit `c7c2cbb`):

| Deliverable | Verified Value / SHA-256 (`v0.1.1`) | Proof File |
| :--- | :--- | :--- |
| **Booted Kernel Version** | `Linux vestara 6.12.117-vestara #1vestara1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux` | [`proof/v0.1.1/uname-a.txt`](proof/v0.1.1/uname-a.txt) |
| **Kernel Source Package** | Debian `linux` `6.12.117-1` (`linux_6.12.117.orig.tar.xz`) | [`proof/v0.1.1/VERSION`](proof/v0.1.1/VERSION) |
| **Kernel Patch (`F1`+`F2`)** | `0001-block-evidence-device-protection.patch` (`f5e260a627c0...`, 6 files) | [`proof/v0.1.1/0001-block-evidence-device-protection.patch`](proof/v0.1.1/0001-block-evidence-device-protection.patch) |
| **Kernel Image `.deb`** | `linux-image-6.12.117-vestara_6.12.117-1vestara1_amd64.deb` (`f45ca3c22773...`) | [`proof/v0.1.1/kernel-debs.sha256`](proof/v0.1.1/kernel-debs.sha256) |
| **Bootable Live ISO (`v0.1.1`)** | `vestara-os-0.1.1-custom-amd64.iso` (`3bb67b2b99ac4f687eee060c17724ad6f01bb64c99b61da749243d3499ec54a5`) | [`proof/v0.1.1/iso.sha256`](proof/v0.1.1/iso.sha256) |
| **Bootable Live ISO (`v0.1.0`)** | `vestara-os-0.1.0-custom-amd64.iso` (`2378d77482108723194ca5eda43cdea64fb10515ab11bee853b4302722c3a5bb`) | [`proof/v0.1/iso.sha256`](proof/v0.1/iso.sha256) |
| **Root Bypass & Passthrough Suite** | 28/28 whole-disk (`/dev/loop0`) & partition (`/dev/loop0p1`) checks (`BLKROSET(0)`, `BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, `BLKPG`, `SG_IO` `WRITE_10`/`FORMAT_UNIT`/`SYNCHRONIZE_CACHE`, `SCSI_IOCTL_SEND_COMMAND`, `O_DIRECT pwrite`, `mmap(PROT_WRITE)`, sysfs `0`, `dd`) rejected (`-EPERM`), image SHA-256 unchanged | [`proof/v0.1.1/kernel-test-output.txt`](proof/v0.1.1/kernel-test-output.txt), [`dmesg-vestara.txt`](proof/v0.1.1/dmesg-vestara.txt) |
| **Sample DFIR Case Report** | Full offline + live correlated report (`CASE-2026-CLO2-DEMO`) with Ed25519-signed manifest | [`proof/v0.1.1/sample-case-report/report.html`](proof/v0.1.1/sample-case-report/report.html) |

---

## Quick Start

### 1. Run the Unit & End-to-End Test Suite (Windows or Linux)

The Python DFIR engine uses only the Python standard library (with optional acceleration from `python3-cryptography` and `python3-yaml` on Debian 13) so all 19 unit and end-to-end tests run offline on both Linux and Windows:

```bash
# On Linux / Debian 13 build VM:
make test

# On Windows PowerShell:
$env:PYTHONPATH = "vestara/src"
python -m unittest discover -s vestara/tests/unit -p "test_*.py" -v
```

### 2. End-to-End CLI Investigation Workflow

```bash
# 1. Generate a deterministic synthetic compromised Linux rootfs
python3 testdata/scripts/make-synthetic-compromise.py /tmp/compromised-rootfs

# 2. Initialize a new signed DFIR case workspace
PYTHONPATH=vestara/src python3 -m vestara.cli.main case init /tmp/demo-case \
    --case-id CASE-2026-001 \
    --examiner "Abdul Haadi" \
    --title "Compromised Gateway Investigation"

# 3. Execute the offline disk triage playbook against the mounted root tree
PYTHONPATH=vestara/src python3 -m vestara.cli.main playbook run-offline \
    /tmp/demo-case \
    vestara/playbooks/disk-image-offline.yaml \
    /tmp/compromised-rootfs

# 4. Normalize timeline to UTC and run MITRE ATT&CK correlation rules
PYTHONPATH=vestara/src python3 -m vestara.cli.main correlate /tmp/demo-case

# 5. Export self-contained HTML report + Ed25519-signed manifest bundle
PYTHONPATH=vestara/src python3 -m vestara.cli.main report /tmp/demo-case /tmp/demo-report

# 6. Verify hash-linked custody chain and signed manifest offline
PYTHONPATH=vestara/src python3 -m vestara.cli.main custody verify /tmp/demo-case
PYTHONPATH=vestara/src python3 -m vestara.cli.main manifest verify /tmp/demo-report/manifest.json
```

### 3. Rebuilding the Custom Kernel & Live ISO (Inside Debian 13 Build VM)

See [`docs/build-environment.md`](docs/build-environment.md) for setting up the Debian 13 ("trixie") VirtualBox build environment:

```bash
make kernel-fetch     # Download & verify SHA-256 of Debian linux 6.12.117-1 source
make kernel-inspect   # Inspect stock block-layer read-only interfaces
make kernel-prep      # Apply VESTARA patch, merge vestara.fragment, verify .config
make kernel           # Compile linux-image-6.12.117-vestara .deb packages
sudo make kernel-test # Verify root write-unlock and destructive ioctl blocking
make iso              # Build out/vestara-os-0.1.0-custom-amd64.iso
make proof            # Collect CLO-2 proof bundle into proof/v0.1/
```

---

## Repository Structure

```text
├── docs/
│   ├── adr/                             # Architecture Decision Records (0001–0007)
│   ├── architecture.md                  # System architecture, SQLite schema & trust boundaries
│   ├── build-environment.md             # Reproducible Debian 13 VirtualBox build VM guide
│   ├── comparison.md                    # Comparison vs. CAINE, Tsurugi Linux & Kali Forensic Mode
│   ├── demo-script.md                   # 5-minute live evaluation script for CLO-2 demo
│   ├── kernel-evidence-protection.md    # Block-layer investigation, patch design & threat model
│   └── limitations.md                   # Explicit technical and forensic scope limitations
├── kernel/
│   ├── VERSION                          # Pinned Debian 6.12.117-1 source version & SHA-256 digests
│   ├── config/vestara.fragment          # Documented kernel configuration fragment
│   ├── patches/                         # GPL-2.0-only block-layer Evidence Device Protection patch
│   ├── scripts/                         # Source fetch, patch generator, config verifier & builder
│   └── tests/                           # C ioctl bypass tester (ro_bypass_tester.c) & test harness
├── live-build/
│   ├── auto/                            # Debian live-build config/build/clean entry points
│   ├── config/                          # Package lists, udev rules, hooks & chroot overlays
│   └── scripts/build-iso.sh             # Automated hybrid Live ISO builder
├── proof/v0.1/                          # Committed CLO-2 proof artefacts & sample HTML case report
├── testdata/scripts/                    # Deterministic synthetic compromised Linux generator
├── tools/                               # Build VM bootstrap & proof collection scripts
└── vestara/                             # Python DFIR toolkit (case, evidence, orchestrator,
                                         # correlation, reporting, dashboard, CLI & unit tests)
```

---

## Technical Scope & Honest Limitations

1. **Software Write-Protection vs. Hardware Write-Blocker:** VESTARA's custom kernel patch enforces irreversible read-only posture at the Linux kernel block layer (`submit_bio_noacct`, `blkdev_roset`, `set_disk_ro`, sysfs `vestara_protected`, and destructive ioctls). It is a **software control inside the operating system kernel** and is **not** a substitute for a NIST CFTT-validated physical hardware write blocker against controller firmware or bus-level DMA faults.
2. **Integrity vs. Legal Admissibility:** Dual SHA-256 + BLAKE2b hashing, hash-linked custody journals, and Ed25519 signatures provide mathematical tamper-evidence from acquisition onward; they do not by themselves constitute legal certification.
3. **Offline vs. Live Collection:** Offline disk analysis (`OfflineCollector`) and live remote triage over SSH (`LiveSshCollector`) are strictly separated ([ADR 0005](docs/adr/0005-live-and-offline-collection-are-separate.md)). Live telemetry from a potentially compromised host is untrusted and explicitly labelled `live` throughout the database, timeline, and report.

For complete details, see [`docs/limitations.md`](docs/limitations.md) and [`docs/comparison.md`](docs/comparison.md).

---

## License

- **Kernel patches and configuration (`kernel/`):** `GPL-2.0-only` ([`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt))
- **Userspace DFIR engine, build scripts, and documentation:** `GPL-3.0-or-later` ([`LICENSES/GPL-3.0-or-later.txt`](LICENSES/GPL-3.0-or-later.txt))

See [`LICENSE`](LICENSE) and [ADR 0004](docs/adr/0004-licensing.md).
