# VESTARA OS

**A Customized, Recompiled Debian 13 ("trixie") Live Linux Distribution for Digital Forensics and Incident Response (DFIR)**

![Version](https://img.shields.io/badge/version-0.3.0-blue)
![Base OS](https://img.shields.io/badge/base-Debian%2013%20(trixie)%20amd64-A81D33)
![Kernel](https://img.shields.io/badge/kernel-6.12.117--vestara-007ec6)
![License](https://img.shields.io/badge/license-GPL--2.0%20%2F%20GPL--3.0-orange)

**VESTARA OS** is a purpose-built **graphical live forensic operating system** built on Debian 13 ("trixie") amd64. It combines a **custom-patched Linux 6.12 LTS kernel** (`6.12.117-vestara`) that enforces irreversible block-layer read-only protection on designated evidence disks, a **minimal automount-hardened XFCE4 + LightDM + Firefox ESR Live Workstation** that automatically launches the local-only **VESTARA Forensic Workstation GUI** (`127.0.0.1:8484`), and an integrated **cryptographically verifiable DFIR engine** packaged as `vestara-tools` (`0.3.0-1`), featuring EnCase **E01 forensic acquisition**, **Mode 1 namespace/seccomp-isolated E01 verification**, crash-durable **commit & recovery**, **hash-linked Ed25519 custody journals**, **mode-separated investigation playbooks**, **MITRE ATT&CK correlation**, and **offline-verifiable reporting**.

---

## Key Capabilities & Differentiators

| Subsystem | What It Does | Implementation |
| :--- | :--- | :--- |
| **1. Kernel-Enforced Evidence Device Protection** | Latches `GD_EVIDENCE_PROTECTED` and per-LUN `QUEUE_FLAG_VESTARA_PROTECTED` via `/sys/block/<disk>/vestara_protected` (and optional `block.autoprotect=1`). Once set to `1`, even `root` (`CAP_SYS_ADMIN`) cannot clear read-only state via `BLKROSET(0)`, `set_disk_ro(0)`, or sysfs (`-EPERM`); destructive ioctls (`BLKDISCARD`, `BLKSECDISCARD`, `BLKZEROOUT`, `BLKPG`), mutating `SG_IO`/`SCSI_IOCTL_SEND_COMMAND`/optical/BSG passthrough (64-bit & 32-bit compat across `/dev/sdX`, `/dev/srX`, `/dev/sgX`, `/dev/bsg/*`), NVMe passthrough, and write `bio`s are rejected and audited in `dmesg` with `VESTARA-EVIDENCE-PROTECT`. | [`kernel/patches/0001-block-evidence-device-protection.patch`](kernel/patches/0001-block-evidence-device-protection.patch), [`docs/kernel-evidence-protection.md`](docs/kernel-evidence-protection.md) |
| **2. Production E01 Acquisition & Hardened Native Runtime (`v0.2.0`)** | 13-step E01 acquisition pipeline (`--format e01`) with 4-gate source safety (`BLKGETDISKSEQ`, holder/swap/collision checks), calibrated 6-term `ext4` capacity planning, hardened C11 `libewf` shim (`/usr/lib/vestara/libvestara_ewf_shim.so`, mode `0555`, Full RELRO, NX), Pass-1 four-way hashing (`SHA-256`, `BLAKE2b`, `MD5`, `SHA-1`), and `VESTARA-READABLE-EXTENTS-V1` bad-sector accounting. | [`vestara/src/vestara/evidence/`](vestara/src/vestara/evidence/), [`docs/e01-operations-guide.md`](docs/e01-operations-guide.md) |
| **3. Mode 1 Isolated E01 Verification (`Mechanism B`)** | Verifies E01 containers inside a privileged-launched, unprivileged (`65534:65534`) jail using 5 Linux namespaces (`CLONE_NEWNS\|NEWPID\|NEWNET\|NEWIPC\|NEWUTS`), `open_tree(OPEN_TREE_CLONE)` + `move_mount()` + `pivot_root`, zero capabilities, `PR_SET_NO_NEW_PRIVS=1`, strict W^X (`r-xp`), and fail-closed `seccomp-bpf` `TSYNC`, backed by Stage 0–5 custody/SQLite baseline validation and WAL writer-reservation audit persistence. | [`vestara/src/vestara/evidence/ewf_verify_snapshot.py`](vestara/src/vestara/evidence/ewf_verify_snapshot.py), [`e01_verify.py`](vestara/src/vestara/evidence/e01_verify.py) |
| **4. Crash-Durable Commit, Recovery & Schema v3 Migration** | Single-transaction Barrier 5 SQLite commits paired with permanent `COMMIT_INTENT.json` manifests, 16-row idempotent recovery (`vestara case recover`), and single-transaction Schema v1/v2 -> v3 migration (`vestara case migrate`). | [`vestara/src/vestara/evidence/commit_recovery.py`](vestara/src/vestara/evidence/commit_recovery.py), [`case/migration.py`](vestara/src/vestara/case/migration.py) |
| **5. Offline Debian Packaging (`vestara-tools`) & Compiler-Free Graphical Live ISO (`v0.3.0`)** | Packages the isolated private Python tree (`/usr/share/vestara/python/vestara/`), `/usr/bin/vestara` (`-I`), `vestara-workstation-session`, `vestara-workstation-token`, `vestara-workstation.service`, and post-strip verified native ELF binaries (`/usr/lib/vestara/*`) into `vestara-tools_0.3.0-1_amd64.deb`, installed into a clean hybrid BIOS/UEFI Graphical Live ISO (minimal XFCE4 + LightDM + offline Firefox ESR, 7-layer automount prevention, `noswap`, `module.sig_enforce=1`, `lockdown=integrity`, zero C compilers/`libewf-dev`/`openssh-server`/`udisks2`/`gvfs`/`thunar-volman`). | [`packaging/`](packaging/), [`live-build/`](live-build/), [`docs/graphical-live-workstation.md`](docs/graphical-live-workstation.md) |
| **6. Hash-Linked Custody Journal & Ed25519 Signatures** | SHA-256 hash-linked SQLite journal with **RFC 8032 Ed25519** signed checkpoints, isolated `0700` private key store, 5-state trust verification (`TrustedKeyStore`), and offline-verifiable JSON manifests. | [`vestara/src/vestara/evidence/custody.py`](vestara/src/vestara/evidence/custody.py), [`manifest.py`](vestara/src/vestara/evidence/manifest.py) |
| **7. Forensic Workstation GUI, Playbooks, Correlation & Diagnostics** | Full local-only (`127.0.0.1`) dark **VESTARA Forensic Workstation GUI** (`vestara workstation` / `vestara dashboard`, zero external dependencies, CSRF + DNS-rebinding hardened, optional `--read-only` peer mode) wired to real backend APIs for acquisition, verification, chain of custody, key trust, offline playbooks ([ADR 0005](docs/adr/0005-live-and-offline-collection-are-separate.md)), MITRE ATT&CK correlation (`VESTARA-RULE-001`..`008`), signed HTML/JSON reporting, and `vestara doctor`. | [`vestara/src/vestara/dashboard/`](vestara/src/vestara/dashboard/), [`vestara/src/vestara/orchestrator/`](vestara/src/vestara/orchestrator/), [`diagnostics/doctor.py`](vestara/src/vestara/diagnostics/doctor.py) |

---

## Quick Start

### 1. Run the Unit & Privileged Test Suites

```bash
# On Debian 13 build VM (uses real python3-cryptography):
make test
sudo make test-privileged

# On Windows PowerShell (pure-Python cross-platform tests):
$env:PYTHONPATH = "vestara/src"
python -m unittest discover -s vestara/tests/unit -p "test_*.py" -v
```

### 2. Build `vestara-tools` `.deb` & VESTARA OS v0.3.0 Graphical Live ISO (Debian 13 Build VM)

See [`docs/build-environment.md`](docs/build-environment.md), [`docs/graphical-live-workstation.md`](docs/graphical-live-workstation.md), and [`docs/e01-operations-guide.md`](docs/e01-operations-guide.md):

```bash
bash tools/vm-bootstrap.sh  # Install Debian 13 build & test dependencies
make deb                    # Build & Stage-4-verify out/vestara-tools_0.3.0-1_amd64.deb
sudo make kernel-test       # Run 28/28 kernel Evidence Device Protection checks (build VM)
make iso                    # Clean lb clean --purge build of out/vestara-os-0.3.0-custom-amd64.iso
make proof                  # Collect text-only proof bundle into proof/v0.3.0/ (after ISO tests)
```

### 2b. Booting the Graphical Live Workstation (`v0.3.0`)

1. Boot `vestara-os-0.3.0-custom-amd64.iso` in VirtualBox/QEMU (`>= 2 GB` RAM, `>= 32 MB` VRAM recommended, `vmsvga`/`qxl`/`fbdev`) or bare metal and select **Live system (amd64)**.
2. LightDM automatically logs the unprivileged user `investigator` (`UID 1000`) into the minimal XFCE4 desktop; `vestara-workstation.service` starts on `127.0.0.1:8484` (`--no-print-token`), and `vestara-workstation-session` verifies backend readiness before launching offline-hardened **Firefox ESR** to `http://127.0.0.1:8484/`.
3. Open **VESTARA Session Token** on the desktop (or run `vestara-workstation-token`) to copy your `0600` session token and authenticate via `POST /api/auth/login`. Tokens are never placed in browser URLs or logs.
4. Close and reopen the GUI anytime using the **VESTARA Forensic Workstation** desktop shortcut or `vestara-workstation-session`. Text consoles remain available via `Ctrl+Alt+F2`..`F6` (`investigator` / `live`).
5. **Automount prevention:** `udisks2`, `gvfs`, and `thunar-volman` are absent and masked, reinforced by Polkit, udev, and XFCE policies. Removable evidence disks are never auto-mounted; mount investigator storage (`/cases`) and lock suspect disks (`sudo vestara evidence protect /dev/<disk>`) explicitly.
6. **Live-session privilege qualification:** Although XFCE4, Firefox ESR, and `vestara-workstation.service` run as unprivileged `investigator` (`UID 1000`) rather than `root`, Debian Live grants `investigator` `NOPASSWD: ALL` `sudo` privileges; consequently, running the desktop/GUI unprivileged reduces accidental exposure but does **not** isolate a compromised `investigator` desktop session from `root` privileges.

### 3. E01 Acquisition, Verification & Analysis Workflow (Booted ISO / Installed Debian 13)

```bash
# 1. Verify system & native runtime posture (strictly read-only)
sudo vestara doctor

# 2. Mount persistent investigator ext4 drive at /cases and configure persistent key store
sudo mount -t ext4 /dev/sdX1 /cases
export VESTARA_KEY_STORE=/cases/.keys

# 3. Protect suspect disk, initialize case, trust signing pubkey, acquire E01, and verify in Mode 1 sandbox
sudo vestara evidence protect /dev/sdb
sudo -E vestara case init /cases/CASE-2026-001 --case-id CASE-2026-001 --examiner "Investigator"
sudo -E vestara trust add /cases/CASE-2026-001/keys/*.ed25519.pub --label "CASE-2026-001"
sudo -E vestara evidence acquire /cases/CASE-2026-001 /dev/sdb --evidence-id EV-001 --label "Suspect disk" --format e01
sudo -E vestara evidence verify /cases/CASE-2026-001 EV-001

# 4. Cross-check with ewfverify, peer-verify read-only, or launch the Workstation GUI
ewfverify /cases/CASE-2026-001/evidence/EV-001.e01/EV-001.E01
vestara evidence verify /cases/CASE-2026-001 EV-001 --read-only --trusted-pubkey /cases/CASE-2026-001/keys/*.ed25519.pub
vestara workstation --cases-root /cases --port 8484
ewfmount /cases/CASE-2026-001/evidence/EV-001.e01/EV-001.E01 /tmp/mnt_ewf
mmls /tmp/mnt_ewf/ewf1
fusermount -u /tmp/mnt_ewf
```

---

## Repository Structure

```text
├── docs/
│   ├── adr/                             # Architecture Decision Records (0001–0007)
│   ├── build-environment.md             # Reproducible Debian 13 VirtualBox build VM guide
│   ├── e01-operations-guide.md          # v0.2.0 packaging, E01 operations, recovery & troubleshooting guide
│   ├── kernel-evidence-protection.md    # Block-layer investigation, patch design & threat model
│   ├── limitations.md                   # Explicit technical, epistemic and forensic scope limitations
│   └── testing/TEST_STRATEGY.md         # v0.2.0 unit, privileged, packaging & ISO test strategy
├── kernel/                              # Pinned Debian 6.12.117-1 kernel patch, config & bypass suite
├── live-build/                          # Debian live-build configuration & clean v0.2.0 ISO builder
├── packaging/                           # Debian `vestara-tools` packaging metadata & offline `.deb` builder
├── proof/                               # Immutable text-only proof bundles (`v0.1/`, `v0.1.1/`, `v0.2.0/`)
├── testdata/scripts/                    # Deterministic synthetic compromised Linux generator
├── tools/                               # Build VM bootstrap & text-only proof collection scripts
└── vestara/                             # Python DFIR toolkit, native C11 E01 shim/launcher & unit tests
```

---

## Technical Scope & Honest Limitations

1. **Software Write-Protection vs. Hardware Write-Blocker:** VESTARA's custom kernel patch enforces irreversible read-only posture at the Linux block layer; it is a **software control inside the operating system kernel** and not a substitute for a NIST CFTT-validated physical hardware write blocker.
2. **Epistemic Scope of E01 Verification:** Successful E01 container verification proves that the stored segments faithfully reconstruct the acquired logical stream recorded at acquisition time; it does **not** prove that the original physical source device remained unmodified throughout acquisition.
3. **Volatile Live ISO Storage:** `/` and `/cases` are volatile RAM OverlayFS until an investigator mounts persistent storage at `/cases`.
4. **Offline vs. Live Collection:** Offline disk analysis (`OfflineCollector`) and live remote triage over SSH (`LiveSshCollector`) are strictly separated ([ADR 0005](docs/adr/0005-live-and-offline-collection-are-separate.md)).

For complete details, see [`docs/limitations.md`](docs/limitations.md) and [`docs/e01-operations-guide.md`](docs/e01-operations-guide.md).

---

## License

- **Kernel patches and configuration (`kernel/`):** `GPL-2.0-only` ([`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt))
- **Userspace DFIR engine, packaging, build scripts, and documentation:** `GPL-3.0-or-later` ([`LICENSES/GPL-3.0-or-later.txt`](LICENSES/GPL-3.0-or-later.txt))

See [`LICENSE`](LICENSE) and [ADR 0004](docs/adr/0004-licensing.md).
