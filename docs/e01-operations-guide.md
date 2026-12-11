# VESTARA OS v0.2.0 — E01 Forensic Operations, Packaging & Recovery Guide

`SPDX-License-Identifier: GPL-3.0-or-later`

This guide documents building, installing, operating, verifying, and recovering **VESTARA OS v0.2.0** E01 forensic workflows on both the **VESTARA Live ISO** and installed **Debian 13 ("trixie") amd64** hosts.

---

## 1. Building & Installing `vestara-tools` Offline

### 1.1 Building `vestara-tools_0.2.0-1_amd64.deb` (Debian 13 Build VM)

```bash
bash tools/vm-bootstrap.sh
make deb
```

`make deb` runs `packaging/scripts/build-deb.sh` completely offline (zero PyPI, zero network) and enforces Stages 1–4 of the Native Artifact Lifecycle:
1. Compiles `_ewf_shim.c` (`libvestara_ewf_shim.so`) and `_ewf_sandbox_launcher.c` (`vestara_ewf_sandbox_launcher`) with hardened C11/ELF flags (`Full RELRO`, `NX`, `PIE`, `-fvisibility=hidden`, strict `DT_NEEDED`).
2. Strips binaries via `dh_strip`, immediately re-runs both frozen ELF verification gates on the post-strip binaries, and generates `/usr/share/vestara/native-artifacts.json` from the final post-strip SHA-256 digests and build-host `libewf2` dpkg version.
3. Restores exact `0555` permissions on `/usr/lib/vestara/*` and asserts a symlink-free `/usr/share/vestara/python/` tree.
4. Extracts and verifies the `.deb` archive before atomically publishing `out/vestara-tools_0.2.0-1_amd64.deb` and `out/vestara-tools_0.2.0-1_amd64.deb.sha256`.

### 1.2 Offline Installation on Debian 13 (`amd64`)

```bash
sha256sum -c vestara-tools_0.2.0-1_amd64.deb.sha256
sudo dpkg -i vestara-tools_0.2.0-1_amd64.deb
```

Installed layout:
- `/usr/bin/vestara` (`0755`, `root:root`): isolated CLI launcher (`#!/usr/bin/python3 -I`) that prepends `/usr/share/vestara/python` to `sys.path[0]` and fails closed if `vestara` resolves outside `/usr/share/vestara/python/vestara/`.
- `/usr/share/vestara/python/vestara/` (`0755`/`0644`, `root:root`): isolated, symlink-free private Python tree (strictly separated from `/usr/lib/python3/dist-packages/`).
- `/usr/lib/python3/dist-packages/vestara.pth` (`0644`, `root:root`): prepend-precedence import hook for direct Python library usage.
- `/usr/lib/vestara/libvestara_ewf_shim.so` & `/usr/lib/vestara/vestara_ewf_sandbox_launcher` (`0555`, `root:root`): native E01 shim and Mode 1 sandbox launcher.
- `/usr/share/vestara/native-artifacts.json` (`0644`, `root:root`): post-strip integrity reference manifest (operational reference only — not an independent cryptographic trust anchor; use `--expected-shim-sha256` / `--expected-launcher-sha256` for out-of-band pinning).

### 1.3 System Posture Verification (`vestara doctor`)

Run strictly read-only system diagnostics before starting any case:

```bash
vestara --version
sudo vestara doctor
```

Confirm:
- `healthy: true` and `e01_runtime_ready: true`
- `is_vestara_kernel: true`, `kernel_protection_sysfs_present: true`, `swap_disabled: true`
- `native_manifest_valid: true`, `native_shim_status.ok: true`, `native_launcher_status.ok: true`
- `python_src_root: "/usr/share/vestara/python"`, `python_src_isolated_ok: true`
- `ewf_tools` resolves `ewfverify`, `ewfinfo`, `ewfmount`, and `fusermount` / `fusermount3`
- `legacy_shadow_paths: []`

---

## 2. Live ISO Persistence Setup (Mandatory Before E01 Acquisition)

On a booted **VESTARA OS Live ISO**, `/` and `/cases` reside on volatile RAM-backed OverlayFS. By default, `vestara evidence acquire --format e01` **refuses** volatile filesystems (`UnsupportedDestinationError`, exit `1`).

Before acquiring evidence on a Live ISO, mount a persistent investigator destination filesystem (calibrated for `ext4`) and point `VESTARA_KEY_STORE` at persistent investigator key storage:

```bash
# Example: mount persistent investigator ext4 drive at /cases
sudo mount -t ext4 /dev/sdX1 /cases
findmnt -n -o TARGET,SOURCE,FSTYPE,OPTIONS /cases

# Store per-case private Ed25519 signing keys on persistent media (0700)
sudo mkdir -p /cases/.keys
sudo chmod 0700 /cases/.keys
export VESTARA_KEY_STORE=/cases/.keys
```

> [!WARNING]
> Only pass `--allow-volatile-destination` for disposable RAM-only testing or demonstrations. Never use volatile RAM storage for evidentiary acquisitions.

---

## 3. End-to-End E01 Forensic Acquisition & Isolated Verification

### 3.1 Protect Source Device & Initialize Case

```bash
# 1. Latch irreversible kernel read-only protection on the suspect block device
sudo vestara evidence protect /dev/sdb
sudo vestara evidence check-protection /dev/sdb

# 2. Initialize a Schema v3 signed case workspace on persistent storage
sudo -E vestara case init /cases/CASE-2026-001 \
    --case-id CASE-2026-001 \
    --examiner "Investigator Name" \
    --title "Suspect Disk Acquisition"

# 3. Register the case's Ed25519 public key in TrustedKeyStore for Stage 1 verification
sudo -E vestara trust add /cases/CASE-2026-001/keys/*.ed25519.pub --label "CASE-2026-001"
```

### 3.2 Acquire E01 Container (Default System Native Paths)

```bash
sudo -E vestara evidence acquire /cases/CASE-2026-001 /dev/sdb \
    --evidence-id EV-001 \
    --label "Primary suspect disk" \
    --format e01 \
    --compression fast \
    --error-policy abort
```

Key E01 options:
- `--compression none|fast|best` (default: `fast`; add `--empty-block-compression` if desired).
- `--max-segment-bytes <bytes>` (default: `1572864000`, ~1.46 GiB).
- `--error-policy abort|zero-continue` (default: `abort`; `--max-error-ranges <N>` defaults to `65536` when using `zero-continue` on failing media).
- **Degraded non-VESTARA kernel fallback (non-default):** On a standard Linux host without `6.12.117-vestara`, both `--allow-standard-ro-fallback` and `--confirm-degraded-source-protection` must be explicitly passed; protection state is recorded honestly as `DEGRADED_STANDARD_RO_FALLBACK`.

### 3.3 Post-Acquisition Isolated E01 Verification (`Mode 1`)

```bash
sudo -E vestara evidence verify /cases/CASE-2026-001 EV-001
```

Production verification executes **Mechanism B (`PRIVILEGED_MODE1_MECHANISM_B`)**:
- Requires `euid == 0` (`sudo`); unprivileged execution fails closed (`SandboxUnavailableError`) with zero silent fallback.
- Stages an authenticated read-only snapshot of every manifest-ordered segment, isolates `libewf` parsing inside 5 Linux namespaces (`CLONE_NEWNS|NEWPID|NEWNET|NEWIPC|NEWUTS`) via `open_tree(OPEN_TREE_CLONE)` + `move_mount()` + `pivot_root`, drops to `65534:65534` with zero capabilities, `PR_SET_NO_NEW_PRIVS=1`, strict W^X (`r-xp`), and `seccomp-bpf` `TSYNC`.
- Persists verification results using WAL writer-reservation three-valued audit commit (`CONFIRMED_COMMITTED`, `CONFIRMED_ROLLED_BACK`, or `INDETERMINATE_AUDIT_COMMIT`).

**Independent External Cross-Check:**

```bash
ewfverify /cases/CASE-2026-001/evidence/EV-001.e01/EV-001.E01
ewfinfo   /cases/CASE-2026-001/evidence/EV-001.e01/EV-001.E01
```

> [!NOTE]
> **Epistemic Scope:** Successful E01 container verification proves that the stored E01 segments faithfully reconstruct the acquired logical stream recorded at acquisition time. It does **not** prove that the original physical source device remained unmodified throughout acquisition.

### 3.4 CLI Exit Codes (`vestara evidence verify` & `vestara case recover`)

| Exit Code | Meaning | Typical Outcomes |
| :---: | :--- | :--- |
| `0` | Success / Clean recovery | `VERIFIED_OK`, `VERIFIED_WITH_READ_ERRORS`, `NO_ACTION_NEEDED`, `QUARANTINED_AND_RECORDED`, `RECONCILED_COMMITTED` |
| `1` | Operational / Acquisition not committed | `UnsupportedDestinationError`, `InsufficientCapacityError`, `AcquisitionNotCommittedError` |
| `2` | Argument or protection policy error | Invalid flag combination, missing `--confirm-degraded-source-protection`, unprotected block device |
| `3` | Forensic tamper / mutation detected | `TAMPER_DETECTED` |
| `4` | Custody chain / Ed25519 trust failure | `CUSTODY_TRUST_FAILURE` (zero evidence access, zero DB mutation) |
| `5` | Signed manifest verification failure | Rogue or untrusted manifest signature |
| `6` | Schema migration anomaly detected | `vestara case migrate` anomaly |
| `7` | Indeterminate state requiring manual review | `INDETERMINATE_RECOVERY_REQUIRED`, `PRESERVED_INDETERMINATE`, `INDETERMINATE_AUDIT_COMMIT` |
| `8` | Non-tamper verification infrastructure error | `OPERATIONAL_ERROR` (e.g., `SandboxUnavailableError`, insufficient scratch space, timeout) |

---

## 4. SleuthKit Filesystem Analysis via `ewfmount` (`fuse3`)

On Debian 13, `sleuthkit`'s direct `-i ewf` reader can crash (`SIGSEGV`) on E01 images due to an upstream Debian `libtsk`/`libbfio` linkage bug. Always expose the reconstructed raw image via `ewfmount` (backed by `fuse3`) before running SleuthKit tools:

```bash
mkdir -p /tmp/mnt_ewf
ewfmount /cases/CASE-2026-001/evidence/EV-001.e01/EV-001.E01 /tmp/mnt_ewf

# Inspect partition table and filesystems read-only on /tmp/mnt_ewf/ewf1
mmls   /tmp/mnt_ewf/ewf1
fsstat -o <start_sector> /tmp/mnt_ewf/ewf1
fls    -r -o <start_sector> /tmp/mnt_ewf/ewf1
icat   -o <start_sector> /tmp/mnt_ewf/ewf1 <inode> > /tmp/extracted_file

# Unmount cleanly when finished
fusermount -u /tmp/mnt_ewf
```

---

## 5. Recovery & Troubleshooting Playbook

### 5.1 Interrupted Acquisition Recovery (`vestara case recover`)

```bash
sudo -E vestara case recover /cases/CASE-2026-001 --verify-segment-digests
```

- **Clean committed case (`Row 5`):** Exits `0` with `outcome: "COMMITTED"`, `action: "NO_ACTION_NEEDED"`. Permanent `evidence/<id>.e01.COMMIT_INTENT.json` is retained.
- **Interrupted staging directory (`Row 2` — `.staging.<id>.e01/`):** Atomically quarantines partial segments to `evidence/<id>.e01.incomplete/` (preserving partial bytes untouched), records `INCOMPLETE_FAILED` + signed `EVIDENCE_ACQUISITION_INTERRUPTED`, and exits `0` (`action: "QUARANTINED_AND_RECORDED"`).
- **Pending DB record (`.incomplete.PENDING_DB_RECORD.json`):** Completes the missing `INCOMPLETE_FAILED` database/custody record without modifying quarantined evidence bytes.
- **Indeterminate / anomalous state (exit `7`, `PRESERVED_INDETERMINATE`):** Preserves ALL on-disk directories, markers, and database rows untouched for manual forensic investigation.

### 5.2 Common Failure Conditions & Actions

| Condition / Diagnostic | Cause | Operator Action |
| :--- | :--- | :--- |
| **`COMMIT_INTENT.json` missing or malformed (exit `7`)** | Permanent `evidence/<id>.e01.COMMIT_INTENT.json` was deleted or altered. | Do **not** recreate it manually. Preserve case snapshot, verify `custody verify`, and compare on-disk `evidence/<id>.e01/` against signed `EVIDENCE_ACQUIRED*` custody record and external backups. |
| **`IMMUTABLE_BASELINE_CORRUPTED` / Stage 2b mismatch (exit `7`)** | SQLite `evidence_items` or `evidence_segments` immutable column differs from the Ed25519-authenticated `EVIDENCE_ACQUIRED*` custody baseline. | Treat `case.sqlite` as corrupted or tampered. Do **not** overwrite custody; inspect `mismatches` in the JSON report and recover from verified backup. |
| **Schema v1/v2 legacy case workspace** | Older v0.1.0/v0.1.1 case database. | Run `vestara case migrate <case_dir> --verify-files` (single-transaction idempotent upgrade to Schema v3). |
| **`InsufficientCapacityError` / `ENOSPC`** | Destination or `--verify-scratch-dir` lacks space under the calibrated 6-term E01 capacity model. | Mount larger persistent `ext4` destination or supply a separate persistent `--verify-scratch-dir`. |
| **`SQLITE_BUSY` / `CaseLockError`** | Concurrent `vestara` process holds `.vestara_case.lock` or SQLite WAL writer lock. | Wait for active operation to finish; verify no hung process holds `<case_dir>/.vestara_case.lock` (`lsof`). For cross-workstation peer verification on read-only media (without private keys), pass `--read-only` to `vestara evidence verify`. |
| **`legacy_shadow_paths` warning in `vestara doctor`** | Residual v0.1.x `/usr/local/bin/vestara` or `/usr/lib/python3/dist-packages/vestara` exists on a user-managed Debian host. | Inspect and manually remove if unused: `sudo rm -f /usr/local/bin/vestara && sudo rm -rf /usr/lib/python3/dist-packages/vestara`. |
| **`SandboxUnavailableError` (exit `8`)** | Running `vestara evidence verify` without `sudo` (non-root) or tampered/writable `/usr/lib/vestara/*`. | Run with `sudo`; run `sudo vestara doctor` and `dpkg --verify vestara-tools` to check native artifact integrity. |
