# VESTARA OS — Automated Test Strategy & Verification Matrix (`v0.2.0`)

`SPDX-License-Identifier: GPL-3.0-or-later`

This document defines the automated unit, integration, privileged Mode 1, kernel bypass, packaging, and booted Live ISO verification architecture for **VESTARA OS `v0.2.0`**.

---

## 1. Python Unit & Integration Test Inventory (`vestara/tests/unit/`)

| File | Scope |
| :--- | :--- |
| [`test_smoke.py`](../../vestara/tests/unit/test_smoke.py) | Package version format (`0.2.0`), `--version`, `--help` |
| [`test_evidence_engine.py`](../../vestara/tests/unit/test_evidence_engine.py) | Canonical JSON, dual SHA-256/BLAKE2b, RFC 8032 Ed25519, sysfs protection gate, raw acquire/verify, custody journal & signed manifest verification |
| [`test_orchestrator_correlation_reporting.py`](../../vestara/tests/unit/test_orchestrator_correlation_reporting.py) | Offline vs. Live SSH mode separation, `VESTARA-RULE-001`..`008` correlation, HTML report + manifest export, loopback dashboard |
| [`test_v011_security_regressions.py`](../../vestara/tests/unit/test_v011_security_regressions.py) | `F3`–`F9` negative & adversarial regressions (symlink escape, isolated key store, 5-state custody/manifest trust, fail-closed crypto, `.part` atomic raw acquire, SSH caps/timeouts, DNS-rebinding defense, `doctor`) |
| [`test_schema_v3_migration.py`](../../vestara/tests/unit/test_schema_v3_migration.py) | Schema v1/v2 -> v3 single-transaction idempotent migration, file verification, anomaly quarantine |
| [`test_source_safety.py`](../../vestara/tests/unit/test_source_safety.py) | 4-gate source protection, stable block identity (`BLKGETDISKSEQ`), recursive holder/swap rejection, source-destination collision checks |
| [`test_capacity_planner.py`](../../vestara/tests/unit/test_capacity_planner.py) | Calibrated 6-term E01 capacity formula, `abort` vs. `zero-continue`, volatile destination refusal, same-FS vs. separate-FS scratch accounting |
| [`test_durability_barriers.py`](../../vestara/tests/unit/test_durability_barriers.py) | `CaseLifecycleLock`, anchored `O_NOFOLLOW` directory operations, atomic marker durability, quarantine & promotion barriers |
| [`test_commit_recovery.py`](../../vestara/tests/unit/test_commit_recovery.py) | Exhaustive 16-row recovery matrix, Barrier 5 SQLite commit, `COMMIT_INTENT.json`, `PENDING_DB_RECORD.json`, `INDETERMINATE` preservation |
| [`test_ewf_hashing.py`](../../vestara/tests/unit/test_ewf_hashing.py) | Pass-1 4-way streaming hashing, `VESTARA-READABLE-EXTENTS-V1`, coalesced `error2` ranges, EWF1 `uint32` ceiling |
| [`test_ewf_shim_and_build.py`](../../vestara/tests/unit/test_ewf_shim_and_build.py) | Hardened C11 `_ewf_shim.c` build & ELF gates (`DT_NEEDED`, 7 exported symbols, Full RELRO, NX, `0555`), descriptor-anchored `load_ewf_shim()`, `/proc/self/maps` isolation |
| [`test_ewf_verify_sandbox.py`](../../vestara/tests/unit/test_ewf_verify_sandbox.py) | Hardened `_ewf_sandbox_launcher.c` build & ELF gates (`PIE`, `DT_NEEDED == {libc.so.6}`), seccomp-BPF cBPF compiler & `TSYNC`, W^X `r-xp` hardening, Mode 1 isolation |
| [`test_e01_acquisition_orchestration.py`](../../vestara/tests/unit/test_e01_acquisition_orchestration.py) | End-to-end 13-step E01 acquisition & Stages 0–5 post-acquisition verification (`F-CP1`..`F-CP5`, Stage 2b immutable SQLite baseline guard, WAL writer-reservation 3-valued audit persistence, `dm-error` & loop block tests under `sudo`) |
| [`test_phase5_packaging_and_doctor.py`](../../vestara/tests/unit/test_phase5_packaging_and_doctor.py) | Debian packaging metadata/rules/postinst/prerm invariants, Live ISO package-list exclusions, `doctor.py` read-only native artifact / manifest / tamper / writable / symlink / `fusermount`+`fusermount3` / legacy-shadow tests |

---

## 2. Execution Environments & Commands

### 2.1 Debian 13 Build VM (`vestara-build`, `6.12.117-vestara`)

```bash
# Unprivileged full suite (real python3-cryptography; 3 sudo-only block/dm tests skipped)
make test

# Privileged Mode 1 E01 orchestration suite (0 skips)
sudo make test-privileged

# Kernel Evidence Device Protection root bypass suite (28/28 checks)
sudo make kernel-test
```

### 2.2 Windows Development Host

```powershell
$env:PYTHONPATH = "vestara/src"
python -m unittest discover -s vestara/tests/unit -p "test_*.py" -v
```

*(Linux-only ELF/namespace/block-device tests skip cleanly on Windows while cross-platform logic, schema, recovery, hashing, packaging metadata, and `doctor.py` tests execute directly.)*

---

## 3. Phase 5 Packaging & Booted Live ISO Verification Gates

1. **Build VM Packaging Gates (`P5-VM-1`..`P5-VM-4`):**
   - Clean offline `make deb` + Stages 1–4 ELF/permission/symlink verification + `dpkg -L fuse3` audit.
   - Bit-for-bit `.deb` reproducibility across two consecutive clean builds with fixed `SOURCE_DATE_EPOCH`.
   - Offline minimal `--no-install-recommends` installation test (`Depends` only; zero `python3-rich`, `python3-jinja2`, `sleuthkit`, `dmsetup`).
   - Python import precedence & conflicting `/usr/lib/python3/dist-packages/vestara` shadowing test for both normal user and `sudo` root.
   - Default-path `sudo vestara evidence acquire --format e01` & `verify` on a `findmnt`-verified disposable `256 MiB` loopback `ext4` mount.
   - Negative tamper, writable-bit, and symlink checks against `doctor.py` and frozen loaders.
2. **Booted Live ISO Gates (`P5-ISO-1`..`P5-ISO-7`, strictly on disposable virtual/loopback devices):**
   - `P5-ISO-1`: Clean `make iso` (`lb clean --purge`), build-host == chroot == `native-artifacts.json` `libewf2` version parity, and strict absence of `libewf-dev`, `gcc`, `libc6-dev`, `make`.
   - `P5-ISO-2`: Boot `vestara-os-0.2.0-custom-amd64.iso` (`6.12.117-vestara`, empty `/proc/swaps`, `sig_enforce == Y`, `lockdown == [integrity]`, zero legacy `/usr/local/bin/vestara`).
   - `P5-ISO-3`: `vestara --version` (`0.2.0`) and `sudo vestara doctor` (`healthy: true`, `e01_runtime_ready: true`).
   - `P5-ISO-4`: Mechanism-by-mechanism evidential verification of the Mode 1 isolated verification environment on OverlayFS under `lockdown=integrity` (full `worker_security_attestation`, independent kernel-observable mount/namespace/capability/seccomp probes, and non-root `SandboxUnavailableError` refusal — explicitly scoped to the isolated verification environment, not physical source immutability).
   - `P5-ISO-5`: Default-path E01 acquire, Mode 1 verify (`VERIFIED_OK`, `CONFIRMED_COMMITTED`), and `ewfverify` (`SUCCESS`) onto a persistent disposable `ext4` virtual disk mounted at `/cases`.
   - `P5-ISO-6a`–`6d`: Four separate recovery/volatile scenarios (clean committed idempotency -> exit `0`; exact post-Step-4 interrupted staging quarantine -> exit `0`; separate missing `COMMIT_INTENT.json` -> exact exit `7` with zero mutation; volatile `/tmp` refusal -> exact exit `1`).
   - `P5-ISO-7`: `ewfmount` (`fuse3`) + SleuthKit (`mmls`, `fsstat`, `fls`, `icat`) canary SHA-256 recovery and `fusermount -u`.
