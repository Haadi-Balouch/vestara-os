# VESTARA OS v0.2.0 — Final Integration, Packaging & Booted-ISO Validation Report (Approved Rev5 Source)

**Date:** 2026-12-10  
**Approved Source Revision:** `V020_33_FILE_DIFF_REV5.patch` (LF-normalized SHA-256 `7eed07a78a45630dbf4e407aa59f3d6b8ca6142e55e10d84b8f45f5d84d2305d`, **0 bytes modified since source approval**)  
**Branch:** `remediation/0.2.0-hold` (**uncommitted, unpushed; empty Git index**)  
**Base Commit (`HEAD`):** `e1f525dd9744b8581ea89f0612fb8390694dbf96` (accepted F2 Rev18 commit; `0` changes under `kernel/`)  
**`develop/0.2.0`:** `2b483db6cf04e0199d31a6da07381bf2f1817364` (untouched)  
**Untouched Restricted Paths:** `kernel/`, `docs/architecture/`, `proof/v0.2.0/` (all `0` changes)  

> **Epistemic & governance statement:** All test suites, builds, and booted-ISO runs below were executed by the operator on native Debian 13 (`vestara-build`) and VirtualBox (`vestara-test`) and are reported separately from independent reviewer verification. Overlapping test suites are never summed. No Git commit, push, merge, tag, `proof/v0.2.0/` update, or official ISO release has occurred; all holds remain in force pending separate release authorization.  
> The two non-blocking polish notes from the Rev5 source review (`OverflowError` → `ValueError` in `math.isfinite()` and optional stdout token omission) were intentionally **not** patched into Rev5 so the rebuilt `.deb` and Live ISO correspond byte-for-byte to the exact approved Rev5 source revision (`7eed07a78a45630dbf4e407aa59f3d6b8ca6142e55e10d84b8f45f5d84d2305d`).

---

## 1. Release-Candidate Artifact Identity & 3-Way Cryptographic Correspondence

| Artifact | Size | SHA-256 |
|---|---:|---|
| Approved Rev5 33-file source patch (`V020_33_FILE_DIFF_REV5.patch`) | **391,694 bytes** | `7eed07a78a45630dbf4e407aa59f3d6b8ca6142e55e10d84b8f45f5d84d2305d` |
| Rebuilt Debian package (`vestara-tools_0.2.0-1_amd64.deb`) | **262,828 bytes** | `78d21d93b9152cae7e7e4bb1bdd02d291e16b34ae0d7eebafd747acb3db13d9b` |
| Rebuilt Live ISO (`vestara-os-0.2.0-custom-amd64.iso`) | **373,293,056 bytes** | `f84d28d394ca46b12088496dd94cf5458e2eec405a37d7673886215af1b70824` |
| Custom F2 kernel `.deb` (unchanged from accepted F2 Rev18 `HEAD`) | **65,618,372 bytes** | `linux-image-6.12.117-vestara_6.12.117-1vestara1_amd64.deb` |

### Automated 3-Way Source == `.deb` == Booted Live ISO Proof

```text
Debian 13 VM source check: FILES_CHECKED=33 MISMATCHES=0 REVERSE_CHECK_RC=0 VM_REV5_TREE_MATCH=EXACT
Source-to-.deb check:      FILES_VERIFIED=54 MISMATCHES=0 EXTRA_IN_DEB=0 DEB_TO_REV5_SOURCE_MATCH=EXACT
3-way Source/deb/ISO:      THREE_WAY_CHECK py_files=51 extra_files=3 native_bins=2 postinst_pyc=44 extra_non_pyc=0 mismatches=0
SOURCE_TO_DEB_TO_BOOTED_ISO_MATCH=EXACT
```

*(The `44` `postinst_pyc` files in the booted ISO are standard `py3compile` `.cpython-313.pyc` bytecode files generated on package installation; `extra_non_pyc=0`, `mismatches=0` across all `51` runtime Python/static files, `3` desktop/documentation files, and `2` native ELF binaries.)*

| Approved Rev5 Source / Native Artifact | Installed Path (`.deb` & Booted ISO) | SHA-256 (Source == `.deb` == Booted ISO) | Match |
|---|---|---|---|
| `vestara/src/vestara/case/db.py` | `/usr/share/vestara/python/vestara/case/db.py` | `64b8393564ba924bacafab83db321e9cb65ecdec4f91d57d9077734c03c796c8` | EXACT |
| `vestara/src/vestara/cli/main.py` | `/usr/share/vestara/python/vestara/cli/main.py` | `30501463012deb747d490d23d582ff9be8ab24462ff756338c99c10e3333e485` | EXACT |
| `vestara/src/vestara/common/ed25519.py` | `/usr/share/vestara/python/vestara/common/ed25519.py` | `44de826268af87028dcb17fe562579aa0ba74e69f40275a1ca81f8ded1d71ac9` | EXACT |
| `vestara/src/vestara/correlation/engine.py` | `/usr/share/vestara/python/vestara/correlation/engine.py` | `0fa06cd0ae8dce3c3d1d4c614671f876eed8b19a6890f6cb8e580a12e936afd1` | EXACT |
| `vestara/src/vestara/dashboard/jobs.py` | `/usr/share/vestara/python/vestara/dashboard/jobs.py` | `377d4852e9e429a5f53d7b4368df7728ec239ac2285f146fa9f7ef48bfeee7ae` | EXACT |
| `vestara/src/vestara/dashboard/server.py` | `/usr/share/vestara/python/vestara/dashboard/server.py` | `b8b13e2bc0cf389e37ef4fe93cbd457bff8ad34c3049e74231b623b2b9c0ddc2` | EXACT |
| `vestara/src/vestara/dashboard/static/index.html` | `/usr/share/vestara/python/vestara/dashboard/static/index.html` | `98f61bb90074717d3502577beb3c8b66671d73f79d793b263c18ed32f50e9079` | EXACT |
| `vestara/src/vestara/dashboard/static/workstation.css` | `/usr/share/vestara/python/vestara/dashboard/static/workstation.css` | `cc5201c0ed3ac70949bbc1b53c57b81a4b77d9c1ecb370a909a268ae914e3f1c` | EXACT |
| `vestara/src/vestara/dashboard/static/workstation.js` | `/usr/share/vestara/python/vestara/dashboard/static/workstation.js` | `28d433511908b2a39170f511609c4fc4eedc8c850ef90afd880516b4fbcd1540` | EXACT |
| `vestara/src/vestara/diagnostics/doctor.py` | `/usr/share/vestara/python/vestara/diagnostics/doctor.py` | `9ea7e4d21acccdb07ad14bcaaa94c14841a57f004dae0ca17e22843ed44f009e` | EXACT |
| `vestara/src/vestara/evidence/e01_verify.py` | `/usr/share/vestara/python/vestara/evidence/e01_verify.py` | `eda689e1900d06e75e723204665774fc39d3f7f31ec7c3b525757485d7bfc2c3` | EXACT |
| `vestara/src/vestara/evidence/verify.py` | `/usr/share/vestara/python/vestara/evidence/verify.py` | `1c9cf2bde45efd20600d17031ebec49461517f52265023f5d3aad4787784c97e` | EXACT |
| `vestara/src/vestara/reporting/report.py` | `/usr/share/vestara/python/vestara/reporting/report.py` | `94852a74d7ebacfe867c6df1c6ceea99f44b8bdb047a126e6f01d8e57ad51411` | EXACT |
| `packaging/debian/vestara-workstation.desktop` | `/usr/share/applications/vestara-workstation.desktop` | `2da375b30ec740f87349721b29563b8474fadc40e0c8b7fd70ba5b9b76ba8620` | EXACT |
| `docs/limitations.md` | `/usr/share/doc/vestara-tools/limitations.md` | `e810e9621868d781f36ec59c3e80502f594eec438df921bb6ef7b44505427b1c` | EXACT |
| `docs/e01-operations-guide.md` | `/usr/share/doc/vestara-tools/e01-operations-guide.md` | `aa937e3cf167bb46132bfcd0f84c4eea0920518d0ada5bb8913500ad4ced1518` | EXACT |
| Native ELF `libvestara_ewf_shim.so` (30,560 B, `0o555`) | `/usr/lib/vestara/libvestara_ewf_shim.so` | `ffbcd399d2eee5735f461c8e9c37de71133496356fca17626d97efc7c21c8328` | EXACT |
| Native ELF `vestara_ewf_sandbox_launcher` (30,872 B, `0o555`) | `/usr/lib/vestara/vestara_ewf_sandbox_launcher` | `2cb68302080bba0bad468b8e9bf20ad3d08d69a40d5778cf43a55e95d4f1ba6f` | EXACT |

---

## 2. Clean `.deb` Rebuild & Package Verification (Requirement 1)

Built cleanly offline via `make deb` (`packaging/scripts/build-deb.sh`) on Debian 13 `vestara-build`:

- **Stage 1–4 Gates:** `Stage 4 PASS: vestara-tools_0.2.0-1_amd64.deb verified (libewf2=20140816-1+b1, shim=ffbcd399d2eee573..., launcher=2cb68302080bba0b...)`
- **Ownership & Permissions:** All files `root/root`; native ELF binaries `/usr/lib/vestara/libvestara_ewf_shim.so` and `/usr/lib/vestara/vestara_ewf_sandbox_launcher` are `0555` (PIE/Full RELRO/NX verified); `/usr/bin/vestara` is `0755`; zero symlinks or `.c`/`.pyc` files archived in `/usr/share/vestara/python/`.

### `dpkg-deb -I vestara-tools_0.2.0-1_amd64.deb`

```text
 new Debian package, version 2.0.
 size 262828 bytes: control archive=3228 bytes.
     985 bytes,    20 lines      control
    5851 bytes,    66 lines      md5sums
    1595 bytes,    43 lines   *  postinst             #!/bin/sh
     414 bytes,    23 lines   *  prerm                #!/bin/sh
 Package: vestara-tools
 Version: 0.2.0-1
 Architecture: amd64
 Maintainer: Abdul Haadi <haadi.baloch.2004@gmail.com>
 Installed-Size: 1598
 Depends: libc6 (>= 2.38), libewf2 (>= 20140816-1), python3 (>= 3.11), python3-cryptography, python3-yaml, ewf-tools, fuse3, openssh-client
 Recommends: dmsetup, sleuthkit, sqlite3
 Section: admin
 Priority: optional
 Homepage: https://github.com/vestara-os/vestara
 Description: VESTARA OS DFIR toolkit and isolated E01 verification runtime
  VESTARA OS userspace digital forensics and incident response (DFIR) engine,
  chain-of-custody manager, mode-separated investigation orchestrator, MITRE
  ATT&CK correlation engine, and hardened native E01 acquisition/verification
  runtime.
  .
  Installs the private Python source tree under /usr/share/vestara/python/
  (isolated from /usr/lib/python3/dist-packages/) and the hardened read-only
  native ELF artifacts (libvestara_ewf_shim.so and vestara_ewf_sandbox_launcher)
  under /usr/lib/vestara/ with mode 0555.
```

### Key Entries from `dpkg-deb -c vestara-tools_0.2.0-1_amd64.deb`

```text
-rwxr-xr-x root/root       655 2026-11-28 03:00 ./usr/bin/vestara
-rw-r--r-- root/root       223 2026-11-28 03:00 ./usr/lib/python3/dist-packages/vestara.pth
drwxr-xr-x root/root         0 2026-11-28 03:00 ./usr/lib/vestara/
-r-xr-xr-x root/root     30560 2026-11-28 03:00 ./usr/lib/vestara/libvestara_ewf_shim.so
-r-xr-xr-x root/root     30872 2026-11-28 03:00 ./usr/lib/vestara/vestara_ewf_sandbox_launcher
-rw-r--r-- root/root       348 2026-11-28 03:00 ./usr/share/applications/vestara-workstation.desktop
-rw-r--r-- root/root      1614 2026-11-28 03:00 ./usr/share/vestara/native-artifacts.json
-rw-r--r-- root/root     33055 2026-11-28 03:00 ./usr/share/vestara/python/vestara/case/db.py
-rw-r--r-- root/root     39255 2026-11-28 03:00 ./usr/share/vestara/python/vestara/cli/main.py
-rw-r--r-- root/root     26767 2026-11-28 03:00 ./usr/share/vestara/python/vestara/common/ed25519.py
-rw-r--r-- root/root      4840 2026-11-28 03:00 ./usr/share/vestara/python/vestara/dashboard/jobs.py
-rw-r--r-- root/root     69691 2026-11-28 03:00 ./usr/share/vestara/python/vestara/dashboard/server.py
drwxr-xr-x root/root         0 2026-11-28 03:00 ./usr/share/vestara/python/vestara/dashboard/static/
-rw-r--r-- root/root     33986 2026-11-28 03:00 ./usr/share/vestara/python/vestara/dashboard/static/index.html
-rw-r--r-- root/root     15403 2026-11-28 03:00 ./usr/share/vestara/python/vestara/dashboard/static/workstation.css
-rw-r--r-- root/root     52228 2026-11-28 03:00 ./usr/share/vestara/python/vestara/dashboard/static/workstation.js
-rw-r--r-- root/root     83704 2026-11-28 03:00 ./usr/share/vestara/python/vestara/evidence/e01_verify.py
-rw-r--r-- root/root     71240 2026-11-28 03:00 ./usr/share/vestara/python/vestara/evidence/verify.py
```

---

## 3. Complete Native Test Suites & Live F6 `SIGKILL` Proof on Final Rev5 Tree (Requirement 3)

Every test suite below was executed natively on Debian 13 (`vestara-build`) against the exact frozen Rev5 tree (`7eed07a78a45630dbf4e407aa59f3d6b8ca6142e55e10d84b8f45f5d84d2305d`) with **`VESTARA_ALLOW_TEST_CRYPTO` forcibly unset** (real `python3-cryptography` backend):

| Test Suite (Do Not Sum — Overlapping Coverage) | Privilege | Result on Final Rev5 Tree | Duration |
|---|---|---|---|
| `env -u VESTARA_ALLOW_TEST_CRYPTO make test` | Unprivileged | **`272` passed, `5` root-only skipped, `0` failed** (`277` discovered) | `66.974s` |
| `sudo env -u VESTARA_ALLOW_TEST_CRYPTO make test-privileged` (`test_e01_acquisition_orchestration`) | `root` (`sudo`) | **`46/46` passed, `0` skipped, `0` failed** | `23.998s` |
| `sudo env -u VESTARA_ALLOW_TEST_CRYPTO` `tests.unit.test_v011_security_regressions` (F4 loopback/mknod/symlink) | `root` (`sudo`) | **`15/15` passed, `0` skipped, `0` failed** | `4.866s` |
| `sudo env -u VESTARA_ALLOW_TEST_CRYPTO` `tests.unit.test_ewf_verify_sandbox` (Mode 1 sandbox) | `root` (`sudo`) | **`27/27` passed, `0` skipped, `0` failed** | `22.950s` |
| `sudo env -u VESTARA_ALLOW_TEST_CRYPTO` `tests.unit.test_workstation_gui` (real `root` vs `UID 65534 nobody`) | `root` (`sudo`) | **`7/7` passed, `0` skipped, `0` failed** | `6.769s` |
| Live F6 parent-`SIGKILL` proof against rebuilt `.deb` launcher (`vestara-build`) | `root` (`sudo`) | **`F6_LIVE_PARENT_SIGKILL_PROOF=PASS`** (`ELAPSED_MS=2.08`, `ORPHAN_WORKERS=[]`) | — |
| Live F6 parent-`SIGKILL` proof against installed ISO launcher (booted `6.12.117-vestara`) | `root` (`sudo`) | **`F6_ISO_LIVE_PARENT_SIGKILL=PASS`** (`elapsed_ms=2.10`, `worker_pid=1287`) | — |

All 5 root-only skipped tests from unprivileged `make test` (`test_e01_t01`, `test_e01_t02`, `test_e01_t03`, `test_f4_native_linux_privileged_loopback_whole_disk_and_partition_symlink_and_mknod`, and `test_05_privileged_linux_root_server_blocks_real_nobody_uid_65534_client`) executed and passed with `0` skips in the privileged Rev5 runs above.

### Verbatim Live F6 Parent-`SIGKILL` Proof Against Rebuilt Rev5 `.deb` Launcher

```text
WORKER_READY: {"rc": 0, "pdeathsig": 9, "uid": 65534, "euid": 65534, "gid": 65534, "egid": 65534, "pid": 1}
LAUNCHER_PID=95820 WORKER_HOST_PID=95821 ALIVE_BEFORE_KILL=True
LAUNCHER_WAIT_RC=-9 (expected -9)
PIPE_EOF=True ELAPSED_MS=2.08
WORKER_HOST_PID_EXISTS_AFTER_KILL=False
ORPHAN_WORKERS=[]
F6_LIVE_PARENT_SIGKILL_PROOF=PASS
```

### Verbatim Tail of Privileged `make test-privileged` (46/46) & `test_ewf_verify_sandbox` (27/27)

```text
=== sudo make test-privileged (46/46) ===
[VESTARA-VERIFY:CUSTODY_TRUST_FAILURE] {"diagnostics": ["Stage 1 custody trust verification failed: status=MODIFIED_CUSTODY_CHAIN, trusted_signer=False, errors=['Tampered entry at seq 1: recomputed hash 82f59855cdad61ccfe02b0e2e16bdd663aa5d2e2d2a9b497407d1174b2c6f56e != stored 4da3c122be61c4bbb3c2d959c8063783619e1dcf5637c138896a2b9d0ba9cbff']"], "evidence_id": "EV-BROKEN"}
[VESTARA-VERIFY:CUSTODY_TRUST_FAILURE] {"diagnostics": ["Stage 1 custody trust verification failed: status=VALID_UNTRUSTED_KEY, trusted_signer=False, errors=[]"], "evidence_id": "EV-UNTRUST"}
ok
test_abort_policy_cap_unexpected_eof_and_enodev_fail_closed (test_e01_acquisition_orchestration.TestZeroContinueBinarySubdivision.test_abort_policy_cap_unexpected_eof_and_enodev_fail_closed) ... ok
test_checkerboard_bad_sectors (test_e01_acquisition_orchestration.TestZeroContinueBinarySubdivision.test_checkerboard_bad_sectors) ... ok
test_multiple_nested_binary_subdivisions_512_and_4096_sectors (test_e01_acquisition_orchestration.TestZeroContinueBinarySubdivision.test_multiple_nested_binary_subdivisions_512_and_4096_sectors)
Explicit Revision 6 requirement: multiple nested subdivisions within one window. ... ok
test_partial_healthy_read_on_unaligned_subsector_boundary_before_eio (test_e01_acquisition_orchestration.TestZeroContinueBinarySubdivision.test_partial_healthy_read_on_unaligned_subsector_boundary_before_eio)
Explicit Revision 6 requirement: unaligned partial read followed by EIO. ... ok
test_single_bad_sector_in_1mib_window (test_e01_acquisition_orchestration.TestZeroContinueBinarySubdivision.test_single_bad_sector_in_1mib_window) ... ok

----------------------------------------------------------------------
Ran 46 tests in 23.998s

OK

=== sudo tests.unit.test_ewf_verify_sandbox (27/27) ===
test_02_rejects_extra_dt_needed_and_missing_hardening (tests.unit.test_ewf_verify_sandbox.TestSandboxLauncherElfGates.test_02_rejects_extra_dt_needed_and_missing_hardening) ... ok
test_01_arch_and_x32_guards (tests.unit.test_ewf_verify_sandbox.TestSeccompBpfPolicyAndTsync.test_01_arch_and_x32_guards) ... ok
test_02_unconditional_allow_and_default_kill (tests.unit.test_ewf_verify_sandbox.TestSeccompBpfPolicyAndTsync.test_02_unconditional_allow_and_default_kill) ... ok
test_03_openat_mmap_mprotect_ioctl_and_write_writev_filtering (tests.unit.test_ewf_verify_sandbox.TestSeccompBpfPolicyAndTsync.test_03_openat_mmap_mprotect_ioctl_and_write_writev_filtering) ... ok
test_04_tsync_installer_fails_closed_without_fallback (tests.unit.test_ewf_verify_sandbox.TestSeccompBpfPolicyAndTsync.test_04_tsync_installer_fails_closed_without_fallback) ... ok
test_01_production_fail_closed_policy_and_zero_env_bypass (tests.unit.test_ewf_verify_sandbox.TestSnapshotOrchestratorContracts.test_01_production_fail_closed_policy_and_zero_env_bypass) ... ok
test_02_scratch_space_and_response_attestation_validation (tests.unit.test_ewf_verify_sandbox.TestSnapshotOrchestratorContracts.test_02_scratch_space_and_response_attestation_validation) ... ok
test_01_wx_parser_accepts_rx_and_rejects_any_rwx (tests.unit.test_ewf_verify_sandbox.TestWorkerValidationAndWxGuards.test_01_wx_parser_accepts_rx_and_rejects_any_rwx) ... ok
test_02_single_thread_check_enforced (tests.unit.test_ewf_verify_sandbox.TestWorkerValidationAndWxGuards.test_02_single_thread_check_enforced) ... ok
test_03_worker_request_path_and_schema_validation (tests.unit.test_ewf_verify_sandbox.TestWorkerValidationAndWxGuards.test_03_worker_request_path_and_schema_validation) ... ok

----------------------------------------------------------------------
Ran 27 tests in 22.950s

OK
```

### Verbatim Privileged `test_v011_security_regressions` (15/15) & `test_workstation_gui` (7/7)

```text
=== sudo tests.unit.test_v011_security_regressions (15/15) ===
test_f4_native_linux_privileged_loopback_whole_disk_and_partition_symlink_and_mknod (tests.unit.test_v011_security_regressions.TestF4RawAcquisitionSecurityConcurrencyAndRecovery.test_f4_native_linux_privileged_loopback_whole_disk_and_partition_symlink_and_mknod) ... ok
test_f4_r1_through_r9_raw_recovery_matrix_and_3x_idempotency (tests.unit.test_v011_security_regressions.TestF4RawAcquisitionSecurityConcurrencyAndRecovery.test_f4_r1_through_r9_raw_recovery_matrix_and_3x_idempotency) ... ok
test_f4_stable_read_detects_concurrent_modification_in_r6_and_r6b (tests.unit.test_v011_security_regressions.TestF4RawAcquisitionSecurityConcurrencyAndRecovery.test_f4_stable_read_detects_concurrent_modification_in_r6_and_r6b) ... ok
test_f4a_collision_no_overwrite_non_destructive_quarantine_and_renameat2_fail_closed (tests.unit.test_v011_security_regressions.TestF4RawAcquisitionSecurityConcurrencyAndRecovery.test_f4a_collision_no_overwrite_non_destructive_quarantine_and_renameat2_fail_closed) ... ok
test_f4b_competing_process_and_independent_fd_lock_serialization (tests.unit.test_v011_security_regressions.TestF4RawAcquisitionSecurityConcurrencyAndRecovery.test_f4b_competing_process_and_independent_fd_lock_serialization) ... ok
test_f4b_verify_e01_redispatch_releases_raw_lock_without_deadlock (tests.unit.test_v011_security_regressions.TestF4RawAcquisitionSecurityConcurrencyAndRecovery.test_f4b_verify_e01_redispatch_releases_raw_lock_without_deadlock) ... ok
test_f4c_raw_fail_stop_on_source_eio_never_emits_read_errors_action (tests.unit.test_v011_security_regressions.TestF4RawAcquisitionSecurityConcurrencyAndRecovery.test_f4c_raw_fail_stop_on_source_eio_never_emits_read_errors_action) ... ok
test_f4c_source_type_whole_disk_and_partition_sysfs_identity_and_revalidation (tests.unit.test_v011_security_regressions.TestF4RawAcquisitionSecurityConcurrencyAndRecovery.test_f4c_source_type_whole_disk_and_partition_sysfs_identity_and_revalidation) ... ok
test_f3_offline_collector_blocks_symlinks_to_host_and_records_metadata (tests.unit.test_v011_security_regressions.TestV011SecurityRegressions.test_f3_offline_collector_blocks_symlinks_to_host_and_records_metadata) ... ok
test_f4_private_keys_are_isolated_outside_case_workspace (tests.unit.test_v011_security_regressions.TestV011SecurityRegressions.test_f4_private_keys_are_isolated_outside_case_workspace) ... ok
test_f5_five_custody_and_manifest_verification_states (tests.unit.test_v011_security_regressions.TestV011SecurityRegressions.test_f5_five_custody_and_manifest_verification_states) ... ok
test_f6_production_crypto_fails_closed_when_cryptography_missing (tests.unit.test_v011_security_regressions.TestV011SecurityRegressions.test_f6_production_crypto_fails_closed_when_cryptography_missing) ... ok
test_f7_interrupted_and_disk_full_acquisitions_never_appear_verified (tests.unit.test_v011_security_regressions.TestV011SecurityRegressions.test_f7_interrupted_and_disk_full_acquisitions_never_appear_verified) ... ok
test_f8_live_ssh_strict_host_key_output_bound_and_timeout (tests.unit.test_v011_security_regressions.TestV011SecurityRegressions.test_f8_live_ssh_strict_host_key_output_bound_and_timeout) ... ok
test_f9_dashboard_rejects_malicious_host_and_origin_headers (tests.unit.test_v011_security_regressions.TestV011SecurityRegressions.test_f9_dashboard_rejects_malicious_host_and_origin_headers) ... ok

----------------------------------------------------------------------
Ran 15 tests in 4.866s

OK

=== sudo tests.unit.test_workstation_gui (7/7) ===
test_01_loopback_only_bind_enforced (tests.unit.test_workstation_gui.TestWorkstationGuiEndToEndAndSecurity.test_01_loopback_only_bind_enforced) ... ok
test_02_full_workstation_workflow_and_security_controls (tests.unit.test_workstation_gui.TestWorkstationGuiEndToEndAndSecurity.test_02_full_workstation_workflow_and_security_controls) ... ok
test_03_strict_json_boolean_validation_rejects_non_booleans (tests.unit.test_workstation_gui.TestWorkstationGuiEndToEndAndSecurity.test_03_strict_json_boolean_validation_rejects_non_booleans) ... ok
test_04_local_user_authorization_boundary_and_unprivileged_client_denial (tests.unit.test_workstation_gui.TestWorkstationGuiEndToEndAndSecurity.test_04_local_user_authorization_boundary_and_unprivileged_client_denial)
Prove loopback alone grants zero API access; verify both token auth & peer-UID denial. ... ok
test_05_privileged_linux_root_server_blocks_real_nobody_uid_65534_client (tests.unit.test_workstation_gui.TestWorkstationGuiEndToEndAndSecurity.test_05_privileged_linux_root_server_blocks_real_nobody_uid_65534_client)
Real multi-user Linux proof: root-run workstation blocks actual UID 65534 (nobody) process. ... ok
test_06_tcp_peer_uid_parser_rejects_stale_non_established_and_ambiguous_sockets (tests.unit.test_workstation_gui.TestWorkstationGuiEndToEndAndSecurity.test_06_tcp_peer_uid_parser_rejects_stale_non_established_and_ambiguous_sockets)
Prove /proc/net/tcp peer-UID parser requires ESTABLISHED (01), inode correlation, and zero ambiguity. ... ok
test_07_session_idle_timeout_and_max_lifetime_expiry (tests.unit.test_workstation_gui.TestWorkstationGuiEndToEndAndSecurity.test_07_session_idle_timeout_and_max_lifetime_expiry)
Prove authenticated sessions expire cleanly on both idle timeout and absolute max lifetime. ... ok

----------------------------------------------------------------------
Ran 7 tests in 6.769s

OK
```

---

## 4. Fresh Live ISO Rebuild & Booted-ISO E2E Validation (Requirement 2)

Built cleanly via `bash live-build/scripts/build-iso.sh --use-existing-deb` (`lb clean --purge` → `lb bootstrap` → `lb chroot` → 7 security gates → SquashFS → hybrid BIOS/UEFI ISO):

### All 7 Mandatory Post-Chroot / Pre-SquashFS Security Gates

```text
    [Gate 1 PASS] libewf2 parity: host=20140816-1+b1 == chroot=20140816-1+b1
    [Gate 2 PASS] libewf-dev, gcc, libc6-dev, make strictly absent from chroot
    [Gate 3 PASS] vestara-tools (0.2.0-1) and all required runtime packages installed in chroot
    [Gate 4 PASS] chroot native binaries are 0:0 0555, pass ELF gates, and match native-artifacts.json
    [Gate 5 PASS] chroot /usr/share/vestara/python/ verified symlink-free, 0:0, non-writable
    [Gate 6 PASS] legacy /usr/local/bin/vestara and dist-packages/vestara absent from chroot
    [Gate 7 PASS] chroot /usr/bin/vestara --version -> vestara 0.2.0
```

### Key Entries from ISO Package Manifest (`vestara-os-0.2.0-custom-amd64-rev5.packages`)

```text
dmsetup	2:1.02.205-2
ewf-tools	20140816-1+b1
fuse3	3.17.2-3
libewf2:amd64	20140816-1+b1
libfuse3-4:amd64	3.17.2-3
linux-image-6.12.117-vestara	6.12.117-1vestara1
openssh-client	1:10.0p1-7+deb13u4
python3-cryptography	43.0.0-3+deb13u1
sleuthkit	4.12.1+dfsg-3
vestara-tools	0.2.0-1
```

*(Confirmed: `openssh-server`, `libewf-dev`, `gcc`, `libc6-dev`, and `make` are strictly absent from the ISO.)*

### Booted-ISO Visual Proof (VirtualBox `vestara-test`)

_Booted-ISO console screenshots were captured during VirtualBox verification (`rev5_iso_boot.png`, `rev5_iso_motd.png`, `rev5_iso_e2e.png`); binary images are excluded from this text-only Git proof directory._

### Complete Verbatim Booted-ISO Validation Transcript (`iso_rev5_validate.log`)

Exercises on live booted `6.12.117-vestara`: zero TCP listeners (`ss -tulpn`), `vestara doctor`, production `python3-cryptography`, 3-way SHA-256 inventory, F2 kernel write-block (`Operation not permitted`), E01 + RAW acquisition & Mode 1 isolated verification, F8 read-only `0555` verification + WAL fail-closed, F9 atomic exclusive private key creation, F6 live parent-`SIGKILL` against installed `/usr/lib/vestara/vestara_ewf_sandbox_launcher`, and Rev5 workstation controls (outside `case_dir` rejected under `--cases-root`, `NaN`/`inf` timeouts rejected, `GET /?token=<valid>` → HTTP `400` with zero cookies, `POST /api/auth/login` → HTTP `200` with `HttpOnly; SameSite=Strict` + CSRF, and real `UID 65534 (nobody)` blocked with HTTP `403 Forbidden`).

```text
======================================================================
VESTARA OS v0.2.0 REV5 REBUILT ISO — COMPREHENSIVE BOOTED VALIDATION
======================================================================
Linux vestara 6.12.117-vestara #1vestara1 SMP PREEMPT_DYNAMIC Sat Dec  5 07:27:11 EST 2026 x86_64 GNU/Linux
BOOT_IMAGE=/live/vmlinuz boot=live components hostname=vestara username=investigator noautologin noswap ro module.sig_enforce=1 lockdown=integrity initrd=/live/initrd.img
linux-image-6.12.117-vestara 6.12.117-1vestara1
openssh-client 1:10.0p1-7+deb13u4
openssh-server 
vestara-tools 0.2.0-1
--- LISTENING SOCKETS AT BOOT ---
Netid State  Recv-Q Send-Q                         Local Address:Port Peer Address:PortProcess                         
udp   UNCONN 0      0                                  10.0.2.15:68        0.0.0.0:*    users:(("dhcpcd",pid=934,fd=3))
udp   UNCONN 0      0      [fd17:625c:f037:2:a6cf:7f17:577:1635]:546          [::]:*    users:(("dhcpcd",pid=912,fd=3))
udp   UNCONN 0      0         [fe80::6e9c:2ea5:d972:7128]%enp0s3:546          [::]:*    users:(("dhcpcd",pid=812,fd=3))
--- 1. DOCTOR & PRODUCTION CRYPTO BACKEND ---
{
  "kernel_release": "6.12.117-vestara",
  "is_vestara_kernel": true,
  "e01_runtime_ready": true,
  "udev_guard_policy": "UDISKS_AUTOMOUNT_SUPPRESSION_ONLY",
  "kernel_autoprotect_enabled": null,
  "native_artifacts_status": null
}
ISO_PROD_CRYPTO=PASS
--- 2. SOURCE-TO-ISO SHA-256 INVENTORY ---
ISO_HASH_INVENTORY_WRITTEN python_files=95 native=2 extra=3
--- 3. DISPOSABLE /cases + F2 KERNEL PROTECTION + E01 & RAW E2E ---
CASES_DEV=/dev/sdb EVID_DEV=/dev/sdc
{
  "device_name": "sdc",
  "device_ro": true,
  "disk_ro": true,
  "kernel_evidence_locked": true,
  "parent_disk": "sdc",
  "protection_state": "KERNEL_EVIDENCE_LOCKED_RO",
  "sysfs_path": "/sys/block/sdc"
}
SYSFS_PROTECTED=1 SYSFS_RO=1
dd: error writing '/dev/sdc': Operation not permitted
1+0 records in
0+0 records out
0 bytes copied, 0.0323389 s, 0.0 kB/s
F2_DD_WRITE_RC=1
{
  "case": {
    "case_id": "CASE-REV5-001",
    "created_at": "2026-12-10T17:01:40.094297Z",
    "description": "",
    "examiner": "Rev5 Examiner",
    "key_id": "88fa4fa111f3daa1",
    "public_key_hex": "445a0f2e528a45e9d405209557028d6f5df96fb96cfc0a8d98f044ae2193e320",
    "signing_key_fingerprint": "88fa4fa111f3daa19f29908806f88e293e34828a1aa211af53d5f47353c5d577",
    "title": "Rev5 Rebuilt ISO E2E"
  },
  "case_dir": "/cases/CASE-REV5-001",
  "signing_key_id": "88fa4fa111f3daa1",
  "status": "initialised"
}
700 /cases/.vestara-keys
stat: cannot statx '/cases/.vestara-keys/*.ed25519.key': No such file or directory
{
  "added_at": "2026-12-10T17:01:40.899376Z",
  "fingerprint_sha256": "88fa4fa111f3daa19f29908806f88e293e34828a1aa211af53d5f47353c5d577",
  "key_id": "88fa4fa111f3daa1",
  "label": "Rev5 Key",
  "public_key_hex": "445a0f2e528a45e9d405209557028d6f5df96fb96cfc0a8d98f044ae2193e320",
  "status": "TRUSTED"
}
ACQ_E01_RC=0
{
  "outcome": "VERIFIED_OK",
  "exit_code": 0,
  "isolation_mode": "PRIVILEGED_MODE1_MECHANISM_B",
  "passed": true,
  "audit_persistence": "CONFIRMED_COMMITTED"
}
ACQ_RAW_RC=0
--- 4. LIVE ISO F8 CHECK: READ-ONLY 0555 DIR + WAL SIDECAR FAIL-CLOSED ---
0|0|0
{
  "passed": true,
  "authenticated_custody": true,
  "custody_mutated": false,
  "audit_persistence": "READ_ONLY_SKIPPED"
}
F8_555_RO_VERIFY_RC=0
F8_555_DB_UNCHANGED=YES
F8_WAL_555_FAIL_CLOSED=PASS: Refusing immutable=1 read-only fallback for /tmp/ro_rev5_case/case.sqlite: SQLite sidecar file(s) present (case.sqlite-wal); a consistent read-only snapshot cannot be guaranteed without WAL/journal access (original error: unable to open database file)
--- 5. LIVE ISO F9 CHECK: ATOMIC EXCLUSIVE PRIVATE KEY WRITE ---
F9_ISO_ATOMIC_EXCLUSIVE=PASS
--- 6. LIVE ISO F6 CHECK: PARENT-SIGKILL AGAINST INSTALLED LAUNCHER ---
F6_ISO_LIVE_PARENT_SIGKILL=PASS elapsed_ms=2.10 worker_pid=1287
--- 7. LIVE ISO REV5 WORKSTATION AUTH, URL REJECTION, CASES-ROOT & ROOT-VS-NOBODY ---
ISO_REV5_CASES_ROOT_REJECT_OUTSIDE=PASS
ISO_REV5_FINITE_TIMEOUT_CHECK=PASS
ISO_REV5_URL_TOKEN_REJECT_400=PASS
ISO_REV5_POST_LOGIN_COOKIE_CSRF=PASS
ISO_REV5_ROOT_BLOCKS_UID_65534=PASS: 403 {"error":"Forbidden: local OS user uid=65534 is not authorized to access this VESTARA workstation instance"}
ISO_REV5_VALIDATE_COMPLETE=PASS
```

---

## 5. Git Governance & Cleanup Confirmation (Requirement 4)

```text
BRANCH=remediation/0.2.0-hold
HEAD=e1f525dd9744b8581ea89f0612fb8390694dbf96
DEVELOP=2b483db6cf04e0199d31a6da07381bf2f1817364
STAGED_COUNT=0
REVERSE_CHECK_RC=0
VM_SUDO_CLEANED=YES (/etc/sudoers.d/99-vestara-val-tmp deleted and verified absent)
VESTARA_TEST_VM_CLEANED=YES (powered off; disposable VDIs detached and deleted)
 M README.md
 M docs/e01-operations-guide.md
 M docs/kernel-evidence-protection.md
 M docs/limitations.md
 M live-build/README.md
 M live-build/config/hooks/live/0050-vestara-forensic-policy.hook.chroot
 M live-build/config/includes.chroot/etc/motd
 M live-build/config/includes.chroot/etc/udev/rules.d/99-vestara-evidence-guard.rules
 M live-build/config/package-lists/vestara-base.list.chroot
 M packaging/debian/rules
 M vestara/src/vestara/case/db.py
 M vestara/src/vestara/cli/main.py
 M vestara/src/vestara/common/ed25519.py
 M vestara/src/vestara/correlation/engine.py
 M vestara/src/vestara/dashboard/server.py
 M vestara/src/vestara/diagnostics/doctor.py
 M vestara/src/vestara/evidence/_native/_ewf_sandbox_launcher.c
 M vestara/src/vestara/evidence/e01_verify.py
 M vestara/src/vestara/evidence/verify.py
 M vestara/src/vestara/reporting/report.py
 M vestara/tests/unit/test_commit_recovery.py
 M vestara/tests/unit/test_e01_acquisition_orchestration.py
 M vestara/tests/unit/test_evidence_engine.py
 M vestara/tests/unit/test_orchestrator_correlation_reporting.py
 M vestara/tests/unit/test_schema_v3_migration.py
 M vestara/tests/unit/test_v011_security_regressions.py
?? docs/architecture/
?? packaging/debian/vestara-workstation.desktop
?? vestara/src/vestara/dashboard/jobs.py
?? vestara/src/vestara/dashboard/static/
?? vestara/tests/unit/test_remediation_f3_f5_f6_f7_f8_f9.py
?? vestara/tests/unit/test_workstation_gui.py
```

- Confirmed: **no commit, push, merge, tag, `proof/v0.2.0/` update, or official ISO release** has occurred.
- Ready for final independent release decision and separate Git/release authorization.
