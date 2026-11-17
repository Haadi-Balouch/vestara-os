# VESTARA OS — Automated Test Strategy & Negative Test Matrix (Phase 4)

`SPDX-License-Identifier: GPL-3.0-or-later`

This document defines the structured testing architecture and negative-test requirements for **VESTARA OS `v0.1.1` and `v0.2.0`**.

---

## 1. Current `v0.1.0` Test Inventory (19 Python Tests + 1 In-VM Kernel Suite)

| File | Tests | What Is Currently Verified |
| :--- | :--- | :--- |
| [`vestara/tests/unit/test_smoke.py`](../../vestara/tests/unit/test_smoke.py) | 3 | Package version format, `--version` flag, `--help` output |
| [`vestara/tests/unit/test_evidence_engine.py`](../../vestara/tests/unit/test_evidence_engine.py) | 14 | Canonical JSON, streaming dual SHA-256/BLAKE2b, UTC roundtrip, RFC 8032 Ed25519 Test Vectors 1 & 2, sysfs protection check/designate, partition-to-disk inference, abort on unprotected or standard-RO-only device, end-to-end acquisition, single-byte image tamper detection, SQLite custody journal tamper detection, signed manifest export/verify, CLI exit codes |
| [`vestara/tests/unit/test_orchestrator_correlation_reporting.py`](../../vestara/tests/unit/test_orchestrator_correlation_reporting.py) | 2 | Mode separation (`OfflineCollector` vs `LiveSshCollector`), `../` path traversal rejection, synthetic compromise offline + live playbook execution, `VESTARA-RULE-001`..`008` correlation, HTML report + signed manifest verification, loopback dashboard (`127.0.0.1` vs `0.0.0.0`), artifact file tamper detection |
| [`kernel/tests/test-evidence-protection.sh`](../../kernel/tests/test-evidence-protection.sh) + [`ro_bypass_tester.c`](../../kernel/tests/ro_bypass_tester.c) | 6 (in-VM) | `vestara evidence protect`, `BLKROSET(0)` rejection, `BLKROGET == 1`, `BLKDISCARD` rejection, `BLKZEROOUT` rejection, sysfs `0` write rejection, raw `dd` write rejection, pre/post SHA-256 equality, `dmesg` audit trail |

---

## 2. Required Negative & Security Regression Tests for `v0.1.1`

Before releasing `v0.1.1` or beginning `v0.2.0` features, the automated test suite must be expanded with the following negative and adversarial test cases:

| Category | Test Case | Expected Behavior |
| :--- | :--- | :--- |
| **Kernel Bypass Tests (`ro_bypass_tester.c`)** | 1. `BLKSECDISCARD` ioctl on protected disk<br>2. `SG_IO` `WRITE(10)` (`0x2a`) / `SYNCHRONIZE_CACHE` / `FORMAT_UNIT` on protected disk<br>3. `O_DIRECT` write & `mmap(PROT_WRITE, MAP_SHARED)` on protected disk<br>4. Partition `/dev/loop0p1` write, `BLKROSET(0)`, and `/sys/block/loop0/loop0p1/ro` check when parent `loop0` is protected | All rejected with `-EPERM` / `-EROFS` / `-EACCES`; `/sys/block/loop0/loop0p1/ro == 1`; underlying image SHA-256 unchanged. |
| **Key Isolation & Trust Tests** | 1. Verify private key is NOT created inside `<case_dir>`<br>2. Production signing fails closed when `HAS_CRYPTOGRAPHY=False` and `VESTARA_ALLOW_TEST_CRYPTO` is unset<br>3. Attacker modifies `manifest.json` and re-signs with a rogue Ed25519 keypair -> `vestara manifest verify --trusted-pubkey <real.pub>`<br>4. Verify without `--trusted-pubkey` reports `SELF_CONSISTENT_UNTRUSTED_KEY` rather than fully trusted | `valid_integrity` vs `trusted_signer` distinguished; rogue key rejected with exit code `5`. |
| **Custody Chain Attacks** | 1. Delete middle row (`seq=2`) from `custody_journal`<br>2. Swap two rows or alter `prev_hash`<br>3. Insert an unsigned tail entry after the last `custody_checkpoints` row | `CustodyChain.verify_chain()` detects sequence gap, broken hash link, and uncheckpointed tail entries. |
| **Acquisition Failure Handling** | 1. Simulated read error (`EIO`) mid-stream during `acquire_into_case()`<br>2. Destination disk full / interrupted copy<br>3. Attempt to overwrite existing `<evidence_id>.raw` | Partial `.raw.part` deleted; `EVIDENCE_ACQUISITION_FAILED` recorded and signed in `custody_journal`; no corrupt row in `evidence_items`. |
| **Collector Security Tests** | 1. Symlink inside mounted evidence directory (`etc/cron.d/link -> /etc/passwd` on host)<br>2. Relative symlink chain escaping `mounted_root`<br>3. Remote SSH command returning >16 MiB stream (`max_output_bytes` cap)<br>4. Malformed UTF-8 bytes and malformed timestamps in `auth.log` | Symlinks never dereferenced outside `mounted_root`; SSH output truncated safely with warning; malformed log lines parsed without crashing. |
| **Dashboard Security Tests** | 1. HTTP request with spoofed `Host: evil.example.com` header (DNS rebinding simulation)<br>2. Path traversal `/../../etc/passwd` on HTTP server<br>3. Verify `Content-Security-Policy` and `X-Frame-Options` headers | Spoofed `Host` rejected with `403 Forbidden`; unknown routes return `404`; security headers present on all responses. |
