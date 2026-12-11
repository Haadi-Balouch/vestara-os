# VESTARA OS v0.2.0 Release Notes

**Release Tag:** `v0.2.0`  
**Approved Source Commit (`remediation/0.2.0-hold`):** `1595a2cadb3b6d3bce05d9783a07ce002cf3ea4f`  
**Approved Rev5 33-File Source Patch SHA-256 (LF-normalized):** `7eed07a78a45630dbf4e407aa59f3d6b8ca6142e55e10d84b8f45f5d84d2305d`  
**Custom Kernel Base Commit (F2 Rev18):** `e1f525dd9744b8581ea89f0612fb8390694dbf96` (`linux-image-6.12.117-vestara`)

## 1. Release Scope

VESTARA OS v0.2.0 delivers the Debian 13 (`trixie`, `amd64`) DFIR Live OS, custom write-protected Linux kernel (`6.12.117-vestara`), Debian packaging (`vestara-tools 0.2.0-1`), isolated E01 verification runtime, and hardened local-only forensic workstation GUI:

- **F1 (E01 Verification Error Classification):** Structured classification separating verification failures from operational errors without mutating custody state.
- **F2 (Kernel Evidence Device Protection):** Custom `6.12.117-vestara` kernel enforcing latching per-device read-only protection (`vestara_protected=1`, `ro=1`) across block, SCSI/BSG, and optical paths.
- **F3 / F5 (Cryptographic Trust & Key Revocation):** Production `python3-cryptography` Ed25519 signing/verification, explicit trust-store enforcement, key revocation checks, and explicit untrusted-key override controls.
- **F4 (Raw Acquisition Hardening):** Hardened raw block acquisition, lifecycle locking, symlink/mknod protection, and commit recovery.
- **F6 (Isolated E01 Sandbox Launcher):** Native C11 `vestara_ewf_sandbox_launcher` (`PIE`, `Full RELRO`, `NX`, mode `0555`) reapplying `PR_SET_PDEATHSIG(SIGKILL)` after privilege drop and verifying via `PR_GET_PDEATHSIG` before `execve()`.
- **F7 (Zero-Listener Live ISO Security Posture):** `openssh-server` excluded, SSH services masked, swap disabled (`noswap`), and zero listening TCP sockets at boot.
- **F8 (Read-Only Peer Verification):** End-to-end `read_only=True` propagation across workspace and evidence accessors, SQLite `mode=ro` + `PRAGMA query_only`, and fail-closed refusal of `immutable=1` fallback when WAL/SHM/journal sidecars exist or database/directory immutability cannot be established.
- **F9 (Atomic Private-Key Publication):** Exclusive temporary file creation (`0600`), full write + `fsync()`, exclusive hard-link publication inside verified `O_DIRECTORY | O_NOFOLLOW` `0700` keystore, directory `fsync()`, and explicit post-publication error reporting (`PrivateKeyPublicationError`).
- **Hardened Local-Only Forensic Workstation GUI & API:** Loopback-only binding, dual-layer local-user authorization (Linux `/proc/net/tcp[6]` `ESTABLISHED` state `01` + accepted `server_inode` correlation + unique-client-match + 256-bit `0600` token file + `POST /api/auth/login` `HttpOnly; SameSite=Strict` cookie + per-session CSRF + sliding/max finite session timeouts), HTTP `400` rejection of `GET /?token=...`, strict JSON boolean validation, strict startup `--cases-root` containment, and bounded background job management.

## 2. Validated Release Artifacts & Checksums

| Artifact | Size | SHA-256 |
|---|---:|---|
| `vestara-tools_0.2.0-1_amd64.deb` | `262,828` bytes | `78d21d93b9152cae7e7e4bb1bdd02d291e16b34ae0d7eebafd747acb3db13d9b` |
| `vestara-os-0.2.0-custom-amd64.iso` | `373,293,056` bytes | `f84d28d394ca46b12088496dd94cf5458e2eec405a37d7673886215af1b70824` |
| `/usr/lib/vestara/libvestara_ewf_shim.so` (inside `.deb` & ISO, `0555`) | `30,560` bytes | `ffbcd399d2eee5735f461c8e9c37de71133496356fca17626d97efc7c21c8328` |
| `/usr/lib/vestara/vestara_ewf_sandbox_launcher` (inside `.deb` & ISO, `0555`) | `30,872` bytes | `2cb68302080bba0bad468b8e9bf20ad3d08d69a40d5778cf43a55e95d4f1ba6f` |
| `linux-image-6.12.117-vestara_6.12.117-1vestara1_amd64.deb` | `65,618,372` bytes | `f45ca3c227731c70a1abaa5437d69ab5d16afe6378c3373d3bc5a3c027d2eab1` |

Verify downloaded artifacts with:
```bash
sha256sum -c vestara-tools-deb.sha256
sha256sum -c iso.sha256
```

## 3. Validation Summary (Operator-Executed on Native Debian 13 & Booted Live ISO)

- **Source review:** Independent static source review approved Rev5 (`7eed07a78a45630dbf4e407aa59f3d6b8ca6142e55e10d84b8f45f5d84d2305d`).
- **Native Debian 13 test suites (`VESTARA_ALLOW_TEST_CRYPTO` forcibly unset, real `python3-cryptography`):**
  - Unprivileged `make test`: `277` discovered → `272` passed, `5` root-only skipped, `0` failed.
  - Privileged `sudo make test-privileged`: `46/46` passed (`0` skipped).
  - Privileged `test_v011_security_regressions` (F4 loopback/mknod/symlink): `15/15` passed (`0` skipped).
  - Privileged `test_ewf_verify_sandbox` (Mode 1 sandbox): `27/27` passed (`0` skipped).
  - Privileged `test_workstation_gui` (real `root` server vs `UID 65534 nobody`): `7/7` passed (`0` skipped).
  - *(Suites overlap and are not summed.)*
- **Live F6 parent-`SIGKILL` proof:** Worker terminated in `~2.1 ms` with zero orphan workers against both the rebuilt `.deb` launcher and the installed launcher inside the booted Live ISO.
- **Packaging & Live ISO gates:** `.deb` Stage 1–4 verification passed; all `7/7` post-chroot / pre-SquashFS ISO security gates passed (`libewf2 20140816-1+b1` parity; `openssh-server`, `libewf-dev`, `gcc`, `libc6-dev`, `make` absent).
- **3-way Source == `.deb` == Booted ISO SHA-256 correspondence:** `54/54` packaged runtime/desktop/doc files and `2/2` native ELF binaries verified with `0` mismatches (`proof/v0.2.0/V020_REV5_THREE_WAY_HASH_MANIFEST.json`).
- **Booted Live ISO E2E & consecutive F2/`vestara doctor` proof:** Verified on `Linux vestara 6.12.117-vestara` covering F2 latching (`before -> after -> release attempts all rejected`), E01 & RAW acquisition/verification, F8 read-only + WAL fail-closed, F9 atomic key creation, F6 `SIGKILL`, and Rev5 workstation controls.

## 4. Known Limitations & Operational Qualifications

- **Software write-protection boundary:** VESTARA's kernel Evidence Device Protection is a software control inside the running kernel, **not** a certified hardware write blocker. Explicit per-device locking (`vestara evidence protect <dev>`) is required unless global autoprotect is enabled (`kernel_autoprotect_enabled: null` in default boot).
- **Udev policy scope:** `UDISKS_AUTOMOUNT_SUPPRESSION_ONLY` suppresses desktop automounting and does not substitute for kernel F2 device locking.
- **Native manifest qualification:** `/usr/share/vestara/native-artifacts.json` is an integrity reference (`INTEGRITY_REFERENCE_NOT_INDEPENDENT_TRUST_ANCHOR`), not an independent cryptographic trust anchor.
- **Non-blocking polish deferred past v0.2.0:** Converting `OverflowError` on arbitrarily huge integer timeout arguments to `ValueError` in `math.isfinite()` and optional omission of master token stdout printing (the `0600` token file is already supported) are tracked for a future maintenance release so v0.2.0 matches the approved Rev5 source byte-for-byte.
- **Verification provenance:** Native test suites, packaging builds, hash manifests, and booted-ISO transcripts were executed by the operator on native Debian 13 and VirtualBox VMs; independent binary/hash recomputation by third parties can be performed directly against the published `.deb`, `.iso`, and `proof/v0.2.0/V020_REV5_THREE_WAY_HASH_MANIFEST.json`.
