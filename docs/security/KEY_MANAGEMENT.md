# VESTARA OS — Cryptographic Key Management Audit & Design (Phase 3.1 & 3.2)

`SPDX-License-Identifier: GPL-3.0-or-later`

This document audits the `v0.1.0` signing-key implementation in [`vestara/src/vestara/common/ed25519.py`](../../vestara/src/vestara/common/ed25519.py), [`vestara/src/vestara/case/db.py`](../../vestara/src/vestara/case/db.py), and [`vestara/src/vestara/evidence/manifest.py`](../../vestara/src/vestara/evidence/manifest.py), and specifies the required `v0.1.1` security redesign.

---

## 1. Audit of `v0.1.0` Key Management & Trust Deficiencies

### Deficiency 1: Co-location of Private Signing Keys Inside the Case Workspace
- **Current `v0.1.0` behavior (`case/db.py:168, 211`, `ed25519.py:189-211`):**
  `CaseWorkspace.initialize()` generates an Ed25519 keypair and saves the unencrypted private seed (`<case_dir>/keys/<key_id>.ed25519.key`) directly inside the case directory alongside `case.sqlite` and `evidence/`.
- **Security Impact:**
  If an adversary (or a malicious process with write access to `<case_dir>`) modifies an evidence file, alters `case.sqlite`, recomputes the SHA-256 hash chain in `custody_journal`, and re-signs `custody_checkpoints` and `manifest.json` using `<case_dir>/keys/<key_id>.ed25519.key`, both `vestara custody verify` and `vestara manifest verify` will report `valid: True`. Storing the private key inside the directory it protects collapses the trust boundary between tamper-detection and forgery.

### Deficiency 2: Silent Fallback to Pure-Python Ed25519 in Production
- **Current `v0.1.0` behavior (`ed25519.py:31-33, 223-229`):**
  If `python3-cryptography` is not installed, `sign_bytes()` and `verify_signature()` silently fall back to `_pure_sign()` and `_pure_verify()`.
- **Security Impact:**
  While `_pure_sign()` implements RFC 8032 correctly for unit testing, pure-Python modular arithmetic (`pow()`, `_scalar_mult()`) is not constant-time and must never be used silently for production forensic signing. Production execution must require `python3-cryptography` (OpenSSL C backend) and fail closed unless an explicit test-only environment flag (`VESTARA_ALLOW_PURE_PYTHON_CRYPTO=1`) is set.

### Deficiency 3: Self-Referential Manifest Verification
- **Current `v0.1.0` behavior (`evidence/manifest.py:133-140`):**
  `verify_signed_manifest(manifest_path)` reads `integrity.public_key_hex` from the manifest JSON itself and verifies `integrity.signature_hex` against that embedded public key.
- **Security Impact:**
  Anyone who modifies `manifest.json` can generate a brand-new Ed25519 keypair, replace `case.public_key_hex`, `integrity.public_key_hex`, and `custody_checkpoints[*].public_key_hex`, and re-sign the manifest. Without comparing the signer's public key against an **independently trusted public key or fingerprint registry**, signature verification only proves internal self-consistency, not signer authenticity.

---

## 2. Required Redesign for `v0.1.1` / `v0.2.0`

### 2.1 Separated Examiner Key Store & Key Permissions
1. **Default Key Store Outside `<case_dir>`:**
   - Store private signing keys in an isolated examiner key directory outside any case workspace: `~/.config/vestara/keys/` (or a path specified by `--key-store` / `VESTARA_KEY_STORE`, e.g., a separate removable token), with directory permissions `0700` and private key file permissions `0600`.
   - Inside `<case_dir>/keys/`, store **only** the public key (`<key_id>.ed25519.pub`) and key fingerprint metadata (`key_id`, `sha256_fingerprint`, `created_at`, `examiner`).
2. **Backward Compatibility with `v0.1.0` Cases:**
   - When opening an existing `v0.1.0` case that still has `<case_dir>/keys/<key_id>.ed25519.key`, emit an explicit security warning (`WARNING: legacy in-workspace private key detected`) and provide `vestara key migrate <case_dir>` to move the private key into the isolated key store.

### 2.2 Fail-Closed Production Cryptography (`python3-cryptography`)
- In `vestara/common/ed25519.py`, check `HAS_CRYPTOGRAPHY`. If `False` and `os.environ.get("VESTARA_ALLOW_TEST_CRYPTO") != "1"`, raise `RuntimeError("Production cryptographic backend (python3-cryptography) is required but not installed.")`.
- Move the pure-Python RFC 8032 reference implementation into an explicitly marked test/educational helper (`_rfc8032_reference.py`) used only when `VESTARA_ALLOW_TEST_CRYPTO=1` (e.g., Windows unit-test runner without OpenSSL wheels).

### 2.3 Independent Trust & Public-Key Verification (`vestara trust` & `--trusted-pubkey`)
1. **Explicit Verification Trust Levels:**
   `verify_signed_manifest()` and `CustodyChain.verify_chain()` must distinguish and report three distinct verification states:
   - `TRUSTED_VERIFIED`: Signature and hash chain are valid **and** the signing public key matches an independently supplied `--trusted-pubkey <path_or_fingerprint>` or a key registered in the examiner's trusted keyring (`~/.config/vestara/trusted_keys.json`).
   - `SELF_CONSISTENT_UNTRUSTED_KEY`: Signature and hash chain are mathematically valid against the embedded public key, **but** no independent trusted public key was provided or matched (`valid_integrity=True, trusted_signer=False`).
   - `INVALID_OR_TAMPERED`: Hash mismatch, broken custody link, invalid signature, or revoked key.
2. **CLI Commands to Add:**
   - `vestara key generate --examiner <name>` (creates key in isolated store and prints its SHA-256 fingerprint)
   - `vestara key fingerprint <pub_or_case>`
   - `vestara trust add <pubkey_file>` / `vestara trust list` / `vestara trust revoke <key_id>`
   - `vestara manifest verify <manifest.json> --trusted-pubkey <pub_file_or_fp>`
