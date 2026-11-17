# VESTARA OS — Evidence Integrity & Acquisition Safety Design (Phase 3.3–3.5)

`SPDX-License-Identifier: GPL-3.0-or-later`

This document audits the `v0.1.0` acquisition, custody journal, and manifest implementation in [`vestara/src/vestara/evidence/`](../../vestara/src/vestara/evidence/) and specifies the required `v0.1.1` / `v0.2.0` hardening.

---

## 1. Audit of `v0.1.0` Evidence Acquisition (`vestara/evidence/verify.py`)

### Inspected Code (`acquire_into_case`, lines 90–104)
```python
    dest_path = workspace.evidence_dir / f"{evidence_id}.raw"
    if dest_path.exists():
        raise FileExistsError(f"Destination evidence image already exists: {dest_path}")

    source_hashes: FileHashes = hash_file(src)
    shutil.copyfile(src, dest_path)
    image_hashes: FileHashes = hash_file(dest_path)
```

### Identified Deficiencies
1. **Three-Pass I/O Instead of Single-Pass Copy+Hash:**
   `acquire_into_case()` currently reads the entire source device to compute `source_hashes`, reads the entire source device a *second* time during `shutil.copyfile(src, dest_path)`, and reads the destination image a *third* time to compute `image_hashes`. On a real multi-gigabyte USB/SATA drive, reading the source device twice doubles acquisition time and doubles mechanical stress on potentially failing media.
2. **Unrecorded Acquisition Start & Failure Events:**
   If an acquisition is interrupted mid-copy (e.g., `ENOSPC`, `EIO` read error on bad sectors, or `SIGINT`), `v0.1.0` neither records `EVIDENCE_ACQUISITION_STARTED` nor records `EVIDENCE_ACQUISITION_FAILED` in `custody_journal`, and a partial `.raw` file can be left on disk if an exception occurs during `shutil.copyfile()`.
3. **Missing Source Hardware & Timing Metadata:**
   `evidence_items` currently records `acquired_at` (a single timestamp) and `source_path`, but does not record `started_at`, `completed_at`, source device model/serial/sector-size from sysfs, tool name/version, or running kernel release (`uname -r`).

---

## 2. Required Acquisition & Integrity Hardening for `v0.1.1`

### 2.1 Atomic Single-Pass Streaming Acquisition + Independent Post-Write Verification
1. **Pre-Acquisition Custody Entry:**
   Before reading a single byte, verify device protection (`require_device_protected`), inspect free space (`shutil.disk_usage(workspace.evidence_dir)`), and append `EVIDENCE_ACQUISITION_STARTED` to `custody_journal`.
2. **Stream to `.part` Staging File While Hashing Source:**
   Read `src` in 1 MiB chunks (`DEFAULT_CHUNK_SIZE`), simultaneously updating `source_sha256` and `source_blake2b` while writing each chunk to `<evidence_id>.raw.part` and calling `os.fsync()`.
3. **Independent Verification Read Pass on Destination Image:**
   Re-open `<evidence_id>.raw.part` from disk and compute `image_hashes = hash_file(part_path)` to verify that the bytes stored on the destination medium match `source_hashes` bit-for-bit.
4. **Atomic Rename or Fail-Closed Cleanup:**
   - If `source_hashes == image_hashes`, atomically rename `<evidence_id>.raw.part` -> `<evidence_id>.raw`, insert the `evidence_items` record with status `VERIFIED_AT_ACQUISITION`, append `EVIDENCE_ACQUIRED` to `custody_journal`, and sign a checkpoint.
   - If any `OSError`, `KeyboardInterrupt`, or hash mismatch occurs, remove `.raw.part`, append `EVIDENCE_ACQUISITION_FAILED` (with the exact error and byte offset) to `custody_journal`, sign a checkpoint, and re-raise.

### 2.2 Enriched Evidence Manifest Schema (`vestara.manifest.v1` -> `v1.1`)
While maintaining backward compatibility with `v0.1.0` fields, enrich each manifest and `evidence_items` record with:
- `acquisition_started_at` and `acquisition_completed_at` (UTC ISO-8601)
- `acquisition_tool` (`vestara-raw-streamer` / `ewfacquire` / `ddrescue` + version)
- `kernel_release` (`platform.release()`, e.g., `6.12.117-vestara`)
- `source_device_metadata` (`model`, `serial`, `size_bytes`, `ro`, `vestara_protected`, `removable`)
- `custody_head_hash` and `checkpoint_ids`
- `signing_key_fingerprint` (`SHA-256` of raw 32-byte Ed25519 public key)
