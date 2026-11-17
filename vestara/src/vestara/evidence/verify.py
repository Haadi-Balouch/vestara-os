# SPDX-License-Identifier: GPL-3.0-or-later
"""Atomic `.part` evidence acquisition and post-acquisition integrity verification (F7 hardened)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import platform
from typing import Any, Callable

from vestara.case.db import CaseWorkspace, EvidenceRecord
from vestara.common.hashing import DEFAULT_CHUNK_SIZE, FileHashes, hash_file
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import CustodyChain
from vestara.evidence.protection import require_device_protected


@dataclass(frozen=True)
class EvidenceVerificationReport:
    evidence_id: str
    image_path: str
    passed: bool
    expected_size_bytes: int
    actual_size_bytes: int
    expected_sha256: str
    actual_sha256: str
    expected_blake2b: str
    actual_blake2b: str
    verified_at: str
    custody_seq: int
    mismatches: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "image_path": self.image_path,
            "passed": self.passed,
            "expected_size_bytes": self.expected_size_bytes,
            "actual_size_bytes": self.actual_size_bytes,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "expected_blake2b": self.expected_blake2b,
            "actual_blake2b": self.actual_blake2b,
            "verified_at": self.verified_at,
            "custody_seq": self.custody_seq,
            "mismatches": self.mismatches,
        }


def acquire_into_case(
    workspace: CaseWorkspace,
    source_path: Path | str,
    evidence_id: str,
    label: str,
    actor: str,
    acquisition_mode: str = "offline",
    require_block_protection: bool = False,
    sysfs_root: Path = Path("/sys"),
    allow_standard_ro_fallback: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    write_chunk_hook: Callable[[bytes, int], None] | None = None,
) -> EvidenceRecord:
    """Acquire a source image or block device into the case evidence store using the F7 10-step atomic protocol.

    1. Validate source and protection state (`require_device_protected`).
    2. Create an `EVIDENCE_ACQUISITION_STARTED` custody event.
    3. Stream source into `<evidence_id>.raw.part` in chunks.
    4. Calculate SHA-256 and BLAKE2b during that single source read pass.
    5. Flush and `os.fsync()` the temporary `.part` file.
    6. Independently hash the temporary `.part` file from disk.
    7. Compare both SHA-256 and BLAKE2b digests and byte size.
    8. Atomically rename `.part` -> `<evidence_id>.raw`.
    9. Record `VERIFIED_AT_ACQUISITION` and checkpoint the custody journal.
    10. On failure, retain `<evidence_id>.raw.incomplete` (if partial data exists),
        mark status `INCOMPLETE_FAILED` (never `VERIFIED`), record `EVIDENCE_ACQUISITION_FAILED`,
        and sign a custody checkpoint.
    """
    src = Path(source_path)
    src_str = str(source_path)
    is_dev_path = src_str.replace("\\", "/").startswith("/dev/")

    # Step 1: Validate source and protection state before touching bytes
    protection_state = "FILE_IMAGE_SOURCE"
    if require_block_protection or is_dev_path:
        status = require_device_protected(
            src_str,
            sysfs_root=sysfs_root,
            allow_standard_ro_fallback=allow_standard_ro_fallback,
        )
        protection_state = status.protection_state_label

    if not src.exists():
        raise FileNotFoundError(f"Source path does not exist: {src}")

    workspace.evidence_dir.mkdir(parents=True, exist_ok=True)
    dest_path = workspace.evidence_dir / f"{evidence_id}.raw"
    part_path = workspace.evidence_dir / f"{evidence_id}.raw.part"
    incomplete_path = workspace.evidence_dir / f"{evidence_id}.raw.incomplete"

    if dest_path.exists():
        raise FileExistsError(f"Destination evidence image already exists: {dest_path}")

    kp = workspace.load_signing_keypair()
    started_at = utc_now_iso()
    kernel_rel = platform.release()

    # Step 2: Create an acquisition-started custody event (committed immediately)
    with workspace.connect() as conn:
        existing = conn.execute(
            "SELECT evidence_id FROM evidence_items WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()
        if existing is not None:
            raise FileExistsError(
                f"Evidence ID {evidence_id!r} already exists in case database"
            )
        chain = CustodyChain(conn)
        chain.append_entry(
            actor=actor,
            action="EVIDENCE_ACQUISITION_STARTED",
            evidence_id=evidence_id,
            details={
                "label": label,
                "source_path": str(src),
                "staging_path": str(part_path),
                "acquisition_mode": acquisition_mode,
                "protection_state": protection_state,
                "kernel_release": kernel_rel,
            },
            timestamp=started_at,
        )

    bytes_written = 0
    try:
        # Steps 3, 4 & 5: Stream source -> .part while hashing source, then flush + fsync
        sha = hashlib.sha256()
        b2b = hashlib.blake2b(digest_size=32)
        with src.open("rb") as in_fh, part_path.open("wb") as out_fh:
            while True:
                chunk = in_fh.read(chunk_size)
                if not chunk:
                    break
                sha.update(chunk)
                b2b.update(chunk)
                if write_chunk_hook is not None:
                    write_chunk_hook(chunk, bytes_written)
                out_fh.write(chunk)
                bytes_written += len(chunk)
            out_fh.flush()
            os.fsync(out_fh.fileno())

        source_hashes = FileHashes(
            sha256=sha.hexdigest(),
            blake2b=b2b.hexdigest(),
            size_bytes=bytes_written,
        )

        # Step 6: Independently hash the temporary .part file from disk
        image_hashes: FileHashes = hash_file(part_path, chunk_size=chunk_size)

        # Step 7: Compare both digests
        if source_hashes != image_hashes:
            raise RuntimeError(
                f"Acquisition hash mismatch between source ({source_hashes.sha256}) "
                f"and staged image ({image_hashes.sha256})"
            )

        # Step 8: Atomically rename .part -> final .raw evidence file
        part_path.replace(dest_path)

    except BaseException as exc:
        # Step 10: Failure handling — retain .incomplete if partial bytes exist, mark INCOMPLETE_FAILED
        failed_at = utc_now_iso()
        retained_file: str | None = None
        partial_sha = ""
        partial_b2b = ""
        partial_size = 0

        if part_path.exists():
            try:
                st_size = part_path.stat().st_size
            except OSError:
                st_size = 0
            if st_size > 0:
                incomplete_path.unlink(missing_ok=True)
                part_path.replace(incomplete_path)
                retained_file = str(incomplete_path)
                p_hashes = hash_file(incomplete_path)
                partial_sha = p_hashes.sha256
                partial_b2b = p_hashes.blake2b
                partial_size = p_hashes.size_bytes
            else:
                part_path.unlink(missing_ok=True)

        with workspace.connect() as conn:
            if retained_file is not None:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO evidence_items (
                        evidence_id, label, source_path, image_path, size_bytes,
                        sha256, blake2b, acquisition_mode, protection_state,
                        acquired_at, started_at, completed_at, acquisition_tool,
                        kernel_release, verified_at, verification_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evidence_id,
                        label,
                        str(src),
                        retained_file,
                        partial_size,
                        partial_sha,
                        partial_b2b,
                        acquisition_mode,
                        protection_state,
                        failed_at,
                        started_at,
                        failed_at,
                        "vestara-raw-streamer",
                        kernel_rel,
                        None,
                        "INCOMPLETE_FAILED",
                    ),
                )
            chain = CustodyChain(conn)
            chain.append_entry(
                actor=actor,
                action="EVIDENCE_ACQUISITION_FAILED",
                evidence_id=evidence_id,
                details={
                    "label": label,
                    "source_path": str(src),
                    "bytes_written_before_failure": bytes_written,
                    "retained_incomplete_path": retained_file,
                    "error": f"{type(exc).__name__}: {exc}",
                    "started_at": started_at,
                    "failed_at": failed_at,
                },
                timestamp=failed_at,
            )
            chain.create_checkpoint(kp, timestamp=failed_at)
        raise

    # Step 9: Record successful completion and checkpoint the custody journal
    completed_at = utc_now_iso()
    with workspace.connect() as conn:
        conn.execute(
            """
            INSERT INTO evidence_items (
                evidence_id, label, source_path, image_path, size_bytes,
                sha256, blake2b, acquisition_mode, protection_state,
                acquired_at, started_at, completed_at, acquisition_tool,
                kernel_release, verified_at, verification_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                label,
                str(src),
                str(dest_path),
                image_hashes.size_bytes,
                image_hashes.sha256,
                image_hashes.blake2b,
                acquisition_mode,
                protection_state,
                completed_at,
                started_at,
                completed_at,
                "vestara-raw-streamer",
                kernel_rel,
                completed_at,
                "VERIFIED_AT_ACQUISITION",
            ),
        )
        chain = CustodyChain(conn)
        chain.append_entry(
            actor=actor,
            action="EVIDENCE_ACQUIRED",
            evidence_id=evidence_id,
            details={
                "label": label,
                "source_path": str(src),
                "image_path": str(dest_path),
                "size_bytes": image_hashes.size_bytes,
                "sha256": image_hashes.sha256,
                "blake2b": image_hashes.blake2b,
                "acquisition_mode": acquisition_mode,
                "protection_state": protection_state,
                "started_at": started_at,
                "completed_at": completed_at,
                "acquisition_tool": "vestara-raw-streamer",
                "kernel_release": kernel_rel,
            },
            timestamp=completed_at,
        )
        chain.create_checkpoint(kp, timestamp=completed_at)

    return workspace.get_evidence(evidence_id)


def verify_evidence_image(
    workspace: CaseWorkspace,
    evidence_id: str,
    actor: str,
    image_path_override: Path | str | None = None,
) -> EvidenceVerificationReport:
    """Re-hash an evidence image (or a candidate copy), compare against case DB, and log in custody."""
    rec = workspace.get_evidence(evidence_id)
    if rec.verification_status == "INCOMPLETE_FAILED" and image_path_override is None:
        raise ValueError(
            f"Refusing to verify evidence {evidence_id!r}: acquisition status is INCOMPLETE_FAILED"
        )
    target_path = Path(image_path_override) if image_path_override else Path(rec.image_path)
    if not target_path.is_file():
        raise FileNotFoundError(f"Evidence image file not found: {target_path}")

    actual = hash_file(target_path)
    mismatches: list[str] = []
    if actual.size_bytes != rec.size_bytes:
        mismatches.append(
            f"size_bytes mismatch: expected {rec.size_bytes}, actual {actual.size_bytes}"
        )
    if actual.sha256 != rec.sha256:
        mismatches.append(
            f"sha256 mismatch: expected {rec.sha256}, actual {actual.sha256}"
        )
    if actual.blake2b != rec.blake2b:
        mismatches.append(
            f"blake2b mismatch: expected {rec.blake2b}, actual {actual.blake2b}"
        )

    passed = len(mismatches) == 0
    verified_at = utc_now_iso()
    new_status = "VERIFIED_OK" if passed else "TAMPER_DETECTED"
    action = "EVIDENCE_VERIFY_PASS" if passed else "EVIDENCE_VERIFY_TAMPER_DETECTED"
    kp = workspace.load_signing_keypair()

    with workspace.connect() as conn:
        if image_path_override is None:
            conn.execute(
                """
                UPDATE evidence_items
                SET verified_at = ?, verification_status = ?
                WHERE evidence_id = ?
                """,
                (verified_at, new_status, evidence_id),
            )
        chain = CustodyChain(conn)
        entry = chain.append_entry(
            actor=actor,
            action=action,
            evidence_id=evidence_id,
            details={
                "checked_path": str(target_path),
                "passed": passed,
                "expected_sha256": rec.sha256,
                "actual_sha256": actual.sha256,
                "expected_blake2b": rec.blake2b,
                "actual_blake2b": actual.blake2b,
                "expected_size_bytes": rec.size_bytes,
                "actual_size_bytes": actual.size_bytes,
                "mismatches": mismatches,
            },
            timestamp=verified_at,
        )
        chain.create_checkpoint(kp, timestamp=verified_at)

    return EvidenceVerificationReport(
        evidence_id=evidence_id,
        image_path=str(target_path),
        passed=passed,
        expected_size_bytes=rec.size_bytes,
        actual_size_bytes=actual.size_bytes,
        expected_sha256=rec.sha256,
        actual_sha256=actual.actual_sha256 if hasattr(actual, "actual_sha256") else actual.sha256,
        expected_blake2b=rec.blake2b,
        actual_blake2b=actual.blake2b,
        verified_at=verified_at,
        custody_seq=entry.seq,
        mismatches=mismatches,
    )
