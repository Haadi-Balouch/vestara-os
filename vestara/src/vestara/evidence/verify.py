# SPDX-License-Identifier: GPL-3.0-or-later
"""Evidence acquisition registration and post-acquisition integrity verification."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
from typing import Any

from vestara.case.db import CaseWorkspace, EvidenceRecord
from vestara.common.hashing import FileHashes, hash_file
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import CustodyChain
from vestara.evidence.protection import (
    EvidenceProtectionError,
    require_device_protected,
)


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
) -> EvidenceRecord:
    """Acquire a source image or block device into the case evidence store.

    - If `require_block_protection` is True (or `source_path` starts with `/dev/`),
      verifies block-device protection via `require_device_protected` and ABORTS
      before reading a single byte if protection is not established.
    - Copies the source into `<case>/evidence/<evidence_id>.raw`, hashes both the
      source and the destination image (SHA-256 + BLAKE2b), verifies they match,
      records the item in SQLite, appends a `EVIDENCE_ACQUIRED` custody entry,
      and signs a new Ed25519 custody checkpoint.
    """
    src = Path(source_path)
    src_str = str(source_path)
    is_dev_path = src_str.replace("\\", "/").startswith("/dev/")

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

    dest_path = workspace.evidence_dir / f"{evidence_id}.raw"
    if dest_path.exists():
        raise FileExistsError(f"Destination evidence image already exists: {dest_path}")

    source_hashes: FileHashes = hash_file(src)
    shutil.copyfile(src, dest_path)
    image_hashes: FileHashes = hash_file(dest_path)

    if source_hashes != image_hashes:
        dest_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"Acquisition hash mismatch between source ({source_hashes.sha256}) "
            f"and written image ({image_hashes.sha256})"
        )

    acquired_at = utc_now_iso()
    kp = workspace.load_signing_keypair()

    with workspace.connect() as conn:
        conn.execute(
            """
            INSERT INTO evidence_items (
                evidence_id, label, source_path, image_path, size_bytes,
                sha256, blake2b, acquisition_mode, protection_state,
                acquired_at, verified_at, verification_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                acquired_at,
                acquired_at,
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
            },
            timestamp=acquired_at,
        )
        chain.create_checkpoint(kp, timestamp=acquired_at)

    return workspace.get_evidence(evidence_id)


def verify_evidence_image(
    workspace: CaseWorkspace,
    evidence_id: str,
    actor: str,
    image_path_override: Path | str | None = None,
) -> EvidenceVerificationReport:
    """Re-hash an evidence image (or a candidate copy), compare against case DB, and log in custody."""
    rec = workspace.get_evidence(evidence_id)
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
        actual_sha256=actual.sha256,
        expected_blake2b=rec.blake2b,
        actual_blake2b=actual.blake2b,
        verified_at=verified_at,
        custody_seq=entry.seq,
        mismatches=mismatches,
    )
