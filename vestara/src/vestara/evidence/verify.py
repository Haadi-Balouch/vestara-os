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
from vestara.case.migration import (
    ASSURANCE_INCOMPLETE_OR_FAILED,
    ASSURANCE_VERIFIED_ZERO_ERRORS,
    PROVENANCE_ACQUISITION_SIGNED,
    PROVENANCE_MIGRATED_CUSTODY_MATCHED,
    PROVENANCE_MIGRATED_DB_ONLY,
    STATUS_MISSING_ON_DISK,
    STATUS_TAMPER_DETECTED,
    STATUS_VERIFIED_DB_ONLY,
    STATUS_VERIFIED_OK,
    SUMMARY_FAILED_TAMPER,
    SUMMARY_PHYSICAL_WITH_CUSTODY,
    SUMMARY_PHYSICAL_WITHOUT_CUSTODY,
    open_evidence_file_safe,
    resolve_legacy_evidence_relpath,
    verify_acquired_custody_binding,
)
from vestara.common.ed25519 import TrustedKeyStore
from vestara.common.hashing import DEFAULT_CHUNK_SIZE, FileHashes, hash_fd, hash_file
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
    verification_status: str = STATUS_VERIFIED_OK
    provenance_source: str | None = None
    authenticated_custody: bool = False
    verification_summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "image_path": self.image_path,
            "passed": self.passed,
            "verification_status": self.verification_status,
            "provenance_source": self.provenance_source,
            "authenticated_custody": self.authenticated_custody,
            "verification_summary": self.verification_summary,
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
                        kernel_release, verified_at, verification_status,
                        image_format, container_relpath, compression_level,
                        segment_count, total_container_bytes,
                        source_stream_sha256, source_stream_blake2b,
                        acquired_stream_sha256, acquired_stream_blake2b,
                        read_error_assurance
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        "raw",
                        f"evidence/{incomplete_path.name}",
                        "none",
                        0,
                        partial_size,
                        None,
                        None,
                        partial_sha,
                        partial_b2b,
                        ASSURANCE_INCOMPLETE_OR_FAILED,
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
    dest_relpath = f"evidence/{dest_path.name}"
    with workspace.connect() as conn:
        conn.execute(
            """
            INSERT INTO evidence_items (
                evidence_id, label, source_path, image_path, size_bytes,
                sha256, blake2b, acquisition_mode, protection_state,
                acquired_at, started_at, completed_at, acquisition_tool,
                kernel_release, verified_at, verification_status,
                image_format, container_relpath, compression_level,
                segment_count, total_container_bytes,
                source_stream_sha256, source_stream_blake2b,
                acquired_stream_sha256, acquired_stream_blake2b,
                read_error_assurance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                "raw",
                dest_relpath,
                "none",
                1,
                image_hashes.size_bytes,
                image_hashes.sha256,
                image_hashes.blake2b,
                image_hashes.sha256,
                image_hashes.blake2b,
                ASSURANCE_VERIFIED_ZERO_ERRORS,
            ),
        )
        if image_hashes.size_bytes > 0:
            conn.execute(
                """
                INSERT INTO evidence_segments (
                    evidence_id, segment_index, segment_filename, segment_relpath,
                    size_bytes, sha256, blake2b, provenance_source, verification_status
                ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    dest_path.name,
                    dest_relpath,
                    image_hashes.size_bytes,
                    image_hashes.sha256,
                    image_hashes.blake2b,
                    PROVENANCE_ACQUISITION_SIGNED,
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
    trusted_pubkey: str | Path | None = None,
    trust_store: TrustedKeyStore | None = None,
    *,
    launcher_path: str | os.PathLike[str] | None = None,
    shim_path: str | os.PathLike[str] | None = None,
    expected_launcher_sha256: str | None = None,
    expected_shim_sha256: str | None = None,
    verify_scratch_dir: str | os.PathLike[str] | None = None,
    _allow_unprivileged_userns_test_mode: bool = False,
    _python_src_override: str | os.PathLike[str] | None = None,
) -> Any:
    """Re-hash an evidence image (or a candidate copy), compare against case DB, and log in custody.

    Automatically dispatches segmented E01 evidence (`image_format == 'e01'`) to the Phase 4c
    Stages 0–5 isolated verification orchestrator (`verify_e01_evidence()`).

    For workspace-managed raw evidence (`image_path_override is None`), opens the file using
    descriptor-relative, symlink-safe traversal rooted at `workspace.evidence_dir` and
    verifies `fstat()` before hashing through the open descriptor (does not make inode
    contents immutable against concurrent same-UID or privileged writers; F3). Preserves
    original historical hashes and `evidence_segments.provenance_source` (never promoting
    `MIGRATED_RAW_DB_ONLY_UNVERIFIED` to authenticated custody provenance).
    """
    try:
        rec = workspace.get_evidence(evidence_id)
    except KeyError:
        from vestara.evidence.durability import list_evidence_dir_safe, parse_evidence_dir_entry
        from vestara.evidence.e01_verify import (
            DEFAULT_SYSTEM_LAUNCHER_PATH,
            DEFAULT_SYSTEM_SHIM_PATH,
            verify_e01_evidence,
        )

        entries = list_evidence_dir_safe(workspace.evidence_dir) or []
        has_e01_artifact = any(
            (parsed := parse_evidence_dir_entry(name)) is not None and parsed[1] == evidence_id
            for name in entries
        )
        if has_e01_artifact:
            if image_path_override is not None:
                raise ValueError(
                    "image_path_override is not supported for segmented E01 evidence"
                )
            return verify_e01_evidence(
                workspace=workspace,
                evidence_id=evidence_id,
                actor=actor,
                trusted_pubkey=trusted_pubkey,
                trust_store=trust_store,
                launcher_path=launcher_path or DEFAULT_SYSTEM_LAUNCHER_PATH,
                shim_path=shim_path or DEFAULT_SYSTEM_SHIM_PATH,
                expected_launcher_sha256=expected_launcher_sha256,
                expected_shim_sha256=expected_shim_sha256,
                verify_scratch_dir=verify_scratch_dir,
                _allow_unprivileged_userns_test_mode=_allow_unprivileged_userns_test_mode,
                _python_src_override=_python_src_override,
            )
        raise

    if rec.image_format == "e01":
        if image_path_override is not None:
            raise ValueError("image_path_override is not supported for segmented E01 evidence")
        from vestara.evidence.e01_verify import (
            DEFAULT_SYSTEM_LAUNCHER_PATH,
            DEFAULT_SYSTEM_SHIM_PATH,
            verify_e01_evidence,
        )

        return verify_e01_evidence(
            workspace=workspace,
            evidence_id=evidence_id,
            actor=actor,
            trusted_pubkey=trusted_pubkey,
            trust_store=trust_store,
            launcher_path=launcher_path or DEFAULT_SYSTEM_LAUNCHER_PATH,
            shim_path=shim_path or DEFAULT_SYSTEM_SHIM_PATH,
            expected_launcher_sha256=expected_launcher_sha256,
            expected_shim_sha256=expected_shim_sha256,
            verify_scratch_dir=verify_scratch_dir,
            _allow_unprivileged_userns_test_mode=_allow_unprivileged_userns_test_mode,
            _python_src_override=_python_src_override,
        )

    if rec.verification_status in ("INCOMPLETE_FAILED", STATUS_MISSING_ON_DISK) and image_path_override is None:
        raise ValueError(
            f"Refusing to verify evidence {evidence_id!r}: status is {rec.verification_status}"
        )

    segments = workspace.list_evidence_segments(evidence_id)
    segment = segments[0] if segments else None
    provenance_source = segment.provenance_source if segment is not None else None
    mismatches: list[str] = []

    if image_path_override is not None:
        target_path = Path(image_path_override)
        if not target_path.is_file():
            raise FileNotFoundError(f"Evidence image file not found: {target_path}")
        actual = hash_file(target_path)
    else:
        rel_candidate = (
            segment.segment_relpath
            if segment is not None
            else (rec.container_relpath or rec.image_path)
        )
        resolved = resolve_legacy_evidence_relpath(rel_candidate, workspace.root_dir)
        target_path = workspace.root_dir / resolved.segment_relpath
        fd, st = open_evidence_file_safe(workspace.evidence_dir, resolved.rel_parts)
        try:
            if int(st.st_size) != rec.size_bytes:
                mismatches.append(
                    f"fstat size_bytes mismatch: expected {rec.size_bytes}, actual {int(st.st_size)}"
                )
            actual = hash_fd(fd)
        finally:
            os.close(fd)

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

    # Authenticate per-evidence custody binding for custody-backed provenance;
    # DB-only provenance is NEVER authenticated custody (F1).
    custody_authenticated = False
    if image_path_override is None and provenance_source in (
        PROVENANCE_MIGRATED_CUSTODY_MATCHED,
        PROVENANCE_ACQUISITION_SIGNED,
    ):
        assert segment is not None
        effective_store = trust_store or TrustedKeyStore(workspace.private_key_store_dir)
        with workspace.connect() as conn:
            chain = CustodyChain(conn)
            c_res = chain.verify_chain(
                trusted_pubkey=trusted_pubkey,
                trust_store=effective_store,
            )
            acq_entries = [
                {"seq": e.seq, "action": e.action, "details": e.details}
                for e in chain.list_entries()
                if e.action == "EVIDENCE_ACQUIRED" and e.evidence_id == evidence_id
            ]
        custody_authenticated, binding_mismatches = verify_acquired_custody_binding(
            evidence_id=evidence_id,
            item_sha256=rec.sha256,
            item_blake2b=rec.blake2b,
            item_size_bytes=rec.size_bytes,
            segment_sha256=segment.sha256,
            segment_blake2b=segment.blake2b,
            segment_size_bytes=segment.size_bytes,
            custody_res=c_res,
            acquired_entries=acq_entries,
            require_trusted_chain=(provenance_source == PROVENANCE_MIGRATED_CUSTODY_MATCHED),
        )
        mismatches.extend(binding_mismatches)
    elif image_path_override is None and segment is not None:
        if (
            segment.sha256 != rec.sha256
            or segment.blake2b != rec.blake2b
            or segment.size_bytes != rec.size_bytes
        ):
            mismatches.append(
                f"evidence_items and evidence_segments metadata disagree for {evidence_id!r}"
            )

    passed = len(mismatches) == 0
    if not passed:
        custody_authenticated = False
    verified_at = utc_now_iso()
    if not passed:
        new_status = STATUS_TAMPER_DETECTED
        verification_summary = SUMMARY_FAILED_TAMPER
        action = "EVIDENCE_VERIFY_TAMPER_DETECTED"
    elif provenance_source == PROVENANCE_MIGRATED_DB_ONLY and image_path_override is None:
        # CRITICAL: Never promote DB-only provenance to VERIFIED_OK or authenticated custody
        new_status = STATUS_VERIFIED_DB_ONLY
        verification_summary = SUMMARY_PHYSICAL_WITHOUT_CUSTODY
        action = "EVIDENCE_VERIFY_DB_ONLY_PASS"
    else:
        new_status = STATUS_VERIFIED_OK
        verification_summary = (
            SUMMARY_PHYSICAL_WITH_CUSTODY
            if custody_authenticated
            else SUMMARY_PHYSICAL_WITHOUT_CUSTODY
        )
        action = "EVIDENCE_VERIFY_PASS"

    kp = workspace.load_signing_keypair()

    with workspace.connect() as conn:
        if image_path_override is None:
            # Update status only; NEVER alter historical sha256, blake2b, size_bytes, or provenance_source
            conn.execute(
                """
                UPDATE evidence_items
                SET verified_at = ?, verification_status = ?
                WHERE evidence_id = ?
                """,
                (verified_at, new_status, evidence_id),
            )
            if segment is not None:
                conn.execute(
                    """
                    UPDATE evidence_segments
                    SET verification_status = ?
                    WHERE evidence_id = ? AND segment_index = ?
                    """,
                    (new_status, evidence_id, segment.segment_index),
                )
        chain = CustodyChain(conn)
        entry = chain.append_entry(
            actor=actor,
            action=action,
            evidence_id=evidence_id,
            details={
                "checked_path": str(target_path),
                "passed": passed,
                "verification_status": new_status,
                "verification_summary": verification_summary,
                "provenance_source": provenance_source,
                "authenticated_custody": custody_authenticated,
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
        verification_status=new_status,
        provenance_source=provenance_source,
        authenticated_custody=custody_authenticated,
        verification_summary=verification_summary,
    )
