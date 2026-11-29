# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-platform unit and native Debian 13 (unprivileged + privileged sudo Mode 1)
tests for Phase 4c: Production E01 Acquisition Orchestration, Verification Integration & CLI.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import stat as stat_mod
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock

from vestara.case.db import CaseWorkspace
from vestara.cli.main import main as cli_main
from vestara.common.ed25519 import HAS_CRYPTOGRAPHY, SigningKeyPair, TrustedKeyStore

if not HAS_CRYPTOGRAPHY and sys.platform != "linux":
    os.environ.setdefault("VESTARA_ALLOW_TEST_CRYPTO", "1")
from vestara.common.time import utc_now_iso
from vestara.evidence.capacity import (
    DEFAULT_SEGMENT_BYTES,
    UnsupportedDestinationError,
    estimate_e01_capacity,
    CapacityEstimateRequest,
)
from vestara.evidence.commit_recovery import (
    ACTION_ACQUIRED,
    ACTION_ACQUIRED_WITH_READ_ERRORS,
    ACTION_FAILED,
    ACTION_VERIFY_PASS,
    ACTION_VERIFY_PASS_WITH_READ_ERRORS,
    ACTION_VERIFY_TAMPER_DETECTED,
    CommitOutcome,
    CommitResult,
    CustodyHeadDriftError,
    EvidenceCommitPayload,
    RecoveryAction,
    SegmentCommitSpec,
    VERIFY_AUDIT_SCHEMA_VERSION,
    canonicalize_verify_mismatches,
    commit_evidence_durable,
    reconcile_commit_state,
    record_acquisition_started,
    recover_interrupted_acquisitions,
    validate_verify_custody_details,
)
from vestara.evidence.custody import CustodyChain
from vestara.evidence.durability import (
    CaseLifecycleLock,
    MarkerFormatError,
    PromotionConflictError,
    PROVENANCE_ACQUISITION_SIGNED,
    UnsafeEvidencePathError,
    commit_intent_filename,
    final_dir_name,
    quarantine_dir_name,
    staging_dir_name,
)
from vestara.evidence.e01_acquire import (
    ASSURANCE_DEGRADED_STANDARD_RO_FALLBACK,
    ASSURANCE_KERNEL_LATCHED_RO,
    AcquisitionFailureRecordPendingError,
    AcquisitionNotCommittedError,
    AcquisitionQuarantineError,
    E01AcquisitionConfig,
    IndeterminateAcquisitionCommitError,
    SegmentInventoryError,
    SourceReadError,
    _handle_fcp2_pre_delegation_failure,
    _inventory_fsync_and_hash_staging_segments,
    acquire_e01_into_case,
    check_acquisition_and_scratch_capacity,
    expected_ewf1_segment_name,
    stream_source_with_error_policy,
    validate_contiguous_ewf1_segment_names,
)
from vestara.evidence import e01_verify as e01_verify_mod
from vestara.evidence.e01_verify import (
    AuditPersistenceOutcome,
    E01VerificationReport,
    E01VerifyOutcome,
    EPISTEMIC_CONTAINER_VERIFY_NOTE,
    verify_e01_evidence,
)
from vestara.evidence import ewf_seccomp
from vestara.evidence import ewf_shim
from vestara.evidence import ewf_verify_snapshot as snap_mod
from vestara.evidence import ewf_verify_worker as worker_mod
from vestara.evidence.ewf_hashing import (
    AcquisitionStreamHasher,
    BadSectorRange,
    ErrorRangeLimitExceeded,
    ReadableExtentsV1Hasher,
    ReadableExtentsV1Result,
)
from vestara.evidence.ewf_verify_snapshot import (
    DEFAULT_SCRATCH_MARGIN_BYTES,
    SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
    SNAPSHOT_REASON_MANIFEST_DIR_MISSING,
    SNAPSHOT_REASON_MANIFEST_SEGMENT_MISSING,
    SNAPSHOT_REASON_PRE_PARSE_SHA256_MISMATCH,
    SNAPSHOT_REASON_PRE_PARSE_SIZE_MISMATCH,
    InsufficientScratchSpaceError,
    IsolatedVerificationResult,
    LauncherValidationError,
    SandboxContainerIntegrityError,
    SandboxTimeoutError,
    SandboxUnavailableError,
    SandboxWorkerExecutionError,
    SandboxWorkerOperationalError,
    SegmentManifestEntry,
    SnapshotArtifactIntegrityError,
    SnapshotIntegrityError,
    SnapshotIsolationError,
    SnapshotOperationalIOError,
    parse_worker_response_payload,
)
from vestara.evidence.protection import (
    DeviceProtectionStatus,
    EvidenceProtectionError,
    check_device_protection,
    designate_device_protected,
)
from vestara.evidence.source_safety import (
    AnchoredDestinationDir,
    DiskSeqStatus,
    GeometryStatus,
    IdentityAssuranceLevel,
    MountInfoEntry,
    SourceDestinationCollisionError,
    SourceIdentitySnapshot,
    SourceIdentityVerificationResult,
)
from vestara.evidence.verify import verify_evidence_image


# ---------------------------------------------------------------------------
# Shared Helpers (Cross-Platform)
# ---------------------------------------------------------------------------


def _compute_v1(
    acq_bytes: bytes,
    *,
    sector_size: int = 512,
    bad_sector_ranges: tuple[BadSectorRange, ...] = (),
) -> ReadableExtentsV1Result:
    h = ReadableExtentsV1Hasher(
        len(acq_bytes), sector_size=sector_size, bad_sector_ranges=bad_sector_ranges
    )
    h.update(acq_bytes)
    return h.finalize()


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = cli_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _make_bad_range(start_sector: int, sector_count: int, sector_size: int = 512) -> BadSectorRange:
    return BadSectorRange(
        start_sector=start_sector,
        sector_count=sector_count,
        byte_offset=start_sector * sector_size,
        byte_length=sector_count * sector_size,
    )


def _init_case(base_dir: Path, case_id: str = "CASE-P4C") -> tuple[CaseWorkspace, SigningKeyPair, TrustedKeyStore]:
    case_dir = base_dir / "case_ws"
    key_dir = base_dir / "key_store"
    ws, kp = CaseWorkspace.initialize(
        root_dir=case_dir,
        case_id=case_id,
        examiner="examiner@vestara",
        title="Phase 4c Test Case",
        key_store_dir=key_dir,
    )
    tstore = TrustedKeyStore(ws.private_key_store_dir)
    tstore.add_key(kp.public_key_hex, label="test-examiner")
    return ws, kp, tstore


def _make_committed_e01_fixture(
    base_dir: Path,
    *,
    evidence_id: str = "EV-E01-01",
    media_size_bytes: int = 65536,
    bad_sector_ranges: tuple[BadSectorRange, ...] = (),
    segment_count: int = 2,
) -> dict[str, Any]:
    """Create a fully durable, checkpoint-authenticated committed E01 case via Phase 3c."""
    ws, kp, tstore = _init_case(base_dir)
    started_at = utc_now_iso()
    lock = CaseLifecycleLock(ws.root_dir)
    lock.acquire()
    try:
        record_acquisition_started(
            ws.root_dir,
            evidence_id,
            actor="examiner@vestara",
            keypair=kp,
            details={"image_format": "e01", "source_path": "/dev/loop0"},
            timestamp=started_at,
            lock=lock,
        )

        # Build logical acquired stream + digests
        sector_size = 512
        total_sectors = media_size_bytes // sector_size
        raw_source = bytes((i * 37 + 11) & 0xFF for i in range(media_size_bytes))
        bad_set: set[int] = set()
        for r in bad_sector_ranges:
            for s in range(r.start_sector, r.start_sector + r.sector_count):
                bad_set.add(s)

        hasher = AcquisitionStreamHasher(media_size_bytes, sector_size=sector_size)
        acq_buf = bytearray()
        for s_idx in range(total_sectors):
            off = s_idx * sector_size
            if s_idx in bad_set:
                hasher.record_bad_sectors(s_idx, 1)
                acq_buf.extend(b"\x00" * sector_size)
            else:
                chunk = raw_source[off : off + sector_size]
                hasher.update_readable(chunk)
                acq_buf.extend(chunk)
        hres = hasher.finalize()
        acq_bytes = bytes(acq_buf)
        v1 = _compute_v1(
            acq_bytes, sector_size=sector_size, bad_sector_ranges=hres.bad_sector_ranges
        )

        # Create realistic staged segment files
        stg_dir = ws.evidence_dir / staging_dir_name(evidence_id)
        stg_dir.mkdir(parents=True, exist_ok=False)
        seg_specs: list[SegmentCommitSpec] = []
        total_container_bytes = 0
        for idx in range(1, segment_count + 1):
            fname = expected_ewf1_segment_name(evidence_id, idx)
            seg_bytes = f"EVF-FAKE-SEG-{idx}-".encode("ascii") + bytes(
                (j * (idx + 5)) & 0xFF for j in range(4096)
            )
            (stg_dir / fname).write_bytes(seg_bytes)
            total_container_bytes += len(seg_bytes)
            seg_specs.append(
                SegmentCommitSpec(
                    evidence_id=evidence_id,
                    segment_index=idx,
                    segment_filename=fname,
                    segment_relpath=f"evidence/{final_dir_name(evidence_id)}/{fname}",
                    size_bytes=len(seg_bytes),
                    sha256=hashlib.sha256(seg_bytes).hexdigest(),
                    blake2b=hashlib.blake2b(seg_bytes, digest_size=32).hexdigest(),
                    provenance_source=PROVENANCE_ACQUISITION_SIGNED,
                    verification_status=hres.verification_status,
                )
            )

        completed_at = utc_now_iso()
        bad_json = json.dumps(
            [r.to_dict() for r in hres.bad_sector_ranges],
            sort_keys=True,
            separators=(",", ":"),
        )
        e01_meta_json = json.dumps(
            {
                "stored_md5_hex": hres.md5_hex,
                "stored_sha1_hex": hres.sha1_hex,
                "compression_level": "fast",
                "ewf_format_name": "encase6",
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        final_rel = f"evidence/{final_dir_name(evidence_id)}"
        payload = EvidenceCommitPayload(
            evidence_id=evidence_id,
            label="Test E01 Evidence",
            source_path="/dev/loop0",
            image_path=final_rel,
            size_bytes=media_size_bytes,
            sha256=hres.acquired_stream_sha256,
            blake2b=hres.acquired_stream_blake2b,
            acquisition_mode="offline",
            protection_state="KERNEL_EVIDENCE_LOCKED",
            acquired_at=completed_at,
            started_at=started_at,
            completed_at=completed_at,
            acquisition_tool="vestara-ewf-shim",
            kernel_release="6.12.117-vestara",
            source_metadata_json="{}",
            verified_at=completed_at,
            verification_status=hres.verification_status,
            image_format="e01",
            container_relpath=final_rel,
            compression_level="fast",
            segment_count=len(seg_specs),
            total_container_bytes=total_container_bytes,
            acquisition_tool_version="0.2.0",
            error_policy="zero-continue" if bad_sector_ranges else "abort",
            source_stream_sha256=hres.source_stream_sha256,
            source_stream_blake2b=hres.source_stream_blake2b,
            acquired_stream_sha256=hres.acquired_stream_sha256,
            acquired_stream_blake2b=hres.acquired_stream_blake2b,
            readable_extents_sha256=v1.readable_extents_sha256,
            read_error_assurance=hres.read_error_assurance,
            bad_sector_count=hres.bad_sector_count,
            bad_sector_ranges_json=bad_json,
            e01_metadata_json=e01_meta_json,
            segments=tuple(seg_specs),
            actor="examiner@vestara",
            custody_timestamp=completed_at,
            extra_custody_details={
                "e01_metadata": {
                    "stored_md5_hex": hres.md5_hex,
                    "stored_sha1_hex": hres.sha1_hex,
                }
            },
        )
        cres = commit_evidence_durable(
            ws.root_dir,
            payload,
            keypair=kp,
            trusted_key_store=tstore,
            lock=lock,
        )
        assert cres.outcome == CommitOutcome.COMMITTED
    finally:
        lock.release()

    def _make_matching_iso_result(**overrides: Any) -> IsolatedVerificationResult:
        kwargs: dict[str, Any] = dict(
            evidence_id=evidence_id,
            isolation_mode="MODE_1_PRIVILEGED_MOUNTNS",
            production_grade_immutability=True,
            snapshot_authenticated_pre_parse=True,
            post_parse_snapshot_rehash_performed=True,
            post_parse_snapshot_rehash_matched=True,
            concurrent_evidence_mutation_detected=False,
            concurrent_mutation_flag=None,
            concurrent_mutation_details=(),
            segment_filenames=tuple(s.segment_filename for s in seg_specs),
            media_size_bytes=media_size_bytes,
            total_bytes_read=media_size_bytes,
            bytes_per_sector=sector_size,
            sectors_per_chunk=64,
            max_segment_bytes=DEFAULT_SEGMENT_BYTES,
            ewf_format=6,
            compression_level=1,
            compression_flags=0,
            stored_md5_hex=hres.md5_hex,
            stored_sha1_hex=hres.sha1_hex,
            computed_acquired_sha256=hres.acquired_stream_sha256,
            computed_acquired_blake2b=hres.acquired_stream_blake2b,
            computed_md5_hex=hres.md5_hex,
            computed_sha1_hex=hres.sha1_hex,
            bad_sector_ranges=hres.bad_sector_ranges,
            readable_extents_v1=v1,
            headers={},
            libewf_version="20140816",
            worker_security_attestation={},
            stderr_preview="",
        )
        kwargs.update(overrides)
        return IsolatedVerificationResult(**kwargs)

    return {
        "workspace": ws,
        "keypair": kp,
        "trust_store": tstore,
        "evidence_id": evidence_id,
        "hash_result": hres,
        "v1": v1,
        "segments": tuple(seg_specs),
        "make_iso_result": _make_matching_iso_result,
    }


# ---------------------------------------------------------------------------
# Section 7.1 #1 — EWF1 Segment Naming & Inventory Validator
# ---------------------------------------------------------------------------


class TestEwf1SegmentNamingAndInventory(unittest.TestCase):
    def test_ewf1_extension_sequence_and_overflow(self) -> None:
        self.assertEqual(expected_ewf1_segment_name("EV01", 1), "EV01.E01")
        self.assertEqual(expected_ewf1_segment_name("EV01", 2), "EV01.E02")
        self.assertEqual(expected_ewf1_segment_name("EV01", 99), "EV01.E99")
        self.assertEqual(expected_ewf1_segment_name("EV01", 100), "EV01.EAA")
        self.assertEqual(expected_ewf1_segment_name("EV01", 101), "EV01.EAB")
        self.assertEqual(expected_ewf1_segment_name("EV01", 125), "EV01.EAZ")
        self.assertEqual(expected_ewf1_segment_name("EV01", 126), "EV01.EBA")
        self.assertEqual(expected_ewf1_segment_name("EV01", 99 + 676), "EV01.EZZ")
        self.assertEqual(expected_ewf1_segment_name("EV01", 99 + 677), "EV01.FAA")
        # Maximum valid index: 99 + 22*676 = 14971 -> .ZZZ
        self.assertEqual(expected_ewf1_segment_name("EV01", 99 + 22 * 676), "EV01.ZZZ")
        with self.assertRaises(SegmentInventoryError):
            expected_ewf1_segment_name("EV01", 0)
        with self.assertRaises(SegmentInventoryError):
            expected_ewf1_segment_name("EV01", 99 + 22 * 676 + 1)

    def test_validate_contiguous_segment_sets_and_rejections(self) -> None:
        valid_102 = [expected_ewf1_segment_name("EV9", i) for i in range(1, 103)]
        self.assertEqual(
            validate_contiguous_ewf1_segment_names("EV9", list(reversed(valid_102))),
            tuple(valid_102),
        )
        # Reject empty, missing .E01, gap, foreign file, wrong prefix, lowercase ext
        for bad in (
            [],
            ["EV9.E02"],
            ["EV9.E01", "EV9.E03"],
            ["EV9.E01", "EV9.E02", "notes.txt"],
            ["EV9.E01", "OTHER.E02"],
            ["EV9.e01"],
            ["EV9.E01", "EV9.E01"],
        ):
            with self.assertRaises(SegmentInventoryError, msg=f"Should reject {bad!r}"):
                validate_contiguous_ewf1_segment_names("EV9", bad)

    def test_staging_inventory_rejects_empty_subdir_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ev_dir = Path(td) / "evidence"
            stg = ev_dir / staging_dir_name("EV1")
            stg.mkdir(parents=True)

            # Empty segment rejected
            (stg / "EV1.E01").write_bytes(b"")
            with self.assertRaises(SegmentInventoryError):
                _inventory_fsync_and_hash_staging_segments(
                    ev_dir, "EV1", verification_status="VERIFIED_AT_ACQUISITION"
                )

            # Subdirectory masquerading as .E01 rejected
            (stg / "EV1.E01").unlink()
            (stg / "EV1.E01").mkdir()
            with self.assertRaises((UnsafeEvidencePathError, SegmentInventoryError)):
                _inventory_fsync_and_hash_staging_segments(
                    ev_dir, "EV1", verification_status="VERIFIED_AT_ACQUISITION"
                )
            (stg / "EV1.E01").rmdir()

            # Symlink segment rejected on POSIX
            if os.name == "posix":
                target = Path(td) / "outside.bin"
                target.write_bytes(b"DATA")
                os.symlink(target, stg / "EV1.E01")
                with self.assertRaises(UnsafeEvidencePathError):
                    _inventory_fsync_and_hash_staging_segments(
                        ev_dir, "EV1", verification_status="VERIFIED_AT_ACQUISITION"
                    )


# ---------------------------------------------------------------------------
# Section 7.1 #2 — `zero-continue` Binary-Subdivision Invariants
# ---------------------------------------------------------------------------


class TestZeroContinueBinarySubdivision(unittest.TestCase):
    def _build_expected(
        self, raw_media: bytes, bad_sectors: set[int], sector_size: int
    ) -> tuple[bytes, str, str, str, str, tuple[BadSectorRange, ...]]:
        out = bytearray(raw_media)
        for s in bad_sectors:
            off = s * sector_size
            out[off : off + sector_size] = b"\x00" * sector_size
        acq = bytes(out)
        # Coalesce expected ranges
        ranges: list[BadSectorRange] = []
        for s in sorted(bad_sectors):
            if ranges and ranges[-1].start_sector + ranges[-1].sector_count == s:
                prev = ranges[-1]
                ranges[-1] = _make_bad_range(prev.start_sector, prev.sector_count + 1, sector_size)
            else:
                ranges.append(_make_bad_range(s, 1, sector_size))
        return (
            acq,
            hashlib.sha256(acq).hexdigest(),
            hashlib.blake2b(acq, digest_size=32).hexdigest(),
            hashlib.md5(acq).hexdigest(),
            hashlib.sha1(acq).hexdigest(),
            tuple(ranges),
        )

    def _run_sim(
        self,
        raw_media: bytes,
        *,
        sector_size: int = 512,
        read_block_bytes: int = 1024 * 1024,
        bad_sectors: set[int],
        error_policy: str = "zero-continue",
        max_error_ranges: int = 65536,
        partial_prefix_before_eio: dict[tuple[int, int], int] | None = None,
        custom_errno: int = errno.EIO,
        eof_at_offset: int | None = None,
    ) -> tuple[Any, bytes, int, AcquisitionStreamHasher]:
        written = bytearray()
        partial_map = dict(partial_prefix_before_eio or {})

        def read_fn(offset: int, length: int) -> bytes:
            if eof_at_offset is not None:
                if offset >= eof_at_offset:
                    return b""
                length = min(length, eof_at_offset - offset)
            # Optional partial-read simulation (e.g. returns unaligned bytes before EIO!)
            if (offset, length) in partial_map:
                n = partial_map.pop((offset, length))
                return raw_media[offset : offset + n]
            start_s = offset // sector_size
            end_s = (offset + length + sector_size - 1) // sector_size
            for s in range(start_s, end_s):
                if s in bad_sectors:
                    raise OSError(custom_errno, os.strerror(custom_errno))
            return raw_media[offset : offset + length]

        def write_fn(buf: bytes) -> None:
            written.extend(buf)

        hasher = AcquisitionStreamHasher(
            len(raw_media), sector_size=sector_size, max_error_ranges=max_error_ranges
        )
        res, n_written = stream_source_with_error_policy(
            read_fn=read_fn,
            write_fn=write_fn,
            hasher=hasher,
            media_size_bytes=len(raw_media),
            sector_size=sector_size,
            read_block_bytes=read_block_bytes,
            error_policy=error_policy,
        )
        return res, bytes(written), n_written, hasher

    def test_single_bad_sector_in_1mib_window(self) -> None:
        media_size = 1024 * 1024  # 2048 sectors of 512B
        raw = bytes((i * 19 + 3) & 0xFF for i in range(media_size))
        bad = {1337}
        exp_bytes, exp_sha, exp_b2b, exp_md5, exp_sha1, exp_rngs = self._build_expected(
            raw, bad, 512
        )
        res, written, n_written, hasher = self._run_sim(raw, bad_sectors=bad)
        self.assertEqual(written, exp_bytes)
        self.assertEqual(n_written, media_size)
        self.assertEqual(hasher.logical_bytes_consumed, media_size)
        self.assertEqual(res.acquired_stream_sha256, exp_sha)
        self.assertEqual(res.acquired_stream_blake2b, exp_b2b)
        self.assertEqual(res.md5_hex, exp_md5)
        self.assertEqual(res.sha1_hex, exp_sha1)
        self.assertIsNone(res.source_stream_sha256)
        self.assertIsNone(res.source_stream_blake2b)
        self.assertEqual(res.bad_sector_ranges, exp_rngs)
        self.assertEqual(res.bad_sector_count, 1)
        self.assertEqual(res.read_error_assurance, "DEGRADED_ZERO_FILLED")
        self.assertEqual(res.verification_status, "ACQUIRED_WITH_READ_ERRORS_VERIFIED")

    def test_checkerboard_bad_sectors(self) -> None:
        media_size = 64 * 512  # 64 sectors
        raw = bytes((i * 29 + 5) & 0xFF for i in range(media_size))
        bad = {s for s in range(0, 64, 2)}
        exp_bytes, exp_sha, exp_b2b, exp_md5, exp_sha1, exp_rngs = self._build_expected(
            raw, bad, 512
        )
        res, written, n_written, hasher = self._run_sim(
            raw, read_block_bytes=16 * 512, bad_sectors=bad
        )
        self.assertEqual(written, exp_bytes)
        self.assertEqual(n_written, media_size)
        self.assertEqual(hasher.logical_bytes_consumed, media_size)
        self.assertEqual(res.acquired_stream_sha256, exp_sha)
        self.assertEqual(res.acquired_stream_blake2b, exp_b2b)
        self.assertEqual(res.md5_hex, exp_md5)
        self.assertEqual(res.sha1_hex, exp_sha1)
        self.assertEqual(res.bad_sector_ranges, exp_rngs)
        self.assertEqual(len(res.bad_sector_ranges), 32)

    def test_partial_healthy_read_on_unaligned_subsector_boundary_before_eio(self) -> None:
        """Explicit Revision 6 requirement: unaligned partial read followed by EIO."""
        media_size = 32 * 512  # 16 KiB
        raw = bytes((i * 43 + 17) & 0xFF for i in range(media_size))
        bad = {5, 19}
        # First read at offset 0 for 16 KiB returns 700 bytes (1 full sector + 188 trailing bytes!).
        # Second read at offset 512 (remaining 15 KiB) returns 300 bytes (< 1 sector!).
        # Next read of [512..16384) hits EIO because sector 5 is bad -> triggers binary subdivision!
        partial_map = {
            (0, 32 * 512): 700,
            (512, 31 * 512): 300,
        }
        exp_bytes, exp_sha, exp_b2b, exp_md5, exp_sha1, exp_rngs = self._build_expected(
            raw, bad, 512
        )
        res, written, n_written, hasher = self._run_sim(
            raw,
            read_block_bytes=32 * 512,
            bad_sectors=bad,
            partial_prefix_before_eio=partial_map,
        )
        self.assertEqual(written, exp_bytes)
        self.assertEqual(n_written, media_size)
        self.assertEqual(hasher.logical_bytes_consumed, media_size)
        self.assertEqual(res.acquired_stream_sha256, exp_sha)
        self.assertEqual(res.acquired_stream_blake2b, exp_b2b)
        self.assertEqual(res.md5_hex, exp_md5)
        self.assertEqual(res.sha1_hex, exp_sha1)
        self.assertEqual(res.bad_sector_ranges, exp_rngs)

    def test_multiple_nested_binary_subdivisions_512_and_4096_sectors(self) -> None:
        """Explicit Revision 6 requirement: multiple nested subdivisions within one window."""
        for sector_size, num_sectors in ((512, 2048), (4096, 256)):
            media_size = sector_size * num_sectors
            raw = bytes((i * 13 + 7) & 0xFF for i in range(media_size))
            bad = {0, 3, 17, 18, 19, num_sectors // 2, num_sectors - 2, num_sectors - 1}
            exp_bytes, exp_sha, exp_b2b, exp_md5, exp_sha1, exp_rngs = self._build_expected(
                raw, bad, sector_size
            )
            res, written, n_written, hasher = self._run_sim(
                raw,
                sector_size=sector_size,
                read_block_bytes=media_size,
                bad_sectors=bad,
            )
            self.assertEqual(written, exp_bytes)
            self.assertEqual(n_written, media_size)
            self.assertEqual(hasher.logical_bytes_consumed, media_size)
            self.assertEqual(res.acquired_stream_sha256, exp_sha)
            self.assertEqual(res.acquired_stream_blake2b, exp_b2b)
            self.assertEqual(res.md5_hex, exp_md5)
            self.assertEqual(res.sha1_hex, exp_sha1)
            self.assertEqual(res.bad_sector_ranges, exp_rngs)

    def test_abort_policy_cap_unexpected_eof_and_enodev_fail_closed(self) -> None:
        raw = bytes(range(256)) * 64  # 16 KiB (32 sectors)
        # abort policy fails on EIO
        with self.assertRaises(SourceReadError):
            self._run_sim(raw, bad_sectors={4}, error_policy="abort")
        # max_error_ranges cap fails closed
        with self.assertRaises(ErrorRangeLimitExceeded):
            self._run_sim(raw, bad_sectors={2, 10, 20}, error_policy="zero-continue", max_error_ranges=2)
        # unexpected EOF fails closed under BOTH policies
        for pol in ("abort", "zero-continue"):
            with self.assertRaises(SourceReadError):
                self._run_sim(raw, bad_sectors=set(), error_policy=pol, eof_at_offset=4096)
        # non-EIO (ENODEV) fails closed even under zero-continue
        with self.assertRaises(SourceReadError):
            self._run_sim(raw, bad_sectors={4}, error_policy="zero-continue", custom_errno=errno.ENODEV)


# ---------------------------------------------------------------------------
# Section 7.1 #3 — Same-FS vs. Separate-FS Scratch Capacity Accounting
# ---------------------------------------------------------------------------


class TestScratchCapacityAccounting(unittest.TestCase):
    def _fake_mount(self, *, mount_id: int, fs_type: str = "ext4", ro: bool = False) -> MountInfoEntry:
        opts = ("ro",) if ro else ("rw",)
        return MountInfoEntry(
            mount_id=mount_id,
            parent_id=1,
            major=8,
            minor=mount_id,
            root="/",
            mount_point=f"/mnt/vol{mount_id}",
            vfs_options=opts,
            optional_fields=(),
            fs_type=fs_type,
            mount_source=f"/dev/sda{mount_id}",
            super_options=opts,
        )

    def _fake_anchored(
        self, path: Path, *, mount_id: int, st_dev: int, avail_bytes: int, fs_type: str = "ext4", ro: bool = False
    ) -> AnchoredDestinationDir:
        bsize = 4096
        vfs = SimpleNamespace(
            f_bsize=bsize,
            f_frsize=bsize,
            f_bavail=avail_bytes // bsize,
            f_blocks=(avail_bytes // bsize) + 1000,
            f_flag=getattr(os, "ST_RDONLY", 1) if ro else 0,
        )
        return AnchoredDestinationDir(
            requested_path=str(path),
            resolved_path=str(path),
            fd_derived_path=str(path),
            st_dev=st_dev,
            dev_major=8,
            dev_minor=mount_id,
            st_ino=100 + mount_id,
            mount_id=mount_id,
            mount=self._fake_mount(mount_id=mount_id, fs_type=fs_type, ro=ro),
            statvfs_result=vfs,
        )

    def test_same_fs_vs_separate_fs_threshold_and_scratch_checks(self) -> None:
        media_size = 10 * 1024 * 1024  # 10 MiB
        est = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=media_size,
                max_segment_bytes=DEFAULT_SEGMENT_BYTES,
                bytes_per_sector=512,
                sectors_per_chunk=64,
                error_policy="abort",
                max_error_ranges=65536,
                fs_block_size_bytes=4096,
                destination_fs_type="ext4",
            )
        )
        e_container = est.required_free_bytes - est.db_wal_reserve_bytes
        req_same_fs = est.required_free_bytes + e_container + DEFAULT_SCRATCH_MARGIN_BYTES
        # Round up to 4096 boundary for exact statvfs representation
        req_same_aligned = ((req_same_fs + 4095) // 4096) * 4096

        with tempfile.TemporaryDirectory() as td:
            ev_dir = Path(td) / "ev"
            sc_dir = Path(td) / "scratch"
            ev_dir.mkdir()
            sc_dir.mkdir()

            cap_kw = dict(
                media_size_bytes=media_size,
                max_segment_bytes=DEFAULT_SEGMENT_BYTES,
                bytes_per_sector=512,
                error_policy="abort",
                max_error_ranges=65536,
                allow_volatile_destination=False,
            )

            # 1. Same-FS insufficient by 1 block -> InsufficientScratchSpaceError
            fake_ev_low = self._fake_anchored(ev_dir, mount_id=10, st_dev=100, avail_bytes=req_same_aligned - 4096)
            with mock.patch("vestara.evidence.capacity.inspect_anchored_destination_dir", return_value=fake_ev_low):
                with self.assertRaises(InsufficientScratchSpaceError):
                    check_acquisition_and_scratch_capacity(
                        evidence_dir=ev_dir,
                        verify_scratch_dir=None,
                        **cap_kw,
                    )

            # 2. Same-FS exact threshold -> passes with same_fs=True
            fake_ev_ok = self._fake_anchored(ev_dir, mount_id=10, st_dev=100, avail_bytes=req_same_aligned)
            with mock.patch("vestara.evidence.capacity.inspect_anchored_destination_dir", return_value=fake_ev_ok):
                _, same_fs = check_acquisition_and_scratch_capacity(
                    evidence_dir=ev_dir,
                    verify_scratch_dir=None,
                    **cap_kw,
                )
                self.assertTrue(same_fs)

            # 3. Separate-FS: ev_dir has only R_free (NOT enough for same-FS!), sc_dir has E_container + margin -> passes with same_fs=False
            r_free_aligned = ((est.required_free_bytes + 4095) // 4096) * 4096
            sc_req_aligned = ((e_container + DEFAULT_SCRATCH_MARGIN_BYTES + 4095) // 4096) * 4096
            fake_ev_sep = self._fake_anchored(ev_dir, mount_id=10, st_dev=100, avail_bytes=r_free_aligned)
            fake_sc_ok = self._fake_anchored(sc_dir, mount_id=20, st_dev=200, avail_bytes=sc_req_aligned)

            def _dispatch_inspect(target: Any, **_kw: Any) -> AnchoredDestinationDir:
                return fake_ev_sep if Path(target).resolve() == ev_dir.resolve() else fake_sc_ok

            with (
                mock.patch("vestara.evidence.capacity.inspect_anchored_destination_dir", side_effect=_dispatch_inspect),
                mock.patch("vestara.evidence.e01_acquire.inspect_anchored_destination_dir", side_effect=_dispatch_inspect),
            ):
                _, same_fs = check_acquisition_and_scratch_capacity(
                    evidence_dir=ev_dir,
                    verify_scratch_dir=sc_dir,
                    **cap_kw,
                )
                self.assertFalse(same_fs)

            # 4. Separate-FS volatile scratch rejected by default
            fake_sc_tmpfs = self._fake_anchored(sc_dir, mount_id=20, st_dev=200, avail_bytes=sc_req_aligned, fs_type="tmpfs")

            def _dispatch_tmpfs(target: Any, **_kw: Any) -> AnchoredDestinationDir:
                return fake_ev_sep if Path(target).resolve() == ev_dir.resolve() else fake_sc_tmpfs

            with (
                mock.patch("vestara.evidence.capacity.inspect_anchored_destination_dir", side_effect=_dispatch_tmpfs),
                mock.patch("vestara.evidence.e01_acquire.inspect_anchored_destination_dir", side_effect=_dispatch_tmpfs),
            ):
                with self.assertRaises(UnsupportedDestinationError):
                    check_acquisition_and_scratch_capacity(
                        evidence_dir=ev_dir,
                        verify_scratch_dir=sc_dir,
                        **cap_kw,
                    )


# ---------------------------------------------------------------------------
# Section 7.1 #4 — F-CP2 vs. Phase 3c Non-Overlapping Ownership & Resilience
# ---------------------------------------------------------------------------


class TestFcp2AndPhase3cOwnershipBoundaries(unittest.TestCase):
    def test_fcp2_quarantine_failure_never_deletes_nonempty_staging_and_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, kp, tstore = _init_case(Path(td))
            eid = "EV-QFAIL"
            cfg = E01AcquisitionConfig(evidence_id=eid, label="qfail", actor="examiner@vestara")
            lock = CaseLifecycleLock(ws.root_dir)
            lock.acquire()
            try:
                record_acquisition_started(ws.root_dir, eid, actor="examiner@vestara", keypair=kp, lock=lock)
                stg = ws.evidence_dir / staging_dir_name(eid)
                stg.mkdir(parents=True)
                (stg / f"{eid}.E01").write_bytes(b"PARTIAL-E01-PAYLOAD")

                def _fail_quarantine(*_a: Any, **_kw: Any) -> None:
                    raise OSError(errno.ENOSPC, "No space left on device")

                def _fail_db(*_a: Any, **_kw: Any) -> None:
                    raise sqlite3.OperationalError("database is locked")

                with self.assertRaises(AcquisitionQuarantineError):
                    _handle_fcp2_pre_delegation_failure(
                        workspace=ws,
                        config=cfg,
                        source_path="/dev/loop0",
                        started_at=utc_now_iso(),
                        protection_state="FILE_IMAGE_SOURCE",
                        source_metadata_json="{}",
                        keypair=kp,
                        lock=lock,
                        originating_exc=RuntimeError("boom"),
                        quarantine_fn=_fail_quarantine,
                        failure_db_write_fn=_fail_db,
                    )
                # Non-empty staging data MUST still exist untouched!
                self.assertTrue((stg / f"{eid}.E01").is_file())
                self.assertEqual((stg / f"{eid}.E01").read_bytes(), b"PARTIAL-E01-PAYLOAD")
            finally:
                lock.release()

            # Recovery cleanly quarantines & records INCOMPLETE_FAILED
            rec = recover_interrupted_acquisitions(
                ws.root_dir, actor="examiner@vestara", keypair=kp, trusted_key_store=tstore
            )
            self.assertEqual(len(rec.items), 1)
            self.assertEqual(rec.items[0].action, RecoveryAction.QUARANTINED_AND_RECORDED)
            q_file = ws.evidence_dir / quarantine_dir_name(eid) / f"{eid}.E01"
            self.assertEqual(q_file.read_bytes(), b"PARTIAL-E01-PAYLOAD")

    def test_fcp2_dual_db_and_pending_marker_failure_never_undoes_quarantine_and_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, kp, tstore = _init_case(Path(td))
            eid = "EV-DUALFAIL"
            cfg = E01AcquisitionConfig(evidence_id=eid, label="dualfail", actor="examiner@vestara")
            lock = CaseLifecycleLock(ws.root_dir)
            lock.acquire()
            try:
                record_acquisition_started(ws.root_dir, eid, actor="examiner@vestara", keypair=kp, lock=lock)
                stg = ws.evidence_dir / staging_dir_name(eid)
                stg.mkdir(parents=True)
                (stg / f"{eid}.E01").write_bytes(b"QUARANTINED-BYTES")

                def _fail_db(*_a: Any, **_kw: Any) -> None:
                    raise sqlite3.OperationalError("disk I/O error")

                def _fail_marker(*_a: Any, **_kw: Any) -> None:
                    raise OSError(errno.ENOSPC, "No space left")

                with self.assertRaises(AcquisitionFailureRecordPendingError):
                    _handle_fcp2_pre_delegation_failure(
                        workspace=ws,
                        config=cfg,
                        source_path="/dev/loop0",
                        started_at=utc_now_iso(),
                        protection_state="FILE_IMAGE_SOURCE",
                        source_metadata_json="{}",
                        keypair=kp,
                        lock=lock,
                        originating_exc=RuntimeError("boom"),
                        failure_db_write_fn=_fail_db,
                        pending_marker_write_fn=_fail_marker,
                    )
                # Quarantine MUST NOT be undone!
                q_dir = ws.evidence_dir / quarantine_dir_name(eid)
                self.assertTrue((q_dir / f"{eid}.E01").is_file())
                self.assertEqual((q_dir / f"{eid}.E01").read_bytes(), b"QUARANTINED-BYTES")
            finally:
                lock.release()

            # Recovery discovers quarantined dir + open start entry and converges cleanly!
            rec = recover_interrupted_acquisitions(
                ws.root_dir, actor="examiner@vestara", keypair=kp, trusted_key_store=tstore
            )
            self.assertEqual(len(rec.items), 1)
            self.assertEqual(rec.items[0].action, RecoveryAction.RECORDED_PENDING_QUARANTINE)
            self.assertEqual(ws.get_evidence(eid).verification_status, "INCOMPLETE_FAILED")

    def test_post_delegation_phase3c_errors_never_invoke_fcp2_or_mutate_fs(self) -> None:
        """Proves strict non-overlapping ownership once commit_evidence_durable() is called."""
        for mode in ("NOT_COMMITTED", "INDETERMINATE", "RAISE_CONFLICT", "RAISE_DRIFT"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                base = Path(td)
                ws, _, tstore = _init_case(base)
                src = base / "source.img"
                raw = bytes((i * 17) & 0xFF for i in range(65536))
                src.write_bytes(raw)
                launcher = base / "fake_launcher"
                launcher.write_bytes(b"FAKE")

                fcp2_called: list[str] = []

                class _FakeWriter:
                    def __init__(self, _shim: Any, wcfg: Any) -> None:
                        self._wcfg = wcfg
                        self._buf = bytearray()

                    def write_chunk(self, b: bytes) -> None:
                        self._buf.extend(b)

                    def add_acquiry_error(self, _s: int, _c: int) -> None:
                        pass

                    def finalize_and_close(self, md5_hex: str, sha1_hex: str) -> Any:
                        Path(self._wcfg.base_path + ".E01").write_bytes(b"FAKE-E01-SEG-DATA")
                        return SimpleNamespace(
                            bytes_written=len(self._buf),
                            effective_max_segment_bytes=self._wcfg.max_segment_bytes,
                            error_ranges_written=0,
                            stored_md5_hex=md5_hex,
                            stored_sha1_hex=sha1_hex,
                        )

                    def abort_and_free(self) -> None:
                        pass

                def _fake_verify(**kw: Any) -> IsolatedVerificationResult:
                    v1 = _compute_v1(raw, sector_size=512, bad_sector_ranges=())
                    return IsolatedVerificationResult(
                        evidence_id=kw["evidence_id"],
                        isolation_mode="MODE_1_PRIVILEGED_MOUNTNS",
                        production_grade_immutability=True,
                        snapshot_authenticated_pre_parse=True,
                        post_parse_snapshot_rehash_performed=True,
                        post_parse_snapshot_rehash_matched=True,
                        concurrent_evidence_mutation_detected=False,
                        concurrent_mutation_flag=None,
                        concurrent_mutation_details=(),
                        segment_filenames=("EV-HANDOFF.E01",),
                        media_size_bytes=len(raw),
                        total_bytes_read=len(raw),
                        bytes_per_sector=512,
                        sectors_per_chunk=64,
                        max_segment_bytes=DEFAULT_SEGMENT_BYTES,
                        ewf_format=6,
                        compression_level=1,
                        compression_flags=0,
                        stored_md5_hex=kw["expected_md5_hex"],
                        stored_sha1_hex=kw["expected_sha1_hex"],
                        computed_acquired_sha256=kw["expected_acquired_sha256"],
                        computed_acquired_blake2b=kw["expected_acquired_blake2b"],
                        computed_md5_hex=kw["expected_md5_hex"],
                        computed_sha1_hex=kw["expected_sha1_hex"],
                        bad_sector_ranges=(),
                        readable_extents_v1=v1,
                        headers={},
                        libewf_version="20140816",
                        worker_security_attestation={},
                        stderr_preview="",
                    )

                def _fake_commit(*_a: Any, **_kw: Any) -> CommitResult:
                    if mode == "NOT_COMMITTED":
                        return CommitResult(
                            outcome=CommitOutcome.NOT_COMMITTED,
                            evidence_id="EV-HANDOFF",
                            reason="simulated pre-commit failure",
                        )
                    if mode == "INDETERMINATE":
                        return CommitResult(
                            outcome=CommitOutcome.INDETERMINATE,
                            evidence_id="EV-HANDOFF",
                            reason="simulated ambiguous commit",
                        )
                    if mode == "RAISE_CONFLICT":
                        raise PromotionConflictError("final dir exists")
                    raise CustodyHeadDriftError("head drifted")

                cfg = E01AcquisitionConfig(
                    evidence_id="EV-HANDOFF",
                    label="handoff",
                    actor="examiner@vestara",
                    launcher_path=str(launcher),
                    shim_path=str(launcher),
                )
                with (
                    mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                    mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                    mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                    mock.patch("vestara.evidence.e01_acquire.EwfWriter", _FakeWriter),
                ):
                    expected_exc = (
                        AcquisitionNotCommittedError
                        if mode == "NOT_COMMITTED"
                        else IndeterminateAcquisitionCommitError
                        if mode == "INDETERMINATE"
                        else PromotionConflictError
                        if mode == "RAISE_CONFLICT"
                        else CustodyHeadDriftError
                    )
                    with self.assertRaises(expected_exc):
                        acquire_e01_into_case(
                            ws,
                            src,
                            cfg,
                            trust_store=tstore,
                            _verify_snapshot_fn=_fake_verify,
                            _commit_evidence_fn=_fake_commit,
                            _fcp2_quarantine_fn=lambda *a, **k: fcp2_called.append("quarantine"),
                            _fcp2_failure_db_write_fn=lambda *a, **k: fcp2_called.append("db"),
                        )
                self.assertEqual(fcp2_called, [], msg="F-CP2 MUST NOT run after Phase 3c handoff")
                # Staging directory must remain completely untouched by Phase 4c!
                self.assertTrue((ws.evidence_dir / staging_dir_name("EV-HANDOFF") / "EV-HANDOFF.E01").is_file())
                self.assertFalse((ws.evidence_dir / quarantine_dir_name("EV-HANDOFF")).exists())


# ---------------------------------------------------------------------------
# Section 7.1 #5 — Conditional `vestara.e01.verify.v1` Schema & Reconciliation
# ---------------------------------------------------------------------------


class TestConditionalVerifySchemaAndPostVerifyReconciliation(unittest.TestCase):
    def test_valid_pass_pass_with_errors_and_tamper_reconcile_committed(self) -> None:
        # 1. Clean E01 -> VERIFIED_OK -> reconcile COMMITTED
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-OK")
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-OK",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.VERIFIED_OK)
            self.assertEqual(rep.exit_code, 0)
            self.assertTrue(rep.passed)
            self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.CONFIRMED_COMMITTED)
            self.assertEqual(rep.epistemic_scope_note, EPISTEMIC_CONTAINER_VERIFY_NOTE)

            rec = reconcile_commit_state(fx["workspace"].root_dir, "EV-OK", fx["trust_store"])
            self.assertEqual(rec.outcome, CommitOutcome.COMMITTED)

        # 2. Read-error E01 -> VERIFIED_WITH_READ_ERRORS -> reconcile COMMITTED
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(
                Path(td), evidence_id="EV-ERR", bad_sector_ranges=(_make_bad_range(4, 2),)
            )
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-ERR",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.VERIFIED_WITH_READ_ERRORS)
            self.assertEqual(rep.exit_code, 0)
            self.assertTrue(rep.passed)

            rec = reconcile_commit_state(fx["workspace"].root_dir, "EV-ERR", fx["trust_store"])
            self.assertEqual(rec.outcome, CommitOutcome.COMMITTED)

        # 3. Tampered container stream with intact DB & COMMIT_INTENT -> TAMPER_DETECTED (exit 3) -> reconcile COMMITTED preserving TAMPER_DETECTED
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-TAMP")
            bad_iso = fx["make_iso_result"](computed_acquired_sha256="0" * 64)
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-TAMP",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: bad_iso,
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.TAMPER_DETECTED)
            self.assertEqual(rep.exit_code, 3)
            self.assertFalse(rep.passed)
            self.assertTrue(rep.tamper_recorded_in_custody)

            rec = reconcile_commit_state(fx["workspace"].root_dir, "EV-TAMP", fx["trust_store"])
            self.assertEqual(rec.outcome, CommitOutcome.COMMITTED)
            self.assertEqual(fx["workspace"].get_evidence("EV-TAMP").verification_status, "TAMPER_DETECTED")

    def test_schema_validator_rejects_contradictory_unsorted_duplicate_and_extra_keys(self) -> None:
        base_ok = {
            "schema_version": VERIFY_AUDIT_SCHEMA_VERSION,
            "evidence_id": "EV-1",
            "verified_at": "2026-11-27T12:00:00Z",
            "authenticated_custody": True,
            "expected_acquired_stream_sha256": "a" * 64,
            "expected_acquired_stream_blake2b": "b" * 64,
            "expected_readable_extents_sha256": "c" * 64,
            "expected_bad_sector_count": 0,
            "segment_count": 2,
            "concurrent_evidence_mutation_detected": False,
            "passed": True,
            "verification_status": "VERIFIED_OK",
            "mismatches": [],
        }
        # Baseline passes
        validate_verify_custody_details(
            base_ok,
            action=ACTION_VERIFY_PASS,
            expected_evidence_id="EV-1",
            expected_timestamp="2026-11-27T12:00:00Z",
            expected_acquired_stream_sha256="a" * 64,
            expected_acquired_stream_blake2b="b" * 64,
            expected_readable_extents_sha256="c" * 64,
            expected_bad_sector_count=0,
            expected_segment_count=2,
        )

        # Extra top-level key rejected (strict closed 13-key set!)
        with self.assertRaises(MarkerFormatError):
            validate_verify_custody_details(
                {**base_ok, "unexpected_key": 1},
                action=ACTION_VERIFY_PASS,
                expected_evidence_id="EV-1",
                expected_timestamp="2026-11-27T12:00:00Z",
                expected_acquired_stream_sha256="a" * 64,
                expected_acquired_stream_blake2b="b" * 64,
                expected_readable_extents_sha256="c" * 64,
                expected_bad_sector_count=0,
                expected_segment_count=2,
            )

        # VERIFIED_OK with passed=False or bad_sector_count > 0 rejected
        with self.assertRaises(MarkerFormatError):
            validate_verify_custody_details(
                {**base_ok, "passed": False},
                action=ACTION_VERIFY_PASS,
                expected_evidence_id="EV-1",
                expected_timestamp="2026-11-27T12:00:00Z",
                expected_acquired_stream_sha256="a" * 64,
                expected_acquired_stream_blake2b="b" * 64,
                expected_readable_extents_sha256="c" * 64,
                expected_bad_sector_count=0,
                expected_segment_count=2,
            )
        with self.assertRaises(MarkerFormatError):
            validate_verify_custody_details(
                {**base_ok, "expected_bad_sector_count": 3},
                action=ACTION_VERIFY_PASS,
                expected_evidence_id="EV-1",
                expected_timestamp="2026-11-27T12:00:00Z",
                expected_acquired_stream_sha256="a" * 64,
                expected_acquired_stream_blake2b="b" * 64,
                expected_readable_extents_sha256="c" * 64,
                expected_bad_sector_count=3,
                expected_segment_count=2,
            )

        # TAMPER_DETECTED invalid variations
        m1 = {"category": "SEGMENT_PRE_PARSE_HASH_MISMATCH", "subject": "EV-1.E02", "detail": "sha256 mismatch"}
        m2 = {"category": "CONTAINER_PARSE_OR_STREAM_MISMATCH", "subject": "acquired_stream_sha256", "detail": "diff"}
        tamp_base = {
            **base_ok,
            "passed": False,
            "verification_status": "TAMPER_DETECTED",
            "mismatches": canonicalize_verify_mismatches([m1, m2]),
        }
        validate_verify_custody_details(
            tamp_base,
            action=ACTION_VERIFY_TAMPER_DETECTED,
            expected_evidence_id="EV-1",
            expected_timestamp="2026-11-27T12:00:00Z",
            expected_acquired_stream_sha256="a" * 64,
            expected_acquired_stream_blake2b="b" * 64,
            expected_readable_extents_sha256="c" * 64,
            expected_bad_sector_count=0,
            expected_segment_count=2,
        )
        for bad_tamp in (
            {**tamp_base, "passed": True},
            {**tamp_base, "mismatches": []},
            {**tamp_base, "mismatches": [m1, m2]},  # unsorted (S > C)
            {**tamp_base, "mismatches": [m2, m2]},  # duplicate
            {**tamp_base, "mismatches": [{"category": "UNKNOWN_CAT", "subject": "s", "detail": "d"}]},
            {**tamp_base, "mismatches": [{**m2, "extra": "nope"}]},
            {**tamp_base, "concurrent_evidence_mutation_detected": True},  # missing CONCURRENT_EVIDENCE_MUTATION mismatch
        ):
            with self.assertRaises(MarkerFormatError):
                validate_verify_custody_details(
                    bad_tamp,
                    action=ACTION_VERIFY_TAMPER_DETECTED,
                    expected_evidence_id="EV-1",
                    expected_timestamp="2026-11-27T12:00:00Z",
                    expected_acquired_stream_sha256="a" * 64,
                    expected_acquired_stream_blake2b="b" * 64,
                    expected_readable_extents_sha256="c" * 64,
                    expected_bad_sector_count=0,
                    expected_segment_count=2,
                )

    def test_missing_or_modified_commit_intent_and_sqlite_corruption_rules(self) -> None:
        # 1. Modified COMMIT_INTENT -> verify returns exit 7 (zero access/mutation), reconcile INDETERMINATE
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-MOD")
            intent_path = fx["workspace"].evidence_dir / commit_intent_filename("EV-MOD")
            intent_data = json.loads(intent_path.read_text(encoding="utf-8"))
            intent_data["expected_evidence_fields"]["label"] = "TAMPERED-INTENT-LABEL"
            intent_path.write_text(json.dumps(intent_data), encoding="utf-8")

            touched_files = False

            def _must_not_run(**_kw: Any) -> Any:
                nonlocal touched_files
                touched_files = True
                raise AssertionError("MUST NOT touch evidence files on Stage 2a failure")

            with fx["workspace"].connect() as conn:
                before_cnt = conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0]

            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-MOD",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=_must_not_run,
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
            self.assertEqual(rep.exit_code, 7)
            self.assertFalse(rep.custody_mutated)
            self.assertFalse(touched_files)
            with fx["workspace"].connect() as conn:
                after_cnt = conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0]
            self.assertEqual(before_cnt, after_cnt)
            rec = reconcile_commit_state(fx["workspace"].root_dir, "EV-MOD", fx["trust_store"])
            self.assertEqual(rec.outcome, CommitOutcome.INDETERMINATE)

        # 2. Missing COMMIT_INTENT -> verify returns exit 7 (zero access/mutation), reconcile INDETERMINATE
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-MISS")
            (fx["workspace"].evidence_dir / commit_intent_filename("EV-MISS")).unlink()
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-MISS",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(AssertionError("no access")),
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
            self.assertEqual(rep.exit_code, 7)
            self.assertFalse(rep.custody_mutated)
            rec = reconcile_commit_state(fx["workspace"].root_dir, "EV-MISS", fx["trust_store"])
            self.assertEqual(rec.outcome, CommitOutcome.INDETERMINATE)

        # 3. Unauthenticated direct SQLite edit of verification_status -> reconcile INDETERMINATE
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-UNAUTH")
            with fx["workspace"].connect() as conn:
                conn.execute(
                    "UPDATE evidence_items SET verification_status = 'VERIFIED_OK' WHERE evidence_id = ?",
                    ("EV-UNAUTH",),
                )
            rec = reconcile_commit_state(fx["workspace"].root_dir, "EV-UNAUTH", fx["trust_store"])
            self.assertEqual(rec.outcome, CommitOutcome.INDETERMINATE)

        # 4. Pre-existing tampered immutable SQLite column -> verify returns INDETERMINATE_RECOVERY_REQUIRED
        #    (exit 7) with ZERO file access and ZERO DB/custody mutation, preserving SQLITE_CUSTODY_MISMATCH
        #    diagnostics, AND reconcile STILL returns INDETERMINATE!
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-SQLTAMP")
            with fx["workspace"].connect() as conn:
                conn.execute(
                    "UPDATE evidence_segments SET sha256 = ? WHERE evidence_id = ? AND segment_index = 1",
                    ("f" * 64, "EV-SQLTAMP"),
                )
                pre_cnt = conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0]
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-SQLTAMP",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(
                    AssertionError("Stage 2b immutable corruption MUST NOT touch evidence files")
                ),
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
            self.assertEqual(rep.exit_code, 7)
            self.assertFalse(rep.passed)
            self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NOT_APPLICABLE)
            self.assertFalse(rep.custody_mutated)
            self.assertFalse(rep.tamper_recorded_in_custody)
            self.assertTrue(any(m["category"] == "SQLITE_CUSTODY_MISMATCH" for m in rep.mismatches))
            # Corrupted column & custody journal preserved untouched (zero DB/custody mutation)
            segs = fx["workspace"].list_evidence_segments("EV-SQLTAMP")
            self.assertEqual(segs[0].sha256, "f" * 64)
            with fx["workspace"].connect() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0], pre_cnt)
            # Reconcile NEVER whitewashes DB corruption!
            rec = reconcile_commit_state(fx["workspace"].root_dir, "EV-SQLTAMP", fx["trust_store"])
            self.assertEqual(rec.outcome, CommitOutcome.INDETERMINATE)


# ---------------------------------------------------------------------------
# Section 7.1 #6 — Stage 1 vs. Operational vs. Unified WAL Writer-Barrier Audit Persistence
# ---------------------------------------------------------------------------


class TestVerifyStagesAndUnifiedWriterBarrierAuditPersistence(unittest.TestCase):
    def test_stage1_trust_failures_zero_file_access_and_zero_mutation(self) -> None:
        # 1. Revoked signing key
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-REV")
            fx["trust_store"].revoke_key(fx["keypair"].key_id)
            with fx["workspace"].connect() as conn:
                pre_cnt = conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0]
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-REV",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(AssertionError("Stage 1 must not touch files")),
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.CUSTODY_TRUST_FAILURE)
            self.assertEqual(rep.exit_code, 4)
            self.assertFalse(rep.custody_mutated)
            with fx["workspace"].connect() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0], pre_cnt)

        # 2. Broken custody hash chain
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-BROKEN")
            with fx["workspace"].connect() as conn:
                conn.execute("UPDATE custody_journal SET actor = 'attacker' WHERE seq = 1")
                pre_cnt = conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0]
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-BROKEN",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(AssertionError("Stage 1 must not touch files")),
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.CUSTODY_TRUST_FAILURE)
            self.assertEqual(rep.exit_code, 4)
            self.assertFalse(rep.custody_mutated)
            with fx["workspace"].connect() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0], pre_cnt)

        # 3. Untrusted / empty key store
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-UNTRUST")
            empty_store = TrustedKeyStore(Path(td) / "empty_trust")
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-UNTRUST",
                "examiner@vestara",
                trust_store=empty_store,
                _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(AssertionError("Stage 1 must not touch files")),
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.CUSTODY_TRUST_FAILURE)
            self.assertEqual(rep.exit_code, 4)
            self.assertFalse(rep.custody_mutated)

    def test_operational_errors_return_exit8_and_leave_db_untouched(self) -> None:
        for exc_cls in (
            InsufficientScratchSpaceError,
            SandboxUnavailableError,
            SandboxTimeoutError,
            LauncherValidationError,
        ):
            with self.subTest(exc=exc_cls.__name__), tempfile.TemporaryDirectory() as td:
                fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-OP")
                with fx["workspace"].connect() as conn:
                    pre_cnt = conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0]
                rep = verify_e01_evidence(
                    fx["workspace"],
                    "EV-OP",
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(exc_cls("infra failure")),
                )
                self.assertEqual(rep.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
                self.assertEqual(rep.exit_code, 8)
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NOT_APPLICABLE)
                self.assertFalse(rep.custody_mutated)
                self.assertEqual(fx["workspace"].get_evidence("EV-OP").verification_status, "VERIFIED_AT_ACQUISITION")
                with fx["workspace"].connect() as conn:
                    self.assertEqual(conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0], pre_cnt)

    def test_sqlite_failure_injection_at_every_tx_step_and_ordering_invariant(self) -> None:
        """Tests every single transaction failure point using REAL SQLite + barrier_conn + mode=ro."""
        rolled_back_hooks = (
            "before_begin_immediate",
            "after_begin_immediate",
            "before_update",
            "after_update",
            "before_append_entry",
            "after_append_entry",
            "before_create_checkpoint",
            "after_create_checkpoint",
            "before_commit",
            "before_rollback",
            "after_rollback",
        )
        for hook_name in rolled_back_hooks:
            with self.subTest(step=hook_name), tempfile.TemporaryDirectory() as td:
                fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-TX")
                trace: list[str] = []

                def _fail(_conn: Any) -> None:
                    raise sqlite3.OperationalError(f"injected failure at {hook_name}")

                hooks: dict[str, Any] = {
                    "before_barrier_acquire": lambda: trace.append("before_barrier_acquire"),
                    "on_classified_in_barrier": lambda cls_p, in_tx: trace.append(
                        f"classified:{cls_p.value}:in_tx={in_tx}"
                    ),
                    "before_barrier_release": lambda _bconn: trace.append("before_barrier_release"),
                }
                if hook_name in ("before_rollback", "after_rollback"):
                    # Trigger rollback path via after_create_checkpoint, then ALSO fail ROLLBACK!
                    hooks["after_create_checkpoint"] = lambda _c: (_ for _ in ()).throw(
                        sqlite3.OperationalError("trigger rollback")
                    )
                    hooks[hook_name] = _fail
                else:
                    hooks[hook_name] = _fail

                rep = verify_e01_evidence(
                    fx["workspace"],
                    "EV-TX",
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
                    _audit_hooks=hooks,
                )
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.CONFIRMED_ROLLED_BACK)
                self.assertEqual(rep.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
                self.assertEqual(rep.exit_code, 8)
                self.assertFalse(rep.tamper_recorded_in_custody)
                # Explicit Revision 6 ordering proof: classification happened STRICTLY while barrier_conn held BEGIN IMMEDIATE!
                self.assertEqual(
                    trace,
                    [
                        "before_barrier_acquire",
                        "classified:CONFIRMED_ROLLED_BACK:in_tx=True",
                        "before_barrier_release",
                    ],
                )
                # Real SQLite state verified unchanged!
                self.assertEqual(
                    fx["workspace"].get_evidence("EV-TX").verification_status,
                    "VERIFIED_AT_ACQUISITION",
                )

    def test_ambiguous_commit_after_taking_effect_confirms_committed_inside_barrier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-AMB")
            trace: list[str] = []

            def _ambiguous_commit(conn: sqlite3.Connection) -> None:
                conn.execute("COMMIT;")
                raise sqlite3.OperationalError("simulated I/O error AFTER COMMIT succeeded")

            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-AMB",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
                _audit_hooks={
                    "commit_fn": _ambiguous_commit,
                    "on_classified_in_barrier": lambda cls_p, in_tx: trace.append(
                        f"classified:{cls_p.value}:in_tx={in_tx}"
                    ),
                    "before_barrier_release": lambda _b: trace.append("before_barrier_release"),
                },
            )
            self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.CONFIRMED_COMMITTED)
            self.assertEqual(rep.outcome, E01VerifyOutcome.VERIFIED_OK)
            self.assertEqual(rep.exit_code, 0)
            self.assertTrue(rep.passed)
            self.assertEqual(
                trace,
                ["classified:CONFIRMED_COMMITTED:in_tx=True", "before_barrier_release"],
            )
            self.assertEqual(fx["workspace"].get_evidence("EV-AMB").verification_status, "VERIFIED_OK")

    def test_competing_external_sqlite_writer_forces_indeterminate_audit_commit(self) -> None:
        """Revision 6 critical test: external SQLite writer ignoring CaseLifecycleLock holds BEGIN IMMEDIATE."""
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-RACE")
            ext_conn: sqlite3.Connection | None = None

            def _spawn_competing_writer() -> None:
                nonlocal ext_conn
                ext_conn = sqlite3.connect(str(fx["workspace"].db_path), isolation_level=None)
                ext_conn.execute("BEGIN IMMEDIATE;")

            try:
                rep = verify_e01_evidence(
                    fx["workspace"],
                    "EV-RACE",
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
                    _audit_hooks={
                        "before_commit": lambda _c: (_ for _ in ()).throw(
                            sqlite3.OperationalError("pre-commit error")
                        ),
                        "before_barrier_acquire": _spawn_competing_writer,
                    },
                )
            finally:
                if ext_conn is not None:
                    try:
                        ext_conn.execute("ROLLBACK;")
                    except sqlite3.Error:
                        pass
                    ext_conn.close()

            self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT)
            self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
            self.assertEqual(rep.exit_code, 7)
            self.assertFalse(rep.passed)

    def test_barrier_release_failure_overrides_both_rolled_back_and_committed_to_indeterminate(self) -> None:
        for scenario in ("override_rolled_back", "override_committed"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as td:
                fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-BREL")
                hooks: dict[str, Any] = {
                    "before_barrier_release": lambda _b: (_ for _ in ()).throw(
                        sqlite3.OperationalError("barrier release ROLLBACK failed")
                    )
                }
                if scenario == "override_rolled_back":
                    hooks["before_commit"] = lambda _c: (_ for _ in ()).throw(
                        sqlite3.OperationalError("commit failed")
                    )
                else:
                    def _amb_commit(c: sqlite3.Connection) -> None:
                        c.execute("COMMIT;")
                        raise sqlite3.OperationalError("after commit error")
                    hooks["commit_fn"] = _amb_commit

                rep = verify_e01_evidence(
                    fx["workspace"],
                    "EV-BREL",
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
                    _audit_hooks=hooks,
                )
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT)
                self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
                self.assertEqual(rep.exit_code, 7)

    def test_ro_post_error_and_non_wal_journal_mode_fail_closed(self) -> None:
        # 1. Fresh mode=ro open error -> INDETERMINATE_AUDIT_COMMIT (exit 7)
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-ROERR")
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-ROERR",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
                _audit_hooks={
                    "before_commit": lambda _c: (_ for _ in ()).throw(sqlite3.OperationalError("fail")),
                    "open_ro_post_fn": lambda _p: (_ for _ in ()).throw(sqlite3.DatabaseError("I/O err")),
                },
            )
            self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT)
            self.assertEqual(rep.exit_code, 7)

        # 2. Non-WAL journal_mode (DELETE) -> refuses relying on WAL_WRITE_LOCK semantics
        with tempfile.TemporaryDirectory() as td:
            fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-NOWAL")
            conn = sqlite3.connect(str(fx["workspace"].db_path), isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode = DELETE;")
                mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                self.assertEqual(str(mode).lower(), "delete")
            finally:
                conn.close()
            rep = verify_e01_evidence(
                fx["workspace"],
                "EV-NOWAL",
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
            self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NO_WRITE_ATTEMPTED)
            self.assertEqual(rep.exit_code, 8)


# ---------------------------------------------------------------------------
# Section 7.1 #7 — CLI Guards, Fallback Confirmation & `case recover`
# ---------------------------------------------------------------------------


class TestCliGuardsAndDegradedFallbackPolicy(unittest.TestCase):
    def test_cli_raw_rejects_e01_flags_and_fallback_requires_explicit_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws, _, _ = _init_case(base)
            src = base / "img.raw"
            src.write_bytes(b"A" * 4096)

            # E01 flags with --format raw -> exit 2
            for extra in (
                ["--compression", "best"],
                ["--error-policy", "zero-continue"],
                ["--max-segment-bytes", "1048576"],
                ["--allow-standard-ro-fallback"],
                ["--verify-scratch-dir", str(base)],
            ):
                rc, _, err = _run_cli(
                    [
                        "evidence",
                        "acquire",
                        str(ws.root_dir),
                        str(src),
                        "--evidence-id",
                        "EV-RAW",
                        "--label",
                        "raw",
                        *extra,
                    ]
                )
                self.assertEqual(rc, 2, msg=f"Expected exit 2 for {extra}, got {rc}: {err}")

            # --format e01 with --allow-standard-ro-fallback WITHOUT confirmation -> exit 2
            rc, _, err = _run_cli(
                [
                    "evidence",
                    "acquire",
                    str(ws.root_dir),
                    str(src),
                    "--evidence-id",
                    "EV-FB",
                    "--label",
                    "fb",
                    "--format",
                    "e01",
                    "--allow-standard-ro-fallback",
                ]
            )
            self.assertEqual(rc, 2)
            self.assertIn("--confirm-degraded-source-protection", err)

            # Standalone --confirm-degraded-source-protection without --allow-standard-ro-fallback -> exit 2
            rc, _, _ = _run_cli(
                [
                    "evidence",
                    "acquire",
                    str(ws.root_dir),
                    str(src),
                    "--evidence-id",
                    "EV-FB2",
                    "--label",
                    "fb2",
                    "--format",
                    "e01",
                    "--confirm-degraded-source-protection",
                ]
            )
            self.assertEqual(rc, 2)

    def test_cli_verify_rejects_image_override_for_e01_and_case_recover_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fx = _make_committed_e01_fixture(base, evidence_id="EV-CLI")
            env_patch = {"VESTARA_KEY_STORE": str(fx["workspace"].private_key_store_dir)}
            with mock.patch.dict(os.environ, env_patch):
                # --image override refused for E01 (exit 2)
                rc, _, err = _run_cli(
                    [
                        "evidence",
                        "verify",
                        str(fx["workspace"].root_dir),
                        "EV-CLI",
                        "--image",
                        str(base / "copy.e01"),
                    ]
                )
                self.assertEqual(rc, 2, msg=err)

                # vestara case recover on clean case -> exit 0
                rc, out, err = _run_cli(["case", "recover", str(fx["workspace"].root_dir)])
                self.assertEqual(rc, 0, msg=err)
                parsed = json.loads(out)
                self.assertEqual(parsed["items"][0]["action"], RecoveryAction.NO_ACTION_NEEDED.value)

                # Delete COMMIT_INTENT -> vestara case recover returns exit 7 (INDETERMINATE)
                (fx["workspace"].evidence_dir / commit_intent_filename("EV-CLI")).unlink()
                rc, out, err = _run_cli(["case", "recover", str(fx["workspace"].root_dir)])
                self.assertEqual(rc, 7, msg=err)
                parsed = json.loads(out)
                self.assertEqual(parsed["items"][0]["action"], RecoveryAction.PRESERVED_INDETERMINATE.value)


# ---------------------------------------------------------------------------
# Section 7.1 #8 — Revision 2 Regressions (P1 F-CP2 Staging, P1 Gates 2b/3 Collision, P2 O_DIRECT)
# ---------------------------------------------------------------------------


class TestRevision2Fcp2GatesAndDirectIoRegressions(unittest.TestCase):
    @staticmethod
    def _fake_block_identity(
        source_path: str,
        size_bytes: int,
        *,
        major: int = 7,
        minor: int = 99,
        sector_size: int = 512,
    ) -> SourceIdentitySnapshot:
        return SourceIdentitySnapshot(
            source_path=source_path,
            is_block_device=True,
            st_dev=2048,
            st_ino=9901,
            st_rdev=(major << 8) | minor,
            major=major,
            minor=minor,
            size_bytes=size_bytes,
            logical_sector_size=sector_size,
            physical_sector_size=sector_size,
            geometry_status=GeometryStatus.COMPLETE,
            size_query_errno=None,
            logical_sector_errno=None,
            physical_sector_errno=None,
            geometry_error=None,
            diskseq=42,
            diskseq_status=DiskSeqStatus.AVAILABLE,
            diskseq_errno=None,
            diskseq_error=None,
            assurance_level=IdentityAssuranceLevel.FULL_BLOCK_IDENTITY,
        )

    @staticmethod
    def _fake_block_id_verification(snap: SourceIdentitySnapshot) -> SourceIdentityVerificationResult:
        return SourceIdentityVerificationResult(
            matched=True,
            diskseq_verified=True,
            assurance_level=IdentityAssuranceLevel.FULL_BLOCK_IDENTITY,
            before=snap,
            after=snap,
            mismatches=(),
        )

    @staticmethod
    def _fake_protected_status(kname: str = "loop99") -> DeviceProtectionStatus:
        return DeviceProtectionStatus(
            device_name=kname,
            parent_disk=kname,
            device_ro=True,
            disk_ro=True,
            kernel_evidence_locked=True,
            sysfs_path=f"/sys/block/{kname}/vestara_protected",
        )

    def test_p1_staging_creation_failures_enter_fcp2_and_gate2a_retains_zero_side_effects(self) -> None:
        """Revision 2 P1 #1: Staging directory creation & parent fsync are strictly inside F-CP2,
        while Gate 2a remains pre-Step-4 with zero DB/custody/staging side effects."""
        # 1. Control: Gate 2a failure (before Step 4) -> ZERO DB/custody/staging side effects, F-CP2 NOT called
        with self.subTest(case="gate2a_control_zero_side_effects"), tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws, _, tstore = _init_case(base)
            src = base / "src.img"
            src.write_bytes(b"A" * 65536)
            launcher = base / "launcher"
            launcher.write_bytes(b"FAKE")
            commit_called: list[str] = []
            fcp2_called: list[str] = []
            cfg = E01AcquisitionConfig(
                evidence_id="EV-G2A-CTRL",
                label="g2a-ctrl",
                actor="examiner@vestara",
                launcher_path=str(launcher),
                shim_path=str(launcher),
            )
            with (
                mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
            ):
                with self.assertRaisesRegex(RuntimeError, "simulated Gate 2a abort"):
                    acquire_e01_into_case(
                        ws,
                        src,
                        cfg,
                        trust_store=tstore,
                        _after_lock_before_gate2a_hook=lambda: (_ for _ in ()).throw(
                            RuntimeError("simulated Gate 2a abort")
                        ),
                        _commit_evidence_fn=lambda *a, **k: commit_called.append("commit"),
                        _fcp2_quarantine_fn=lambda *a, **k: fcp2_called.append("q"),
                        _fcp2_failure_db_write_fn=lambda *a, **k: fcp2_called.append("db"),
                    )
            self.assertEqual(fcp2_called, [])
            self.assertEqual(commit_called, [])
            self.assertEqual(ws.list_evidence(), [])
            self.assertFalse((ws.evidence_dir / staging_dir_name("EV-G2A-CTRL")).exists())
            with ws.connect() as conn:
                actions = [r.action for r in CustodyChain(conn).list_entries()]
            self.assertNotIn("EVIDENCE_ACQUISITION_STARTED", actions)
            self.assertNotIn(ACTION_FAILED, actions)

        # 2. Failure during os.mkdir() (ENOSPC, no staging dir) -> enters F-CP2 cleanly
        with self.subTest(case="mkdir_enospc_enters_fcp2"), tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws, kp, tstore = _init_case(base)
            src = base / "src.img"
            src.write_bytes(b"B" * 65536)
            launcher = base / "launcher"
            launcher.write_bytes(b"FAKE")
            eid = "EV-STG-ENOSPC"
            target_stg = staging_dir_name(eid)
            commit_called = []
            real_mkdir = os.mkdir

            def _fail_mkdir(path: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
                if os.path.basename(os.fspath(path)) == target_stg:
                    raise OSError(errno.ENOSPC, "No space left on device")
                if dir_fd is None:
                    real_mkdir(path, mode)
                else:
                    real_mkdir(path, mode, dir_fd=dir_fd)

            cfg = E01AcquisitionConfig(
                evidence_id=eid,
                label="stg-enospc",
                actor="examiner@vestara",
                launcher_path=str(launcher),
                shim_path=str(launcher),
            )
            with (
                mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                mock.patch("vestara.evidence.e01_acquire.os.mkdir", side_effect=_fail_mkdir),
            ):
                with self.assertRaises(OSError) as cm:
                    acquire_e01_into_case(
                        ws,
                        src,
                        cfg,
                        trust_store=tstore,
                        _commit_evidence_fn=lambda *a, **k: commit_called.append("commit"),
                    )
                self.assertEqual(cm.exception.errno, errno.ENOSPC)

            self.assertEqual(commit_called, [])
            self.assertFalse((ws.evidence_dir / target_stg).exists())
            self.assertFalse((ws.evidence_dir / quarantine_dir_name(eid)).exists())
            self.assertEqual(ws.get_evidence(eid).verification_status, "INCOMPLETE_FAILED")
            with ws.connect() as conn:
                chain = CustodyChain(conn)
                actions = [r.action for r in chain.list_entries()]
                self.assertIn("EVIDENCE_ACQUISITION_STARTED", actions)
                self.assertIn(ACTION_FAILED, actions)
                self.assertTrue(chain.verify_chain(trust_store=tstore).valid)
            rec = recover_interrupted_acquisitions(
                ws.root_dir, actor="examiner@vestara", keypair=kp, trusted_key_store=tstore
            )
            self.assertEqual(rec.items, ())

        # 3. Failure during os.mkdir() (FileExistsError with pre-existing non-empty staging) -> F-CP2 quarantines, NEVER deletes!
        with self.subTest(case="mkdir_eexist_nonempty_staging_quarantined"), tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws, _, tstore = _init_case(base)
            src = base / "src.img"
            src.write_bytes(b"C" * 65536)
            launcher = base / "launcher"
            launcher.write_bytes(b"FAKE")
            eid = "EV-STG-EEXIST"
            target_stg = staging_dir_name(eid)
            commit_called = []
            real_mkdir = os.mkdir

            def _eexist_with_data(path: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
                if os.path.basename(os.fspath(path)) == target_stg:
                    stg_dir = ws.evidence_dir / target_stg
                    real_mkdir(stg_dir, 0o700)
                    (stg_dir / f"{eid}.E01").write_bytes(b"RACING-NONEMPTY-STAGING")
                    raise FileExistsError(errno.EEXIST, "File exists", str(stg_dir))
                if dir_fd is None:
                    real_mkdir(path, mode)
                else:
                    real_mkdir(path, mode, dir_fd=dir_fd)

            cfg = E01AcquisitionConfig(
                evidence_id=eid,
                label="stg-eexist",
                actor="examiner@vestara",
                launcher_path=str(launcher),
                shim_path=str(launcher),
            )
            with (
                mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                mock.patch("vestara.evidence.e01_acquire.os.mkdir", side_effect=_eexist_with_data),
            ):
                with self.assertRaises(FileExistsError):
                    acquire_e01_into_case(
                        ws,
                        src,
                        cfg,
                        trust_store=tstore,
                        _commit_evidence_fn=lambda *a, **k: commit_called.append("commit"),
                    )

            self.assertEqual(commit_called, [])
            self.assertFalse((ws.evidence_dir / target_stg).exists())
            q_file = ws.evidence_dir / quarantine_dir_name(eid) / f"{eid}.E01"
            self.assertTrue(q_file.is_file(), msg="Non-empty staging MUST be quarantined, never deleted")
            self.assertEqual(q_file.read_bytes(), b"RACING-NONEMPTY-STAGING")
            self.assertEqual(ws.get_evidence(eid).verification_status, "INCOMPLETE_FAILED")
            with ws.connect() as conn:
                chain = CustodyChain(conn)
                actions = [r.action for r in chain.list_entries()]
                self.assertIn("EVIDENCE_ACQUISITION_STARTED", actions)
                self.assertIn(ACTION_FAILED, actions)
                self.assertTrue(chain.verify_chain(trust_store=tstore).valid)

        # 4 & 5. POSIX-native anchored open failure (one-shot & persistent) and parent dir os.fsync() failure
        if os.name == "posix":
            for persistent in (False, True):
                with (
                    self.subTest(case=f"posix_open_anchored_fail_persistent_{persistent}"),
                    tempfile.TemporaryDirectory() as td,
                ):
                    base = Path(td)
                    ws, _, tstore = _init_case(base)
                    src = base / "src.img"
                    src.write_bytes(b"D" * 65536)
                    launcher = base / "launcher"
                    launcher.write_bytes(b"FAKE")
                    eid = "EV-STG-OPENP" if persistent else "EV-STG-OPEN1"
                    commit_called = []
                    calls = {"n": 0}
                    from vestara.evidence import e01_acquire as _e01_mod
                    real_open_anchored = _e01_mod.open_evidence_dir_anchored_posix

                    def _fail_open_anchored(ev_dir: Path) -> Any:
                        calls["n"] += 1
                        if persistent or calls["n"] == 1:
                            raise OSError(errno.EIO, "anchored open failed")
                        return real_open_anchored(ev_dir)

                    cfg = E01AcquisitionConfig(
                        evidence_id=eid,
                        label="stg-open",
                        actor="examiner@vestara",
                        launcher_path=str(launcher),
                        shim_path=str(launcher),
                    )
                    with (
                        mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                        mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                        mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                        mock.patch("vestara.evidence.e01_acquire.open_evidence_dir_anchored_posix", side_effect=_fail_open_anchored),
                    ):
                        with self.assertRaises(OSError) as cm:
                            acquire_e01_into_case(
                                ws,
                                src,
                                cfg,
                                trust_store=tstore,
                                _commit_evidence_fn=lambda *a, **k: commit_called.append("commit"),
                            )
                        self.assertEqual(cm.exception.errno, errno.EIO)

                    self.assertEqual(commit_called, [])
                    self.assertFalse((ws.evidence_dir / staging_dir_name(eid)).exists())
                    self.assertEqual(ws.get_evidence(eid).verification_status, "INCOMPLETE_FAILED")
                    with ws.connect() as conn:
                        chain = CustodyChain(conn)
                        actions = [r.action for r in chain.list_entries()]
                        self.assertIn("EVIDENCE_ACQUISITION_STARTED", actions)
                        self.assertIn(ACTION_FAILED, actions)
                        self.assertTrue(chain.verify_chain(trust_store=tstore).valid)

            for populate_before_fsync in (False, True):
                with (
                    self.subTest(case=f"posix_fsync_fail_populated_{populate_before_fsync}"),
                    tempfile.TemporaryDirectory() as td,
                ):
                    base = Path(td)
                    ws, _, tstore = _init_case(base)
                    src = base / "src.img"
                    src.write_bytes(b"E" * 65536)
                    launcher = base / "launcher"
                    launcher.write_bytes(b"FAKE")
                    eid = "EV-STG-FSYNCP" if populate_before_fsync else "EV-STG-FSYNCE"
                    stg_path = ws.evidence_dir / staging_dir_name(eid)
                    commit_called = []
                    fsync_tripped = {"done": False}
                    real_fsync = os.fsync

                    def _fail_staging_parent_fsync(fd: int) -> None:
                        if not fsync_tripped["done"] and stg_path.is_dir():
                            fsync_tripped["done"] = True
                            if populate_before_fsync:
                                (stg_path / f"{eid}.E01").write_bytes(b"FSYNC-FAIL-PAYLOAD")
                            raise OSError(errno.EIO, "parent dir fsync failed")
                        real_fsync(fd)

                    cfg = E01AcquisitionConfig(
                        evidence_id=eid,
                        label="stg-fsync",
                        actor="examiner@vestara",
                        launcher_path=str(launcher),
                        shim_path=str(launcher),
                    )
                    with (
                        mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                        mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                        mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                        mock.patch("vestara.evidence.e01_acquire.os.fsync", side_effect=_fail_staging_parent_fsync),
                    ):
                        with self.assertRaises(OSError) as cm:
                            acquire_e01_into_case(
                                ws,
                                src,
                                cfg,
                                trust_store=tstore,
                                _commit_evidence_fn=lambda *a, **k: commit_called.append("commit"),
                            )
                        self.assertEqual(cm.exception.errno, errno.EIO)

                    self.assertTrue(fsync_tripped["done"])
                    self.assertEqual(commit_called, [])
                    self.assertFalse(stg_path.exists())
                    if populate_before_fsync:
                        q_file = ws.evidence_dir / quarantine_dir_name(eid) / f"{eid}.E01"
                        self.assertEqual(q_file.read_bytes(), b"FSYNC-FAIL-PAYLOAD")
                    else:
                        self.assertFalse((ws.evidence_dir / quarantine_dir_name(eid)).exists())
                    self.assertEqual(ws.get_evidence(eid).verification_status, "INCOMPLETE_FAILED")
                    with ws.connect() as conn:
                        chain = CustodyChain(conn)
                        actions = [r.action for r in chain.list_entries()]
                        self.assertIn("EVIDENCE_ACQUISITION_STARTED", actions)
                        self.assertIn(ACTION_FAILED, actions)
                        self.assertTrue(chain.verify_chain(trust_store=tstore).valid)

    def test_p1_gate2b_source_dest_collision_aborts_before_first_source_read(self) -> None:
        """Revision 2 P1 #2 (Gate 2b): source/destination collision after Gate 2a aborts
        at Gate 2b BEFORE reading sector 0 and enters F-CP2 cleanly."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws, _, tstore = _init_case(base)
            src = base / "blk_backing.img"
            src.write_bytes(bytes((i * 11) & 0xFF for i in range(65536)))
            launcher = base / "launcher"
            launcher.write_bytes(b"FAKE")
            eid = "EV-G2B-COLL"

            snap = self._fake_block_identity(str(src), 65536)
            prot = self._fake_protected_status("loop99")
            holder_tags = iter(["g1", "g2a", "g2b", "unexpected_extra"])
            collision_calls: list[str] = []
            writer_inits: list[str] = []
            stream_calls: list[str] = []
            commit_calls: list[str] = []

            def _holder_fn(*_a: Any, **_kw: Any) -> Any:
                return SimpleNamespace(tag=next(holder_tags))

            def _collision_fn(holder_report: Any, _dest: Path, **_kw: Any) -> None:
                collision_calls.append(holder_report.tag)
                if holder_report.tag == "g2b":
                    raise SourceDestinationCollisionError("Gate 2b destination collision")

            cfg = E01AcquisitionConfig(
                evidence_id=eid,
                label="g2b-coll",
                actor="examiner@vestara",
                require_block_protection=True,
                launcher_path=str(launcher),
                shim_path=str(launcher),
            )
            with (
                mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                mock.patch("vestara.evidence.e01_acquire.capture_source_identity", return_value=snap),
                mock.patch("vestara.evidence.e01_acquire._resolve_block_kname_from_major_minor", return_value="loop99"),
                mock.patch("vestara.evidence.e01_acquire.require_device_protected", return_value=prot),
                mock.patch("vestara.evidence.e01_acquire.require_no_active_mounts_or_swap", side_effect=_holder_fn),
                mock.patch("vestara.evidence.e01_acquire.require_no_source_destination_collision", side_effect=_collision_fn),
                mock.patch("vestara.evidence.e01_acquire.require_source_identity_unchanged", return_value=self._fake_block_id_verification(snap)),
                mock.patch("vestara.evidence.e01_acquire.require_source_path_identity_unchanged", return_value=self._fake_block_id_verification(snap)),
                mock.patch("vestara.evidence.e01_acquire.EwfWriter", side_effect=lambda *a, **k: writer_inits.append("init")),
                mock.patch("vestara.evidence.e01_acquire.stream_source_with_error_policy", side_effect=lambda *a, **k: stream_calls.append("stream")),
            ):
                with self.assertRaisesRegex(SourceDestinationCollisionError, "Gate 2b destination collision"):
                    acquire_e01_into_case(
                        ws,
                        src,
                        cfg,
                        trust_store=tstore,
                        _commit_evidence_fn=lambda *a, **k: commit_calls.append("commit"),
                    )

            self.assertEqual(collision_calls, ["g1", "g2a", "g2b"])
            self.assertEqual(writer_inits, [], msg="EwfWriter MUST NOT be opened after Gate 2b collision")
            self.assertEqual(stream_calls, [], msg="Zero source reads may occur after Gate 2b collision")
            self.assertEqual(commit_calls, [])
            self.assertFalse((ws.evidence_dir / staging_dir_name(eid)).exists())
            self.assertFalse((ws.evidence_dir / final_dir_name(eid)).exists())
            self.assertEqual(ws.get_evidence(eid).verification_status, "INCOMPLETE_FAILED")
            with ws.connect() as conn:
                chain = CustodyChain(conn)
                actions = [r.action for r in chain.list_entries()]
                self.assertIn("EVIDENCE_ACQUISITION_STARTED", actions)
                self.assertIn(ACTION_FAILED, actions)
                self.assertTrue(chain.verify_chain(trust_store=tstore).valid)

    def test_p1_gate3_periodic_source_dest_collision_aborts_midstream_into_fcp2(self) -> None:
        """Revision 2 P1 #2 (Gate 3): mid-stream source/destination collision aborts at the
        periodic Gate 3 checkpoint (before Gate 4), quarantines non-empty staging data, and enters F-CP2."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws, _, tstore = _init_case(base)
            media_size = 256 * 1024  # 256 KiB
            src = base / "blk_midstream.img"
            src.write_bytes(bytes((i * 19) & 0xFF for i in range(media_size)))
            launcher = base / "launcher"
            launcher.write_bytes(b"FAKE")
            eid = "EV-G3-COLL"

            snap = self._fake_block_identity(str(src), media_size)
            prot = self._fake_protected_status("loop99")
            holder_tags = iter(["g1", "g2a", "g2b", "g3_1", "g3_2", "g3_3", "g4"])
            collision_calls: list[str] = []
            commit_calls: list[str] = []
            writer_state = {"written": 0, "aborted": False}

            class _PartialFakeWriter:
                def __init__(self, _shim: Any, wcfg: Any) -> None:
                    self._seg = Path(wcfg.base_path + ".E01")
                    self._seg.write_bytes(b"E01-HDR")

                def write_chunk(self, b: bytes) -> None:
                    writer_state["written"] += len(b)
                    with open(self._seg, "ab") as fh:
                        fh.write(b[:64])

                def add_acquiry_error(self, _s: int, _c: int) -> None:
                    pass

                def finalize_and_close(self, _md5: str, _sha1: str) -> Any:
                    raise AssertionError("finalize_and_close MUST NOT run after Gate 3 collision")

                def abort_and_free(self) -> None:
                    writer_state["aborted"] = True

            def _holder_fn(*_a: Any, **_kw: Any) -> Any:
                return SimpleNamespace(tag=next(holder_tags))

            def _collision_fn(holder_report: Any, _dest: Path, **_kw: Any) -> None:
                collision_calls.append(holder_report.tag)
                if holder_report.tag == "g3_2":
                    raise SourceDestinationCollisionError("Gate 3 periodic destination collision")

            # Also exercises window clamping: read_block_bytes (128 KiB) > in_flight_check_interval_bytes (64 KiB)
            cfg = E01AcquisitionConfig(
                evidence_id=eid,
                label="g3-coll",
                actor="examiner@vestara",
                require_block_protection=True,
                read_block_bytes=128 * 1024,
                in_flight_check_interval_bytes=64 * 1024,
                launcher_path=str(launcher),
                shim_path=str(launcher),
            )
            with (
                mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                mock.patch("vestara.evidence.e01_acquire.capture_source_identity", return_value=snap),
                mock.patch("vestara.evidence.e01_acquire._resolve_block_kname_from_major_minor", return_value="loop99"),
                mock.patch("vestara.evidence.e01_acquire.require_device_protected", return_value=prot),
                mock.patch("vestara.evidence.e01_acquire.require_no_active_mounts_or_swap", side_effect=_holder_fn),
                mock.patch("vestara.evidence.e01_acquire.require_no_source_destination_collision", side_effect=_collision_fn),
                mock.patch("vestara.evidence.e01_acquire.require_source_identity_unchanged", return_value=self._fake_block_id_verification(snap)),
                mock.patch("vestara.evidence.e01_acquire.require_source_path_identity_unchanged", return_value=self._fake_block_id_verification(snap)),
                mock.patch("vestara.evidence.e01_acquire.EwfWriter", _PartialFakeWriter),
            ):
                with self.assertRaisesRegex(SourceDestinationCollisionError, "Gate 3 periodic destination collision"):
                    acquire_e01_into_case(
                        ws,
                        src,
                        cfg,
                        trust_store=tstore,
                        _commit_evidence_fn=lambda *a, **k: commit_calls.append("commit"),
                    )

            self.assertEqual(collision_calls, ["g1", "g2a", "g2b", "g3_1", "g3_2"])
            self.assertEqual(writer_state["written"], 128 * 1024, msg="Must abort right at 128 KiB Gate 3 checkpoint")
            self.assertTrue(writer_state["aborted"])
            self.assertEqual(commit_calls, [])
            self.assertFalse((ws.evidence_dir / staging_dir_name(eid)).exists())
            self.assertFalse((ws.evidence_dir / final_dir_name(eid)).exists())
            q_file = ws.evidence_dir / quarantine_dir_name(eid) / f"{eid}.E01"
            self.assertTrue(q_file.is_file(), msg="Non-empty partial staging data MUST be quarantined untouched")
            self.assertGreater(q_file.stat().st_size, 7)
            self.assertEqual(ws.get_evidence(eid).verification_status, "INCOMPLETE_FAILED")
            with ws.connect() as conn:
                chain = CustodyChain(conn)
                actions = [r.action for r in chain.list_entries()]
                self.assertIn("EVIDENCE_ACQUISITION_STARTED", actions)
                self.assertIn(ACTION_FAILED, actions)
                self.assertTrue(chain.verify_chain(trust_store=tstore).valid)

    def test_p2_o_direct_preadv_eopnotsupp_falls_back_to_buffered_and_preserves_eio(self) -> None:
        """Revision 2 P2 #3: O_DIRECT read-time EOPNOTSUPP clears O_DIRECT via fcntl(F_SETFL) and
        completes bit-exact buffered acquisition; genuine EIO is never swallowed by fallback."""
        fake_o_direct = getattr(os, "O_DIRECT", 0x4000)

        # 1. Read-time EOPNOTSUPP on os.preadv() -> clears O_DIRECT and completes bit-exact acquisition
        with self.subTest(case="preadv_eopnotsupp_fallback_succeeds"), tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws, _, tstore = _init_case(base)
            raw = bytes((i * 29 + 5) & 0xFF for i in range(65536))
            backing = base / "dio_backing.img"
            backing.write_bytes(raw)
            launcher = base / "launcher"
            launcher.write_bytes(b"FAKE")
            eid = "EV-DIO-FB"
            dev_path = "/dev/fake_dio0"

            snap = self._fake_block_identity(dev_path, len(raw))
            prot = self._fake_protected_status("fake_dio0")
            captured_stream = bytearray()
            open_calls: list[int] = []
            preadv_calls: list[tuple[int, int]] = []
            setfl_calls: list[int] = []
            tracked_src_fd: dict[str, int | None] = {"fd": None}
            real_open = os.open

            def _fake_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                if os.fspath(path) == dev_path:
                    open_calls.append(flags)
                    fd = real_open(str(backing), os.O_RDONLY | getattr(os, "O_BINARY", 0))
                    tracked_src_fd["fd"] = fd
                    return fd
                return real_open(path, flags, *args, **kwargs)

            def _fake_preadv(fd: int, buffers: Any, offset: int) -> int:
                preadv_calls.append((fd, offset))
                raise OSError(errno.EOPNOTSUPP, "Operation not supported")

            from vestara.evidence import e01_acquire as _e01_mod
            real_fcntl_mod = _e01_mod.fcntl
            real_fcntl_fn = real_fcntl_mod.fcntl if real_fcntl_mod is not None else None
            f_getfl = getattr(real_fcntl_mod, "F_GETFL", 3) if real_fcntl_mod is not None else 3
            f_setfl = getattr(real_fcntl_mod, "F_SETFL", 4) if real_fcntl_mod is not None else 4

            def _fake_fcntl(fd: int, cmd: int, *args: Any) -> Any:
                if fd == tracked_src_fd["fd"]:
                    if cmd == f_getfl:
                        return fake_o_direct
                    if cmd == f_setfl:
                        setfl_calls.append(int(args[0]))
                        return 0
                assert real_fcntl_fn is not None
                return real_fcntl_fn(fd, cmd, *args)

            class _CapturingWriter:
                def __init__(self, _shim: Any, wcfg: Any) -> None:
                    self._wcfg = wcfg

                def write_chunk(self, b: bytes) -> None:
                    captured_stream.extend(b)

                def add_acquiry_error(self, _s: int, _c: int) -> None:
                    pass

                def finalize_and_close(self, md5_hex: str, sha1_hex: str) -> Any:
                    Path(self._wcfg.base_path + ".E01").write_bytes(b"DIO-FALLBACK-SEG")
                    return SimpleNamespace(
                        bytes_written=len(captured_stream),
                        effective_max_segment_bytes=self._wcfg.max_segment_bytes,
                        error_ranges_written=0,
                        stored_md5_hex=md5_hex,
                        stored_sha1_hex=sha1_hex,
                    )

                def abort_and_free(self) -> None:
                    pass

            def _fake_verify(**kw: Any) -> IsolatedVerificationResult:
                v1 = _compute_v1(raw, sector_size=512, bad_sector_ranges=())
                return IsolatedVerificationResult(
                    evidence_id=kw["evidence_id"],
                    isolation_mode="MODE_1_PRIVILEGED_MOUNTNS",
                    production_grade_immutability=True,
                    snapshot_authenticated_pre_parse=True,
                    post_parse_snapshot_rehash_performed=True,
                    post_parse_snapshot_rehash_matched=True,
                    concurrent_evidence_mutation_detected=False,
                    concurrent_mutation_flag=None,
                    concurrent_mutation_details=(),
                    segment_filenames=(f"{eid}.E01",),
                    media_size_bytes=len(raw),
                    total_bytes_read=len(raw),
                    bytes_per_sector=512,
                    sectors_per_chunk=64,
                    max_segment_bytes=DEFAULT_SEGMENT_BYTES,
                    ewf_format=6,
                    compression_level=1,
                    compression_flags=0,
                    stored_md5_hex=kw["expected_md5_hex"],
                    stored_sha1_hex=kw["expected_sha1_hex"],
                    computed_acquired_sha256=kw["expected_acquired_sha256"],
                    computed_acquired_blake2b=kw["expected_acquired_blake2b"],
                    computed_md5_hex=kw["expected_md5_hex"],
                    computed_sha1_hex=kw["expected_sha1_hex"],
                    bad_sector_ranges=(),
                    readable_extents_v1=v1,
                    headers={},
                    libewf_version="20140816",
                    worker_security_attestation={},
                    stderr_preview="",
                )

            cfg = E01AcquisitionConfig(
                evidence_id=eid,
                label="dio-fb",
                actor="examiner@vestara",
                launcher_path=str(launcher),
                shim_path=str(launcher),
            )
            fcntl_ctx = (
                mock.patch.object(real_fcntl_mod, "fcntl", side_effect=_fake_fcntl)
                if real_fcntl_mod is not None
                else mock.patch(
                    "vestara.evidence.e01_acquire.fcntl",
                    SimpleNamespace(F_GETFL=f_getfl, F_SETFL=f_setfl, fcntl=_fake_fcntl),
                )
            )
            with (
                fcntl_ctx,
                mock.patch.object(os, "O_DIRECT", fake_o_direct, create=True),
                mock.patch.object(os, "preadv", side_effect=_fake_preadv, create=True),
                mock.patch("vestara.evidence.e01_acquire.os.open", side_effect=_fake_os_open),
                mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                mock.patch("vestara.evidence.e01_acquire.capture_source_identity", return_value=snap),
                mock.patch("vestara.evidence.e01_acquire._resolve_block_kname_from_major_minor", return_value="fake_dio0"),
                mock.patch("vestara.evidence.e01_acquire.require_device_protected", return_value=prot),
                mock.patch("vestara.evidence.e01_acquire.require_no_active_mounts_or_swap", return_value=SimpleNamespace(tag="ok")),
                mock.patch("vestara.evidence.e01_acquire.require_no_source_destination_collision"),
                mock.patch("vestara.evidence.e01_acquire.require_source_identity_unchanged", return_value=self._fake_block_id_verification(snap)),
                mock.patch("vestara.evidence.e01_acquire.require_source_path_identity_unchanged", return_value=self._fake_block_id_verification(snap)),
                mock.patch("vestara.evidence.e01_acquire.EwfWriter", _CapturingWriter),
            ):
                acq = acquire_e01_into_case(
                    ws,
                    dev_path,
                    cfg,
                    trust_store=tstore,
                    _verify_snapshot_fn=_fake_verify,
                )

            self.assertEqual(len(open_calls), 1)
            self.assertNotEqual(open_calls[0] & fake_o_direct, 0, msg="Initial open must request O_DIRECT")
            self.assertEqual(len(preadv_calls), 1, msg="preadv should fail once then disable O_DIRECT")
            self.assertEqual(len(setfl_calls), 1)
            self.assertEqual(setfl_calls[0] & fake_o_direct, 0, msg="F_SETFL must clear O_DIRECT")
            self.assertEqual(bytes(captured_stream), raw)
            self.assertEqual(acq.commit_result.outcome, CommitOutcome.COMMITTED)
            self.assertEqual(acq.evidence_record.acquired_stream_sha256, hashlib.sha256(raw).hexdigest())
            self.assertEqual(
                acq.evidence_record.acquired_stream_blake2b,
                hashlib.blake2b(raw, digest_size=32).hexdigest(),
            )
            self.assertEqual(
                acq.evidence_record.readable_extents_sha256,
                _compute_v1(raw).readable_extents_sha256,
            )
            with ws.connect() as conn:
                row = conn.execute(
                    "SELECT source_metadata_json FROM evidence_items WHERE evidence_id = ?",
                    (eid,),
                ).fetchone()
                self.assertIsNotNone(row)
                src_meta = json.loads(row["source_metadata_json"])
            self.assertFalse(src_meta["source_direct_io_used"])

        # 2. Control: genuine EIO from os.preadv() is NOT swallowed by O_DIRECT fallback -> fails closed into F-CP2
        with self.subTest(case="preadv_eio_not_swallowed_by_o_direct_fallback"), tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws, _, tstore = _init_case(base)
            raw = b"Z" * 65536
            backing = base / "dio_eio.img"
            backing.write_bytes(raw)
            launcher = base / "launcher"
            launcher.write_bytes(b"FAKE")
            eid = "EV-DIO-EIO"
            dev_path = "/dev/fake_dio_eio0"

            snap = self._fake_block_identity(dev_path, len(raw))
            prot = self._fake_protected_status("fake_dio_eio0")
            setfl_calls = []
            commit_calls: list[str] = []
            tracked_src_fd = {"fd": None}
            real_open = os.open

            def _fake_os_open_eio(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                if os.fspath(path) == dev_path:
                    fd = real_open(str(backing), os.O_RDONLY | getattr(os, "O_BINARY", 0))
                    tracked_src_fd["fd"] = fd
                    return fd
                return real_open(path, flags, *args, **kwargs)

            def _fake_preadv_eio(_fd: int, _buffers: Any, _offset: int) -> int:
                raise OSError(errno.EIO, "Input/output error")

            from vestara.evidence import e01_acquire as _e01_mod
            real_fcntl_mod = _e01_mod.fcntl
            real_fcntl_fn = real_fcntl_mod.fcntl if real_fcntl_mod is not None else None
            f_getfl = getattr(real_fcntl_mod, "F_GETFL", 3) if real_fcntl_mod is not None else 3
            f_setfl = getattr(real_fcntl_mod, "F_SETFL", 4) if real_fcntl_mod is not None else 4

            def _fake_fcntl_eio(fd: int, cmd: int, *args: Any) -> Any:
                if fd == tracked_src_fd["fd"] and cmd == f_setfl:
                    setfl_calls.append(int(args[0]))
                    return 0
                if fd == tracked_src_fd["fd"] and cmd == f_getfl:
                    return fake_o_direct
                assert real_fcntl_fn is not None
                return real_fcntl_fn(fd, cmd, *args)

            class _StubWriter:
                def __init__(self, _shim: Any, _wcfg: Any) -> None:
                    pass

                def write_chunk(self, _b: bytes) -> None:
                    pass

                def abort_and_free(self) -> None:
                    pass

            cfg = E01AcquisitionConfig(
                evidence_id=eid,
                label="dio-eio",
                actor="examiner@vestara",
                error_policy="abort",
                launcher_path=str(launcher),
                shim_path=str(launcher),
            )
            fcntl_ctx = (
                mock.patch.object(real_fcntl_mod, "fcntl", side_effect=_fake_fcntl_eio)
                if real_fcntl_mod is not None
                else mock.patch(
                    "vestara.evidence.e01_acquire.fcntl",
                    SimpleNamespace(F_GETFL=f_getfl, F_SETFL=f_setfl, fcntl=_fake_fcntl_eio),
                )
            )
            with (
                fcntl_ctx,
                mock.patch.object(os, "O_DIRECT", fake_o_direct, create=True),
                mock.patch.object(os, "preadv", side_effect=_fake_preadv_eio, create=True),
                mock.patch("vestara.evidence.e01_acquire.os.open", side_effect=_fake_os_open_eio),
                mock.patch("vestara.evidence.e01_acquire.resolve_isolation_mode", return_value=("M", True, "m")),
                mock.patch("vestara.evidence.e01_acquire.load_ewf_shim", return_value=SimpleNamespace(libewf_version="20140816")),
                mock.patch("vestara.evidence.e01_acquire.check_acquisition_and_scratch_capacity", return_value=(SimpleNamespace(to_dict=lambda: {}), True)),
                mock.patch("vestara.evidence.e01_acquire.capture_source_identity", return_value=snap),
                mock.patch("vestara.evidence.e01_acquire._resolve_block_kname_from_major_minor", return_value="fake_dio_eio0"),
                mock.patch("vestara.evidence.e01_acquire.require_device_protected", return_value=prot),
                mock.patch("vestara.evidence.e01_acquire.require_no_active_mounts_or_swap", return_value=SimpleNamespace(tag="ok")),
                mock.patch("vestara.evidence.e01_acquire.require_no_source_destination_collision"),
                mock.patch("vestara.evidence.e01_acquire.require_source_identity_unchanged", return_value=self._fake_block_id_verification(snap)),
                mock.patch("vestara.evidence.e01_acquire.require_source_path_identity_unchanged", return_value=self._fake_block_id_verification(snap)),
                mock.patch("vestara.evidence.e01_acquire.EwfWriter", _StubWriter),
            ):
                with self.assertRaises(SourceReadError):
                    acquire_e01_into_case(
                        ws,
                        dev_path,
                        cfg,
                        trust_store=tstore,
                        _commit_evidence_fn=lambda *a, **k: commit_calls.append("commit"),
                    )

            self.assertEqual(setfl_calls, [], msg="Genuine EIO MUST NOT clear O_DIRECT or fall back")
            self.assertEqual(commit_calls, [])
            self.assertEqual(ws.get_evidence(eid).verification_status, "INCOMPLETE_FAILED")
            with ws.connect() as conn:
                chain = CustodyChain(conn)
                actions = [r.action for r in chain.list_entries()]
                self.assertIn("EVIDENCE_ACQUISITION_STARTED", actions)
                self.assertIn(ACTION_FAILED, actions)
                self.assertTrue(chain.verify_chain(trust_store=tstore).valid)


# ---------------------------------------------------------------------------
# Section 7.1 #9 — Revision 3 Regressions (P1 In-Tx Immutable Baseline Revalidation & P2 Segment Identity)
# ---------------------------------------------------------------------------


class TestRevision3AuditImmutableRevalidationAndSegmentIdentity(unittest.TestCase):
    @staticmethod
    def _external_sqlite_exec(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> None:
        """Simulate a non-cooperating external SQLite writer ignoring CaseLifecycleLock."""
        ext = sqlite3.connect(str(db_path), isolation_level=None)
        try:
            ext.execute("BEGIN IMMEDIATE;")
            ext.execute(sql, params)
            ext.execute("COMMIT;")
        finally:
            ext.close()

    @staticmethod
    def _fresh_ro_inspect(db_path: Path, evidence_id: str) -> dict[str, Any]:
        """Inspect durable SQLite state strictly via a fresh read-only connection."""
        uri = db_path.resolve().as_uri() + "?mode=ro"
        ro = sqlite3.connect(uri, uri=True, isolation_level=None)
        ro.row_factory = sqlite3.Row
        try:
            item = ro.execute(
                "SELECT verified_at, verification_status, label, sha256 FROM evidence_items "
                "WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            segs = ro.execute(
                "SELECT segment_index, segment_filename, sha256, verification_status "
                "FROM evidence_segments WHERE evidence_id = ? ORDER BY segment_index ASC",
                (evidence_id,),
            ).fetchall()
            cust_cnt = int(ro.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0])
            cp_cnt = int(ro.execute("SELECT COUNT(*) FROM custody_checkpoints").fetchone()[0])
            actions = [
                str(r["action"])
                for r in ro.execute("SELECT action FROM custody_journal ORDER BY seq ASC").fetchall()
            ]
            return {
                "item": dict(item) if item is not None else None,
                "segs": [dict(r) for r in segs],
                "custody_count": cust_cnt,
                "checkpoint_count": cp_cnt,
                "actions": actions,
            }
        finally:
            ro.close()

    def test_p1_immutable_evidence_items_modification_between_stage2b_and_audit_returns_indeterminate(
        self,
    ) -> None:
        """Revision 3 P1: External SQLite writer mutating an immutable `evidence_items` field
        between Stage 2b and audit persistence MUST NOT produce CONFIRMED_COMMITTED (neither
        verification-success nor container-tamper) and MUST return INDETERMINATE with zero DB mutation."""
        for timing in ("after_stage2b_during_verify", "before_begin_immediate"):
            for scenario in ("verify_pass", "container_tamper"):
                with (
                    self.subTest(timing=timing, scenario=scenario),
                    tempfile.TemporaryDirectory() as td,
                ):
                    eid = "EV-R3-ITEM"
                    fx = _make_committed_e01_fixture(Path(td), evidence_id=eid, segment_count=2)
                    db_path = fx["workspace"].db_path
                    before_db = self._fresh_ro_inspect(db_path, eid)

                    def _corrupt_item() -> None:
                        self._external_sqlite_exec(
                            db_path,
                            "UPDATE evidence_items SET label = ? WHERE evidence_id = ?",
                            ("EXTERNALLY-TAMPERED-LABEL", eid),
                        )

                    iso_obj = (
                        fx["make_iso_result"]()
                        if scenario == "verify_pass"
                        else fx["make_iso_result"](computed_acquired_sha256="0" * 64)
                    )

                    def _iso_fn(**_kw: Any) -> IsolatedVerificationResult:
                        if timing == "after_stage2b_during_verify":
                            _corrupt_item()
                        return iso_obj

                    hooks: dict[str, Any] = {}
                    if timing == "before_begin_immediate":
                        hooks["before_begin_immediate"] = lambda _c: _corrupt_item()

                    rep = verify_e01_evidence(
                        fx["workspace"],
                        eid,
                        "examiner@vestara",
                        trust_store=fx["trust_store"],
                        _verify_snapshot_fn=_iso_fn,
                        _audit_hooks=hooks,
                    )

                    self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
                    self.assertEqual(rep.exit_code, 7)
                    self.assertFalse(rep.passed)
                    self.assertNotEqual(rep.audit_persistence, AuditPersistenceOutcome.CONFIRMED_COMMITTED)
                    self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NO_WRITE_ATTEMPTED)
                    self.assertFalse(rep.custody_mutated)
                    self.assertFalse(rep.tamper_recorded_in_custody)
                    self.assertIsNone(rep.custody_seq)

                    # Fresh read-only SQLite inspection proves zero audit write occurred
                    after_db = self._fresh_ro_inspect(db_path, eid)
                    self.assertEqual(after_db["custody_count"], before_db["custody_count"])
                    self.assertEqual(after_db["checkpoint_count"], before_db["checkpoint_count"])
                    self.assertEqual(after_db["actions"], before_db["actions"])
                    self.assertEqual(after_db["item"]["label"], "EXTERNALLY-TAMPERED-LABEL")
                    self.assertEqual(
                        after_db["item"]["verification_status"],
                        before_db["item"]["verification_status"],
                    )
                    self.assertEqual(after_db["item"]["verified_at"], before_db["item"]["verified_at"])
                    self.assertEqual(
                        [s["verification_status"] for s in after_db["segs"]],
                        [s["verification_status"] for s in before_db["segs"]],
                    )
                    rec = reconcile_commit_state(fx["workspace"].root_dir, eid, fx["trust_store"])
                    self.assertEqual(rec.outcome, CommitOutcome.INDETERMINATE)

    def test_p1_immutable_evidence_segments_modification_between_stage2b_and_audit_returns_indeterminate(
        self,
    ) -> None:
        """Revision 3 P1: External SQLite writer mutating an immutable `evidence_segments` field
        between Stage 2b and audit persistence MUST abort inside BEGIN IMMEDIATE with zero DB mutation."""
        for timing in ("after_stage2b_during_verify", "before_begin_immediate"):
            with self.subTest(timing=timing), tempfile.TemporaryDirectory() as td:
                eid = "EV-R3-SEGMOD"
                fx = _make_committed_e01_fixture(Path(td), evidence_id=eid, segment_count=2)
                db_path = fx["workspace"].db_path
                before_db = self._fresh_ro_inspect(db_path, eid)

                def _corrupt_seg() -> None:
                    self._external_sqlite_exec(
                        db_path,
                        "UPDATE evidence_segments SET sha256 = ? WHERE evidence_id = ? AND segment_index = 2",
                        ("e" * 64, eid),
                    )

                def _iso_fn(**_kw: Any) -> IsolatedVerificationResult:
                    if timing == "after_stage2b_during_verify":
                        _corrupt_seg()
                    return fx["make_iso_result"]()

                hooks: dict[str, Any] = {}
                if timing == "before_begin_immediate":
                    hooks["before_begin_immediate"] = lambda _c: _corrupt_seg()

                rep = verify_e01_evidence(
                    fx["workspace"],
                    eid,
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=_iso_fn,
                    _audit_hooks=hooks,
                )

                self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
                self.assertEqual(rep.exit_code, 7)
                self.assertFalse(rep.passed)
                self.assertNotEqual(rep.audit_persistence, AuditPersistenceOutcome.CONFIRMED_COMMITTED)
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NO_WRITE_ATTEMPTED)
                self.assertFalse(rep.custody_mutated)

                after_db = self._fresh_ro_inspect(db_path, eid)
                self.assertEqual(after_db["custody_count"], before_db["custody_count"])
                self.assertEqual(after_db["checkpoint_count"], before_db["checkpoint_count"])
                self.assertEqual(
                    after_db["item"]["verification_status"],
                    before_db["item"]["verification_status"],
                )
                self.assertEqual(after_db["segs"][1]["sha256"], "e" * 64)
                self.assertEqual(
                    [s["verification_status"] for s in after_db["segs"]],
                    [s["verification_status"] for s in before_db["segs"]],
                )
                rec = reconcile_commit_state(fx["workspace"].root_dir, eid, fx["trust_store"])
                self.assertEqual(rec.outcome, CommitOutcome.INDETERMINATE)

    def test_p1_segment_deletion_or_insertion_between_stage2b_and_audit_returns_indeterminate(
        self,
    ) -> None:
        """Revision 3 P1: Deleting or inserting an `evidence_segments` row between Stage 2b and
        audit persistence MUST abort inside BEGIN IMMEDIATE and return INDETERMINATE with zero DB mutation."""
        for mutation in ("delete_segment", "insert_extra_segment"):
            for timing in ("after_stage2b_during_verify", "before_begin_immediate"):
                with (
                    self.subTest(mutation=mutation, timing=timing),
                    tempfile.TemporaryDirectory() as td,
                ):
                    eid = "EV-R3-SEGCNT"
                    fx = _make_committed_e01_fixture(Path(td), evidence_id=eid, segment_count=2)
                    db_path = fx["workspace"].db_path
                    before_db = self._fresh_ro_inspect(db_path, eid)

                    def _mutate_segments() -> None:
                        if mutation == "delete_segment":
                            self._external_sqlite_exec(
                                db_path,
                                "DELETE FROM evidence_segments WHERE evidence_id = ? AND segment_index = 2",
                                (eid,),
                            )
                        else:
                            self._external_sqlite_exec(
                                db_path,
                                """
                                INSERT INTO evidence_segments (
                                    evidence_id, segment_index, segment_filename, segment_relpath,
                                    size_bytes, sha256, blake2b, provenance_source, verification_status
                                ) VALUES (?, 3, ?, ?, 1024, ?, ?, ?, ?)
                                """,
                                (
                                    eid,
                                    f"{eid}.E03",
                                    f"evidence/{eid}.e01/{eid}.E03",
                                    "a" * 64,
                                    "b" * 64,
                                    PROVENANCE_ACQUISITION_SIGNED,
                                    before_db["item"]["verification_status"],
                                ),
                            )

                    def _iso_fn(**_kw: Any) -> IsolatedVerificationResult:
                        if timing == "after_stage2b_during_verify":
                            _mutate_segments()
                        return fx["make_iso_result"]()

                    hooks: dict[str, Any] = {}
                    if timing == "before_begin_immediate":
                        hooks["before_begin_immediate"] = lambda _c: _mutate_segments()

                    rep = verify_e01_evidence(
                        fx["workspace"],
                        eid,
                        "examiner@vestara",
                        trust_store=fx["trust_store"],
                        _verify_snapshot_fn=_iso_fn,
                        _audit_hooks=hooks,
                    )

                    self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
                    self.assertEqual(rep.exit_code, 7)
                    self.assertFalse(rep.passed)
                    self.assertNotEqual(rep.audit_persistence, AuditPersistenceOutcome.CONFIRMED_COMMITTED)
                    self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NO_WRITE_ATTEMPTED)
                    self.assertFalse(rep.custody_mutated)

                    after_db = self._fresh_ro_inspect(db_path, eid)
                    self.assertEqual(after_db["custody_count"], before_db["custody_count"])
                    self.assertEqual(after_db["checkpoint_count"], before_db["checkpoint_count"])
                    self.assertEqual(
                        after_db["item"]["verification_status"],
                        before_db["item"]["verification_status"],
                    )
                    expected_len = 1 if mutation == "delete_segment" else 3
                    self.assertEqual(len(after_db["segs"]), expected_len)
                    self.assertTrue(
                        all(
                            s["verification_status"] == before_db["item"]["verification_status"]
                            for s in after_db["segs"]
                        )
                    )
                    rec = reconcile_commit_state(fx["workspace"].root_dir, eid, fx["trust_store"])
                    self.assertEqual(rec.outcome, CommitOutcome.INDETERMINATE)

    def test_p1_segment_index_alteration_same_row_count_between_stage2b_and_audit_returns_indeterminate(
        self,
    ) -> None:
        """Revision 3 P1: Altering `segment_index` while retaining the exact same row count between
        Stage 2b and audit persistence MUST be rejected inside BEGIN IMMEDIATE without mutating DB."""
        for timing in ("after_stage2b_during_verify", "before_begin_immediate"):
            with self.subTest(timing=timing), tempfile.TemporaryDirectory() as td:
                eid = "EV-R3-SEGIDX"
                fx = _make_committed_e01_fixture(Path(td), evidence_id=eid, segment_count=2)
                db_path = fx["workspace"].db_path
                before_db = self._fresh_ro_inspect(db_path, eid)

                def _alter_seg_index() -> None:
                    self._external_sqlite_exec(
                        db_path,
                        "UPDATE evidence_segments SET segment_index = 99 WHERE evidence_id = ? AND segment_index = 2",
                        (eid,),
                    )

                def _iso_fn(**_kw: Any) -> IsolatedVerificationResult:
                    if timing == "after_stage2b_during_verify":
                        _alter_seg_index()
                    return fx["make_iso_result"]()

                hooks: dict[str, Any] = {}
                if timing == "before_begin_immediate":
                    hooks["before_begin_immediate"] = lambda _c: _alter_seg_index()

                rep = verify_e01_evidence(
                    fx["workspace"],
                    eid,
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=_iso_fn,
                    _audit_hooks=hooks,
                )

                self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
                self.assertEqual(rep.exit_code, 7)
                self.assertFalse(rep.passed)
                self.assertNotEqual(rep.audit_persistence, AuditPersistenceOutcome.CONFIRMED_COMMITTED)
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NO_WRITE_ATTEMPTED)
                self.assertFalse(rep.custody_mutated)

                after_db = self._fresh_ro_inspect(db_path, eid)
                self.assertEqual(len(after_db["segs"]), 2)
                self.assertEqual([s["segment_index"] for s in after_db["segs"]], [1, 99])
                self.assertEqual(after_db["custody_count"], before_db["custody_count"])
                self.assertEqual(after_db["checkpoint_count"], before_db["checkpoint_count"])
                self.assertEqual(
                    after_db["item"]["verification_status"],
                    before_db["item"]["verification_status"],
                )
                rec = reconcile_commit_state(fx["workspace"].root_dir, eid, fx["trust_store"])
                self.assertEqual(rec.outcome, CommitOutcome.INDETERMINATE)

    def test_p2_post_write_classification_rejects_altered_segment_index_with_same_row_count(
        self,
    ) -> None:
        """Revision 3 P2: Targeted test for post-write `rows_match_updated` classification.
        Even when row count is unchanged and every segment row has `verification_status == new_status`,
        an altered `segment_index` sequence MUST fail `rows_match_updated` and classify as
        INDETERMINATE_AUDIT_COMMIT (exit 7) rather than CONFIRMED_COMMITTED."""
        from vestara.evidence import e01_verify as _e01_verify_mod

        for isolate_rows_check in (False, True):
            with (
                self.subTest(isolate_rows_check=isolate_rows_check),
                tempfile.TemporaryDirectory() as td,
            ):
                eid = "EV-R3-P2IDX"
                fx = _make_committed_e01_fixture(Path(td), evidence_id=eid, segment_count=2)
                db_path = fx["workspace"].db_path

                def _ambiguous_commit_then_alter_seg_index(conn: sqlite3.Connection) -> None:
                    # Commit audit transaction cleanly, then simulate a concurrent external SQLite
                    # writer altering segment_index 2 -> 99 (retaining row count == 2 and
                    # verification_status == 'VERIFIED_OK') before COMMIT error surfaces.
                    conn.execute("COMMIT;")
                    self._external_sqlite_exec(
                        db_path,
                        "UPDATE evidence_segments SET segment_index = 99 WHERE evidence_id = ? AND segment_index = 2",
                        (eid,),
                    )
                    raise sqlite3.OperationalError("simulated ambiguous COMMIT I/O error")

                # When isolate_rows_check=True, keep Stage 2b & in-tx real, but return intent_ok=True
                # during the final ro_post call to prove `seg_identity_matches_updated` independently
                # blocks CONFIRMED_COMMITTED in `rows_match_updated`!
                real_validator = _e01_verify_mod._validate_authoritative_intent_and_immutable_records
                call_counter = {"n": 0}

                def _wrapped_validator(*args: Any, **kwargs: Any) -> Any:
                    call_counter["n"] += 1
                    res = real_validator(*args, **kwargs)
                    if isolate_rows_check and call_counter["n"] >= 3:
                        return _e01_verify_mod._AuthoritativeBaselineCheck(
                            intent_ok=True,
                            intent_error="",
                            immutable_mismatches=(),
                            exp_ev=res.exp_ev,
                            exp_segs=res.exp_segs,
                            auth_details=res.auth_details,
                        )
                    return res

                with mock.patch.object(
                    _e01_verify_mod,
                    "_validate_authoritative_intent_and_immutable_records",
                    side_effect=_wrapped_validator,
                ):
                    rep = verify_e01_evidence(
                        fx["workspace"],
                        eid,
                        "examiner@vestara",
                        trust_store=fx["trust_store"],
                        _verify_snapshot_fn=lambda **_kw: fx["make_iso_result"](),
                        _audit_hooks={"commit_fn": _ambiguous_commit_then_alter_seg_index},
                    )

                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT)
                self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
                self.assertEqual(rep.exit_code, 7)
                self.assertFalse(rep.passed)
                self.assertTrue(
                    any("seg_identity_match=False" in d for d in rep.diagnostics),
                    msg=f"Expected seg_identity_match=False in diagnostics, got {rep.diagnostics!r}",
                )
                # Fresh read-only SQLite inspection confirms altered segment index state
                after_db = self._fresh_ro_inspect(db_path, eid)
                self.assertEqual(len(after_db["segs"]), 2)
                self.assertEqual([s["segment_index"] for s in after_db["segs"]], [1, 99])
                self.assertTrue(all(s["verification_status"] == "VERIFIED_OK" for s in after_db["segs"]))


# ---------------------------------------------------------------------------
# Section 7.1 #10 — Revision 4 Regressions (Pre-Existing Stage 2b Immutable Corruption -> INDETERMINATE)
# ---------------------------------------------------------------------------


class TestRevision4PreExistingImmutableCorruptionZeroMutation(unittest.TestCase):
    def _assert_direct_audit_persist_also_refuses(
        self,
        fx: dict[str, Any],
        eid: str,
        before_db: dict[str, Any],
    ) -> None:
        """Prove _persist_verify_audit_durable() itself unconditionally enforces
        canonical_live_imm == () inside BEGIN IMMEDIATE (both pass & tamper actions)."""
        from vestara.evidence import e01_verify as _e01_verify_mod

        ev_rec = fx["workspace"].get_evidence(eid)
        hres = fx["hash_result"]
        ts = utc_now_iso()
        tamp_mismatches = canonicalize_verify_mismatches(
            [
                {
                    "category": "SQLITE_CUSTODY_MISMATCH",
                    "subject": "evidence_items.label",
                    "detail": "pre-existing corruption",
                }
            ]
        )
        for action, status, passed_flag, mm in (
            (ACTION_VERIFY_PASS, "VERIFIED_OK", True, []),
            (ACTION_VERIFY_TAMPER_DETECTED, "TAMPER_DETECTED", False, tamp_mismatches),
        ):
            details = {
                "schema_version": VERIFY_AUDIT_SCHEMA_VERSION,
                "evidence_id": eid,
                "verified_at": ts,
                "authenticated_custody": True,
                "expected_acquired_stream_sha256": hres.acquired_stream_sha256,
                "expected_acquired_stream_blake2b": hres.acquired_stream_blake2b,
                "expected_readable_extents_sha256": fx["v1"].readable_extents_sha256,
                "expected_bad_sector_count": 0,
                "segment_count": ev_rec.segment_count,
                "concurrent_evidence_mutation_detected": False,
                "passed": passed_flag,
                "verification_status": status,
                "mismatches": mm,
            }
            res = _e01_verify_mod._persist_verify_audit_durable(
                workspace=fx["workspace"],
                evidence_id=eid,
                actor="examiner@vestara",
                action=action,
                new_status=status,
                verified_at=ts,
                details=details,
                trusted_pubkey=None,
                trust_store=fx["trust_store"],
                expected_acquired_sha256=hres.acquired_stream_sha256,
                expected_acquired_blake2b=hres.acquired_stream_blake2b,
                expected_readable_extents_sha256=fx["v1"].readable_extents_sha256,
                expected_bad_sector_count=0,
                expected_segment_count=ev_rec.segment_count,
            )
            self.assertTrue(res.immutable_baseline_corrupted)
            self.assertEqual(res.persistence, AuditPersistenceOutcome.NO_WRITE_ATTEMPTED)
            self.assertIsNone(res.custody_seq)
            self.assertGreaterEqual(len(res.immutable_mismatches), 1)
            after_direct = TestRevision3AuditImmutableRevalidationAndSegmentIdentity._fresh_ro_inspect(
                fx["workspace"].db_path, eid
            )
            self.assertEqual(after_direct, before_db)

    def test_r4_p1_preexisting_immutable_evidence_items_modification_returns_indeterminate_zero_mutation(
        self,
    ) -> None:
        """Revision 4 P1: Pre-existing immutable `evidence_items` corruption (before Stage 2b)
        MUST return INDETERMINATE_RECOVERY_REQUIRED (exit 7) with zero DB/custody/checkpoint
        writes, preserved mismatch details, and INDETERMINATE reconciliation."""
        for col, bad_val in (
            ("label", "PREEXISTING-CORRUPT-LABEL"),
            ("acquired_stream_sha256", "0" * 64),
        ):
            with self.subTest(column=col), tempfile.TemporaryDirectory() as td:
                eid = "EV-R4-PREITEM"
                fx = _make_committed_e01_fixture(Path(td), evidence_id=eid, segment_count=2)
                db_path = fx["workspace"].db_path
                TestRevision3AuditImmutableRevalidationAndSegmentIdentity._external_sqlite_exec(
                    db_path,
                    f"UPDATE evidence_items SET {col} = ? WHERE evidence_id = ?",
                    (bad_val, eid),
                )
                before_db = TestRevision3AuditImmutableRevalidationAndSegmentIdentity._fresh_ro_inspect(
                    db_path, eid
                )

                rep = verify_e01_evidence(
                    fx["workspace"],
                    eid,
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(
                        AssertionError("Pre-existing Stage 2b corruption must not access evidence files")
                    ),
                )

                self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
                self.assertEqual(rep.exit_code, 7)
                self.assertFalse(rep.passed)
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NOT_APPLICABLE)
                self.assertFalse(rep.custody_mutated)
                self.assertFalse(rep.tamper_recorded_in_custody)
                self.assertIsNone(rep.custody_seq)
                self.assertTrue(
                    any(
                        m["category"] == "SQLITE_CUSTODY_MISMATCH"
                        and m["subject"] == f"evidence_items.{col}"
                        for m in rep.mismatches
                    ),
                    msg=f"Expected evidence_items.{col} mismatch preserved, got {rep.mismatches!r}",
                )
                self.assertTrue(any("IMMUTABLE_BASELINE_CORRUPTED" in d for d in rep.diagnostics))

                # Fresh read-only SQLite connection confirms zero status, timestamp, custody, or checkpoint write
                after_db = TestRevision3AuditImmutableRevalidationAndSegmentIdentity._fresh_ro_inspect(
                    db_path, eid
                )
                self.assertEqual(after_db, before_db)
                self.assertEqual(
                    reconcile_commit_state(fx["workspace"].root_dir, eid, fx["trust_store"]).outcome,
                    CommitOutcome.INDETERMINATE,
                )
                self._assert_direct_audit_persist_also_refuses(fx, eid, before_db)

    def test_r4_p1_preexisting_immutable_evidence_segments_modification_returns_indeterminate_zero_mutation(
        self,
    ) -> None:
        """Revision 4 P1: Pre-existing immutable `evidence_segments` corruption (before Stage 2b)
        MUST return INDETERMINATE_RECOVERY_REQUIRED (exit 7) with zero DB/custody/checkpoint writes."""
        with tempfile.TemporaryDirectory() as td:
            eid = "EV-R4-PRESEG"
            fx = _make_committed_e01_fixture(Path(td), evidence_id=eid, segment_count=2)
            db_path = fx["workspace"].db_path
            TestRevision3AuditImmutableRevalidationAndSegmentIdentity._external_sqlite_exec(
                db_path,
                "UPDATE evidence_segments SET sha256 = ? WHERE evidence_id = ? AND segment_index = 2",
                ("d" * 64, eid),
            )
            before_db = TestRevision3AuditImmutableRevalidationAndSegmentIdentity._fresh_ro_inspect(
                db_path, eid
            )

            rep = verify_e01_evidence(
                fx["workspace"],
                eid,
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(
                    AssertionError("Pre-existing Stage 2b corruption must not access evidence files")
                ),
            )

            self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
            self.assertEqual(rep.exit_code, 7)
            self.assertFalse(rep.passed)
            self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NOT_APPLICABLE)
            self.assertFalse(rep.custody_mutated)
            self.assertFalse(rep.tamper_recorded_in_custody)
            self.assertIsNone(rep.custody_seq)
            self.assertTrue(
                any(
                    m["category"] == "SQLITE_CUSTODY_MISMATCH"
                    and m["subject"] == "evidence_segments[2].sha256"
                    for m in rep.mismatches
                ),
                msg=f"Expected evidence_segments[2].sha256 mismatch preserved, got {rep.mismatches!r}",
            )
            self.assertTrue(any("IMMUTABLE_BASELINE_CORRUPTED" in d for d in rep.diagnostics))

            after_db = TestRevision3AuditImmutableRevalidationAndSegmentIdentity._fresh_ro_inspect(
                db_path, eid
            )
            self.assertEqual(after_db, before_db)
            self.assertEqual(
                reconcile_commit_state(fx["workspace"].root_dir, eid, fx["trust_store"]).outcome,
                CommitOutcome.INDETERMINATE,
            )
            self._assert_direct_audit_persist_also_refuses(fx, eid, before_db)

    def test_r4_p1_preexisting_segment_index_alteration_returns_indeterminate_zero_mutation(
        self,
    ) -> None:
        """Revision 4 P1: Pre-existing `segment_index` alteration (before Stage 2b, retaining
        exact same row count) MUST return INDETERMINATE_RECOVERY_REQUIRED (exit 7) with zero
        DB/custody/checkpoint writes and INDETERMINATE reconciliation."""
        with tempfile.TemporaryDirectory() as td:
            eid = "EV-R4-PREIDX"
            fx = _make_committed_e01_fixture(Path(td), evidence_id=eid, segment_count=2)
            db_path = fx["workspace"].db_path
            TestRevision3AuditImmutableRevalidationAndSegmentIdentity._external_sqlite_exec(
                db_path,
                "UPDATE evidence_segments SET segment_index = 99 WHERE evidence_id = ? AND segment_index = 2",
                (eid,),
            )
            before_db = TestRevision3AuditImmutableRevalidationAndSegmentIdentity._fresh_ro_inspect(
                db_path, eid
            )
            self.assertEqual([s["segment_index"] for s in before_db["segs"]], [1, 99])

            rep = verify_e01_evidence(
                fx["workspace"],
                eid,
                "examiner@vestara",
                trust_store=fx["trust_store"],
                _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(
                    AssertionError("Pre-existing Stage 2b corruption must not access evidence files")
                ),
            )

            self.assertEqual(rep.outcome, E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED)
            self.assertEqual(rep.exit_code, 7)
            self.assertFalse(rep.passed)
            self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NOT_APPLICABLE)
            self.assertFalse(rep.custody_mutated)
            self.assertFalse(rep.tamper_recorded_in_custody)
            self.assertIsNone(rep.custody_seq)
            self.assertTrue(
                any(
                    m["category"] == "SQLITE_CUSTODY_MISMATCH"
                    and m["subject"] == "evidence_segments[2].segment_index"
                    for m in rep.mismatches
                ),
                msg=f"Expected evidence_segments[2].segment_index mismatch preserved, got {rep.mismatches!r}",
            )
            self.assertTrue(any("IMMUTABLE_BASELINE_CORRUPTED" in d for d in rep.diagnostics))

            after_db = TestRevision3AuditImmutableRevalidationAndSegmentIdentity._fresh_ro_inspect(
                db_path, eid
            )
            self.assertEqual(after_db, before_db)
            self.assertEqual(
                reconcile_commit_state(fx["workspace"].root_dir, eid, fx["trust_store"]).outcome,
                CommitOutcome.INDETERMINATE,
            )
            self._assert_direct_audit_persist_also_refuses(fx, eid, before_db)


# ---------------------------------------------------------------------------
# Section 7.2 — Native Debian 13 Integration & Privileged sudo Mode 1 Tests
# ---------------------------------------------------------------------------


def _build_native_linux_artifacts(prefix: str) -> dict[str, Any]:
    from vestara.evidence._native import build_sandbox_launcher as bsl
    from vestara.evidence._native import build_shim

    euid = os.geteuid()
    repo_src = Path(__file__).resolve().parents[2] / "src"
    tmp_parent = "/var/tmp" if os.path.isdir("/var/tmp") else None
    tmp_root = Path(tempfile.mkdtemp(prefix=f"{prefix}_", dir=tmp_parent))
    os.chmod(tmp_root, 0o755)

    if euid == 0 and os.path.isdir("/var/cache"):
        bin_root = Path(tempfile.mkdtemp(prefix=f"{prefix}_bin_", dir="/var/cache"))
        os.chmod(bin_root, 0o755)
    else:
        bin_root = tmp_root

    launcher_dir = bin_root / "launcher_bin"
    shim_dir = bin_root / "shim_dir"
    launcher_dir.mkdir(mode=0o755)
    shim_dir.mkdir(mode=0o755)

    staged_python_src: Path | None = None
    if euid == 0:
        staged = bin_root / "python_src"
        shutil.copytree(
            repo_src,
            staged,
            symlinks=False,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        os.chown(staged, 0, 0)
        os.chmod(staged, 0o755)
        for p in staged.rglob("*"):
            os.chown(p, 0, 0)
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        staged_python_src = staged

    launcher_res = bsl.build_sandbox_launcher(
        output_path=launcher_dir / bsl.DEFAULT_LAUNCHER_BIN_NAME
    )
    shim_res = build_shim.build_ewf_shim(output_path=shim_dir / build_shim.DEFAULT_SHIM_SO_NAME)
    os.chmod(launcher_dir, 0o555)
    os.chmod(shim_dir, 0o555)

    return {
        "euid": euid,
        "repo_src": repo_src,
        "tmp_root": tmp_root,
        "bin_root": bin_root,
        "launcher_dir": launcher_dir,
        "shim_dir": shim_dir,
        "staged_python_src": staged_python_src,
        "launcher_res": launcher_res,
        "shim_res": shim_res,
    }


def _cleanup_native_linux_artifacts(art: dict[str, Any]) -> None:
    for d in (art["launcher_dir"], art["shim_dir"], art["bin_root"], art["tmp_root"]):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    if art["bin_root"] != art["tmp_root"]:
        shutil.rmtree(art["bin_root"], ignore_errors=True)
    shutil.rmtree(art["tmp_root"], ignore_errors=True)


@unittest.skipUnless(sys.platform == "linux", "Native Debian 13 E01 integration tests require Linux")
class TestNativeLinuxE01EndToEnd(unittest.TestCase):
    """Runs in BOTH unprivileged userns mode AND privileged sudo Mode 1 (0 skips on Linux)."""

    _art: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls._art = _build_native_linux_artifacts("vestara_p4c_e2e")

    @classmethod
    def tearDownClass(cls) -> None:
        _cleanup_native_linux_artifacts(cls._art)

    def _mode_kwargs(self) -> dict[str, Any]:
        kw: dict[str, Any] = {}
        if self._art["euid"] != 0:
            kw["_allow_unprivileged_userns_test_mode"] = True
        if self._art["staged_python_src"] is not None:
            kw["_python_src_override"] = self._art["staged_python_src"]
        return kw

    def _make_cfg(self, eid: str, **overrides: Any) -> E01AcquisitionConfig:
        base: dict[str, Any] = dict(
            evidence_id=eid,
            label=f"E2E {eid}",
            actor="examiner@vestara",
            compression_level="none",
            max_segment_bytes=1 * 1024 * 1024,
            shim_path=str(self._art["shim_res"].output_path),
            launcher_path=str(self._art["launcher_res"].output_path),
            expected_shim_sha256=self._art["shim_res"].sha256,
            expected_launcher_sha256=self._art["launcher_res"].sha256,
            allow_volatile_destination=True,
        )
        base.update(overrides)
        return E01AcquisitionConfig(**base)

    def _create_source_file(self, directory: Path, size_bytes: int = 2 * 1024 * 1024) -> Path:
        src = directory / "disk_source.img"
        # Incompressible pseudo-random pattern so 2 MiB splits cleanly across >= 2 segments at 1 MiB cap
        block = hashlib.sha512(b"vestara-p4c-seed").digest()
        chunks: list[bytes] = []
        written = 0
        idx = 0
        while written < size_bytes:
            h = hashlib.sha512(block + idx.to_bytes(4, "little")).digest()
            take = min(len(h), size_bytes - written)
            chunks.append(h[:take])
            written += take
            idx += 1
        src.write_bytes(b"".join(chunks))
        return src

    def _run_acquire_in_subprocess(
        self,
        ws: CaseWorkspace,
        src: Path,
        eid: str,
        *,
        max_segment_bytes: int = 1 * 1024 * 1024,
        corrupt_before_step11: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Run `acquire_e01_into_case` in a clean child process so the parent unittest
        runner never loads `libvestara_ewf_shim.so` (avoiding single-inode conflicts with
        `test_ewf_shim.py` during full `unittest discover`)."""
        script = (
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from vestara.case.db import CaseWorkspace\n"
            "from vestara.evidence.e01_acquire import E01AcquisitionConfig, acquire_e01_into_case\n"
            "ws = CaseWorkspace(sys.argv[2])\n"
            "cfg = E01AcquisitionConfig(\n"
            "    evidence_id=sys.argv[4], label='E2E ' + sys.argv[4], actor='examiner@vestara',\n"
            "    compression_level='none', max_segment_bytes=int(sys.argv[5]),\n"
            "    shim_path=sys.argv[6], launcher_path=sys.argv[7],\n"
            "    expected_shim_sha256=sys.argv[8], expected_launcher_sha256=sys.argv[9],\n"
            "    allow_volatile_destination=True,\n"
            ")\n"
            "kw = {'_allow_unprivileged_userns_test_mode': True} if os.geteuid() != 0 else {}\n"
            "if sys.argv[10]: kw['_python_src_override'] = sys.argv[10]\n"
            "if sys.argv[11] == '1':\n"
            "    def _corrupt(stg_path):\n"
            "        seg = stg_path / (sys.argv[4] + '.E01')\n"
            "        raw = bytearray(seg.read_bytes()); raw[-1] ^= 0xFF; seg.write_bytes(bytes(raw))\n"
            "    kw['_after_step10_before_step11_hook'] = _corrupt\n"
            "res = acquire_e01_into_case(ws, sys.argv[3], cfg, **kw)\n"
            "print(json.dumps({'outcome': res.commit_result.outcome.value, 'segments': res.evidence_record.segment_count, 'status': res.evidence_record.verification_status}))\n"
        )
        env = {**os.environ, "VESTARA_KEY_STORE": str(ws.private_key_store_dir)}
        return subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                str(self._art["repo_src"]),
                str(ws.root_dir),
                str(src),
                eid,
                str(max_segment_bytes),
                str(self._art["shim_res"].output_path),
                str(self._art["launcher_res"].output_path),
                self._art["shim_res"].sha256,
                self._art["launcher_res"].sha256,
                str(self._art["staged_python_src"] or ""),
                "1" if corrupt_before_step11 else "0",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_e01_t03_full_pipeline_external_ewfverify_and_adversarial_verification(self) -> None:
        work = Path(tempfile.mkdtemp(prefix="p4c_t03_", dir=self._art["tmp_root"]))
        ws, kp, tstore = _init_case(work)
        src = self._create_source_file(work, size_bytes=2 * 1024 * 1024)

        # 1. Clean multi-segment E01 acquisition (Steps 1–13) in isolated subprocess
        acq_proc = self._run_acquire_in_subprocess(ws, src, "EV-T03")
        self.assertEqual(acq_proc.returncode, 0, msg=acq_proc.stdout + acq_proc.stderr)
        acq_info = json.loads(acq_proc.stdout.strip().splitlines()[-1])
        self.assertEqual(acq_info["outcome"], CommitOutcome.COMMITTED.value)
        self.assertGreaterEqual(acq_info["segments"], 2)
        self.assertEqual(acq_info["status"], "VERIFIED_AT_ACQUISITION")

        # External ewfverify / ewfinfo cross-check (installed on Debian 13 VM)
        first_seg = ws.evidence_dir / final_dir_name("EV-T03") / "EV-T03.E01"
        if shutil.which("ewfverify"):
            ev_proc = subprocess.run(
                ["ewfverify", str(first_seg)], capture_output=True, text=True, check=False
            )
            self.assertEqual(ev_proc.returncode, 0, msg=ev_proc.stdout + ev_proc.stderr)
        if shutil.which("ewfinfo"):
            ei_proc = subprocess.run(
                ["ewfinfo", str(first_seg)], capture_output=True, text=True, check=False
            )
            self.assertEqual(ei_proc.returncode, 0, msg=ei_proc.stdout + ei_proc.stderr)
            self.assertIn("EV-T03", ei_proc.stdout)

        # 2. Clean post-acquisition verify via verify_evidence_image() auto-dispatch
        rep_ok = verify_evidence_image(
            ws,
            "EV-T03",
            "examiner@vestara",
            trust_store=tstore,
            launcher_path=str(self._art["launcher_res"].output_path),
            shim_path=str(self._art["shim_res"].output_path),
            expected_launcher_sha256=self._art["launcher_res"].sha256,
            expected_shim_sha256=self._art["shim_res"].sha256,
            **self._mode_kwargs(),
        )
        self.assertIsInstance(rep_ok, E01VerificationReport)
        self.assertEqual(rep_ok.outcome, E01VerifyOutcome.VERIFIED_OK)
        self.assertEqual(rep_ok.exit_code, 0)
        self.assertEqual(ws.get_evidence("EV-T03").verification_status, "VERIFIED_OK")

        # Recovery reports NO_ACTION_NEEDED
        rec_clean = recover_interrupted_acquisitions(
            ws.root_dir, actor="examiner@vestara", keypair=kp, trusted_key_store=tstore
        )
        self.assertEqual(rec_clean.items[0].action, RecoveryAction.NO_ACTION_NEEDED)

        # 3. Operational failure (non-existent launcher) -> exit 8, DB status remains VERIFIED_OK
        rep_op = verify_e01_evidence(
            ws,
            "EV-T03",
            "examiner@vestara",
            trust_store=tstore,
            launcher_path=str(work / "missing_launcher"),
            shim_path=str(self._art["shim_res"].output_path),
            **self._mode_kwargs(),
        )
        self.assertEqual(rep_op.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
        self.assertEqual(rep_op.exit_code, 8)
        self.assertEqual(ws.get_evidence("EV-T03").verification_status, "VERIFIED_OK")

        # 4. Stage 5b concurrent mutation during isolated worker -> TAMPER_DETECTED (exit 3)
        seg1 = ws.evidence_dir / final_dir_name("EV-T03") / "EV-T03.E01"
        orig_seg1 = seg1.read_bytes()

        def _mutate_during_worker(ev_path: Path, _snap_path: Path, _pid: int) -> None:
            p = ev_path / "EV-T03.E01"
            raw = bytearray(p.read_bytes())
            raw[-1] ^= 0xFF
            p.write_bytes(bytes(raw))

        rep_mut = verify_e01_evidence(
            ws,
            "EV-T03",
            "examiner@vestara",
            trust_store=tstore,
            launcher_path=str(self._art["launcher_res"].output_path),
            shim_path=str(self._art["shim_res"].output_path),
            expected_launcher_sha256=self._art["launcher_res"].sha256,
            expected_shim_sha256=self._art["shim_res"].sha256,
            _during_worker_hook=_mutate_during_worker,
            **self._mode_kwargs(),
        )
        self.assertEqual(rep_mut.outcome, E01VerifyOutcome.TAMPER_DETECTED)
        self.assertEqual(rep_mut.exit_code, 3)
        self.assertTrue(rep_mut.concurrent_evidence_mutation_detected)
        self.assertTrue(any(m["category"] == "CONCURRENT_EVIDENCE_MUTATION" for m in rep_mut.mismatches))
        # Restore seg1 for next check, then tamper .E02!
        seg1.write_bytes(orig_seg1)

        # 5. Stage 3 tampered .E02 -> TAMPER_DETECTED (exit 3), recovery preserves COMMITTED + TAMPER_DETECTED
        seg2 = ws.evidence_dir / final_dir_name("EV-T03") / "EV-T03.E02"
        raw2 = bytearray(seg2.read_bytes())
        raw2[len(raw2) // 2] ^= 0xAA
        seg2.write_bytes(bytes(raw2))
        rep_e02 = verify_e01_evidence(
            ws,
            "EV-T03",
            "examiner@vestara",
            trust_store=tstore,
            launcher_path=str(self._art["launcher_res"].output_path),
            shim_path=str(self._art["shim_res"].output_path),
            expected_launcher_sha256=self._art["launcher_res"].sha256,
            expected_shim_sha256=self._art["shim_res"].sha256,
            **self._mode_kwargs(),
        )
        self.assertEqual(rep_e02.outcome, E01VerifyOutcome.TAMPER_DETECTED)
        self.assertEqual(rep_e02.exit_code, 3)
        self.assertTrue(any(m["category"] == "SEGMENT_PRE_PARSE_HASH_MISMATCH" for m in rep_e02.mismatches))
        rec_after_tamper = recover_interrupted_acquisitions(
            ws.root_dir, actor="examiner@vestara", keypair=kp, trusted_key_store=tstore
        )
        self.assertEqual(rec_after_tamper.items[0].action, RecoveryAction.NO_ACTION_NEEDED)
        self.assertEqual(ws.get_evidence("EV-T03").verification_status, "TAMPER_DETECTED")
        self.assertTrue(seg2.is_file())

    def test_e01_t04_sigkill_crash_recovery_fcp1_fcp2_fcp3_and_cli_recover(self) -> None:
        # F-CP1: SIGKILL separate child right after Step 4 -> vestara case recover converges (exit 0)
        work1 = Path(tempfile.mkdtemp(prefix="p4c_fcp1_", dir=self._art["tmp_root"]))
        ws1, _, _ = _init_case(work1)
        src1 = self._create_source_file(work1, size_bytes=256 * 1024)
        child_script = (
            "import os, signal, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from vestara.case.db import CaseWorkspace\n"
            "from vestara.evidence.e01_acquire import E01AcquisitionConfig, acquire_e01_into_case\n"
            "ws = CaseWorkspace(sys.argv[2])\n"
            "cfg = E01AcquisitionConfig(\n"
            "    evidence_id='EV-KILL1', label='kill1', actor='examiner@vestara',\n"
            "    shim_path=sys.argv[4], launcher_path=sys.argv[5], allow_volatile_destination=True,\n"
            ")\n"
            "kw = {'_allow_unprivileged_userns_test_mode': True} if os.geteuid() != 0 else {}\n"
            "if sys.argv[6]: kw['_python_src_override'] = sys.argv[6]\n"
            "acquire_e01_into_case(ws, sys.argv[3], cfg, _after_step4_before_gate2b_hook=lambda _p: os.kill(os.getpid(), signal.SIGKILL), **kw)\n"
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                child_script,
                str(self._art["repo_src"]),
                str(ws1.root_dir),
                str(src1),
                str(self._art["shim_res"].output_path),
                str(self._art["launcher_res"].output_path),
                str(self._art["staged_python_src"] or ""),
            ],
            env={**os.environ, "VESTARA_KEY_STORE": str(ws1.private_key_store_dir)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, -signal.SIGKILL, msg=proc.stdout + proc.stderr)
        with mock.patch.dict(os.environ, {"VESTARA_KEY_STORE": str(ws1.private_key_store_dir)}):
            rc, out, err = _run_cli(["case", "recover", str(ws1.root_dir)])
        self.assertEqual(rc, 0, msg=err)
        self.assertEqual(ws1.get_evidence("EV-KILL1").verification_status, "INCOMPLETE_FAILED")

        # F-CP2: Step 11 failure -> partial staging quarantined cleanly + INCOMPLETE_FAILED
        work2 = Path(tempfile.mkdtemp(prefix="p4c_fcp2_", dir=self._art["tmp_root"]))
        ws2, _, _ = _init_case(work2)
        src2 = self._create_source_file(work2, size_bytes=256 * 1024)
        proc2 = self._run_acquire_in_subprocess(ws2, src2, "EV-FCP2", corrupt_before_step11=True)
        self.assertNotEqual(proc2.returncode, 0, msg=proc2.stdout + proc2.stderr)
        self.assertTrue((ws2.evidence_dir / quarantine_dir_name("EV-FCP2") / "EV-FCP2.E01").is_file())
        self.assertEqual(ws2.get_evidence("EV-FCP2").verification_status, "INCOMPLETE_FAILED")

        # F-CP3: SIGKILL separate child AFTER Step 12 promotion (barrier_4) before Step 13 commit -> recover quarantines final dir!
        work3 = Path(tempfile.mkdtemp(prefix="p4c_fcp3_", dir=self._art["tmp_root"]))
        ws3, _, _ = _init_case(work3)
        src3 = self._create_source_file(work3, size_bytes=256 * 1024)
        child_fcp3 = (
            "import os, signal, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from vestara.case.db import CaseWorkspace\n"
            "from vestara.evidence.commit_recovery import commit_evidence_durable\n"
            "from vestara.evidence.e01_acquire import E01AcquisitionConfig, acquire_e01_into_case\n"
            "ws = CaseWorkspace(sys.argv[2])\n"
            "cfg = E01AcquisitionConfig(\n"
            "    evidence_id='EV-KILL3', label='kill3', actor='examiner@vestara',\n"
            "    shim_path=sys.argv[4], launcher_path=sys.argv[5], allow_volatile_destination=True,\n"
            ")\n"
            "kw = {'_allow_unprivileged_userns_test_mode': True} if os.geteuid() != 0 else {}\n"
            "if sys.argv[6]: kw['_python_src_override'] = sys.argv[6]\n"
            "def _kill_after_b4(stage):\n"
            "    if stage == 'barrier_4': os.kill(os.getpid(), signal.SIGKILL)\n"
            "def _wrapped_commit(*a, **k):\n"
            "    return commit_evidence_durable(*a, after_barrier_hook=_kill_after_b4, **k)\n"
            "acquire_e01_into_case(ws, sys.argv[3], cfg, _commit_evidence_fn=_wrapped_commit, **kw)\n"
        )
        proc3 = subprocess.run(
            [
                sys.executable,
                "-c",
                child_fcp3,
                str(self._art["repo_src"]),
                str(ws3.root_dir),
                str(src3),
                str(self._art["shim_res"].output_path),
                str(self._art["launcher_res"].output_path),
                str(self._art["staged_python_src"] or ""),
            ],
            env={**os.environ, "VESTARA_KEY_STORE": str(ws3.private_key_store_dir)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc3.returncode, -signal.SIGKILL, msg=proc3.stdout + proc3.stderr)
        self.assertTrue((ws3.evidence_dir / final_dir_name("EV-KILL3")).is_dir())
        with mock.patch.dict(os.environ, {"VESTARA_KEY_STORE": str(ws3.private_key_store_dir)}):
            rc, out, err = _run_cli(["case", "recover", str(ws3.root_dir)])
        self.assertEqual(rc, 0, msg=err)
        self.assertFalse((ws3.evidence_dir / final_dir_name("EV-KILL3")).exists())
        self.assertTrue((ws3.evidence_dir / quarantine_dir_name("EV-KILL3") / "EV-KILL3.E01").is_file())
        self.assertEqual(ws3.get_evidence("EV-KILL3").verification_status, "INCOMPLETE_FAILED")

    def test_e01_f1_native_stage5a_and_operational_non_mutation(self) -> None:
        """Native Debian 13 proof: real Stage 5a private-snapshot failures & operational errors
        return exit 8 with zero DB, segment, custody-journal, or checkpoint mutation."""
        work = Path(tempfile.mkdtemp(prefix="p4c_f1_native_", dir=self._art["tmp_root"]))
        ws, kp, tstore = _init_case(work)
        src_img = self._create_source_file(work, size_bytes=1024 * 1024)

        acq_proc = self._run_acquire_in_subprocess(ws, src_img, "EV-F1-NAT")
        self.assertEqual(acq_proc.returncode, 0, msg=acq_proc.stdout + acq_proc.stderr)
        acq_info = json.loads(acq_proc.stdout.strip().splitlines()[-1])
        self.assertEqual(acq_info["outcome"], CommitOutcome.COMMITTED.value)

        def _snap_db() -> dict[str, Any]:
            with ws.connect() as conn:
                ev = conn.execute(
                    "SELECT verification_status, verified_at FROM evidence_items WHERE evidence_id = ?",
                    ("EV-F1-NAT",),
                ).fetchone()
                segs = [
                    (int(r["segment_index"]), str(r["verification_status"]))
                    for r in conn.execute(
                        "SELECT segment_index, verification_status FROM evidence_segments "
                        "WHERE evidence_id = ? ORDER BY segment_index ASC",
                        ("EV-F1-NAT",),
                    ).fetchall()
                ]
                jcnt = int(conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0])
                jhead = conn.execute(
                    "SELECT seq, entry_hash FROM custody_journal ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                cps = [
                    (int(r["checkpoint_id"]), int(r["up_to_seq"]), str(r["entry_hash"]))
                    for r in conn.execute(
                        "SELECT checkpoint_id, up_to_seq, entry_hash FROM custody_checkpoints "
                        "ORDER BY checkpoint_id ASC"
                    ).fetchall()
                ]
                return {
                    "item_status": str(ev["verification_status"]),
                    "verified_at": ev["verified_at"],
                    "segments": segs,
                    "journal_count": jcnt,
                    "journal_head": (int(jhead["seq"]), str(jhead["entry_hash"])),
                    "checkpoints": cps,
                }

        baseline = _snap_db()
        real_parse = snap_mod.parse_worker_response_payload
        seg_name = ws.list_evidence_segments("EV-F1-NAT")[0].segment_filename

        # 1. REAL Stage 5a private-snapshot digest mismatch -> exit 8, ZERO DB/custody/checkpoint mutation!
        def _tamper_private_snap(raw_bytes: bytes, **kw: Any) -> dict[str, Any]:
            parsed = real_parse(raw_bytes, **kw)
            for vdir in ws.evidence_dir.glob(".verify.EV-F1-NAT.*"):
                sdir = vdir / "snap"
                sfile = sdir / seg_name
                os.chmod(sdir, 0o700)
                os.chmod(sfile, 0o600)
                raw = bytearray(sfile.read_bytes())
                raw[-1] ^= 0xFF
                sfile.write_bytes(bytes(raw))
                os.chmod(sfile, 0o444)
                os.chmod(sdir, 0o555)
            return parsed

        with mock.patch.object(snap_mod, "parse_worker_response_payload", side_effect=_tamper_private_snap):
            rep_5a_dig = verify_e01_evidence(
                ws,
                "EV-F1-NAT",
                "examiner@vestara",
                trust_store=tstore,
                launcher_path=str(self._art["launcher_res"].output_path),
                shim_path=str(self._art["shim_res"].output_path),
                expected_launcher_sha256=self._art["launcher_res"].sha256,
                expected_shim_sha256=self._art["shim_res"].sha256,
                **self._mode_kwargs(),
            )
        self.assertEqual(rep_5a_dig.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
        self.assertEqual(rep_5a_dig.exit_code, 8)
        self.assertFalse(rep_5a_dig.passed)
        self.assertEqual(rep_5a_dig.audit_persistence, AuditPersistenceOutcome.NOT_APPLICABLE)
        self.assertFalse(rep_5a_dig.custody_mutated)
        self.assertFalse(rep_5a_dig.tamper_recorded_in_custody)
        self.assertEqual(rep_5a_dig.mismatches, ())
        self.assertEqual(_snap_db(), baseline)

        # 2. REAL Stage 5a private-snapshot disappearance -> exit 8, ZERO mutation!
        def _unlink_private_snap(raw_bytes: bytes, **kw: Any) -> dict[str, Any]:
            parsed = real_parse(raw_bytes, **kw)
            for vdir in ws.evidence_dir.glob(".verify.EV-F1-NAT.*"):
                sdir = vdir / "snap"
                os.chmod(sdir, 0o700)
                (sdir / seg_name).unlink()
                os.chmod(sdir, 0o555)
            return parsed

        with mock.patch.object(snap_mod, "parse_worker_response_payload", side_effect=_unlink_private_snap):
            rep_5a_gone = verify_e01_evidence(
                ws,
                "EV-F1-NAT",
                "examiner@vestara",
                trust_store=tstore,
                launcher_path=str(self._art["launcher_res"].output_path),
                shim_path=str(self._art["shim_res"].output_path),
                expected_launcher_sha256=self._art["launcher_res"].sha256,
                expected_shim_sha256=self._art["shim_res"].sha256,
                **self._mode_kwargs(),
            )
        self.assertEqual(rep_5a_gone.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
        self.assertEqual(rep_5a_gone.exit_code, 8)
        self.assertEqual(_snap_db(), baseline)

        # 3. Missing --verify-scratch-dir -> exit 8, ZERO mutation!
        rep_noscr = verify_e01_evidence(
            ws,
            "EV-F1-NAT",
            "examiner@vestara",
            trust_store=tstore,
            launcher_path=str(self._art["launcher_res"].output_path),
            shim_path=str(self._art["shim_res"].output_path),
            expected_launcher_sha256=self._art["launcher_res"].sha256,
            expected_shim_sha256=self._art["shim_res"].sha256,
            verify_scratch_dir=work / "does_not_exist_scratch",
            **self._mode_kwargs(),
        )
        self.assertEqual(rep_noscr.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
        self.assertEqual(rep_noscr.exit_code, 8)
        self.assertEqual(_snap_db(), baseline)

        # 4. Symlink in python_src (UnsafeEvidencePathError) -> exit 8, ZERO mutation!
        bad_pysrc = self._art["bin_root"] / "f1_symlink_pysrc"
        if bad_pysrc.exists():
            shutil.rmtree(bad_pysrc)
        src_origin = self._art["staged_python_src"] or self._art["repo_src"]
        shutil.copytree(src_origin, bad_pysrc)
        if self._art["euid"] == 0:
            os.chown(bad_pysrc, 0, 0)
        os.chmod(bad_pysrc, 0o755)
        for p in bad_pysrc.rglob("*"):
            if self._art["euid"] == 0:
                os.chown(p, 0, 0)
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        os.symlink("/etc/hostname", bad_pysrc / "vestara" / "evidence" / "evil_f1.py")
        mode_kw = dict(self._mode_kwargs())
        mode_kw["_python_src_override"] = bad_pysrc
        rep_sym = verify_e01_evidence(
            ws,
            "EV-F1-NAT",
            "examiner@vestara",
            trust_store=tstore,
            launcher_path=str(self._art["launcher_res"].output_path),
            shim_path=str(self._art["shim_res"].output_path),
            expected_launcher_sha256=self._art["launcher_res"].sha256,
            expected_shim_sha256=self._art["shim_res"].sha256,
            **mode_kw,
        )
        self.assertEqual(rep_sym.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
        self.assertEqual(rep_sym.exit_code, 8)
        self.assertEqual(_snap_db(), baseline)

        # 5. Delete authoritative manifest segment on disk -> TAMPER_DETECTED (exit 3, CONFIRMED_COMMITTED)
        (ws.evidence_dir / final_dir_name("EV-F1-NAT") / seg_name).unlink()
        rep_miss = verify_e01_evidence(
            ws,
            "EV-F1-NAT",
            "examiner@vestara",
            trust_store=tstore,
            launcher_path=str(self._art["launcher_res"].output_path),
            shim_path=str(self._art["shim_res"].output_path),
            expected_launcher_sha256=self._art["launcher_res"].sha256,
            expected_shim_sha256=self._art["shim_res"].sha256,
            **self._mode_kwargs(),
        )
        self.assertEqual(rep_miss.outcome, E01VerifyOutcome.TAMPER_DETECTED)
        self.assertEqual(rep_miss.exit_code, 3)
        self.assertEqual(rep_miss.audit_persistence, AuditPersistenceOutcome.CONFIRMED_COMMITTED)
        self.assertTrue(rep_miss.custody_mutated)
        self.assertTrue(rep_miss.tamper_recorded_in_custody)
        self.assertTrue(any(m["category"] == "SEGMENT_MISSING_OR_UNSAFE" for m in rep_miss.mismatches))
        after_tamper = _snap_db()
        self.assertEqual(after_tamper["item_status"], "TAMPER_DETECTED")
        self.assertEqual(after_tamper["journal_count"], baseline["journal_count"] + 1)
        self.assertEqual(len(after_tamper["checkpoints"]), len(baseline["checkpoints"]) + 1)


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "geteuid") and os.geteuid() == 0,
    "Privileged Linux Mode 1 block-device (/dev/loop* + dm-error) tests require sudo/root",
)
class TestPrivilegedLinuxBlockDeviceAndDmError(unittest.TestCase):
    """Real kernel /dev/loop*, vestara_protected=1 latch, dmsetup dm-error, and mid-flight drift proofs."""

    _art: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls._art = _build_native_linux_artifacts("vestara_p4c_priv")

    @classmethod
    def tearDownClass(cls) -> None:
        _cleanup_native_linux_artifacts(cls._art)

    def _run_cmd(self, cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd, input=input_text, capture_output=True, text=True, check=check
        )

    def _attach_loop(self, img_path: Path, *, readonly: bool = False) -> str:
        cmd = ["losetup", "--find", "--show"]
        if readonly:
            cmd.append("--read-only")
        cmd.append(str(img_path))
        return self._run_cmd(cmd).stdout.strip()

    def _attach_unlatched_loop(self, img_path: Path, *, readonly: bool = False) -> str:
        """Attach a loop device whose VESTARA kernel `vestara_protected` latch is 0.

        Because VESTARA kernel latches `vestara_protected=1` irreversibly on a gendisk,
        a previously latched `/dev/loopN` remains latched across detach/reattach until reboot.
        If `losetup --find` returns an already-latched loop slot, keep it busy with a tiny
        placeholder image while requesting the next clean loop device, then detach placeholders.
        """
        placeholders: list[str] = []
        dummy_img = self._art["tmp_root"] / f"dummy_hold_{os.getpid()}.img"
        if not dummy_img.exists():
            dummy_img.write_bytes(b"\x00" * 4096)
        try:
            for _ in range(16):
                dev = self._attach_loop(img_path, readonly=readonly)
                st = check_device_protection(dev)
                if not st.kernel_evidence_locked:
                    return dev
                # Already latched from a prior test/run; swap to dummy hold so losetup --find advances
                self._detach_loop(dev)
                hold = self._attach_loop(dummy_img, readonly=True)
                placeholders.append(hold)
            self.fail("Could not allocate an unlatched /dev/loopN device after 16 attempts")
        finally:
            for hold in placeholders:
                self._detach_loop(hold)

    def _detach_loop(self, loop_dev: str) -> None:
        subprocess.run(["losetup", "-d", loop_dev], capture_output=True, check=False)

    def _make_backing_img(self, path: Path, size_bytes: int) -> bytes:
        block = hashlib.sha512(b"vestara-priv-seed").digest()
        chunks: list[bytes] = []
        written = 0
        idx = 0
        while written < size_bytes:
            h = hashlib.sha512(block + idx.to_bytes(4, "little")).digest()
            take = min(len(h), size_bytes - written)
            chunks.append(h[:take])
            written += take
            idx += 1
        data = b"".join(chunks)
        path.write_bytes(data)
        return data

    def test_e01_t01_protected_loop_device_and_end_to_end_cli(self) -> None:
        work = Path(tempfile.mkdtemp(prefix="p4c_t01_", dir=self._art["tmp_root"]))
        img = work / "loop_src.img"
        self._make_backing_img(img, 3 * 1024 * 1024)
        loop_dev = self._attach_unlatched_loop(img, readonly=False)
        try:
            ws, kp, tstore = _init_case(work)
            cfg_base = dict(
                label="T01 Loop",
                actor="examiner@vestara",
                compression_level="none",
                max_segment_bytes=1 * 1024 * 1024,
                shim_path=str(self._art["shim_res"].output_path),
                launcher_path=str(self._art["launcher_res"].output_path),
                expected_shim_sha256=self._art["shim_res"].sha256,
                expected_launcher_sha256=self._art["launcher_res"].sha256,
                allow_volatile_destination=True,
            )

            # 1. Unprotected RW /dev/loop* MUST be rejected with zero side effects
            with self.assertRaises(EvidenceProtectionError):
                acquire_e01_into_case(
                    ws,
                    loop_dev,
                    E01AcquisitionConfig(evidence_id="EV-RW-REJECT", **cfg_base),
                    trust_store=tstore,
                    _python_src_override=self._art["staged_python_src"],
                )
            self.assertEqual(ws.list_evidence(), [])

            # 2. Standard RO without fallback rejected; WITH fallback records DEGRADED_STANDARD_RO_FALLBACK
            self._run_cmd(["blockdev", "--setro", loop_dev])
            with self.assertRaises(EvidenceProtectionError):
                acquire_e01_into_case(
                    ws,
                    loop_dev,
                    E01AcquisitionConfig(evidence_id="EV-RO-NOFB", **cfg_base),
                    trust_store=tstore,
                    _python_src_override=self._art["staged_python_src"],
                )
            res_fb = acquire_e01_into_case(
                ws,
                loop_dev,
                E01AcquisitionConfig(
                    evidence_id="EV-RO-FB", allow_standard_ro_fallback=True, **cfg_base
                ),
                trust_store=tstore,
                _python_src_override=self._art["staged_python_src"],
            )
            self.assertEqual(res_fb.source_protection_assurance, ASSURANCE_DEGRADED_STANDARD_RO_FALLBACK)
            self.assertTrue(res_fb.standard_ro_fallback_used)
            self.assertFalse(res_fb.continuous_kernel_write_block_guaranteed)
            self.assertTrue(len(res_fb.assurance_warnings) >= 1)

            # 3. Latch kernel vestara_protected=1 and acquire cleanly in Mode 1!
            prot = designate_device_protected(loop_dev)
            self.assertTrue(prot.is_fully_protected)
            res_latched = acquire_e01_into_case(
                ws,
                loop_dev,
                E01AcquisitionConfig(evidence_id="EV-T01", **cfg_base),
                trust_store=tstore,
                _python_src_override=self._art["staged_python_src"],
            )
            self.assertEqual(res_latched.source_protection_assurance, ASSURANCE_KERNEL_LATCHED_RO)
            self.assertFalse(res_latched.standard_ro_fallback_used)
            self.assertTrue(res_latched.continuous_kernel_write_block_guaranteed)
            self.assertGreaterEqual(res_latched.evidence_record.segment_count, 3)

            # External ewfverify check
            first_seg = ws.evidence_dir / final_dir_name("EV-T01") / "EV-T01.E01"
            ev_p = self._run_cmd(["ewfverify", str(first_seg)], check=False)
            self.assertEqual(ev_p.returncode, 0, msg=ev_p.stdout + ev_p.stderr)

            # End-to-end verify + recover (pass staged python_src for developer checkout under sudo)
            rep = verify_evidence_image(
                ws,
                "EV-T01",
                "examiner@vestara",
                trust_store=tstore,
                launcher_path=str(self._art["launcher_res"].output_path),
                shim_path=str(self._art["shim_res"].output_path),
                expected_launcher_sha256=self._art["launcher_res"].sha256,
                expected_shim_sha256=self._art["shim_res"].sha256,
                _python_src_override=self._art["staged_python_src"],
            )
            self.assertEqual(rep.outcome, E01VerifyOutcome.VERIFIED_OK)
            self.assertEqual(rep.exit_code, 0)
            self.assertEqual(ws.get_evidence("EV-T01").verification_status, "VERIFIED_OK")

            with mock.patch.dict(os.environ, {"VESTARA_KEY_STORE": str(ws.private_key_store_dir)}):
                rc_rec, out_rec, err_rec = _run_cli(["case", "recover", str(ws.root_dir)])
            self.assertEqual(rc_rec, 0, msg=err_rec)
            actions = {i["evidence_id"]: i["action"] for i in json.loads(out_rec)["items"]}
            self.assertEqual(actions["EV-T01"], RecoveryAction.NO_ACTION_NEEDED.value)
        finally:
            self._detach_loop(loop_dev)

    def test_e01_t02_real_dmsetup_dm_error_target(self) -> None:
        if not shutil.which("dmsetup"):
            self.fail("dmsetup is required on Debian 13 privileged VM for E01-T02")
        work = Path(tempfile.mkdtemp(prefix="p4c_t02_", dir=self._art["tmp_root"]))
        media_size = 2 * 1024 * 1024  # 4096 sectors of 512 bytes
        img = work / "dm_backing.img"
        raw_src = self._make_backing_img(img, media_size)
        loop_dev = self._attach_loop(img, readonly=True)
        dm_name = f"vestara_p4c_dmerr_{os.getpid()}"
        dm_path = f"/dev/mapper/{dm_name}"
        table = (
            f"0 1000 linear {loop_dev} 0\n"
            f"1000 4 error\n"
            f"1004 2000 linear {loop_dev} 1004\n"
            f"3004 2 error\n"
            f"3006 1090 linear {loop_dev} 3006\n"
        )
        self._run_cmd(["dmsetup", "create", "--readonly", dm_name], input_text=table)
        try:
            # Resolve real /dev/dm-N node and apply kernel protection (or RO fallback if dm lacks attr)
            dm_real = str(Path(dm_path).resolve())
            use_fallback = False
            try:
                designate_device_protected(dm_real)
            except EvidenceProtectionError:
                self._run_cmd(["blockdev", "--setro", dm_real])
                use_fallback = True

            ws, kp, tstore = _init_case(work)
            common_kw: dict[str, Any] = dict(
                label="T02 dm-error",
                actor="examiner@vestara",
                compression_level="none",
                max_segment_bytes=1 * 1024 * 1024,
                shim_path=str(self._art["shim_res"].output_path),
                launcher_path=str(self._art["launcher_res"].output_path),
                expected_shim_sha256=self._art["shim_res"].sha256,
                expected_launcher_sha256=self._art["launcher_res"].sha256,
                allow_volatile_destination=True,
                allow_standard_ro_fallback=use_fallback,
            )

            # 1. abort policy fails closed on sector 1000 into F-CP2
            with self.assertRaises(SourceReadError):
                acquire_e01_into_case(
                    ws,
                    dm_path,
                    E01AcquisitionConfig(evidence_id="EV-DM-ABORT", error_policy="abort", **common_kw),
                    trust_store=tstore,
                    _python_src_override=self._art["staged_python_src"],
                )
            self.assertEqual(ws.get_evidence("EV-DM-ABORT").verification_status, "INCOMPLETE_FAILED")

            # 2. zero-continue with max_error_ranges=1 aborts on 2nd bad range into F-CP2
            with self.assertRaises(ErrorRangeLimitExceeded):
                acquire_e01_into_case(
                    ws,
                    dm_path,
                    E01AcquisitionConfig(
                        evidence_id="EV-DM-CAP",
                        error_policy="zero-continue",
                        max_error_ranges=1,
                        **common_kw,
                    ),
                    trust_store=tstore,
                    _python_src_override=self._art["staged_python_src"],
                )
            self.assertEqual(ws.get_evidence("EV-DM-CAP").verification_status, "INCOMPLETE_FAILED")

            # 3. zero-continue isolates EXACTLY [1000..1003] and [3004..3005]
            res = acquire_e01_into_case(
                ws,
                dm_path,
                E01AcquisitionConfig(
                    evidence_id="EV-DM-ZC",
                    error_policy="zero-continue",
                    **common_kw,
                ),
                trust_store=tstore,
                _python_src_override=self._art["staged_python_src"],
            )
            rec = res.evidence_record
            self.assertEqual(rec.bad_sector_count, 6)
            self.assertEqual(
                json.loads(rec.bad_sector_ranges_json),
                [
                    {
                        "start_sector": 1000,
                        "sector_count": 4,
                        "byte_offset": 1000 * 512,
                        "byte_length": 4 * 512,
                    },
                    {
                        "start_sector": 3004,
                        "sector_count": 2,
                        "byte_offset": 3004 * 512,
                        "byte_length": 2 * 512,
                    },
                ],
            )
            self.assertIsNone(rec.source_stream_sha256)
            self.assertIsNone(rec.source_stream_blake2b)
            self.assertEqual(rec.read_error_assurance, "DEGRADED_ZERO_FILLED")
            self.assertEqual(rec.verification_status, "ACQUIRED_WITH_READ_ERRORS_VERIFIED")

            # Compute independent reference V1 + acquired_stream digests
            expected_acq = bytearray(raw_src)
            expected_acq[1000 * 512 : 1004 * 512] = b"\x00" * (4 * 512)
            expected_acq[3004 * 512 : 3006 * 512] = b"\x00" * (2 * 512)
            exp_bytes = bytes(expected_acq)
            self.assertEqual(rec.acquired_stream_sha256, hashlib.sha256(exp_bytes).hexdigest())
            self.assertEqual(rec.acquired_stream_blake2b, hashlib.blake2b(exp_bytes, digest_size=32).hexdigest())
            exp_v1 = _compute_v1(
                exp_bytes,
                sector_size=512,
                bad_sector_ranges=(_make_bad_range(1000, 4), _make_bad_range(3004, 2)),
            )
            self.assertEqual(rec.readable_extents_sha256, exp_v1.readable_extents_sha256)

            # External ewfverify + vestara verify + recovery
            first_seg = ws.evidence_dir / final_dir_name("EV-DM-ZC") / "EV-DM-ZC.E01"
            ev_p = self._run_cmd(["ewfverify", str(first_seg)], check=False)
            self.assertEqual(ev_p.returncode, 0, msg=ev_p.stdout + ev_p.stderr)

            vrep = verify_e01_evidence(
                ws,
                "EV-DM-ZC",
                "examiner@vestara",
                trust_store=tstore,
                launcher_path=str(self._art["launcher_res"].output_path),
                shim_path=str(self._art["shim_res"].output_path),
                expected_launcher_sha256=self._art["launcher_res"].sha256,
                expected_shim_sha256=self._art["shim_res"].sha256,
                _python_src_override=self._art["staged_python_src"],
            )
            self.assertEqual(vrep.outcome, E01VerifyOutcome.VERIFIED_WITH_READ_ERRORS)
            self.assertEqual(vrep.exit_code, 0)
            self.assertEqual(ws.get_evidence("EV-DM-ZC").verification_status, "VERIFIED_WITH_READ_ERRORS")

            rec_rep = recover_interrupted_acquisitions(
                ws.root_dir, actor="examiner@vestara", keypair=kp, trusted_key_store=tstore
            )
            by_id = {i.evidence_id: i.action for i in rec_rep.items}
            self.assertEqual(by_id["EV-DM-ZC"], RecoveryAction.NO_ACTION_NEEDED)
        finally:
            subprocess.run(["dmsetup", "remove", "--force", dm_name], capture_output=True, check=False)
            self._detach_loop(loop_dev)

    def test_mid_acquisition_source_safety_drift_gates_2a_and_4(self) -> None:
        """Proves Gates 2a (zero side effects) and Gate 4 (F-CP2 quarantine, never promotes)."""
        work = Path(tempfile.mkdtemp(prefix="p4c_drift_", dir=self._art["tmp_root"]))
        img = work / "ext4_src.img"
        img.write_bytes(b"\x00" * (2 * 1024 * 1024))
        self._run_cmd(["mkfs.ext4", "-F", "-q", str(img)])
        mnt = work / "mnt"
        mnt.mkdir()
        loop_dev = self._attach_unlatched_loop(img, readonly=False)
        try:
            self._run_cmd(["blockdev", "--setro", loop_dev])
            ws, _, tstore = _init_case(work)
            cfg_kw: dict[str, Any] = dict(
                label="Drift",
                actor="examiner@vestara",
                compression_level="none",
                shim_path=str(self._art["shim_res"].output_path),
                launcher_path=str(self._art["launcher_res"].output_path),
                expected_shim_sha256=self._art["shim_res"].sha256,
                expected_launcher_sha256=self._art["launcher_res"].sha256,
                allow_volatile_destination=True,
                allow_standard_ro_fallback=True,
            )

            # 1. Gate 2a: clearing fallback RO between Gate 1 and Gate 2a -> clean abort, ZERO DB/staging side effects
            with self.assertRaises(EvidenceProtectionError):
                acquire_e01_into_case(
                    ws,
                    loop_dev,
                    E01AcquisitionConfig(evidence_id="EV-DRIFT-G2A", **cfg_kw),
                    trust_store=tstore,
                    _python_src_override=self._art["staged_python_src"],
                    _after_lock_before_gate2a_hook=lambda: self._run_cmd(["blockdev", "--setrw", loop_dev]),
                )
            self.assertEqual(ws.list_evidence(), [])
            self.assertFalse((ws.evidence_dir / staging_dir_name("EV-DRIFT-G2A")).exists())

            # 2. Gate 4: mounting the source device mid-acquisition -> F-CP2 quarantine, NEVER promoted!
            self._run_cmd(["blockdev", "--setro", loop_dev])
            mounted = False

            def _mount_mid_flight() -> None:
                nonlocal mounted
                self._run_cmd(["mount", "-o", "ro,noload", loop_dev, str(mnt)])
                mounted = True

            try:
                with self.assertRaises(Exception):
                    acquire_e01_into_case(
                        ws,
                        loop_dev,
                        E01AcquisitionConfig(evidence_id="EV-DRIFT-G4", **cfg_kw),
                        trust_store=tstore,
                        _python_src_override=self._art["staged_python_src"],
                        _after_read_before_gate4_hook=_mount_mid_flight,
                    )
            finally:
                if mounted:
                    subprocess.run(["umount", str(mnt)], capture_output=True, check=False)

            self.assertFalse((ws.evidence_dir / final_dir_name("EV-DRIFT-G4")).exists())
            self.assertEqual(ws.get_evidence("EV-DRIFT-G4").verification_status, "INCOMPLETE_FAILED")
        finally:
            self._detach_loop(loop_dev)


class TestF1TamperClassificationAndRealNonMutation(unittest.TestCase):
    """Cross-platform F1 Revision 4 real-SQLite non-mutation & genuine tamper-persistence tests."""

    @staticmethod
    def _capture_db_snapshot(ws: CaseWorkspace, evidence_id: str) -> dict[str, Any]:
        with ws.connect() as conn:
            ev = conn.execute(
                "SELECT verification_status, verified_at FROM evidence_items WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            segs = [
                (int(r["segment_index"]), str(r["verification_status"]))
                for r in conn.execute(
                    "SELECT segment_index, verification_status FROM evidence_segments "
                    "WHERE evidence_id = ? ORDER BY segment_index ASC",
                    (evidence_id,),
                ).fetchall()
            ]
            jcnt = int(conn.execute("SELECT COUNT(*) FROM custody_journal").fetchone()[0])
            jhead = conn.execute(
                "SELECT seq, entry_hash FROM custody_journal ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            cps = [
                (int(r["checkpoint_id"]), int(r["up_to_seq"]), str(r["entry_hash"]))
                for r in conn.execute(
                    "SELECT checkpoint_id, up_to_seq, entry_hash FROM custody_checkpoints "
                    "ORDER BY checkpoint_id ASC"
                ).fetchall()
            ]
            return {
                "item_status": str(ev["verification_status"]),
                "verified_at": ev["verified_at"],
                "segments": segs,
                "journal_count": jcnt,
                "journal_head": (int(jhead["seq"]), str(jhead["entry_hash"])),
                "checkpoints": cps,
            }

    @staticmethod
    def _run_real_worker_and_parse(exc_to_raise: BaseException) -> Exception:
        """Execute real `worker_mod.run_worker_main()` and `parse_worker_response_payload()`."""
        req_bytes = json.dumps(
            {
                "schema_version": 1,
                "shim_path": worker_mod.SANDBOX_SHIM_PATH,
                "shim_sha256": "a" * 64,
                "segment_paths": ["/snap/EV-F1.E01"],
                "expected_media_size_bytes": 4096,
                "compute_readable_extents_v1": True,
                "max_error_ranges": 64,
                "read_chunk_bytes": 4096,
            }
        ).encode("utf-8")
        captured_fd3: list[bytes] = []

        def _capture_write(fd: int, payload: bytes) -> None:
            if fd == worker_mod.RESPONSE_FD:
                captured_fd3.append(payload)

        with (
            mock.patch.object(worker_mod, "_read_bounded_fd", return_value=req_bytes),
            mock.patch.object(worker_mod, "_write_all_fd", side_effect=_capture_write),
            mock.patch.object(worker_mod, "assert_single_threaded", return_value=1),
            mock.patch.object(os, "getuid", return_value=65534, create=True),
            mock.patch.object(os, "geteuid", return_value=65534, create=True),
            mock.patch.object(os, "getgid", return_value=65534, create=True),
            mock.patch.object(os, "getegid", return_value=65534, create=True),
            mock.patch.object(worker_mod, "load_ewf_shim", side_effect=exc_to_raise),
            mock.patch.object(sys, "stderr", io.StringIO()),
        ):
            rc = worker_mod.run_worker_main()
        assert rc == 1 and len(captured_fd3) == 1
        try:
            parse_worker_response_payload(
                captured_fd3[0],
                expected_segment_paths=["/snap/EV-F1.E01"],
                compute_readable_extents_v1=True,
            )
        except Exception as parsed_exc:
            return parsed_exc
        raise AssertionError("Expected parse_worker_response_payload() to raise")

    def test_f1_01_string_heuristic_symbols_removed_from_e01_verify(self) -> None:
        self.assertFalse(hasattr(e01_verify_mod, "_CONTAINER_CORRUPTION_HINTS"))
        self.assertFalse(hasattr(e01_verify_mod, "_is_container_integrity_worker_error"))

    def test_f1_02_operational_worker_exceptions_zero_mutation_real_sqlite(self) -> None:
        operational_exceptions: tuple[BaseException, ...] = (
            MemoryError("libewf ewf sha256 mismatch digest mismatch corrupt EwfReadError"),
            ewf_seccomp.SeccompInstallError("seccomp ewf error"),
            worker_mod.SandboxWxeViolationError("wxe ewf error"),
            ewf_shim.EwfShimLoadError("shim ewf load error"),
            ewf_shim.EwfIsolationError("isolation ewf error"),
            worker_mod.SandboxRequestValidationError("bad ewf request"),
            UnsafeEvidencePathError("symlink in ewf path"),
            OSError(errno.EIO, "I/O error reading ewf"),
            OSError(errno.EMFILE, "Too many open files"),
            OSError(errno.ENFILE, "File table overflow"),
            OSError(errno.EACCES, "Permission denied"),
            OSError(errno.ENOSPC, "No space left on device"),
            FileNotFoundError("unrelated runtime file missing"),
            ewf_shim.EwfReadError("untyped operational read error"),
            worker_mod.OperationalWorkerError(
                "SHIM_LIBEWF_UNCLASSIFIED_ERROR",
                "opaque libewf failure with errno == 0 (rc=-8)",
            ),
            worker_mod.OperationalWorkerError(
                "SHIM_CAPACITY_EXCEEDED",
                "acquiry error range buffer capacity exceeded (rc=-7)",
            ),
            ValueError("internal hasher programming bug"),
        )
        for exc_obj in operational_exceptions:
            with self.subTest(exc=type(exc_obj).__name__, msg=str(exc_obj)), tempfile.TemporaryDirectory() as td:
                fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-F1-OP")
                ws = fx["workspace"]
                before = self._capture_db_snapshot(ws, "EV-F1-OP")
                parsed_exc = self._run_real_worker_and_parse(exc_obj)
                self.assertIsInstance(parsed_exc, SandboxWorkerOperationalError)
                self.assertNotIsInstance(parsed_exc, SandboxContainerIntegrityError)

                rep = verify_e01_evidence(
                    ws,
                    "EV-F1-OP",
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(parsed_exc),
                )
                self.assertEqual(rep.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
                self.assertEqual(rep.exit_code, 8)
                self.assertFalse(rep.passed)
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NOT_APPLICABLE)
                self.assertEqual(rep.verification_status, before["item_status"])
                self.assertIsNone(rep.custody_seq)
                self.assertFalse(rep.custody_mutated)
                self.assertFalse(rep.tamper_recorded_in_custody)
                self.assertEqual(rep.mismatches, ())
                self.assertEqual(self._capture_db_snapshot(ws, "EV-F1-OP"), before)

    def test_f1_03_stage5a_private_snapshot_and_fail_closed_dispatch_zero_mutation_real_sqlite(self) -> None:
        class _UnknownSnapshotSubclass(SnapshotIntegrityError):
            pass

        class _UnknownWorkerIntegritySubclass(SandboxContainerIntegrityError):
            pass

        non_tamper_exceptions: tuple[Exception, ...] = (
            SnapshotArtifactIntegrityError(
                "Stage 5a private snapshot digest mismatch on EV-F1-5A.E01",
                reason_code="SNAPSHOT_POST_PARSE_REHASH_MISMATCH",
            ),
            SnapshotIsolationError(
                "Private verification snapshot disappeared during Stage 5a",
                reason_code="SNAPSHOT_DISAPPEARED_DURING_VERIFICATION",
            ),
            SnapshotIsolationError(
                "Snapshot shares inode with original evidence",
                reason_code="SNAPSHOT_ISOLATION_SHARED_INODE",
            ),
            SnapshotIsolationError(
                "snap_dir_fd identity changed",
                reason_code="SNAPSHOT_ISOLATION_DIR_IDENTITY_CHANGED",
            ),
            SnapshotOperationalIOError(
                "Unexplained short read during Stage 3 copy",
                reason_code="SNAPSHOT_UNEXPLAINED_SHORT_READ",
            ),
            SnapshotOperationalIOError(
                "Missing scratch directory",
                reason_code="SCRATCH_DIR_IO_ERROR",
            ),
            UnsafeEvidencePathError("Symlink rejected in Stage 3"),
            FileNotFoundError("Unrelated FileNotFoundError"),
            OSError(errno.EIO, "Stage 3 EIO"),
            SnapshotIntegrityError("Unspecified reason_code must fail safe operationally"),
            SnapshotIntegrityError("Unrecognized reason_code", reason_code="UNKNOWN_CODE"),
            _UnknownSnapshotSubclass(
                "Unrecognized subclass must fail safe operationally",
                reason_code=SNAPSHOT_REASON_PRE_PARSE_SHA256_MISMATCH,
            ),
            _UnknownWorkerIntegritySubclass(
                "Unrecognized worker integrity subclass must fail safe",
                error_code="CONTAINER_ACQUIRED_SHA256_MISMATCH",
            ),
            SandboxWorkerExecutionError("bare libewf sha256 mismatch corrupt"),
        )
        for exc_obj in non_tamper_exceptions:
            with self.subTest(exc=type(exc_obj).__name__, msg=str(exc_obj)), tempfile.TemporaryDirectory() as td:
                fx = _make_committed_e01_fixture(Path(td), evidence_id="EV-F1-5A")
                ws = fx["workspace"]
                before = self._capture_db_snapshot(ws, "EV-F1-5A")

                rep = verify_e01_evidence(
                    ws,
                    "EV-F1-5A",
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(exc_obj),
                )
                self.assertEqual(rep.outcome, E01VerifyOutcome.OPERATIONAL_ERROR)
                self.assertEqual(rep.exit_code, 8)
                self.assertFalse(rep.passed)
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.NOT_APPLICABLE)
                self.assertEqual(rep.verification_status, before["item_status"])
                self.assertIsNone(rep.custody_seq)
                self.assertFalse(rep.custody_mutated)
                self.assertFalse(rep.tamper_recorded_in_custody)
                self.assertEqual(rep.mismatches, ())
                self.assertEqual(self._capture_db_snapshot(ws, "EV-F1-5A"), before)

    def test_f1_04_genuine_integrity_mismatches_commit_tamper_audit_real_sqlite(self) -> None:
        integrity_cases: tuple[tuple[Exception, str, bool], ...] = (
            (
                self._run_real_worker_and_parse(
                    worker_mod.ContainerIntegrityError(
                        "CONTAINER_ACQUIRED_SHA256_MISMATCH",
                        "Expected acquired_stream_sha256 mismatch",
                    )
                ),
                "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                False,
            ),
            (
                self._run_real_worker_and_parse(
                    worker_mod.ContainerIntegrityError(
                        "CONTAINER_STREAM_LENGTH_MISMATCH",
                        "clean-read total_read != media_size",
                    )
                ),
                "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                False,
            ),
            (
                self._run_real_worker_and_parse(
                    worker_mod.InvalidContainerBadSectorMetadataError(
                        "Adjacent error2 ranges coalesce past UINT32_MAX"
                    )
                ),
                "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                False,
            ),
            (
                SnapshotIntegrityError(
                    "Authoritative manifest segment missing",
                    reason_code=SNAPSHOT_REASON_MANIFEST_SEGMENT_MISSING,
                ),
                "SEGMENT_MISSING_OR_UNSAFE",
                False,
            ),
            (
                SnapshotIntegrityError(
                    "Authoritative evidence directory missing",
                    reason_code=SNAPSHOT_REASON_MANIFEST_DIR_MISSING,
                ),
                "SEGMENT_MISSING_OR_UNSAFE",
                False,
            ),
            (
                SnapshotIntegrityError(
                    "Original segment mutated between open() and lstat()",
                    reason_code=SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
                ),
                "CONCURRENT_EVIDENCE_MUTATION",
                True,
            ),
            (
                SnapshotIntegrityError(
                    "Segment size mismatch confirmed by fstat",
                    reason_code=SNAPSHOT_REASON_PRE_PARSE_SIZE_MISMATCH,
                ),
                "SEGMENT_PRE_PARSE_HASH_MISMATCH",
                False,
            ),
            (
                SnapshotIntegrityError(
                    "Segment SHA-256 mismatch before worker spawn",
                    reason_code=SNAPSHOT_REASON_PRE_PARSE_SHA256_MISMATCH,
                ),
                "SEGMENT_PRE_PARSE_HASH_MISMATCH",
                False,
            ),
        )
        for idx, (exc_obj, exp_cat, exp_mut) in enumerate(integrity_cases):
            with self.subTest(case=idx, exc=type(exc_obj).__name__, cat=exp_cat), tempfile.TemporaryDirectory() as td:
                eid = f"EV-F1-TAMP-{idx}"
                fx = _make_committed_e01_fixture(Path(td), evidence_id=eid)
                ws = fx["workspace"]
                before = self._capture_db_snapshot(ws, eid)

                rep = verify_e01_evidence(
                    ws,
                    eid,
                    "examiner@vestara",
                    trust_store=fx["trust_store"],
                    _verify_snapshot_fn=lambda **_kw: (_ for _ in ()).throw(exc_obj),
                )
                self.assertEqual(rep.outcome, E01VerifyOutcome.TAMPER_DETECTED)
                self.assertEqual(rep.exit_code, 3)
                self.assertFalse(rep.passed)
                self.assertEqual(rep.audit_persistence, AuditPersistenceOutcome.CONFIRMED_COMMITTED)
                self.assertTrue(rep.custody_mutated)
                self.assertTrue(rep.tamper_recorded_in_custody)
                self.assertEqual(rep.concurrent_evidence_mutation_detected, exp_mut)
                self.assertTrue(any(m["category"] == exp_cat for m in rep.mismatches))

                after = self._capture_db_snapshot(ws, eid)
                self.assertEqual(after["item_status"], "TAMPER_DETECTED")
                self.assertTrue(all(st == "TAMPER_DETECTED" for _, st in after["segments"]))
                self.assertEqual(after["journal_count"], before["journal_count"] + 1)
                self.assertEqual(len(after["checkpoints"]), len(before["checkpoints"]) + 1)
                with ws.connect() as conn:
                    chain_res = CustodyChain(conn).verify_chain(trust_store=fx["trust_store"])
                    self.assertTrue(chain_res.valid)
                    self.assertTrue(chain_res.trusted_signer)


if __name__ == "__main__":
    unittest.main()
