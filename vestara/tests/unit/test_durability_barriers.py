# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit & Linux kernel-primitive tests for Phase 3c durability barriers (Revision 7).

Covers:
- Strict unambiguous `evidence_id` grammar and bijective `parse_evidence_dir_entry` (`B3`).
- Strict Barrier 1 -> 2 -> 3 -> 4 promotion ordering.
- Barrier 1 `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` flags + `fstat()` regular-file
  rejection of symlinks, FIFOs, subdirectories, and empty files BEFORE `fsync` (`B5`).
- `R1` atomic `renameat2(RENAME_NOREPLACE)` race against an empty destination directory
  and fail-closed `UnsupportedDurabilityPrimitiveError` on `ENOSYS`/`EOPNOTSUPP`.
- `R2`/`B2`/`D5`/`E1`/`E2` no-overwrite marker publication, compatible reuse, fail-closed
  conflict/malformed/duplicate-key/symlink handling, strict UTC (`utcoffset() == 0`),
  `evidence_manifest_sha256` digest check, and `compute_entry_hash()` self-consistency.
- `R3`/`C4`/`D4` `CaseLifecycleLock` serialization, lock-guarded temp cleanup, normal
  Python `os.fork()` at-fork defense-in-depth cleanup, AND deliberate `os.dup(lock.fd)` +
  `fork()` + parent `SIGKILL` proving recovery observes kernel `flock` still held.
- `R8`/`B3` descriptor-relative safety and deterministic `.incomplete.<16hex>/` split-brain
  quarantine without modifying existing `.incomplete/`.
"""

from __future__ import annotations

import copy
import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from vestara.common.hashing import blake2b_256_hex, canonical_json_bytes, sha256_hex
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import GENESIS_PREV_HASH, compute_entry_hash
from vestara.evidence.durability import (
    CASE_LOCK_FILENAME,
    EVIDENCE_MANIFEST_DIGEST_DOMAIN,
    MARKER_SCHEMA_VERSION,
    MARKER_TYPE_COMMIT_INTENT,
    MARKER_TYPE_INDETERMINATE,
    MARKER_TYPE_PENDING_DB_RECORD,
    PROVENANCE_ACQUISITION_SIGNED,
    RENAME_NOREPLACE,
    CaseLifecycleLock,
    CaseLockError,
    MarkerConflictError,
    MarkerFormatError,
    PromotionConflictError,
    UnsafeEvidencePathError,
    UnsupportedDurabilityPrimitiveError,
    cleanup_stale_marker_temps,
    commit_intent_filename,
    compute_evidence_manifest_sha256,
    final_dir_name,
    list_evidence_dir_safe,
    marker_temp_filename,
    parse_evidence_dir_entry,
    pending_db_record_filename,
    promote_staging_directory_durable,
    quarantine_dir_name,
    quarantine_evidence_directory,
    read_durable_marker,
    staging_dir_name,
    unlink_durable_marker,
    validate_evidence_id,
    validate_iso_utc,
    write_atomic_durable_marker,
)

IS_LINUX = sys.platform.startswith("linux")


def _sample_commit_intent(
    evidence_id: str = "ev-001",
    *,
    seg_bytes: bytes = b"E01-SEGMENT-DATA-BLOCK-0001",
    created_at_utc: str | None = None,
    actor: str = "examiner-a",
) -> dict:
    ts = "2026-11-22T08:00:00.000000Z"
    seg_sha = sha256_hex(seg_bytes)
    seg_b2b = blake2b_256_hex(seg_bytes)
    stream_sha = sha256_hex(b"RAW-STREAM-" + seg_bytes)
    stream_b2b = blake2b_256_hex(b"RAW-STREAM-" + seg_bytes)
    container_rel = f"evidence/{evidence_id}.e01"

    ev_fields = {
        "evidence_id": evidence_id,
        "label": "Primary Disk",
        "source_path": "/dev/loop0",
        "image_path": container_rel,
        "size_bytes": 4096,
        "sha256": stream_sha,
        "blake2b": stream_b2b,
        "acquisition_mode": "offline",
        "protection_state": "RO_BLOCK_LOCKED",
        "acquired_at": ts,
        "started_at": ts,
        "completed_at": ts,
        "acquisition_tool": "vestara-e01-acquire",
        "kernel_release": "6.12.117-vestara",
        "source_metadata_json": '{"model":"TestDisk"}',
        "verified_at": ts,
        "verification_status": "VERIFIED_AT_ACQUISITION",
        "image_format": "e01",
        "container_relpath": container_rel,
        "compression_level": "fast",
        "segment_count": 1,
        "total_container_bytes": len(seg_bytes),
        "acquisition_tool_version": "0.2.0",
        "error_policy": "abort",
        "source_stream_sha256": stream_sha,
        "source_stream_blake2b": stream_b2b,
        "acquired_stream_sha256": stream_sha,
        "acquired_stream_blake2b": stream_b2b,
        "readable_extents_sha256": None,
        "read_error_assurance": "VERIFIED_ZERO_ERRORS",
        "bad_sector_count": 0,
        "bad_sector_ranges_json": "[]",
        "e01_metadata_json": '{"case_number":"CASE-001"}',
    }
    segments = [
        {
            "evidence_id": evidence_id,
            "segment_index": 1,
            "segment_filename": "image.E01",
            "segment_relpath": f"{container_rel}/image.E01",
            "size_bytes": len(seg_bytes),
            "sha256": seg_sha,
            "blake2b": seg_b2b,
            "provenance_source": PROVENANCE_ACQUISITION_SIGNED,
            "verification_status": "VERIFIED_AT_ACQUISITION",
        }
    ]
    manifest_sha = compute_evidence_manifest_sha256(ev_fields, segments)
    details = {
        "evidence_manifest_domain": EVIDENCE_MANIFEST_DIGEST_DOMAIN,
        "evidence_manifest_sha256": manifest_sha,
        "size_bytes": ev_fields["size_bytes"],
        "segment_count": ev_fields["segment_count"],
        "total_container_bytes": ev_fields["total_container_bytes"],
        "bad_sector_count": ev_fields["bad_sector_count"],
        "acquired_stream_sha256": ev_fields["acquired_stream_sha256"],
        "acquired_stream_blake2b": ev_fields["acquired_stream_blake2b"],
        "source_stream_sha256": ev_fields["source_stream_sha256"],
        "source_stream_blake2b": ev_fields["source_stream_blake2b"],
        "readable_extents_sha256": ev_fields["readable_extents_sha256"],
        "read_error_assurance": ev_fields["read_error_assurance"],
        "container_relpath": ev_fields["container_relpath"],
        "segments": segments,
    }
    prev_hash = sha256_hex(b"prior-step4-entry")
    entry_hash = compute_entry_hash(
        seq=2,
        timestamp=ts,
        actor=actor,
        action="EVIDENCE_ACQUIRED",
        evidence_id=evidence_id,
        details=details,
        prev_hash=prev_hash,
    )
    return {
        "schema_version": MARKER_SCHEMA_VERSION,
        "marker_type": MARKER_TYPE_COMMIT_INTENT,
        "evidence_id": evidence_id,
        "created_at_utc": created_at_utc or ts,
        "evidence_dir_relpath": container_rel,
        "expected_evidence_fields": ev_fields,
        "expected_segments": segments,
        "expected_custody_entry": {
            "seq": 2,
            "timestamp": ts,
            "actor": actor,
            "action": "EVIDENCE_ACQUIRED",
            "evidence_id": evidence_id,
            "details": details,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        },
    }


class TestValidationAndNaming(unittest.TestCase):
    def test_evidence_id_validation_and_bijective_parsing(self) -> None:
        self.assertEqual(validate_evidence_id("ev-001"), "ev-001")
        self.assertEqual(validate_evidence_id("DISK_A.1"), "DISK_A.1")

        for bad in (
            "",
            ".hidden",
            "-leading-dash",
            "ev..001",
            "ev/001",
            "ev\\001",
            "ev.e01",
            "ev.E01.part",
            "a" * 129,
            123,
            None,
        ):
            with self.assertRaises(UnsafeEvidencePathError, msg=f"Should reject {bad!r}"):
                validate_evidence_id(bad)

        # Bijective classification across all 8 canonical patterns including nonce quarantine.
        nonce = "0123456789abcdef"
        cases = [
            (staging_dir_name("ev-42"), ("staging", "ev-42")),
            (final_dir_name("ev-42"), ("final", "ev-42")),
            (quarantine_dir_name("ev-42"), ("quarantine_primary", "ev-42")),
            (quarantine_dir_name("ev-42", nonce), ("quarantine_nonce", "ev-42")),
            (commit_intent_filename("ev-42"), ("commit_intent", "ev-42")),
            ("ev-42.e01.INDETERMINATE_RECONCILIATION_REQUIRED.json", ("indeterminate", "ev-42")),
            (pending_db_record_filename("ev-42"), ("pending_db_record", "ev-42")),
            (marker_temp_filename("ev-42", "a" * 32), ("marker_temp", "ev-42")),
            ("legacy-raw.raw", None),
            ("ev-42.e01.incomplete.nothex16", None),
        ]
        for entry_name, expected in cases:
            self.assertEqual(parse_evidence_dir_entry(entry_name), expected, msg=entry_name)

    def test_strict_iso_utc_validation_b2(self) -> None:
        # Accepted actual UTC forms.
        self.assertEqual(validate_iso_utc("2026-11-22T08:00:00.000000Z"), "2026-11-22T08:00:00.000000Z")
        self.assertEqual(validate_iso_utc("2026-11-22T08:00:00Z"), "2026-11-22T08:00:00Z")
        self.assertEqual(validate_iso_utc("2026-11-22T08:00:00+00:00"), "2026-11-22T08:00:00+00:00")
        self.assertEqual(validate_iso_utc("2026-11-22T08:00:00.123456+00:00"), "2026-11-22T08:00:00.123456+00:00")

        # Rejected non-UTC / malformed forms.
        for bad in (
            "2026-11-22T13:00:00+05:00",
            "2026-11-22T04:00:00-04:00",
            "2026-11-22T08:00:00-00:00",
            "2026-11-22T08:00:00",
            "2026-11-22T08:00:00z",
            "2026-11-22 08:00:00Z",
            "2026-11-22",
            " 2026-11-22T08:00:00Z",
            "2026-11-22T08:00:00Z ",
            "2026-02-30T08:00:00Z",
            "",
            None,
            12345,
        ):
            with self.assertRaises(MarkerFormatError, msg=f"Should reject timestamp {bad!r}"):
                validate_iso_utc(bad)


class TestBarriersAndPromotion(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vestara_p3c_dur_")
        self.case_dir = Path(self._tmp.name)
        self.ev_dir = self.case_dir / "evidence"
        self.ev_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _create_staging(self, evidence_id: str, files: dict[str, bytes]) -> Path:
        st_dir = self.ev_dir / staging_dir_name(evidence_id)
        st_dir.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (st_dir / name).write_bytes(data)
        return st_dir

    def test_barrier_order_1_to_4_and_promotion(self) -> None:
        self._create_staging("ev-001", {"image.E01": b"seg1", "image.E02": b"seg22"})
        events: list[str] = []

        def _fsync(fd: int) -> None:
            events.append("fsync")
            os.fsync(fd)

        def _hook(stage: str) -> None:
            events.append(stage)

        with CaseLifecycleLock(self.case_dir) as lock:
            res = promote_staging_directory_durable(
                self.ev_dir,
                "ev-001",
                expected_segment_filenames=["image.E01", "image.E02"],
                expected_segment_sizes={"image.E01": 4, "image.E02": 5},
                lock=lock,
                fsync_fn=_fsync,
                after_barrier_hook=_hook,
            )

        self.assertEqual(res.final_relpath, "evidence/ev-001.e01")
        self.assertEqual(res.synced_segments, ("image.E01", "image.E02"))
        self.assertFalse((self.ev_dir / staging_dir_name("ev-001")).exists())
        self.assertTrue((self.ev_dir / final_dir_name("ev-001") / "image.E01").is_file())
        # Verify strict barrier ordering.
        b1 = events.index("barrier_1")
        b2 = events.index("barrier_2")
        b3 = events.index("barrier_3")
        b4 = events.index("barrier_4")
        self.assertLess(b1, b2)
        self.assertLess(b2, b3)
        self.assertLess(b3, b4)
        # Barrier 1 must fsync both segment files before barrier_1 completes.
        self.assertEqual(events[:b1].count("fsync"), 2)

    def test_r1_race_against_empty_final_dir_rejected(self) -> None:
        self._create_staging("ev-race", {"image.E01": b"payload"})
        final_dir = self.ev_dir / final_dir_name("ev-race")

        def _create_empty_dest_before_b3(stage: str) -> None:
            if stage == "barrier_2":
                # Empty directory would be silently overwritten by plain POSIX rename(2)!
                final_dir.mkdir()

        with self.assertRaises(PromotionConflictError):
            promote_staging_directory_durable(
                self.ev_dir,
                "ev-race",
                expected_segment_filenames=["image.E01"],
                after_barrier_hook=_create_empty_dest_before_b3,
            )
        # Staging and existing final directory must both remain untouched.
        self.assertTrue((self.ev_dir / staging_dir_name("ev-race") / "image.E01").is_file())
        self.assertTrue(final_dir.is_dir())
        self.assertEqual(os.listdir(final_dir), [])

    def test_r1_unsupported_renameat2_fails_closed(self) -> None:
        for err_no in (errno.ENOSYS, errno.EOPNOTSUPP):
            eid = f"ev-unsup-{err_no}"
            self._create_staging(eid, {"image.E01": b"payload"})

            def _enosys(_old_fd: int, _old: str, _new_fd: int, _new: str, _flags: int) -> None:
                raise OSError(err_no, os.strerror(err_no))

            with self.assertRaises(UnsupportedDurabilityPrimitiveError):
                promote_staging_directory_durable(
                    self.ev_dir,
                    eid,
                    expected_segment_filenames=["image.E01"],
                    renameat2_fn=_enosys,
                )
            self.assertTrue((self.ev_dir / staging_dir_name(eid)).is_dir())
            self.assertFalse((self.ev_dir / final_dir_name(eid)).exists())

    def test_b5_barrier1_rejects_empty_and_subdir_before_fsync(self) -> None:
        # Empty segment rejected BEFORE fsync.
        self._create_staging("ev-empty", {"image.E01": b""})
        fsync_calls: list[int] = []
        with self.assertRaises(UnsafeEvidencePathError):
            promote_staging_directory_durable(
                self.ev_dir,
                "ev-empty",
                expected_segment_filenames=["image.E01"],
                fsync_fn=lambda fd: fsync_calls.append(fd),
            )
        self.assertEqual(fsync_calls, [])

        # Nested subdirectory rejected BEFORE fsync.
        st_dir = self.ev_dir / staging_dir_name("ev-subdir")
        st_dir.mkdir()
        (st_dir / "image.E01").mkdir()
        with self.assertRaises(UnsafeEvidencePathError):
            promote_staging_directory_durable(
                self.ev_dir,
                "ev-subdir",
                expected_segment_filenames=["image.E01"],
                fsync_fn=lambda fd: fsync_calls.append(fd),
            )
        self.assertEqual(fsync_calls, [])

    @unittest.skipUnless(IS_LINUX, "Requires Linux kernel primitives (O_NOFOLLOW/O_CLOEXEC/FIFO/renameat2)")
    def test_b5_linux_barrier1_flags_cloexec_symlink_and_fifo(self) -> None:
        import fcntl

        # 1. Verify FD_CLOEXEC is set on segment descriptors opened in Barrier 1.
        self._create_staging("ev-cloexec", {"image.E01": b"segment-data"})
        observed_cloexec: list[bool] = []
        real_open = os.open
        observed_flags: list[int] = []

        def _spy_open(path, flags, *args, **kwargs):
            if path == "image.E01":
                observed_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        def _spy_fsync(fd: int) -> None:
            fd_flags = fcntl.fcntl(fd, fcntl.F_GETFD)
            observed_cloexec.append(bool(fd_flags & fcntl.FD_CLOEXEC))
            os.fsync(fd)

        with patch("vestara.evidence.durability.os.open", side_effect=_spy_open):
            promote_staging_directory_durable(
                self.ev_dir,
                "ev-cloexec",
                expected_segment_filenames=["image.E01"],
                fsync_fn=_spy_fsync,
            )
        self.assertEqual(len(observed_flags), 1)
        expected_mask = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        self.assertEqual(observed_flags[0] & expected_mask, expected_mask)
        self.assertTrue(all(observed_cloexec))

        # 2. Symlink inside staging rejected BEFORE fsync.
        st_sym = self.ev_dir / staging_dir_name("ev-sym")
        st_sym.mkdir()
        target = self.case_dir / "outside.bin"
        target.write_bytes(b"outside")
        os.symlink(target, st_sym / "image.E01")
        fsync_calls: list[int] = []
        with self.assertRaises(UnsafeEvidencePathError):
            promote_staging_directory_durable(
                self.ev_dir,
                "ev-sym",
                expected_segment_filenames=["image.E01"],
                fsync_fn=lambda fd: fsync_calls.append(fd),
            )
        self.assertEqual(fsync_calls, [])

        # 3. FIFO inside staging rejected BEFORE fsync (and never blocks thanks to O_NONBLOCK).
        st_fifo = self.ev_dir / staging_dir_name("ev-fifo")
        st_fifo.mkdir()
        os.mkfifo(st_fifo / "image.E01")
        with self.assertRaises(UnsafeEvidencePathError):
            promote_staging_directory_durable(
                self.ev_dir,
                "ev-fifo",
                expected_segment_filenames=["image.E01"],
                fsync_fn=lambda fd: fsync_calls.append(fd),
            )
        self.assertEqual(fsync_calls, [])


class TestAtomicMarkersAndManifestChecks(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vestara_p3c_mrk_")
        self.case_dir = Path(self._tmp.name)
        self.ev_dir = self.case_dir / "evidence"
        self.ev_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_r2_no_overwrite_reuse_conflict_and_corrupt_preserved(self) -> None:
        intent = _sample_commit_intent("ev-m1")
        res1 = write_atomic_durable_marker(
            self.ev_dir, "ev-m1", MARKER_TYPE_COMMIT_INTENT, intent
        )
        self.assertFalse(res1.reused_existing)
        marker_path = self.ev_dir / commit_intent_filename("ev-m1")
        original_bytes = marker_path.read_bytes()

        # Compatible retry (different created_at_utc, identical binding fields) -> reused_existing=True.
        retry_intent = copy.deepcopy(intent)
        retry_intent["created_at_utc"] = "2026-11-22T09:00:00.000000Z"
        res2 = write_atomic_durable_marker(
            self.ev_dir, "ev-m1", MARKER_TYPE_COMMIT_INTENT, retry_intent
        )
        self.assertTrue(res2.reused_existing)
        self.assertEqual(marker_path.read_bytes(), original_bytes)

        # Conflicting payload (different actor in expected_custody_entry) -> MarkerConflictError, untouched.
        conflict_intent = _sample_commit_intent("ev-m1", actor="examiner-b")
        with self.assertRaises(MarkerConflictError):
            write_atomic_durable_marker(
                self.ev_dir, "ev-m1", MARKER_TYPE_COMMIT_INTENT, conflict_intent
            )
        self.assertEqual(marker_path.read_bytes(), original_bytes)

        # Corrupt existing marker on disk -> MarkerFormatError, untouched.
        corrupt_path = self.ev_dir / commit_intent_filename("ev-corrupt")
        corrupt_path.write_text('{"dup":1,"dup":2}', encoding="utf-8")
        with self.assertRaises(MarkerFormatError):
            write_atomic_durable_marker(
                self.ev_dir,
                "ev-corrupt",
                MARKER_TYPE_COMMIT_INTENT,
                _sample_commit_intent("ev-corrupt"),
            )
        self.assertEqual(corrupt_path.read_text(encoding="utf-8"), '{"dup":1,"dup":2}')

    def test_e1_and_e2_self_consistency_rejected_on_marker_validation(self) -> None:
        # 1. Wrong evidence_manifest_sha256 (E2) rejected.
        bad_manifest = _sample_commit_intent("ev-bad-e2")
        bad_manifest["expected_custody_entry"]["details"]["evidence_manifest_sha256"] = "0" * 64
        # Even if entry_hash is recomputed over the wrong manifest digest, validation MUST reject it.
        ce = bad_manifest["expected_custody_entry"]
        ce["entry_hash"] = compute_entry_hash(
            seq=ce["seq"],
            timestamp=ce["timestamp"],
            actor=ce["actor"],
            action=ce["action"],
            evidence_id=ce["evidence_id"],
            details=ce["details"],
            prev_hash=ce["prev_hash"],
        )
        with self.assertRaises(MarkerFormatError):
            write_atomic_durable_marker(
                self.ev_dir, "ev-bad-e2", MARKER_TYPE_COMMIT_INTENT, bad_manifest
            )

        # 2. Wrong evidence_manifest_domain (E2) rejected.
        bad_domain = _sample_commit_intent("ev-bad-dom")
        bad_domain["expected_custody_entry"]["details"]["evidence_manifest_domain"] = "wrong.domain.v1"
        with self.assertRaises(MarkerFormatError):
            write_atomic_durable_marker(
                self.ev_dir, "ev-bad-dom", MARKER_TYPE_COMMIT_INTENT, bad_domain
            )

        # 3. Wrong entry_hash (E1) rejected.
        bad_eh = _sample_commit_intent("ev-bad-e1")
        bad_eh["expected_custody_entry"]["entry_hash"] = "f" * 64
        with self.assertRaises(MarkerFormatError):
            write_atomic_durable_marker(
                self.ev_dir, "ev-bad-e1", MARKER_TYPE_COMMIT_INTENT, bad_eh
            )

        # 4. Non-UTC timestamp in expected_custody_entry (B2) rejected.
        bad_ts = _sample_commit_intent("ev-bad-ts")
        bad_ts["expected_custody_entry"]["timestamp"] = "2026-11-22T13:00:00+05:00"
        with self.assertRaises(MarkerFormatError):
            write_atomic_durable_marker(
                self.ev_dir, "ev-bad-ts", MARKER_TYPE_COMMIT_INTENT, bad_ts
            )

    def test_c3_d3_strict_int_rejects_bool_and_float(self) -> None:
        for bad_val in (True, False, 1.0):
            # schema_version == True (bool is a subclass of int in Python!) MUST be rejected.
            m1 = _sample_commit_intent("ev-bool-sv")
            m1["schema_version"] = bad_val
            with self.assertRaises(MarkerFormatError, msg=f"schema_version={bad_val!r}"):
                write_atomic_durable_marker(
                    self.ev_dir, "ev-bool-sv", MARKER_TYPE_COMMIT_INTENT, m1
                )

            # evidence_items strict int fields MUST reject bool/float.
            for int_col in ("size_bytes", "segment_count", "total_container_bytes", "bad_sector_count"):
                m2 = _sample_commit_intent("ev-bool-ev")
                m2["expected_evidence_fields"][int_col] = bad_val
                with self.assertRaises(MarkerFormatError, msg=f"{int_col}={bad_val!r}"):
                    write_atomic_durable_marker(
                        self.ev_dir, "ev-bool-ev", MARKER_TYPE_COMMIT_INTENT, m2
                    )

            # expected_segments strict int fields MUST reject bool/float.
            for seg_col in ("segment_index", "size_bytes"):
                m3 = _sample_commit_intent("ev-bool-seg")
                m3["expected_segments"][0][seg_col] = bad_val
                with self.assertRaises(MarkerFormatError, msg=f"seg.{seg_col}={bad_val!r}"):
                    write_atomic_durable_marker(
                        self.ev_dir, "ev-bool-seg", MARKER_TYPE_COMMIT_INTENT, m3
                    )

            # expected_custody_entry.seq MUST reject bool/float.
            m4 = _sample_commit_intent("ev-bool-seq")
            m4["expected_custody_entry"]["seq"] = bad_val
            with self.assertRaises(MarkerFormatError, msg=f"seq={bad_val!r}"):
                write_atomic_durable_marker(
                    self.ev_dir, "ev-bool-seq", MARKER_TYPE_COMMIT_INTENT, m4
                )

    @unittest.skipUnless(IS_LINUX, "Requires Linux O_CLOEXEC and O_NOFOLLOW")
    def test_d5_linux_marker_temp_uses_o_cloexec_and_rejects_symlink_marker(self) -> None:
        real_open = os.open
        temp_open_flags: list[int] = []

        def _spy_open(path, flags, *args, **kwargs):
            if isinstance(path, str) and path.startswith(".marker.") and path.endswith(".tmp"):
                temp_open_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        with patch("vestara.evidence.durability.os.open", side_effect=_spy_open):
            write_atomic_durable_marker(
                self.ev_dir, "ev-tmpf", MARKER_TYPE_COMMIT_INTENT, _sample_commit_intent("ev-tmpf")
            )
        self.assertEqual(len(temp_open_flags), 1)
        req = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        self.assertEqual(temp_open_flags[0] & req, req)

        # Symlinked marker rejected on read.
        real_file = self.case_dir / "real.json"
        real_file.write_bytes(canonical_json_bytes(_sample_commit_intent("ev-symm")))
        os.symlink(real_file, self.ev_dir / commit_intent_filename("ev-symm"))
        with self.assertRaises(UnsafeEvidencePathError):
            read_durable_marker(
                self.ev_dir,
                commit_intent_filename("ev-symm"),
                marker_type=MARKER_TYPE_COMMIT_INTENT,
                expected_evidence_id="ev-symm",
            )


class TestLocksQuarantineAndTempCleanup(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vestara_p3c_lck_")
        self.case_dir = Path(self._tmp.name)
        self.ev_dir = self.case_dir / "evidence"
        self.ev_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_r3_temp_cleanup_requires_held_lock_and_lock_not_unlinked(self) -> None:
        stale = self.ev_dir / marker_temp_filename("ev-1", "a" * 32)
        stale.write_text("partial", encoding="utf-8")

        unheld_lock = CaseLifecycleLock(self.case_dir)
        with self.assertRaises(CaseLockError):
            cleanup_stale_marker_temps(self.ev_dir, lock=unheld_lock)
        self.assertTrue(stale.exists())

        with CaseLifecycleLock(self.case_dir) as lock:
            removed = cleanup_stale_marker_temps(self.ev_dir, lock=lock)
            self.assertEqual(removed, [stale.name])
            # Second non-blocking lock fails while held.
            other = CaseLifecycleLock(self.case_dir)
            with self.assertRaises(CaseLockError):
                other.acquire(blocking=False)

        self.assertFalse(stale.exists())
        # Lock file MUST NEVER be unlinked on release.
        self.assertTrue((self.case_dir / CASE_LOCK_FILENAME).is_file())

    def test_b3_split_brain_quarantine_creates_deterministic_nonce_sibling(self) -> None:
        st1 = self.ev_dir / staging_dir_name("ev-q")
        st1.mkdir()
        (st1 / "image.E01").write_bytes(b"attempt-1")

        with CaseLifecycleLock(self.case_dir) as lock:
            q1 = quarantine_evidence_directory(
                self.ev_dir, "ev-q", staging_dir_name("ev-q"), lock=lock
            )
            self.assertEqual(q1.quarantined_relpath, "evidence/ev-q.e01.incomplete")
            self.assertIsNone(q1.used_nonce)

            # Second interrupted attempt for same evidence_id hits existing .incomplete/ -> .incomplete.<16hex>/.
            st2 = self.ev_dir / staging_dir_name("ev-q")
            st2.mkdir()
            (st2 / "image.E01").write_bytes(b"attempt-2")
            q2 = quarantine_evidence_directory(
                self.ev_dir,
                "ev-q",
                staging_dir_name("ev-q"),
                lock=lock,
                nonce_generator=lambda: "deadbeef01234567",
            )
            self.assertEqual(q2.quarantined_relpath, "evidence/ev-q.e01.incomplete.deadbeef01234567")
            self.assertEqual(q2.used_nonce, "deadbeef01234567")

        # Both directories preserved completely untouched and deterministically discoverable.
        self.assertEqual(
            (self.ev_dir / "ev-q.e01.incomplete" / "image.E01").read_bytes(), b"attempt-1"
        )
        self.assertEqual(
            (self.ev_dir / "ev-q.e01.incomplete.deadbeef01234567" / "image.E01").read_bytes(),
            b"attempt-2",
        )
        discovered = [
            parse_evidence_dir_entry(name) for name in sorted(os.listdir(self.ev_dir))
        ]
        self.assertEqual(
            discovered,
            [
                ("quarantine_primary", "ev-q"),
                ("quarantine_nonce", "ev-q"),
            ],
        )

    @unittest.skipUnless(IS_LINUX, "Requires Linux O_DIRECTORY | O_NOFOLLOW symlink containment")
    def test_r8_linux_symlinked_evidence_dir_rejected_without_touching_external_target(self) -> None:
        """Makes case/evidence a symlink to an external directory and verifies that
        promotion, marker reads/writes/unlinks, stale-temp cleanup, listing, and quarantine
        ALL reject it with UnsafeEvidencePathError without modifying the external target."""
        ext_dir = Path(tempfile.mkdtemp(prefix="vestara_ext_target_"))
        try:
            # Populate external target with staging dir, valid marker, and stale .tmp file.
            ext_staging = ext_dir / staging_dir_name("ev-ext")
            ext_staging.mkdir()
            (ext_staging / "image.E01").write_bytes(b"external-segment-bytes")

            ext_marker = ext_dir / commit_intent_filename("ev-ext")
            ext_marker.write_bytes(canonical_json_bytes(_sample_commit_intent("ev-ext")))

            ext_tmp = ext_dir / marker_temp_filename("ev-ext", "b" * 32)
            ext_tmp.write_text("external-stale-temp", encoding="utf-8")

            def _snap_dir(d: Path) -> dict[str, str | bytes]:
                out: dict[str, str | bytes] = {}
                for root, dirs, files in os.walk(d):
                    dirs.sort()
                    files.sort()
                    rel_root = Path(root).relative_to(d).as_posix()
                    for dn in dirs:
                        rel = dn if rel_root == "." else f"{rel_root}/{dn}"
                        out[f"D:{rel}"] = "DIR"
                    for fn in files:
                        rel = fn if rel_root == "." else f"{rel_root}/{fn}"
                        out[f"F:{rel}"] = (Path(root) / fn).read_bytes()
                return out

            before_snap = _snap_dir(ext_dir)

            # Replace case/evidence with a symlink pointing to the external directory.
            self.ev_dir.rmdir()
            os.symlink(ext_dir, self.ev_dir)

            with CaseLifecycleLock(self.case_dir) as lock:
                with self.assertRaises(UnsafeEvidencePathError):
                    promote_staging_directory_durable(
                        self.ev_dir,
                        "ev-ext",
                        expected_segment_filenames=["image.E01"],
                        lock=lock,
                    )
                with self.assertRaises(UnsafeEvidencePathError):
                    read_durable_marker(
                        self.ev_dir,
                        commit_intent_filename("ev-ext"),
                        marker_type=MARKER_TYPE_COMMIT_INTENT,
                        expected_evidence_id="ev-ext",
                    )
                with self.assertRaises(UnsafeEvidencePathError):
                    write_atomic_durable_marker(
                        self.ev_dir,
                        "ev-ext2",
                        MARKER_TYPE_COMMIT_INTENT,
                        _sample_commit_intent("ev-ext2"),
                    )
                with self.assertRaises(UnsafeEvidencePathError):
                    unlink_durable_marker(self.ev_dir, commit_intent_filename("ev-ext"))
                with self.assertRaises(UnsafeEvidencePathError):
                    cleanup_stale_marker_temps(self.ev_dir, lock=lock)
                with self.assertRaises(UnsafeEvidencePathError):
                    quarantine_evidence_directory(
                        self.ev_dir, "ev-ext", staging_dir_name("ev-ext"), lock=lock
                    )
                with self.assertRaises(UnsafeEvidencePathError):
                    list_evidence_dir_safe(self.ev_dir)

            # External target directory must be 100% untouched!
            self.assertEqual(_snap_dir(ext_dir), before_snap)

            # Also verify a dangling symlink at case/evidence is rejected (not treated as ENOENT).
            self.ev_dir.unlink()
            os.symlink(ext_dir / "nonexistent_dir", self.ev_dir)
            with CaseLifecycleLock(self.case_dir) as lock:
                with self.assertRaises(UnsafeEvidencePathError):
                    list_evidence_dir_safe(self.ev_dir)
                with self.assertRaises(UnsafeEvidencePathError):
                    cleanup_stale_marker_temps(self.ev_dir, lock=lock)
        finally:
            if self.ev_dir.is_symlink():
                self.ev_dir.unlink()
                self.ev_dir.mkdir()
            import shutil
            shutil.rmtree(ext_dir, ignore_errors=True)

    @unittest.skipUnless(IS_LINUX, "Requires Linux fork() and kernel flock semantics")
    def test_d4_linux_at_fork_closes_tracked_lock_fd(self) -> None:
        r_fd, w_fd = os.pipe()
        with CaseLifecycleLock(self.case_dir) as lock:
            parent_fd = lock.fd
            self.assertIsNotNone(parent_fd)
            pid = os.fork()
            if pid == 0:
                os.close(r_fd)
                try:
                    # Tracked lock must be marked unheld and original fd closed in child.
                    fd_closed = False
                    try:
                        os.fstat(parent_fd)  # type: ignore[arg-type]
                    except OSError as exc:
                        fd_closed = exc.errno == errno.EBADF
                    ok = (not lock.is_held) and (lock.fd is None) and fd_closed
                    os.write(w_fd, b"OK" if ok else b"FAIL")
                finally:
                    os.close(w_fd)
                    os._exit(0)
            os.close(w_fd)
            out = os.read(r_fd, 16)
            os.close(r_fd)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual(out, b"OK")

    @unittest.skipUnless(IS_LINUX, "Requires Linux fork(), SIGKILL, and kernel flock semantics")
    def test_d4_linux_duplicated_fd_sigkill_retains_flock_until_child_exits(self) -> None:
        """Deliberately duplicates lock.fd (untracked by at-fork callback), forks a child
        retaining dup_fd, and SIGKILLs the parent -> proves recovery observes kernel flock
        as still held (CaseLockError) until the child closes dup_fd / exits."""
        ready_file = self.case_dir / "ready.txt"
        stop_file = self.case_dir / "stop.txt"
        child_pid_file = self.case_dir / "child.pid"
        src_root = str(Path(__file__).resolve().parents[2] / "src")

        helper_code = f"""
import os, sys, time
from pathlib import Path
sys.path.insert(0, {src_root!r})
from vestara.evidence.durability import CaseLifecycleLock

case_dir = Path({str(self.case_dir)!r})
ready = Path({str(ready_file)!r})
stop = Path({str(stop_file)!r})
child_pid_file = Path({str(child_pid_file)!r})

lock = CaseLifecycleLock(case_dir).acquire(blocking=True)
dup_fd = os.dup(lock.fd)  # Deliberately untracked by at-fork callback!
pid = os.fork()
if pid == 0:
    # Child retains dup_fd referencing the same kernel open file description.
    child_pid_file.write_text(str(os.getpid()), encoding="utf-8")
    ready.write_text("READY", encoding="utf-8")
    deadline = time.monotonic() + 15.0
    while not stop.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    os.close(dup_fd)
    os._exit(0)
else:
    os.close(dup_fd)
    # Parent stays alive until killed with SIGKILL by the test harness.
    time.sleep(30.0)
"""
        proc = subprocess.Popen([sys.executable, "-c", helper_code])
        child_pid: int | None = None
        try:
            deadline = time.monotonic() + 10.0
            while not ready_file.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(ready_file.exists(), "Helper child did not reach READY state")
            child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())

            # SIGKILL the original lock-owning parent while the child still holds dup_fd!
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
            self.assertEqual(proc.returncode, -signal.SIGKILL)

            # Even though original lock-owning parent PID is dead, kernel flock MUST still be held!
            probe = CaseLifecycleLock(self.case_dir)
            with self.assertRaises(CaseLockError):
                probe.acquire(blocking=False)

            # Now let child close dup_fd and exit -> lock must become acquirable!
            stop_file.write_text("STOP", encoding="utf-8")
            deadline = time.monotonic() + 10.0
            acquired = False
            while time.monotonic() < deadline:
                try:
                    probe.acquire(blocking=False)
                    acquired = True
                    probe.release()
                    break
                except CaseLockError:
                    time.sleep(0.05)
            self.assertTrue(acquired, "CaseLifecycleLock did not become available after child closed dup_fd")
        finally:
            stop_file.write_text("STOP", encoding="utf-8")
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
            if child_pid is not None:
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
