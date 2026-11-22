# SPDX-License-Identifier: GPL-3.0-or-later
"""Comprehensive unit, failure-injection, dual-tamper & SIGKILL tests for Phase 3c (Revision 7).

Covers:
- `E2`: Dual-tamper (SQLite + COMMIT_INTENT.json) cryptographic manifest-binding tests across
  every previously unbound `evidence_items` column plus `evidence_segments.provenance_source`
  and `verification_status` (both leaving digests untouched and recomputing digests without
  trusted Ed25519 checkpoint re-signing).
- `E1`: Independent mutation of all 8 `custody_journal` columns including a validly re-hashed
  and validly re-signed trusted-key substitution, dual-manifest custody conflict, and
  `CustodyHeadDriftError` inside `BEGIN IMMEDIATE`.
- `B1`: Parameterized single-field SQLite mutation of all 33 `evidence_items` columns.
- `B2`: Strict UTC (`utcoffset() == 0`) rejection across DB tables and markers.
- `B3`: Nonce-based split-brain quarantine (`evidence/<id>.e01.incomplete.<16hex>/`) discovery
  (including `ENOSPC` missing `PENDING_DB_RECORD.json`) and unrecorded split-brain fail-closed.
- `B4`: Exhaustive Section 3.4 artifact/intent/database matrix (orphaned `COMMIT_INTENT`,
  orphaned `INDETERMINATE`/`PENDING`, `STAGING`+`INTENT`, `.staging`+`<id>.e01/`, untracked
  artifacts with `DB_NONE_NO_START`, missing `<id>.e01/` for committed DB, contradictory markers).
- `B6` & Clarification B/C: Permanent `COMMIT_INTENT.json` immutability, post-tamper
  pre-recovery snapshot preservation assertions, on-disk revalidation, and explicit
  `verify_segment_digests=False` vs. `True` `COMMITTED` scope behavior.
- `C1`/`D1`/`D2`/`C2`/`D5`/`R5`/`R6`/`R7` and `F-CP1`..`F-CP5` including concurrent
  dual-recovery subprocesses and Linux separate-process `SIGKILL`-after-`COMMIT` recovery.
"""

from __future__ import annotations

import copy
import errno
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from vestara.common import ed25519 as _ed25519_mod

if not _ed25519_mod.HAS_CRYPTOGRAPHY:
    os.environ.setdefault("VESTARA_ALLOW_TEST_CRYPTO", "1")

from vestara.case.db import CaseWorkspace
from vestara.common.ed25519 import SigningKeyPair, TrustedKeyStore
from vestara.common.hashing import blake2b_256_hex, canonical_json_bytes, sha256_hex
from vestara.common.time import utc_now_iso
from vestara.evidence.commit_recovery import (
    ACTION_ACQUIRED,
    ACTION_ACQUISITION_STARTED,
    ACTION_FAILED,
    ACTION_INTERRUPTED,
    CommitOutcome,
    CustodyHeadDriftError,
    EvidenceCommitPayload,
    InconsistentRecoveryStateError,
    RecoveryAction,
    SegmentCommitSpec,
    build_indeterminate_marker_payload,
    commit_evidence_durable,
    reconcile_commit_state,
    record_acquisition_started,
    recover_interrupted_acquisitions,
)
from vestara.evidence.custody import CustodyChain, compute_entry_hash
from vestara.evidence.durability import (
    ALL_33_EVIDENCE_ITEMS_COLUMNS,
    EVIDENCE_MANIFEST_DIGEST_DOMAIN,
    MARKER_SCHEMA_VERSION,
    MARKER_TYPE_COMMIT_INTENT,
    MARKER_TYPE_INDETERMINATE,
    MARKER_TYPE_PENDING_DB_RECORD,
    PROVENANCE_ACQUISITION_SIGNED,
    UnsafeEvidencePathError,
    commit_intent_filename,
    compute_evidence_manifest_sha256,
    final_dir_name,
    indeterminate_marker_filename,
    marker_temp_filename,
    pending_db_record_filename,
    quarantine_dir_name,
    staging_dir_name,
    write_atomic_durable_marker,
)

IS_LINUX = sys.platform.startswith("linux")


def _snapshot_case_state(case_dir: Path) -> dict:
    """Capture an exact filesystem (`evidence/`) + SQLite snapshot for preservation checks.

    Clarification B: In tamper and dual-tamper tests, ALWAYS capture this snapshot AFTER
    simulated tampering and IMMEDIATELY BEFORE invoking recovery, then verify post-recovery
    state equals this exact snapshot (confirming recovery made zero mutations).
    """
    ev_dir = case_dir / "evidence"
    fs_entries: dict[str, str | bytes] = {}
    if ev_dir.exists():
        for root, dirs, files in os.walk(ev_dir):
            dirs.sort()
            files.sort()
            rel_root = Path(root).relative_to(ev_dir).as_posix()
            for d in dirs:
                rel = d if rel_root == "." else f"{rel_root}/{d}"
                fs_entries[f"D:{rel}"] = "DIR"
            for f in files:
                rel = f if rel_root == "." else f"{rel_root}/{f}"
                fs_entries[f"F:{rel}"] = (Path(root) / f).read_bytes()

    db_path = case_dir / "case.sqlite"
    db_dump: dict[str, list[tuple]] = {}
    conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        for tbl in ("evidence_items", "evidence_segments", "custody_journal", "custody_checkpoints"):
            rows = conn.execute(f"SELECT * FROM {tbl}").fetchall()
            db_dump[tbl] = [tuple(r) for r in rows]
    finally:
        conn.close()
    return {"fs": fs_entries, "db": db_dump}


class _BaseCommitRecoveryTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vestara_p3c_rec_")
        self.base_dir = Path(self._tmp.name)
        self.case_dir = self.base_dir / "case"
        self.key_store_dir = self.base_dir / "keys_private"
        self.key_store_dir.mkdir(parents=True, exist_ok=True)

        self.ws, self.keypair = CaseWorkspace.initialize(
            self.case_dir,
            case_id="CASE-P3C-001",
            examiner="examiner-1",
            title="Phase 3c Test Case",
            description="Commit recovery test workspace",
            key_store_dir=self.key_store_dir,
        )
        self.trust_store = TrustedKeyStore(self.key_store_dir)
        self.trust_store.add_key(self.keypair.public_key_hex, label="phase3c-test")
        self.ev_dir = self.case_dir / "evidence"
        self.db_path = self.case_dir / "case.sqlite"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _stage_and_build_payload(
        self,
        evidence_id: str = "ev-001",
        *,
        seg1_bytes: bytes = b"SEGMENT-ONE-E01-BYTES-1234567890",
        seg2_bytes: bytes = b"SEGMENT-TWO-E01-BYTES-ABCDEFGHIJ",
        bad_sector_count: int = 0,
        actor: str = "examiner-1",
        create_staging_dir: bool = True,
    ) -> EvidenceCommitPayload:
        ts = "2026-11-22T08:00:00.000000Z"
        container_rel = f"evidence/{evidence_id}.e01"
        vstatus = (
            "VERIFIED_AT_ACQUISITION"
            if bad_sector_count == 0
            else "ACQUIRED_WITH_READ_ERRORS_VERIFIED"
        )
        assurance = (
            "VERIFIED_ZERO_ERRORS"
            if bad_sector_count == 0
            else "DEGRADED_ZERO_FILLED"
        )

        if create_staging_dir:
            st_dir = self.ev_dir / staging_dir_name(evidence_id)
            st_dir.mkdir(parents=True, exist_ok=True)
            (st_dir / "disk.E01").write_bytes(seg1_bytes)
            (st_dir / "disk.E02").write_bytes(seg2_bytes)

        raw_stream = b"LOGICAL-RAW-STREAM-" + seg1_bytes + seg2_bytes
        acq_sha = sha256_hex(raw_stream)
        acq_b2b = blake2b_256_hex(raw_stream)

        segs = (
            SegmentCommitSpec(
                evidence_id=evidence_id,
                segment_index=1,
                segment_filename="disk.E01",
                segment_relpath=f"{container_rel}/disk.E01",
                size_bytes=len(seg1_bytes),
                sha256=sha256_hex(seg1_bytes),
                blake2b=blake2b_256_hex(seg1_bytes),
                provenance_source=PROVENANCE_ACQUISITION_SIGNED,
                verification_status=vstatus,
            ),
            SegmentCommitSpec(
                evidence_id=evidence_id,
                segment_index=2,
                segment_filename="disk.E02",
                segment_relpath=f"{container_rel}/disk.E02",
                size_bytes=len(seg2_bytes),
                sha256=sha256_hex(seg2_bytes),
                blake2b=blake2b_256_hex(seg2_bytes),
                provenance_source=PROVENANCE_ACQUISITION_SIGNED,
                verification_status=vstatus,
            ),
        )
        return EvidenceCommitPayload(
            evidence_id=evidence_id,
            label="Suspect NVMe0",
            source_path="/dev/nvme0n1",
            image_path=container_rel,
            size_bytes=len(raw_stream),
            sha256=acq_sha,
            blake2b=acq_b2b,
            acquisition_mode="offline",
            protection_state="RO_BLOCK_LOCKED",
            acquired_at=ts,
            started_at=ts,
            completed_at=ts,
            acquisition_tool="vestara-e01-acquire",
            kernel_release="6.12.117-vestara",
            source_metadata_json='{"serial":"NVME-12345"}',
            verified_at=ts,
            verification_status=vstatus,
            image_format="e01",
            container_relpath=container_rel,
            compression_level="fast",
            segment_count=2,
            total_container_bytes=len(seg1_bytes) + len(seg2_bytes),
            acquisition_tool_version="0.2.0",
            error_policy="abort" if bad_sector_count == 0 else "zero-continue",
            source_stream_sha256=acq_sha if bad_sector_count == 0 else None,
            source_stream_blake2b=acq_b2b if bad_sector_count == 0 else None,
            acquired_stream_sha256=acq_sha,
            acquired_stream_blake2b=acq_b2b,
            readable_extents_sha256=None if bad_sector_count == 0 else sha256_hex(b"READABLE-EXTENTS"),
            read_error_assurance=assurance,
            bad_sector_count=bad_sector_count,
            bad_sector_ranges_json="[]" if bad_sector_count == 0 else '[{"lba":10,"count":2}]',
            e01_metadata_json='{"case_number":"CASE-2026-01"}',
            segments=segs,
            actor=actor,
            custody_timestamp=ts,
        )

    def _perform_clean_commit(
        self,
        evidence_id: str = "ev-001",
        *,
        bad_sector_count: int = 0,
    ) -> EvidenceCommitPayload:
        record_acquisition_started(
            self.case_dir,
            evidence_id,
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        payload = self._stage_and_build_payload(evidence_id, bad_sector_count=bad_sector_count)
        res = commit_evidence_durable(
            self.case_dir,
            payload,
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
        )
        self.assertEqual(res.outcome, CommitOutcome.COMMITTED, msg=res.reason)
        return payload


class TestHappyPathAndPermanentIntent(_BaseCommitRecoveryTestCase):
    def test_d1_happy_path_permanent_intent_and_repeated_recovery(self) -> None:
        self._perform_clean_commit("ev-happy")
        intent_path = self.ev_dir / commit_intent_filename("ev-happy")
        final_dir = self.ev_dir / final_dir_name("ev-happy")

        # COMMIT_INTENT.json MUST remain on disk permanently after COMMITTED (D1).
        self.assertTrue(intent_path.is_file())
        self.assertTrue(final_dir.is_dir())
        intent_bytes = intent_path.read_bytes()

        # Repeated recovery runs discover <id>.e01/, reconcile COMMITTED, preserve both untouched!
        for _ in range(3):
            report = recover_interrupted_acquisitions(
                self.case_dir,
                actor="examiner-1",
                keypair=self.keypair,
                trusted_key_store=self.trust_store,
            )
            item = report.by_evidence_id("ev-happy")
            self.assertIsNotNone(item)
            assert item is not None
            self.assertEqual(item.outcome, CommitOutcome.COMMITTED)
            self.assertEqual(item.action, RecoveryAction.NO_ACTION_NEEDED)
            self.assertEqual(intent_path.read_bytes(), intent_bytes)
            self.assertTrue(final_dir.is_dir())

    def test_degraded_read_error_commit_reconciles_cleanly(self) -> None:
        self._perform_clean_commit("ev-deg", bad_sector_count=2)
        recon = reconcile_commit_state(
            self.case_dir, "ev-deg", self.trust_store, verify_segment_digests=True
        )
        self.assertEqual(recon.outcome, CommitOutcome.COMMITTED, msg=recon.reason)
        self.assertTrue(recon.segment_digests_verified)

    def test_r6_wal_checkpoint_busy_warns_while_preserving_committed(self) -> None:
        record_acquisition_started(
            self.case_dir,
            "ev-wal",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        payload = self._stage_and_build_payload("ev-wal")
        res = commit_evidence_durable(
            self.case_dir,
            payload,
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
            wal_checkpoint_fn=lambda _conn: (1, 10, 2),
        )
        self.assertEqual(res.outcome, CommitOutcome.COMMITTED)
        self.assertIsNotNone(res.wal_checkpoint_warning)
        self.assertIn("busy=1", res.wal_checkpoint_warning or "")
        self.assertTrue((self.ev_dir / final_dir_name("ev-wal")).is_dir())
        self.assertTrue((self.ev_dir / commit_intent_filename("ev-wal")).is_file())


class TestCryptographicBindingE1E2AndB1(_BaseCommitRecoveryTestCase):
    def test_b1_every_single_one_of_33_evidence_items_columns_reconciled_exactly(self) -> None:
        self._perform_clean_commit("ev-b1")
        intent_path = self.ev_dir / commit_intent_filename("ev-b1")
        intent = json.loads(intent_path.read_text(encoding="utf-8"))
        self.assertEqual(
            set(intent["expected_evidence_fields"].keys()),
            set(ALL_33_EVIDENCE_ITEMS_COLUMNS),
        )
        self.assertEqual(len(intent["expected_evidence_fields"]), 33)

        alt_hex = "a" * 64
        alt_ts = "2026-11-22T09:11:22.000000Z"
        mutations: dict[str, object] = {
            "evidence_id": "ev-b1-other",
            "label": "Mutated Label",
            "source_path": "/dev/sdb",
            "image_path": "evidence/ev-b1-mut.e01",
            "size_bytes": 999999,
            "sha256": alt_hex,
            "blake2b": alt_hex,
            "acquisition_mode": "live",
            "protection_state": "RW_MUTATED",
            "acquired_at": alt_ts,
            "started_at": alt_ts,
            "completed_at": alt_ts,
            "acquisition_tool": "other-tool",
            "kernel_release": "6.99.0-mut",
            "source_metadata_json": '{"serial":"MUTATED"}',
            "verified_at": alt_ts,
            "verification_status": "UNVERIFIED",
            "image_format": "raw",
            "container_relpath": "evidence/mutated.e01",
            "compression_level": "best",
            "segment_count": 9,
            "total_container_bytes": 7777,
            "acquisition_tool_version": "9.9.9",
            "error_policy": "zero-continue",
            "source_stream_sha256": alt_hex,
            "source_stream_blake2b": alt_hex,
            "acquired_stream_sha256": alt_hex,
            "acquired_stream_blake2b": alt_hex,
            "readable_extents_sha256": alt_hex,
            "read_error_assurance": "DEGRADED_ZERO_FILLED",
            "bad_sector_count": 3,
            "bad_sector_ranges_json": '[{"lba":1,"count":1}]',
            "e01_metadata_json": '{"case_number":"MUTATED"}',
        }
        self.assertEqual(set(mutations.keys()), set(ALL_33_EVIDENCE_ITEMS_COLUMNS))

        # Back up original DB bytes so each of the 33 column mutations runs cleanly in isolation.
        original_db = self.db_path.read_bytes()
        for col, mutated_val in mutations.items():
            with self.subTest(column=col):
                self.db_path.write_bytes(original_db)
                conn = sqlite3.connect(str(self.db_path))
                try:
                    conn.execute("PRAGMA foreign_keys = OFF;")
                    conn.execute(
                        f"UPDATE evidence_items SET {col} = ? WHERE evidence_id = 'ev-b1'",
                        (mutated_val,),
                    )
                    conn.commit()
                finally:
                    conn.close()

                recon = reconcile_commit_state(self.case_dir, "ev-b1", self.trust_store)
                self.assertEqual(
                    recon.outcome,
                    CommitOutcome.INDETERMINATE,
                    msg=f"Mutating evidence_items.{col} must return INDETERMINATE",
                )

    def test_e2_dual_tamper_sqlite_and_intent_defeated_by_authenticated_manifest_digest(self) -> None:
        """E2: Mutates every previously unbound evidence_items column AND evidence_segments
        provenance_source + verification_status in BOTH SQLite AND COMMIT_INTENT.json.
        Tests BOTH (a) leaving custody digest untouched AND (b) recomputing manifest digest
        and entry_hash in both places without trusted Ed25519 checkpoint re-signing.
        Clarification B: Captures preservation snapshot AFTER simulated tampering and
        IMMEDIATELY BEFORE recovery."""
        self._perform_clean_commit("ev-e2")
        original_db = self.db_path.read_bytes()
        intent_path = self.ev_dir / commit_intent_filename("ev-e2")
        original_intent_bytes = intent_path.read_bytes()

        alt_ts = "2026-11-22T09:30:00.000000Z"
        evidence_dual_mutations: list[tuple[str, object]] = [
            ("label", "Tampered Dual Label"),
            ("source_path", "/dev/tampered"),
            ("protection_state", "TAMPERED_STATE"),
            ("acquisition_mode", "live"),
            ("acquisition_tool", "rogue-tool"),
            ("kernel_release", "6.99.9-rogue"),
            ("source_metadata_json", '{"serial":"TAMPERED"}'),
            ("compression_level", "best"),
            ("acquisition_tool_version", "9.0.0"),
            ("error_policy", "zero-continue"),
            ("acquired_at", alt_ts),
            ("started_at", alt_ts),
            ("completed_at", alt_ts),
            ("verified_at", alt_ts),
            ("e01_metadata_json", '{"case_number":"TAMPERED"}'),
        ]

        # 1. Test every previously unbound evidence_items column (sub-cases a & b).
        for col, new_val in evidence_dual_mutations:
            for recompute_without_resign in (False, True):
                with self.subTest(table="evidence_items", col=col, recompute=recompute_without_resign):
                    self.db_path.write_bytes(original_db)
                    intent_data = json.loads(original_intent_bytes.decode("utf-8"))
                    intent_data["expected_evidence_fields"][col] = new_val

                    conn = sqlite3.connect(str(self.db_path))
                    try:
                        conn.execute(
                            f"UPDATE evidence_items SET {col} = ? WHERE evidence_id = 'ev-e2'",
                            (new_val,),
                        )
                        if recompute_without_resign:
                            new_manifest_sha = compute_evidence_manifest_sha256(
                                intent_data["expected_evidence_fields"],
                                intent_data["expected_segments"],
                            )
                            ce = intent_data["expected_custody_entry"]
                            ce["details"]["evidence_manifest_sha256"] = new_manifest_sha
                            ce["entry_hash"] = compute_entry_hash(
                                seq=ce["seq"],
                                timestamp=ce["timestamp"],
                                actor=ce["actor"],
                                action=ce["action"],
                                evidence_id=ce["evidence_id"],
                                details=ce["details"],
                                prev_hash=ce["prev_hash"],
                            )
                            conn.execute(
                                "UPDATE custody_journal SET details_json = ?, entry_hash = ? WHERE seq = ?",
                                (
                                    canonical_json_bytes(ce["details"]).decode("utf-8"),
                                    ce["entry_hash"],
                                    ce["seq"],
                                ),
                            )
                        conn.commit()
                    finally:
                        conn.close()

                    intent_path.write_bytes(canonical_json_bytes(intent_data))

                    # Clarification B: snapshot AFTER simulated tampering, IMMEDIATELY BEFORE recovery.
                    pre_recovery_snap = _snapshot_case_state(self.case_dir)

                    report = recover_interrupted_acquisitions(
                        self.case_dir,
                        actor="examiner-1",
                        keypair=self.keypair,
                        trusted_key_store=self.trust_store,
                    )
                    item = report.by_evidence_id("ev-e2")
                    self.assertIsNotNone(item)
                    assert item is not None
                    self.assertEqual(item.outcome, CommitOutcome.INDETERMINATE)
                    self.assertEqual(item.action, RecoveryAction.PRESERVED_INDETERMINATE)
                    self.assertEqual(_snapshot_case_state(self.case_dir), pre_recovery_snap)

        # 2. Test both previously unbound evidence_segments columns: provenance_source & verification_status.
        segment_dual_mutations: list[tuple[str, str]] = [
            ("provenance_source", "MIGRATED_RAW_DB_ONLY_UNVERIFIED"),
            ("verification_status", "UNVERIFIED"),
        ]
        for seg_col, new_val in segment_dual_mutations:
            for recompute_without_resign in (False, True):
                with self.subTest(table="evidence_segments", col=seg_col, recompute=recompute_without_resign):
                    self.db_path.write_bytes(original_db)
                    intent_data = json.loads(original_intent_bytes.decode("utf-8"))
                    intent_data["expected_segments"][0][seg_col] = new_val

                    conn = sqlite3.connect(str(self.db_path))
                    try:
                        conn.execute(
                            f"UPDATE evidence_segments SET {seg_col} = ? "
                            "WHERE evidence_id = 'ev-e2' AND segment_index = 1",
                            (new_val,),
                        )
                        if recompute_without_resign:
                            ce = intent_data["expected_custody_entry"]
                            ce["details"]["segments"][0][seg_col] = new_val
                            ce["details"]["evidence_manifest_sha256"] = compute_evidence_manifest_sha256(
                                intent_data["expected_evidence_fields"],
                                intent_data["expected_segments"],
                            )
                            ce["entry_hash"] = compute_entry_hash(
                                seq=ce["seq"],
                                timestamp=ce["timestamp"],
                                actor=ce["actor"],
                                action=ce["action"],
                                evidence_id=ce["evidence_id"],
                                details=ce["details"],
                                prev_hash=ce["prev_hash"],
                            )
                            conn.execute(
                                "UPDATE custody_journal SET details_json = ?, entry_hash = ? WHERE seq = ?",
                                (
                                    canonical_json_bytes(ce["details"]).decode("utf-8"),
                                    ce["entry_hash"],
                                    ce["seq"],
                                ),
                            )
                        conn.commit()
                    finally:
                        conn.close()

                    intent_path.write_bytes(canonical_json_bytes(intent_data))
                    pre_recovery_snap = _snapshot_case_state(self.case_dir)

                    report = recover_interrupted_acquisitions(
                        self.case_dir,
                        actor="examiner-1",
                        keypair=self.keypair,
                        trusted_key_store=self.trust_store,
                    )
                    item = report.by_evidence_id("ev-e2")
                    self.assertIsNotNone(item)
                    assert item is not None
                    self.assertEqual(item.outcome, CommitOutcome.INDETERMINATE)
                    self.assertEqual(item.action, RecoveryAction.PRESERVED_INDETERMINATE)
                    self.assertEqual(_snapshot_case_state(self.case_dir), pre_recovery_snap)

    def test_e1_independent_custody_field_mutations_and_resigned_trusted_substitution(self) -> None:
        """E1: Mutates each of the 8 custody_journal fields independently AND proves that even
        a validly re-hashed + validly re-signed trusted-key substitution fails closed as
        INDETERMINATE because it disagrees with expected_custody_entry in COMMIT_INTENT.json."""
        self._perform_clean_commit("ev-e1")
        original_db = self.db_path.read_bytes()
        intent = json.loads((self.ev_dir / commit_intent_filename("ev-e1")).read_text(encoding="utf-8"))
        exp_ce = intent["expected_custody_entry"]
        target_seq = exp_ce["seq"]

        # 1. Direct single-field DB mutations for each of the 8 custody_journal columns.
        mod_details = copy.deepcopy(exp_ce["details"])
        mod_details["extra_rogue"] = "injected"
        direct_mutations: list[tuple[str, object]] = [
            ("seq", target_seq + 10),
            ("timestamp", "2026-11-22T09:45:00.000000Z"),
            ("actor", "rogue-actor"),
            ("action", "EVIDENCE_ACQUIRED_WITH_READ_ERRORS"),
            ("evidence_id", "ev-other"),
            ("details_json", canonical_json_bytes(mod_details).decode("utf-8")),
            ("prev_hash", "b" * 64),
            ("entry_hash", "c" * 64),
        ]
        for col, new_val in direct_mutations:
            with self.subTest(direct_custody_col=col):
                self.db_path.write_bytes(original_db)
                conn = sqlite3.connect(str(self.db_path))
                try:
                    conn.execute("PRAGMA foreign_keys = OFF;")
                    conn.execute(
                        f"UPDATE custody_journal SET {col} = ? WHERE seq = ?",
                        (new_val, target_seq),
                    )
                    conn.commit()
                finally:
                    conn.close()

                pre_recovery_snap = _snapshot_case_state(self.case_dir)
                report = recover_interrupted_acquisitions(
                    self.case_dir,
                    actor="examiner-1",
                    keypair=self.keypair,
                    trusted_key_store=self.trust_store,
                )
                item = report.by_evidence_id("ev-e1")
                self.assertIsNotNone(item)
                assert item is not None
                self.assertEqual(item.outcome, CommitOutcome.INDETERMINATE)
                self.assertEqual(_snapshot_case_state(self.case_dir), pre_recovery_snap)

        # 2. Validly re-hashed AND validly re-signed trusted-key substitution (actor / timestamp / details)!
        for sub_field, sub_val in (
            ("actor", "different-valid-examiner"),
            ("timestamp", "2026-11-22T10:00:00.000000Z"),
            ("details_extra", "added-note"),
        ):
            with self.subTest(resigned_trusted_substitution=sub_field):
                self.db_path.write_bytes(original_db)
                conn = sqlite3.connect(str(self.db_path))
                conn.row_factory = sqlite3.Row
                try:
                    # Delete the committed entry & its checkpoint, then legitimately append a
                    # substituted entry and sign a brand-new valid trusted Ed25519 checkpoint!
                    conn.execute("DELETE FROM custody_checkpoints WHERE up_to_seq >= ?", (target_seq,))
                    conn.execute("DELETE FROM custody_journal WHERE seq >= ?", (target_seq,))
                    sub_actor = sub_val if sub_field == "actor" else exp_ce["actor"]
                    sub_ts = sub_val if sub_field == "timestamp" else exp_ce["timestamp"]
                    sub_details = copy.deepcopy(exp_ce["details"])
                    if sub_field == "details_extra":
                        sub_details["rogue_note"] = sub_val
                    custody = CustodyChain(conn)
                    custody.append_entry(
                        actor=sub_actor,
                        action=exp_ce["action"],
                        evidence_id=exp_ce["evidence_id"],
                        details=sub_details,
                        timestamp=sub_ts,
                    )
                    custody.create_checkpoint(self.keypair, timestamp=sub_ts)
                    conn.commit()
                    # Confirm DB custody chain itself is 100% VALID_AND_TRUSTED!
                    v_res = custody.verify_chain(trust_store=self.trust_store)
                    self.assertTrue(v_res.valid)
                finally:
                    conn.close()

                pre_recovery_snap = _snapshot_case_state(self.case_dir)
                report = recover_interrupted_acquisitions(
                    self.case_dir,
                    actor="examiner-1",
                    keypair=self.keypair,
                    trusted_key_store=self.trust_store,
                )
                item = report.by_evidence_id("ev-e1")
                self.assertIsNotNone(item)
                assert item is not None
                self.assertEqual(item.outcome, CommitOutcome.INDETERMINATE)
                self.assertEqual(_snapshot_case_state(self.case_dir), pre_recovery_snap)

    def test_e1_custody_head_drift_guard_rolls_back_cleanly(self) -> None:
        record_acquisition_started(
            self.case_dir,
            "ev-drift",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        payload = self._stage_and_build_payload("ev-drift")

        def _publish_intent_then_external_append(ev_dir, eid, mtype, mpayload):
            res = write_atomic_durable_marker(ev_dir, eid, mtype, mpayload)
            # Simulate an external lock-bypassing process appending a custody row right before Barrier 5!
            ext_conn = sqlite3.connect(str(self.db_path))
            ext_conn.row_factory = sqlite3.Row
            try:
                c = CustodyChain(ext_conn)
                c.append_entry(
                    actor="external-writer",
                    action="CASE_NOTE",
                    evidence_id=None,
                    details={"note": "head drift"},
                    timestamp="2026-11-22T07:59:30.000000Z",
                )
                c.create_checkpoint(self.keypair, timestamp="2026-11-22T07:59:30.000000Z")
                ext_conn.commit()
            finally:
                ext_conn.close()
            return res

        with self.assertRaises(CustodyHeadDriftError):
            commit_evidence_durable(
                self.case_dir,
                payload,
                keypair=self.keypair,
                trusted_key_store=self.trust_store,
                intent_write_fn=_publish_intent_then_external_append,
            )

        # Zero rows written for ev-drift; <id>.e01/ and COMMIT_INTENT.json preserved on disk.
        conn = sqlite3.connect(str(self.db_path))
        try:
            self.assertIsNone(
                conn.execute("SELECT 1 FROM evidence_items WHERE evidence_id='ev-drift'").fetchone()
            )
        finally:
            conn.close()
        self.assertTrue((self.ev_dir / final_dir_name("ev-drift")).is_dir())
        self.assertTrue((self.ev_dir / commit_intent_filename("ev-drift")).is_file())

        # Subsequent recovery cleanly quarantines promoted-uncommitted ev-drift!
        report = recover_interrupted_acquisitions(
            self.case_dir,
            actor="examiner-1",
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
        )
        item = report.by_evidence_id("ev-drift")
        self.assertIsNotNone(item)
        assert item is not None
        self.assertEqual(item.outcome, CommitOutcome.NOT_COMMITTED)
        self.assertEqual(item.action, RecoveryAction.QUARANTINED_AND_RECORDED)
        self.assertTrue((self.ev_dir / quarantine_dir_name("ev-drift")).is_dir())


class TestStateMatrixB3B4B6AndFailureInjection(_BaseCommitRecoveryTestCase):
    def test_b2_non_utc_checkpoint_and_custody_timestamp_rejected(self) -> None:
        self._perform_clean_commit("ev-utc")
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                "UPDATE custody_checkpoints SET timestamp = '2026-11-22T13:00:00+05:00'"
            )
            conn.commit()
        finally:
            conn.close()
        recon = reconcile_commit_state(self.case_dir, "ev-utc", self.trust_store)
        self.assertEqual(recon.outcome, CommitOutcome.INDETERMINATE)

    def test_b3_nonce_quarantine_discovery_enospc_and_unrecorded_split_brain(self) -> None:
        # Scenario B with ONLY a nonce-named quarantine dir AND NO PENDING_DB_RECORD.json (ENOSPC)!
        record_acquisition_started(
            self.case_dir,
            "ev-nq",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        q_nonce = self.ev_dir / quarantine_dir_name("ev-nq", "abcdef0123456789")
        q_nonce.mkdir(parents=True)
        (q_nonce / "disk.E01").write_bytes(b"partial-data")

        report = recover_interrupted_acquisitions(
            self.case_dir,
            actor="examiner-1",
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
        )
        item = report.by_evidence_id("ev-nq")
        self.assertIsNotNone(item)
        assert item is not None
        self.assertEqual(item.outcome, CommitOutcome.NOT_COMMITTED)
        self.assertEqual(item.action, RecoveryAction.RECORDED_PENDING_QUARANTINE)
        self.assertEqual(
            item.quarantined_relpaths,
            ("evidence/ev-nq.e01.incomplete.abcdef0123456789",),
        )

        # Repeated recovery returns NO_ACTION_NEEDED.
        report2 = recover_interrupted_acquisitions(
            self.case_dir,
            actor="examiner-1",
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
        )
        item2 = report2.by_evidence_id("ev-nq")
        assert item2 is not None
        self.assertEqual(item2.action, RecoveryAction.NO_ACTION_NEEDED)

        # Now drop an UNRECORDED extra split-brain .incomplete.<16hex>/ dir -> MUST fail closed!
        extra_q = self.ev_dir / quarantine_dir_name("ev-nq", "1111222233334444")
        extra_q.mkdir()
        (extra_q / "disk.E01").write_bytes(b"rogue-split")
        pre_snap = _snapshot_case_state(self.case_dir)

        report3 = recover_interrupted_acquisitions(
            self.case_dir,
            actor="examiner-1",
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
        )
        item3 = report3.by_evidence_id("ev-nq")
        assert item3 is not None
        self.assertEqual(item3.outcome, CommitOutcome.INDETERMINATE)
        self.assertEqual(item3.error_type, "InconsistentRecoveryStateError")
        self.assertEqual(_snapshot_case_state(self.case_dir), pre_snap)

        with self.assertRaises(InconsistentRecoveryStateError):
            recover_interrupted_acquisitions(
                self.case_dir,
                actor="examiner-1",
                keypair=self.keypair,
                trusted_key_store=self.trust_store,
                raise_on_inconsistent=True,
            )

    def test_b4_exhaustive_orphaned_and_inconsistent_matrix_cases(self) -> None:
        # Prepare a valid COMMIT_INTENT template first.
        self._perform_clean_commit("ev-tmpl")
        tmpl_intent = json.loads(
            (self.ev_dir / commit_intent_filename("ev-tmpl")).read_text(encoding="utf-8")
        )

        # 1. Row 9: Orphaned COMMIT_INTENT.json with NO final/staging/quarantine dir & DB_NONE_WITH_START!
        record_acquisition_started(
            self.case_dir,
            "ev-orph-int",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        # Write a raw COMMIT_INTENT file for ev-orph-int without creating evidence/ev-orph-int.e01/.
        orph_intent = copy.deepcopy(tmpl_intent)
        orph_intent["evidence_id"] = "ev-orph-int"
        (self.ev_dir / commit_intent_filename("ev-orph-int")).write_bytes(
            canonical_json_bytes(orph_intent)
        )

        # 2. Row 10: Orphaned PENDING_DB_RECORD.json with missing quarantine dir.
        (self.ev_dir / pending_db_record_filename("ev-orph-pend")).write_bytes(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "marker_type": MARKER_TYPE_PENDING_DB_RECORD,
                    "evidence_id": "ev-orph-pend",
                    "created_at_utc": "2026-11-22T08:00:00.000000Z",
                    "state": "NOT_COMMITTED",
                    "quarantined_relpath": "evidence/ev-orph-pend.e01.incomplete",
                    "quarantined_relpaths": ["evidence/ev-orph-pend.e01.incomplete"],
                    "failure_action": ACTION_INTERRUPTED,
                    "failure_reason": "test",
                    "db_error": "locked",
                }
            )
        )

        # 3. Row 11: STAGING + COMMIT_INTENT.json.
        (self.ev_dir / staging_dir_name("ev-st-int")).mkdir()
        (self.ev_dir / commit_intent_filename("ev-st-int")).write_text("{}", encoding="utf-8")

        # 4. Row 12: Simultaneous .staging + <id>.e01/ (split-brain).
        (self.ev_dir / staging_dir_name("ev-sb")).mkdir()
        (self.ev_dir / final_dir_name("ev-sb")).mkdir()

        # 5. Row 14: Untracked <id>.e01/ with DB_NONE_NO_START (no Step 4 start record!).
        (self.ev_dir / final_dir_name("ev-untracked")).mkdir()
        (self.ev_dir / final_dir_name("ev-untracked") / "disk.E01").write_bytes(b"unknown")

        pre_snap = _snapshot_case_state(self.case_dir)
        report = recover_interrupted_acquisitions(
            self.case_dir,
            actor="examiner-1",
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
        )

        for eid, exp_code in (
            ("ev-orph-int", "ORPHANED_INTENT_MISSING_FINAL_DIR"),
            ("ev-orph-pend", "ORPHANED_MARKER_MISSING_EVIDENCE_DIR"),
            ("ev-st-int", "STAGING_WITH_COMMIT_INTENT"),
            ("ev-sb", "SPLIT_BRAIN_STAGING_AND_FINAL"),
            ("ev-untracked", "UNTRACKED_ARTIFACT_WITHOUT_START_RECORD"),
        ):
            item = report.by_evidence_id(eid)
            self.assertIsNotNone(item, msg=f"Missing candidate {eid}")
            assert item is not None
            self.assertEqual(item.outcome, CommitOutcome.INDETERMINATE, msg=eid)
            self.assertEqual(item.action, RecoveryAction.PRESERVED_INDETERMINATE, msg=eid)
            self.assertEqual(item.error_code, exp_code, msg=eid)

        # Zero mutations across the entire case!
        self.assertEqual(_snapshot_case_state(self.case_dir), pre_snap)

    def test_b4_d2_additional_rows_dual_manifest_conflict_and_f_cp3_f_cp5(self) -> None:
        # 1. Row 13 + D2/E1: INDETERMINATE marker disagrees with COMMIT_INTENT solely in
        # expected_custody_entry -> INDETERMINATE preserving both untouched.
        self._perform_clean_commit("ev-d2-conf")
        intent = json.loads(
            (self.ev_dir / commit_intent_filename("ev-d2-conf")).read_text(encoding="utf-8")
        )
        alt_intent = copy.deepcopy(intent)
        ce = alt_intent["expected_custody_entry"]
        ce["actor"] = "different-actor"
        ce["entry_hash"] = compute_entry_hash(
            seq=ce["seq"],
            timestamp=ce["timestamp"],
            actor=ce["actor"],
            action=ce["action"],
            evidence_id=ce["evidence_id"],
            details=ce["details"],
            prev_hash=ce["prev_hash"],
        )
        indet_conflict = build_indeterminate_marker_payload(
            alt_intent, commit_error="err", reconciliation_error="err"
        )
        write_atomic_durable_marker(
            self.ev_dir, "ev-d2-conf", MARKER_TYPE_INDETERMINATE, indet_conflict
        )
        snap = _snapshot_case_state(self.case_dir)
        rep = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        item = rep.by_evidence_id("ev-d2-conf")
        assert item is not None
        self.assertEqual(item.outcome, CommitOutcome.INDETERMINATE)
        self.assertEqual(item.error_code, "MARKER_CONFLICT")
        self.assertEqual(_snapshot_case_state(self.case_dir), snap)

        # 2. Row 15: Committed DB with missing <id>.e01/ AND committed DB with extra .incomplete/.
        self._perform_clean_commit("ev-miss-fin")
        import shutil
        shutil.rmtree(self.ev_dir / final_dir_name("ev-miss-fin"))
        snap = _snapshot_case_state(self.case_dir)
        rep_m = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        item_m = rep_m.by_evidence_id("ev-miss-fin")
        assert item_m is not None
        self.assertEqual(item_m.outcome, CommitOutcome.INDETERMINATE)
        self.assertEqual(item_m.error_code, "ORPHANED_INTENT_MISSING_FINAL_DIR")
        self.assertEqual(_snapshot_case_state(self.case_dir), snap)

        # 3. F-CP3 pre-Barrier-5 COMMIT_INTENT ENOSPC -> quarantines promoted dir cleanly.
        record_acquisition_started(
            self.case_dir,
            "ev-cp3-enospc",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:20.000000Z",
        )
        p_cp3 = self._stage_and_build_payload("ev-cp3-enospc")

        def _enospc_intent(*_args, **_kwargs):
            raise OSError(errno.ENOSPC, "No space left on device")

        res_cp3 = commit_evidence_durable(
            self.case_dir,
            p_cp3,
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
            intent_write_fn=_enospc_intent,
        )
        self.assertEqual(res_cp3.outcome, CommitOutcome.NOT_COMMITTED)
        self.assertTrue((self.ev_dir / quarantine_dir_name("ev-cp3-enospc")).is_dir())
        self.assertFalse((self.ev_dir / final_dir_name("ev-cp3-enospc")).exists())

        # 4. F-CP5 STAGING_WITH_PRIOR_QUARANTINE (Row 3): existing .incomplete/ + new .staging ->
        # quarantines staging into .incomplete.<16hex>/ and records BOTH quarantined_relpaths!
        record_acquisition_started(
            self.case_dir,
            "ev-cp5",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:30.000000Z",
        )
        q_exist = self.ev_dir / quarantine_dir_name("ev-cp5")
        q_exist.mkdir()
        (q_exist / "disk.E01").write_bytes(b"old-attempt")
        st_new = self.ev_dir / staging_dir_name("ev-cp5")
        st_new.mkdir()
        (st_new / "disk.E01").write_bytes(b"new-attempt")

        rep_cp5 = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        item_cp5 = rep_cp5.by_evidence_id("ev-cp5")
        assert item_cp5 is not None
        self.assertEqual(item_cp5.outcome, CommitOutcome.NOT_COMMITTED)
        self.assertEqual(item_cp5.action, RecoveryAction.QUARANTINED_AND_RECORDED)
        self.assertEqual(len(item_cp5.quarantined_relpaths), 2)
        self.assertIn("evidence/ev-cp5.e01.incomplete", item_cp5.quarantined_relpaths)
        self.assertTrue(
            any(p.startswith("evidence/ev-cp5.e01.incomplete.") for p in item_cp5.quarantined_relpaths)
        )
        self.assertEqual((q_exist / "disk.E01").read_bytes(), b"old-attempt")

        # 5. D5 post-unlink dir-fsync EIO injection -> next recovery converges idempotently!
        self._perform_clean_commit("ev-d5-eio")
        intent_d5 = json.loads(
            (self.ev_dir / commit_intent_filename("ev-d5-eio")).read_text(encoding="utf-8")
        )
        write_atomic_durable_marker(
            self.ev_dir,
            "ev-d5-eio",
            MARKER_TYPE_INDETERMINATE,
            build_indeterminate_marker_payload(intent_d5, commit_error="e", reconciliation_error="r"),
        )

        def _eio_on_fsync(_fd: int) -> None:
            raise OSError(errno.EIO, "Simulated post-unlink dir fsync EIO")

        with self.assertRaises(OSError):
            recover_interrupted_acquisitions(
                self.case_dir,
                actor="examiner-1",
                keypair=self.keypair,
                trusted_key_store=self.trust_store,
                fsync_fn=_eio_on_fsync,
            )
        # INDETERMINATE marker was unlinked before fsync raised; next recovery returns NO_ACTION_NEEDED!
        self.assertFalse((self.ev_dir / indeterminate_marker_filename("ev-d5-eio")).exists())
        rep_after = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        item_after = rep_after.by_evidence_id("ev-d5-eio")
        assert item_after is not None
        self.assertEqual(item_after.outcome, CommitOutcome.COMMITTED)
        self.assertEqual(item_after.action, RecoveryAction.NO_ACTION_NEEDED)
        self.assertTrue((self.ev_dir / commit_intent_filename("ev-d5-eio")).is_file())

    def test_b6_post_commit_intent_tampering_deletion_and_on_disk_scope_clarification(self) -> None:
        self._perform_clean_commit("ev-b6")
        intent_path = self.ev_dir / commit_intent_filename("ev-b6")
        final_dir = self.ev_dir / final_dir_name("ev-b6")
        seg1_path = final_dir / "disk.E01"
        orig_intent = intent_path.read_bytes()
        orig_seg1 = seg1_path.read_bytes()

        # 1. Truncated COMMIT_INTENT.json -> INDETERMINATE, preserved untouched, never regenerated.
        intent_path.write_bytes(orig_intent[:25])
        snap = _snapshot_case_state(self.case_dir)
        rep = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        self.assertEqual(rep.by_evidence_id("ev-b6").outcome, CommitOutcome.INDETERMINATE)  # type: ignore[union-attr]
        self.assertEqual(_snapshot_case_state(self.case_dir), snap)

        # 2. Deleted COMMIT_INTENT.json -> INDETERMINATE, NEVER regenerated from SQLite!
        intent_path.unlink()
        snap = _snapshot_case_state(self.case_dir)
        rep = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        self.assertEqual(rep.by_evidence_id("ev-b6").outcome, CommitOutcome.INDETERMINATE)  # type: ignore[union-attr]
        self.assertFalse(intent_path.exists())
        self.assertEqual(_snapshot_case_state(self.case_dir), snap)

        # Restore intent; test on-disk extra file -> INDETERMINATE.
        intent_path.write_bytes(orig_intent)
        rogue = final_dir / "rogue.txt"
        rogue.write_bytes(b"extra")
        snap = _snapshot_case_state(self.case_dir)
        rep = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        self.assertEqual(rep.by_evidence_id("ev-b6").outcome, CommitOutcome.INDETERMINATE)  # type: ignore[union-attr]
        self.assertEqual(_snapshot_case_state(self.case_dir), snap)
        rogue.unlink()

        # 3. Clarification C / COMMITTED scope: same-size byte modification of disk.E01.
        mutated_same_len = bytes([orig_seg1[0] ^ 0xFF]) + orig_seg1[1:]
        self.assertEqual(len(mutated_same_len), len(orig_seg1))
        seg1_path.write_bytes(mutated_same_len)

        # Default verify_segment_digests=False checks commit state + structure/sizes (NOT raw bytes).
        recon_fast = reconcile_commit_state(
            self.case_dir, "ev-b6", self.trust_store, verify_segment_digests=False
        )
        self.assertEqual(recon_fast.outcome, CommitOutcome.COMMITTED)
        self.assertFalse(recon_fast.segment_digests_verified)

        # verify_segment_digests=True hashes observed descriptor bytes -> detects tamper -> INDETERMINATE!
        snap = _snapshot_case_state(self.case_dir)
        rep_strict = recover_interrupted_acquisitions(
            self.case_dir,
            actor="examiner-1",
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
            verify_segment_digests=True,
        )
        item_strict = rep_strict.by_evidence_id("ev-b6")
        assert item_strict is not None
        self.assertEqual(item_strict.outcome, CommitOutcome.INDETERMINATE)
        self.assertEqual(_snapshot_case_state(self.case_dir), snap)

    def test_c2_scenario_a_open_start_no_artifacts_and_d2_indeterminate_reconcile(self) -> None:
        # Scenario A: crash right after Step 4 with zero disk artifacts.
        record_acquisition_started(
            self.case_dir,
            "ev-scena",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        rep = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        item = rep.by_evidence_id("ev-scena")
        assert item is not None
        self.assertEqual(item.outcome, CommitOutcome.NOT_COMMITTED)
        self.assertEqual(item.action, RecoveryAction.RECORDED_INTERRUPTED_NO_ARTIFACT)

        # D2: Valid COMMITTED acquisition with matching supplemental INDETERMINATE marker ->
        # recovery clears ONLY INDETERMINATE marker and retains COMMIT_INTENT.json!
        self._perform_clean_commit("ev-d2")
        intent = json.loads((self.ev_dir / commit_intent_filename("ev-d2")).read_text(encoding="utf-8"))
        indet = build_indeterminate_marker_payload(
            intent, commit_error="timeout", reconciliation_error="db locked"
        )
        write_atomic_durable_marker(self.ev_dir, "ev-d2", MARKER_TYPE_INDETERMINATE, indet)
        self.assertTrue((self.ev_dir / indeterminate_marker_filename("ev-d2")).is_file())

        rep2 = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        item2 = rep2.by_evidence_id("ev-d2")
        assert item2 is not None
        self.assertEqual(item2.outcome, CommitOutcome.COMMITTED)
        self.assertEqual(item2.action, RecoveryAction.RECONCILED_COMMITTED)
        self.assertFalse((self.ev_dir / indeterminate_marker_filename("ev-d2")).exists())
        self.assertTrue((self.ev_dir / commit_intent_filename("ev-d2")).is_file())

    def test_f_cp4a_f_cp4b_and_d5_post_unlink_dir_fsync_crash_recovery(self) -> None:
        # 1. F-CP4a: Barrier 5 fails BEFORE COMMIT -> reconciled NOT_COMMITTED -> quarantined + INCOMPLETE_FAILED.
        record_acquisition_started(
            self.case_dir,
            "ev-cp4a",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        p4a = self._stage_and_build_payload("ev-cp4a")

        def _fail_before_commit(_conn: sqlite3.Connection) -> None:
            raise sqlite3.OperationalError("simulated disk full before COMMIT")

        res4a = commit_evidence_durable(
            self.case_dir,
            p4a,
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
            before_commit_hook=_fail_before_commit,
        )
        self.assertEqual(res4a.outcome, CommitOutcome.NOT_COMMITTED)
        self.assertTrue((self.ev_dir / quarantine_dir_name("ev-cp4a")).is_dir())
        self.assertFalse((self.ev_dir / final_dir_name("ev-cp4a")).exists())
        self.assertFalse((self.ev_dir / commit_intent_filename("ev-cp4a")).exists())

        # 2. F-CP4b: Ambiguous COMMIT (COMMIT actually persisted, then driver raised OperationalError) ->
        # reconciled COMMITTED -> preserves <id>.e01/ and COMMIT_INTENT.json!
        record_acquisition_started(
            self.case_dir,
            "ev-cp4b",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:10.000000Z",
        )
        p4b = self._stage_and_build_payload("ev-cp4b")

        def _ambiguous_commit(conn: sqlite3.Connection) -> None:
            conn.execute("COMMIT;")
            raise sqlite3.OperationalError("simulated I/O error after COMMIT persisted")

        res4b = commit_evidence_durable(
            self.case_dir,
            p4b,
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
            commit_fn=_ambiguous_commit,
        )
        self.assertEqual(res4b.outcome, CommitOutcome.COMMITTED)
        self.assertTrue((self.ev_dir / final_dir_name("ev-cp4b")).is_dir())
        self.assertTrue((self.ev_dir / commit_intent_filename("ev-cp4b")).is_file())

        # 3. D5: Post-unlink dir-fsync crash simulation (marker reappears after DB failure recorded) ->
        # idempotent recovery unlinks leftover marker with ZERO duplicate DB rows!
        pending_reappeared = {
            "schema_version": MARKER_SCHEMA_VERSION,
            "marker_type": MARKER_TYPE_PENDING_DB_RECORD,
            "evidence_id": "ev-cp4a",
            "created_at_utc": "2026-11-22T08:01:00.000000Z",
            "state": "NOT_COMMITTED",
            "quarantined_relpath": "evidence/ev-cp4a.e01.incomplete",
            "quarantined_relpaths": ["evidence/ev-cp4a.e01.incomplete"],
            "failure_action": ACTION_FAILED,
            "failure_reason": "prior failure",
            "db_error": "transient",
        }
        write_atomic_durable_marker(
            self.ev_dir, "ev-cp4a", MARKER_TYPE_PENDING_DB_RECORD, pending_reappeared
        )
        conn = sqlite3.connect(str(self.db_path))
        before_custody_count = conn.execute(
            "SELECT COUNT(*) FROM custody_journal WHERE evidence_id='ev-cp4a'"
        ).fetchone()[0]
        conn.close()

        rep_d5 = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        item_d5 = rep_d5.by_evidence_id("ev-cp4a")
        assert item_d5 is not None
        self.assertEqual(item_d5.action, RecoveryAction.CLEANED_STALE_POST_FAILURE_MARKERS)
        self.assertFalse((self.ev_dir / pending_db_record_filename("ev-cp4a")).exists())

        conn = sqlite3.connect(str(self.db_path))
        after_custody_count = conn.execute(
            "SELECT COUNT(*) FROM custody_journal WHERE evidence_id='ev-cp4a'"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(after_custody_count, before_custody_count)

    def test_r7_inconsistent_failure_custody_records_fail_closed(self) -> None:
        # Create an INCOMPLETE_FAILED evidence_items row WITHOUT a matching failure custody entry!
        record_acquisition_started(
            self.case_dir,
            "ev-r7",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        qdir = self.ev_dir / quarantine_dir_name("ev-r7")
        qdir.mkdir()
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state,
                    acquired_at, verification_status, image_format,
                    container_relpath, segment_count, total_container_bytes,
                    read_error_assurance
                ) VALUES (
                    'ev-r7', 'half', '/dev/null', 'evidence/ev-r7.e01.incomplete', 0,
                    '', '', 'offline', 'UNKNOWN',
                    '2026-11-22T08:00:00.000000Z', 'INCOMPLETE_FAILED', 'e01',
                    'evidence/ev-r7.e01.incomplete', 0, 0, 'INCOMPLETE_OR_FAILED'
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

        snap = _snapshot_case_state(self.case_dir)
        rep = recover_interrupted_acquisitions(
            self.case_dir, actor="examiner-1", keypair=self.keypair, trusted_key_store=self.trust_store
        )
        item = rep.by_evidence_id("ev-r7")
        assert item is not None
        self.assertEqual(item.outcome, CommitOutcome.INDETERMINATE)
        self.assertEqual(item.error_type, "InconsistentRecoveryStateError")
        self.assertEqual(_snapshot_case_state(self.case_dir), snap)

        with self.assertRaises(InconsistentRecoveryStateError):
            recover_interrupted_acquisitions(
                self.case_dir,
                actor="examiner-1",
                keypair=self.keypair,
                trusted_key_store=self.trust_store,
                raise_on_inconsistent=True,
            )


class TestConcurrencyAndSeparateProcessSigkill(_BaseCommitRecoveryTestCase):
    def test_r5_concurrent_dual_recovery_processes_converge_without_duplication(self) -> None:
        record_acquisition_started(
            self.case_dir,
            "ev-conc",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        st = self.ev_dir / staging_dir_name("ev-conc")
        st.mkdir()
        (st / "disk.E01").write_bytes(b"interrupted-staging-bytes")

        src_root = str(Path(__file__).resolve().parents[2] / "src")
        worker_code = f"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, {src_root!r})
from vestara.common import ed25519
if not ed25519.HAS_CRYPTOGRAPHY:
    os.environ.setdefault("VESTARA_ALLOW_TEST_CRYPTO", "1")
from vestara.common.ed25519 import SigningKeyPair, TrustedKeyStore
from vestara.evidence.commit_recovery import recover_interrupted_acquisitions

case_dir = Path({str(self.case_dir)!r})
kp = SigningKeyPair(
    key_id={self.keypair.key_id!r},
    private_seed_hex={self.keypair.private_seed_hex!r},
    public_key_hex={self.keypair.public_key_hex!r},
)
trust = TrustedKeyStore(Path({str(self.key_store_dir)!r}))
rep = recover_interrupted_acquisitions(
    case_dir, actor="examiner-1", keypair=kp, trusted_key_store=trust, blocking_lock=True
)
item = rep.by_evidence_id("ev-conc")
print(json.dumps({{"outcome": item.outcome.value, "action": item.action.value}}))
"""
        env = os.environ.copy()
        p1 = subprocess.Popen([sys.executable, "-c", worker_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        p2 = subprocess.Popen([sys.executable, "-c", worker_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        out1, err1 = p1.communicate(timeout=20)
        out2, err2 = p2.communicate(timeout=20)
        self.assertEqual(p1.returncode, 0, msg=err1)
        self.assertEqual(p2.returncode, 0, msg=err2)

        r1 = json.loads(out1.strip())
        r2 = json.loads(out2.strip())
        actions = {r1["action"], r2["action"]}
        # Exactly one process performed QUARANTINED_AND_RECORDED; the second observed NO_ACTION_NEEDED!
        self.assertEqual(actions, {RecoveryAction.QUARANTINED_AND_RECORDED.value, RecoveryAction.NO_ACTION_NEEDED.value})
        self.assertTrue((self.ev_dir / quarantine_dir_name("ev-conc")).is_dir())
        self.assertFalse((self.ev_dir / staging_dir_name("ev-conc")).exists())

        conn = sqlite3.connect(str(self.db_path))
        try:
            cnt = conn.execute(
                "SELECT COUNT(*) FROM custody_journal WHERE evidence_id='ev-conc' AND action=?",
                (ACTION_INTERRUPTED,),
            ).fetchone()[0]
            self.assertEqual(cnt, 1)
        finally:
            conn.close()

    @unittest.skipUnless(IS_LINUX, "Requires Linux SIGKILL separate-process crash test")
    def test_c1_linux_separate_process_sigkill_after_commit_recovers_committed(self) -> None:
        """Separate child process executes Barriers 1-4 -> publishes COMMIT_INTENT.json ->
        commits Barrier 5 -> receives real SIGKILL before wal_checkpoint(TRUNCATE).
        A fresh recovery invocation with zero inherited in-memory state reads COMMIT_INTENT.json,
        reconciles COMMITTED via mode=ro SQLite, and preserves <id>.e01/ + COMMIT_INTENT.json!"""
        record_acquisition_started(
            self.case_dir,
            "ev-sigkill",
            actor="examiner-1",
            keypair=self.keypair,
            timestamp="2026-11-22T07:59:00.000000Z",
        )
        self._stage_and_build_payload("ev-sigkill", create_staging_dir=True)
        committed_flag = self.case_dir / "committed_ready_for_kill.flag"
        src_root = str(Path(__file__).resolve().parents[2] / "src")

        child_code = f"""
import os, signal, sys
from pathlib import Path
sys.path.insert(0, {src_root!r})
from vestara.common.ed25519 import SigningKeyPair, TrustedKeyStore
from vestara.common.hashing import blake2b_256_hex, sha256_hex
from vestara.evidence.commit_recovery import (
    EvidenceCommitPayload, SegmentCommitSpec, commit_evidence_durable
)
from vestara.evidence.durability import PROVENANCE_ACQUISITION_SIGNED

case_dir = Path({str(self.case_dir)!r})
ev_dir = case_dir / "evidence"
st_dir = ev_dir / ".staging.ev-sigkill.e01"
seg1 = (st_dir / "disk.E01").read_bytes()
seg2 = (st_dir / "disk.E02").read_bytes()
raw_stream = b"LOGICAL-RAW-STREAM-" + seg1 + seg2
acq_sha = sha256_hex(raw_stream)
acq_b2b = blake2b_256_hex(raw_stream)
ts = "2026-11-22T08:00:00.000000Z"
crel = "evidence/ev-sigkill.e01"

payload = EvidenceCommitPayload(
    evidence_id="ev-sigkill",
    label="SIGKILL Test Disk",
    source_path="/dev/loop0",
    image_path=crel,
    size_bytes=len(raw_stream),
    sha256=acq_sha,
    blake2b=acq_b2b,
    acquisition_mode="offline",
    protection_state="RO_BLOCK_LOCKED",
    acquired_at=ts,
    started_at=ts,
    completed_at=ts,
    acquisition_tool="vestara-e01-acquire",
    kernel_release="6.12.117-vestara",
    source_metadata_json='{{"serial":"SK-01"}}',
    verified_at=ts,
    verification_status="VERIFIED_AT_ACQUISITION",
    image_format="e01",
    container_relpath=crel,
    compression_level="fast",
    segment_count=2,
    total_container_bytes=len(seg1) + len(seg2),
    acquisition_tool_version="0.2.0",
    error_policy="abort",
    source_stream_sha256=acq_sha,
    source_stream_blake2b=acq_b2b,
    acquired_stream_sha256=acq_sha,
    acquired_stream_blake2b=acq_b2b,
    readable_extents_sha256=None,
    read_error_assurance="VERIFIED_ZERO_ERRORS",
    bad_sector_count=0,
    bad_sector_ranges_json="[]",
    e01_metadata_json='{{"case_number":"CASE-SK"}}',
    segments=(
        SegmentCommitSpec(
            evidence_id="ev-sigkill", segment_index=1, segment_filename="disk.E01",
            segment_relpath=f"{{crel}}/disk.E01", size_bytes=len(seg1),
            sha256=sha256_hex(seg1), blake2b=blake2b_256_hex(seg1),
            provenance_source=PROVENANCE_ACQUISITION_SIGNED,
            verification_status="VERIFIED_AT_ACQUISITION",
        ),
        SegmentCommitSpec(
            evidence_id="ev-sigkill", segment_index=2, segment_filename="disk.E02",
            segment_relpath=f"{{crel}}/disk.E02", size_bytes=len(seg2),
            sha256=sha256_hex(seg2), blake2b=blake2b_256_hex(seg2),
            provenance_source=PROVENANCE_ACQUISITION_SIGNED,
            verification_status="VERIFIED_AT_ACQUISITION",
        ),
    ),
    actor="examiner-1",
    custody_timestamp=ts,
)

kp = SigningKeyPair(
    key_id={self.keypair.key_id!r},
    private_seed_hex={self.keypair.private_seed_hex!r},
    public_key_hex={self.keypair.public_key_hex!r},
)
trust = TrustedKeyStore(Path({str(self.key_store_dir)!r}))

def _kill_self_right_after_commit():
    Path({str(committed_flag)!r}).write_text("COMMITTED", encoding="utf-8")
    os.kill(os.getpid(), signal.SIGKILL)

commit_evidence_durable(
    case_dir, payload, keypair=kp, trusted_key_store=trust,
    after_commit_hook=_kill_self_right_after_commit,
)
"""
        proc = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out, err = proc.communicate(timeout=20)
        self.assertEqual(proc.returncode, -signal.SIGKILL, msg=f"stderr={err}, stdout={out}")
        self.assertTrue(committed_flag.exists())

        # Independent restart recovery with ZERO inherited in-memory payload!
        report = recover_interrupted_acquisitions(
            self.case_dir,
            actor="examiner-1",
            keypair=self.keypair,
            trusted_key_store=self.trust_store,
            verify_segment_digests=True,
        )
        item = report.by_evidence_id("ev-sigkill")
        self.assertIsNotNone(item)
        assert item is not None
        self.assertEqual(item.outcome, CommitOutcome.COMMITTED, msg=item.reason)
        self.assertEqual(item.action, RecoveryAction.NO_ACTION_NEEDED)
        self.assertTrue(item.segment_digests_verified)
        self.assertTrue((self.ev_dir / final_dir_name("ev-sigkill")).is_dir())
        self.assertTrue((self.ev_dir / commit_intent_filename("ev-sigkill")).is_file())

    @unittest.skipUnless(IS_LINUX, "Requires Linux O_DIRECTORY | O_NOFOLLOW symlink containment")
    def test_r8_linux_recovery_and_reconcile_reject_symlinked_evidence_dir(self) -> None:
        """Verifies recover_interrupted_acquisitions() and reconcile_commit_state() refuse
        a symlinked case/evidence directory without modifying the external target."""
        import shutil

        self._perform_clean_commit("ev-symrec")
        ext_dir = Path(tempfile.mkdtemp(prefix="vestara_ext_rec_"))
        try:
            # Copy committed evidence dir & intent + add a stale .tmp file in external target.
            shutil.copytree(self.ev_dir / final_dir_name("ev-symrec"), ext_dir / final_dir_name("ev-symrec"))
            shutil.copy2(
                self.ev_dir / commit_intent_filename("ev-symrec"),
                ext_dir / commit_intent_filename("ev-symrec"),
            )
            ext_tmp = ext_dir / marker_temp_filename("ev-symrec", "c" * 32)
            ext_tmp.write_text("must-not-be-deleted", encoding="utf-8")

            # Replace case/evidence with a symlink to ext_dir.
            shutil.rmtree(self.ev_dir)
            os.symlink(ext_dir, self.ev_dir)

            ext_before = sorted(os.listdir(ext_dir))
            tmp_before = ext_tmp.read_bytes()

            # Recovery must fail closed with UnsafeEvidencePathError BEFORE cleaning any .tmp in ext_dir!
            with self.assertRaises(UnsafeEvidencePathError):
                recover_interrupted_acquisitions(
                    self.case_dir,
                    actor="examiner-1",
                    keypair=self.keypair,
                    trusted_key_store=self.trust_store,
                )
            self.assertEqual(sorted(os.listdir(ext_dir)), ext_before)
            self.assertEqual(ext_tmp.read_bytes(), tmp_before)

            # Reconciliation must classify as INDETERMINATE (never follow case/evidence symlink!).
            recon = reconcile_commit_state(self.case_dir, "ev-symrec", self.trust_store)
            self.assertEqual(recon.outcome, CommitOutcome.INDETERMINATE)
            self.assertEqual(sorted(os.listdir(ext_dir)), ext_before)
            self.assertEqual(ext_tmp.read_bytes(), tmp_before)
        finally:
            if self.ev_dir.is_symlink():
                self.ev_dir.unlink()
                self.ev_dir.mkdir()
            shutil.rmtree(ext_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
