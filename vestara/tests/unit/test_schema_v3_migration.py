# SPDX-License-Identifier: GPL-3.0-or-later
"""Comprehensive Phase 2 unit & adversarial test suite for Schema v3 migration.

Covers:
- Clean Schema v1 (v0.1.0) and Schema v2 (v0.1.1) database migrations independently.
- All 9 legacy raw migration edge cases from E01_ACQUISITION_DESIGN.md Revision 2.4 Section 7.2.
- Trusted-key and Ed25519 custody verification states (VALID_AND_TRUSTED, VALID_UNTRUSTED_KEY,
  mismatched --trusted-pubkey, REVOKED, MODIFIED_CUSTODY_CHAIN, UNCHECKPOINTED_TAIL).
- Strict non-promotion of database-only provenance (`MIGRATED_RAW_DB_ONLY_UNVERIFIED`) to
  authenticated custody provenance (`MIGRATED_RAW_CUSTODY_MATCHED`) upon physical hash match.
- Descriptor-relative, symlink-safe traversal (`dir_fd` + `O_NOFOLLOW` + `fstat()`).
- Single-transaction atomic DDL+DML rollback on interrupted migration and idempotent retry.
- Preservation of original historical hashes, custody records, and v1/v2 usability on failure.
"""

from __future__ import annotations

from contextlib import redirect_stdout
import errno
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat as stat_mod
import tempfile
import threading
import unittest
from unittest.mock import patch

os.environ.setdefault("VESTARA_ALLOW_TEST_CRYPTO", "1")

from vestara.case.db import CaseWorkspace
from vestara.case import migration as mig_mod
from vestara.case.migration import (
    ASSURANCE_INCOMPLETE_OR_FAILED,
    ASSURANCE_LEGACY_FAIL_STOP_INFERRED,
    ASSURANCE_LEGACY_UNKNOWN,
    PROVENANCE_ACQUISITION_SIGNED,
    PROVENANCE_MIGRATED_CUSTODY_MATCHED,
    PROVENANCE_MIGRATED_DB_ONLY,
    STATUS_INCOMPLETE_FAILED,
    STATUS_MIGRATED_PENDING_PHYSICAL_VERIFY,
    STATUS_MISSING_ON_DISK,
    STATUS_TAMPER_DETECTED,
    STATUS_VERIFIED_DB_ONLY,
    STATUS_VERIFIED_OK,
    SUMMARY_FAILED_TAMPER,
    SUMMARY_PHYSICAL_WITH_CUSTODY,
    SUMMARY_PHYSICAL_WITHOUT_CUSTODY,
    MigrationConflictError,
    MigrationCustodyError,
    MigrationSecurityError,
    migrate_case_database_v3,
    open_evidence_file_safe,
    verify_migrated_raw_evidence,
)
from vestara.cli.main import main
from vestara.common.ed25519 import SigningKeyPair, TrustedKeyStore
from vestara.common.hashing import blake2b_256_hex, canonical_json_bytes, sha256_hex
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import CustodyChain, compute_entry_hash
from vestara.evidence.verify import acquire_into_case, verify_evidence_image

# Authentic v0.1.0 Schema v1 SQL (no schema_migrations table; 12 evidence_items columns)
V1_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE case_metadata (
    case_id         TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    examiner        TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    public_key_hex  TEXT NOT NULL
);

CREATE TABLE evidence_items (
    evidence_id         TEXT PRIMARY KEY,
    label               TEXT NOT NULL,
    source_path         TEXT NOT NULL,
    image_path          TEXT NOT NULL,
    size_bytes          INTEGER NOT NULL,
    sha256              TEXT NOT NULL,
    blake2b             TEXT NOT NULL,
    acquisition_mode    TEXT NOT NULL CHECK (acquisition_mode IN ('offline', 'live')),
    protection_state    TEXT NOT NULL,
    acquired_at         TEXT NOT NULL,
    verified_at         TEXT,
    verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED'
);

CREATE TABLE custody_journal (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    evidence_id  TEXT,
    details_json TEXT NOT NULL,
    prev_hash    TEXT NOT NULL,
    entry_hash   TEXT NOT NULL UNIQUE
);

CREATE TABLE custody_checkpoints (
    checkpoint_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    up_to_seq       INTEGER NOT NULL REFERENCES custody_journal(seq),
    entry_hash      TEXT NOT NULL,
    timestamp       TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    public_key_hex  TEXT NOT NULL,
    signature_hex   TEXT NOT NULL
);
"""

# Authentic v0.1.1 Schema v2 SQL
V2_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL
);

CREATE TABLE case_metadata (
    case_id         TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    examiner        TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    public_key_hex  TEXT NOT NULL
);

CREATE TABLE evidence_items (
    evidence_id          TEXT PRIMARY KEY,
    label                TEXT NOT NULL,
    source_path          TEXT NOT NULL,
    image_path           TEXT NOT NULL,
    size_bytes           INTEGER NOT NULL,
    sha256               TEXT NOT NULL,
    blake2b              TEXT NOT NULL,
    acquisition_mode     TEXT NOT NULL CHECK (acquisition_mode IN ('offline', 'live')),
    protection_state     TEXT NOT NULL,
    acquired_at          TEXT NOT NULL,
    started_at           TEXT,
    completed_at         TEXT,
    acquisition_tool     TEXT NOT NULL DEFAULT 'vestara-raw-streamer',
    kernel_release       TEXT NOT NULL DEFAULT '',
    source_metadata_json TEXT NOT NULL DEFAULT '{}',
    verified_at          TEXT,
    verification_status  TEXT NOT NULL DEFAULT 'UNVERIFIED'
);

CREATE TABLE custody_journal (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    evidence_id  TEXT,
    details_json TEXT NOT NULL,
    prev_hash    TEXT NOT NULL,
    entry_hash   TEXT NOT NULL UNIQUE
);

CREATE TABLE custody_checkpoints (
    checkpoint_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    up_to_seq       INTEGER NOT NULL REFERENCES custody_journal(seq),
    entry_hash      TEXT NOT NULL,
    timestamp       TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    public_key_hex  TEXT NOT NULL,
    signature_hex   TEXT NOT NULL
);
"""


class TestSchemaV3Migration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="vestara-mig-v3-"))
        self.keystore_dir = self.tmp_dir / "isolated-keystore"
        self._prev_ks = os.environ.get("VESTARA_KEY_STORE")
        os.environ["VESTARA_KEY_STORE"] = str(self.keystore_dir)

    def tearDown(self) -> None:
        if self._prev_ks is None:
            os.environ.pop("VESTARA_KEY_STORE", None)
        else:
            os.environ["VESTARA_KEY_STORE"] = self._prev_ks
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # ---- Fixture Builders ---------------------------------------------------

    def _create_legacy_case(
        self,
        name: str,
        *,
        schema_version: int,
        register_trusted_key: bool = True,
    ) -> tuple[Path, SigningKeyPair, TrustedKeyStore]:
        case_dir = self.tmp_dir / name
        (case_dir / "evidence").mkdir(parents=True, exist_ok=True)
        (case_dir / "keys").mkdir(parents=True, exist_ok=True)
        kp = SigningKeyPair.generate()
        kp.save_private_key_file(self.keystore_dir)
        kp.save_public_key_file(case_dir / "keys")

        store = TrustedKeyStore(self.keystore_dir)
        if register_trusted_key:
            store.add_key(kp.public_key_hex, label=f"Trusted-{name}")

        created_at = utc_now_iso()
        conn = sqlite3.connect(case_dir / "case.sqlite")
        conn.row_factory = sqlite3.Row
        try:
            if schema_version == 1:
                conn.executescript(V1_SCHEMA_SQL)
            elif schema_version == 2:
                conn.executescript(V2_SCHEMA_SQL)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (2, ?)",
                    (created_at,),
                )
            else:
                raise ValueError(f"Unsupported legacy fixture version: {schema_version}")

            conn.execute(
                """
                INSERT INTO case_metadata
                    (case_id, title, examiner, description, created_at, key_id, public_key_hex)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"CASE-{name.upper()}",
                    f"Legacy {name}",
                    "Examiner Alice",
                    "Migration fixture",
                    created_at,
                    kp.key_id,
                    kp.public_key_hex,
                ),
            )
            chain = CustodyChain(conn)
            chain.append_entry(
                actor="Examiner Alice",
                action="CASE_INIT",
                evidence_id=None,
                details={
                    "case_id": f"CASE-{name.upper()}",
                    "key_id": kp.key_id,
                    "public_key_hex": kp.public_key_hex,
                },
                timestamp=created_at,
            )
            chain.create_checkpoint(kp, timestamp=created_at)
            conn.commit()
        finally:
            conn.close()
        return case_dir, kp, store

    def _add_legacy_raw_evidence(
        self,
        case_dir: Path,
        kp: SigningKeyPair,
        *,
        schema_version: int,
        evidence_id: str,
        filename: str,
        payload: bytes,
        stored_image_path: str | None = None,
        verification_status: str = "VERIFIED_AT_ACQUISITION",
        write_file: bool = True,
        include_custody: bool = True,
        include_f7_started: bool = False,
        checkpoint: bool = True,
        override_db_sha256: str | None = None,
        override_db_blake2b: str | None = None,
        override_db_size: int | None = None,
    ) -> tuple[str, str, int]:
        ev_file = case_dir / "evidence" / filename
        if write_file:
            ev_file.parent.mkdir(parents=True, exist_ok=True)
            ev_file.write_bytes(payload)

        real_sha = sha256_hex(payload)
        real_b2b = blake2b_256_hex(payload)
        real_size = len(payload)

        db_sha = override_db_sha256 if override_db_sha256 is not None else real_sha
        db_b2b = override_db_blake2b if override_db_blake2b is not None else real_b2b
        db_size = override_db_size if override_db_size is not None else real_size
        img_path_str = stored_image_path if stored_image_path is not None else f"evidence/{filename}"
        ts = utc_now_iso()

        conn = sqlite3.connect(case_dir / "case.sqlite")
        conn.row_factory = sqlite3.Row
        try:
            if schema_version == 1:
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
                        f"Label {evidence_id}",
                        "/dev/sdb",
                        img_path_str,
                        db_size,
                        db_sha,
                        db_b2b,
                        "offline",
                        "KERNEL_EVIDENCE_LOCKED_RO",
                        ts,
                        ts if verification_status.startswith("VERIFIED") else None,
                        verification_status,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO evidence_items (
                        evidence_id, label, source_path, image_path, size_bytes,
                        sha256, blake2b, acquisition_mode, protection_state,
                        acquired_at, started_at, completed_at, acquisition_tool,
                        kernel_release, source_metadata_json, verified_at, verification_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evidence_id,
                        f"Label {evidence_id}",
                        "/dev/sdb",
                        img_path_str,
                        db_size,
                        db_sha,
                        db_b2b,
                        "offline",
                        "KERNEL_EVIDENCE_LOCKED_RO",
                        ts,
                        ts,
                        ts,
                        "vestara-raw-streamer",
                        "6.12.117-vestara",
                        "{}",
                        ts if verification_status.startswith("VERIFIED") else None,
                        verification_status,
                    ),
                )

            if include_custody:
                chain = CustodyChain(conn)
                if include_f7_started:
                    chain.append_entry(
                        actor="Examiner Alice",
                        action="EVIDENCE_ACQUISITION_STARTED",
                        evidence_id=evidence_id,
                        details={
                            "label": f"Label {evidence_id}",
                            "staging_path": str(case_dir / "evidence" / f"{evidence_id}.raw.part"),
                            "acquisition_mode": "offline",
                        },
                        timestamp=ts,
                    )
                chain.append_entry(
                    actor="Examiner Alice",
                    action="EVIDENCE_ACQUIRED",
                    evidence_id=evidence_id,
                    details={
                        "label": f"Label {evidence_id}",
                        "image_path": img_path_str,
                        "size_bytes": real_size,
                        "sha256": real_sha,
                        "blake2b": real_b2b,
                        "acquisition_tool": "vestara-raw-streamer",
                    },
                    timestamp=ts,
                )
                if checkpoint:
                    chain.create_checkpoint(kp, timestamp=ts)
            conn.commit()
        finally:
            conn.close()
        return real_sha, real_b2b, real_size

    def _snapshot_db_structure(self, db_path: Path) -> dict[str, object]:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            tables = sorted(
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            )
            ev_cols = [r[1] for r in conn.execute("PRAGMA table_info(evidence_items)").fetchall()]
            mig_versions = (
                [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
                if "schema_migrations" in tables
                else []
            )
            custody_rows = [
                dict(r) for r in conn.execute("SELECT * FROM custody_journal ORDER BY seq").fetchall()
            ]
            checkpoint_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM custody_checkpoints ORDER BY checkpoint_id"
                ).fetchall()
            ]
            return {
                "tables": tables,
                "evidence_columns": ev_cols,
                "schema_versions": mig_versions,
                "custody_journal": custody_rows,
                "custody_checkpoints": checkpoint_rows,
            }
        finally:
            conn.close()

    # ---- 1. Clean Schema v1 Migration Test ----------------------------------

    def test_01_clean_v1_database_migration_and_data_integrity(self) -> None:
        case_dir, kp, store = self._create_legacy_case("v1-clean", schema_version=1)
        payload = b"VESTARA-V1-RAW-DISK-PAYLOAD-" * 256
        orig_sha, orig_b2b, orig_size = self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=1,
            evidence_id="EV-V1-01",
            filename="EV-V1-01.raw",
            payload=payload,
            include_f7_started=False,  # v0.1.0 had no F7 .raw.part STARTED event
        )

        before = self._snapshot_db_structure(case_dir / "case.sqlite")
        self.assertNotIn("schema_migrations", before["tables"])
        self.assertNotIn("evidence_segments", before["tables"])
        self.assertEqual(len(before["evidence_columns"]), 12)

        report = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store, verify_files=False
        )
        self.assertFalse(report.already_migrated)
        self.assertEqual(report.source_schema_version, 1)
        self.assertEqual(report.target_schema_version, 3)
        self.assertTrue(report.custody_trusted)
        self.assertEqual(report.segments_inserted, 1)
        self.assertEqual(report.anomalies, [])

        after = self._snapshot_db_structure(case_dir / "case.sqlite")
        self.assertIn("schema_migrations", after["tables"])
        self.assertIn("evidence_segments", after["tables"])
        # Direct v1 -> v3 records only [3] (no synthetic version 2 row)
        self.assertEqual(after["schema_versions"], [3])
        # Historical custody journal & checkpoints must remain untouched
        self.assertEqual(before["custody_journal"], after["custody_journal"])
        self.assertEqual(before["custody_checkpoints"], after["custody_checkpoints"])

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        rec = ws.get_evidence("EV-V1-01")
        # Custody matched, but physical file not yet hashed -> MIGRATED_PENDING_PHYSICAL_VERIFY
        self.assertEqual(rec.verification_status, STATUS_MIGRATED_PENDING_PHYSICAL_VERIFY)
        # v1 lacks fail-stop proof -> LEGACY_UNKNOWN_ASSURANCE & NULL source_stream hashes
        self.assertEqual(rec.read_error_assurance, ASSURANCE_LEGACY_UNKNOWN)
        self.assertIsNone(rec.source_stream_sha256)
        self.assertIsNone(rec.source_stream_blake2b)
        self.assertEqual(rec.acquired_stream_sha256, orig_sha)
        self.assertEqual(rec.acquired_stream_blake2b, orig_b2b)
        # Historical hashes preserved verbatim
        self.assertEqual(rec.sha256, orig_sha)
        self.assertEqual(rec.blake2b, orig_b2b)
        self.assertEqual(rec.size_bytes, orig_size)

        segs = ws.list_evidence_segments("EV-V1-01")
        self.assertEqual(len(segs), 1)
        self.assertEqual(segs[0].provenance_source, PROVENANCE_MIGRATED_CUSTODY_MATCHED)
        self.assertEqual(segs[0].verification_status, STATUS_MIGRATED_PENDING_PHYSICAL_VERIFY)
        self.assertEqual(segs[0].segment_relpath, "evidence/EV-V1-01.raw")

        # Idempotent re-run must be a clean no-op
        report2 = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store
        )
        self.assertTrue(report2.already_migrated)
        self.assertEqual(len(ws.list_evidence_segments("EV-V1-01")), 1)

        # Now run physical verification -> transitions to VERIFIED_OK
        phys = verify_migrated_raw_evidence(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store
        )
        self.assertEqual(len(phys), 1)
        self.assertTrue(phys[0].passed)
        self.assertTrue(phys[0].authenticated_custody)
        self.assertEqual(phys[0].verification_status, STATUS_VERIFIED_OK)
        self.assertEqual(ws.get_evidence("EV-V1-01").verification_status, STATUS_VERIFIED_OK)
        self.assertEqual(
            ws.list_evidence_segments("EV-V1-01")[0].provenance_source,
            PROVENANCE_MIGRATED_CUSTODY_MATCHED,
        )

    # ---- 2. Clean Schema v2 Migration Test (F7 Fail-Stop + --verify-files) --

    def test_02_clean_v2_database_migration_fail_stop_inferred_and_verify_files(self) -> None:
        case_dir, kp, store = self._create_legacy_case("v2-clean", schema_version=2)
        payload = b"VESTARA-V2-RAW-DISK-IMAGE-" * 300
        orig_sha, orig_b2b, orig_size = self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-V2-01",
            filename="EV-V2-01.raw",
            payload=payload,
            include_f7_started=True,
        )

        before = self._snapshot_db_structure(case_dir / "case.sqlite")
        self.assertEqual(before["schema_versions"], [2])

        report = migrate_case_database_v3(
            case_dir,
            key_store_dir=self.keystore_dir,
            trusted_pubkey=kp.public_key_hex,
            verify_files=True,
        )
        self.assertFalse(report.already_migrated)
        self.assertEqual(report.source_schema_version, 2)
        self.assertEqual(report.target_schema_version, 3)
        self.assertTrue(report.custody_trusted)
        self.assertEqual(report.segments_inserted, 1)

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        rec = ws.get_evidence("EV-V2-01")
        self.assertEqual(rec.read_error_assurance, ASSURANCE_LEGACY_FAIL_STOP_INFERRED)
        self.assertEqual(rec.source_stream_sha256, orig_sha)
        self.assertEqual(rec.source_stream_blake2b, orig_b2b)
        self.assertEqual(rec.verification_status, STATUS_VERIFIED_OK)
        self.assertEqual(rec.size_bytes, orig_size)

        # Confirm v1/v2 CHECK constraints remain enforced on Schema v3
        with ws.connect() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO evidence_items (
                        evidence_id, label, source_path, image_path, size_bytes,
                        sha256, blake2b, acquisition_mode, protection_state, acquired_at
                    ) VALUES ('EV-BADMODE', 'bad', '/dev/sdb', 'evidence/x.raw', 10,
                              'aa', 'bb', 'invalid_mode', 'RO', '2026-01-01T00:00:00Z')
                    """
                )

    # ---- 3. Edge Case 1: Incomplete / Failed Legacy Rows --------------------

    def test_03_edge_case_1_incomplete_and_failed_legacy_rows_excluded(self) -> None:
        case_dir, kp, store = self._create_legacy_case("edge1-incomplete", schema_version=2)
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-INC-01",
            filename="EV-INC-01.raw.incomplete",
            payload=b"PARTIAL",
            verification_status=STATUS_INCOMPLETE_FAILED,
            include_custody=False,
        )
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-ZERO-01",
            filename="EV-ZERO-01.raw",
            payload=b"",
            verification_status="UNVERIFIED",
            include_custody=False,
        )
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-EMPTYHASH-01",
            filename="EV-EMPTYHASH-01.raw",
            payload=b"NONEMPTY",
            verification_status="VERIFIED_AT_ACQUISITION",
            include_custody=False,
            override_db_sha256="",
        )

        report = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store
        )
        self.assertEqual(report.segments_inserted, 0)
        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        self.assertEqual(ws.list_evidence_segments(), [])
        for ev_id, expected_status in (
            ("EV-INC-01", STATUS_INCOMPLETE_FAILED),
            ("EV-ZERO-01", "UNVERIFIED"),
            ("EV-EMPTYHASH-01", "VERIFIED_AT_ACQUISITION"),
        ):
            rec = ws.get_evidence(ev_id)
            self.assertEqual(rec.read_error_assurance, ASSURANCE_INCOMPLETE_OR_FAILED)
            self.assertIsNone(rec.source_stream_sha256)
            self.assertEqual(rec.verification_status, expected_status)

    # ---- 4. Edge Case 2: Missing Evidence File on Disk ----------------------

    def test_04_edge_case_2_missing_evidence_file_even_with_valid_trusted_custody(self) -> None:
        case_dir, kp, store = self._create_legacy_case("edge2-missing", schema_version=2)
        orig_sha, orig_b2b, orig_size = self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-MISS-01",
            filename="EV-MISS-01.raw",
            payload=b"DELETED-FROM-DISK-LATER" * 32,
            write_file=False,  # Physical file is missing!
            include_f7_started=True,
        )

        report = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store, verify_files=True
        )
        self.assertEqual(report.segments_inserted, 0)
        self.assertEqual(len(report.anomalies), 1)

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        rec = ws.get_evidence("EV-MISS-01")
        self.assertEqual(rec.verification_status, STATUS_MISSING_ON_DISK)
        self.assertIsNone(rec.source_stream_sha256)
        self.assertEqual(rec.sha256, orig_sha)
        self.assertEqual(rec.blake2b, orig_b2b)
        self.assertEqual(rec.size_bytes, orig_size)
        audit = json.loads(rec.e01_metadata_json)["migration_audit"]
        self.assertEqual(audit["code"], "MIGRATION_FILE_MISSING")
        self.assertTrue(audit["custody_matched_historically"])
        self.assertEqual(ws.list_evidence_segments("EV-MISS-01"), [])

    # ---- 5. Edge Case 3: Incorrect File Size on Disk (fstat) ----------------

    def test_05_edge_case_3_incorrect_file_size_detected_via_fstat(self) -> None:
        case_dir, kp, store = self._create_legacy_case("edge3-size", schema_version=2)
        orig_sha, orig_b2b, orig_size = self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-SIZE-01",
            filename="EV-SIZE-01.raw",
            payload=b"A" * 4096,
            include_f7_started=True,
        )
        # Truncate file on disk after acquisition
        (case_dir / "evidence" / "EV-SIZE-01.raw").write_bytes(b"A" * 1024)

        report = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store
        )
        self.assertEqual(report.segments_inserted, 0)
        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        rec = ws.get_evidence("EV-SIZE-01")
        self.assertEqual(rec.verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(rec.size_bytes, orig_size)
        self.assertEqual(rec.sha256, orig_sha)
        self.assertEqual(rec.blake2b, orig_b2b)
        audit = json.loads(rec.e01_metadata_json)["migration_audit"]
        self.assertEqual(audit["code"], "MIGRATION_SIZE_MISMATCH")
        self.assertEqual(audit["expected_size_bytes"], 4096)
        self.assertEqual(audit["observed_size_bytes"], 1024)
        self.assertEqual(ws.list_evidence_segments("EV-SIZE-01"), [])

    # ---- 6. Edge Case 4: SHA-256 and BLAKE2b Mismatches ---------------------

    def test_06_edge_case_4_sha256_and_blake2b_mismatches(self) -> None:
        # 6a. Same-size bit-flip caught by physical --verify-files
        case_dir, kp, store = self._create_legacy_case("edge4-phys-mismatch", schema_version=2)
        orig_payload = b"FORENSIC-RAW-BLOCK-" * 100
        orig_sha, orig_b2b, _ = self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-FLIP-01",
            filename="EV-FLIP-01.raw",
            payload=orig_payload,
            include_f7_started=True,
        )
        tampered = bytearray(orig_payload)
        tampered[42] ^= 0x01
        (case_dir / "evidence" / "EV-FLIP-01.raw").write_bytes(bytes(tampered))

        report = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store, verify_files=True
        )
        self.assertEqual(len(report.anomalies), 1)
        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        rec = ws.get_evidence("EV-FLIP-01")
        self.assertEqual(rec.verification_status, STATUS_TAMPER_DETECTED)
        # Original historical digests preserved untouched
        self.assertEqual(rec.sha256, orig_sha)
        self.assertEqual(rec.blake2b, orig_b2b)
        self.assertIsNone(rec.source_stream_sha256)
        segs = ws.list_evidence_segments("EV-FLIP-01")
        self.assertEqual(len(segs), 1)
        self.assertEqual(segs[0].verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(segs[0].sha256, orig_sha)
        self.assertEqual(segs[0].blake2b, orig_b2b)

        # 6b. Single-digest BLAKE2b-only mismatch (SHA-256 matches, BLAKE2b disagrees)
        case_dir2, kp2, store2 = self._create_legacy_case("edge4-b2b-only", schema_version=2)
        self._add_legacy_raw_evidence(
            case_dir2,
            kp2,
            schema_version=2,
            evidence_id="EV-B2B-01",
            filename="EV-B2B-01.raw",
            payload=b"SINGLE-DIGEST-CHECK" * 10,
            include_custody=False,
            override_db_blake2b="f" * 64,
        )
        report_b2b = migrate_case_database_v3(
            case_dir2, key_store_dir=self.keystore_dir, trust_store=store2, verify_files=True
        )
        self.assertEqual(len(report_b2b.anomalies), 1)
        self.assertIn("blake2b mismatch", report_b2b.anomalies[0])
        ws2 = CaseWorkspace(case_dir2, key_store_dir=self.keystore_dir)
        self.assertEqual(ws2.get_evidence("EV-B2B-01").verification_status, STATUS_TAMPER_DETECTED)

        # 6c. SQLite evidence_items hash tampered relative to signed custody EVIDENCE_ACQUIRED
        case_dir3, kp3, store3 = self._create_legacy_case("edge4-db-custody", schema_version=2)
        self._add_legacy_raw_evidence(
            case_dir3,
            kp3,
            schema_version=2,
            evidence_id="EV-DBCUST-01",
            filename="EV-DBCUST-01.raw",
            payload=b"CUSTODY-VS-DB-CHECK" * 10,
            override_db_sha256="a" * 64,
        )
        report_dc = migrate_case_database_v3(
            case_dir3, key_store_dir=self.keystore_dir, trust_store=store3
        )
        self.assertEqual(report_dc.segments_inserted, 0)
        ws3 = CaseWorkspace(case_dir3, key_store_dir=self.keystore_dir)
        rec3 = ws3.get_evidence("EV-DBCUST-01")
        self.assertEqual(rec3.verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(
            json.loads(rec3.e01_metadata_json)["migration_audit"]["code"],
            "MIGRATION_DB_CUSTODY_MISMATCH",
        )
        self.assertEqual(ws3.list_evidence_segments("EV-DBCUST-01"), [])

    # ---- 7. Edge Case 5: Symlink & Path Traversal ---------------------------

    def test_07_edge_case_5_symlink_and_path_traversal_fail_closed_and_quarantine(self) -> None:
        # 7a. `..` traversal must fail closed and leave original v2 DB intact & usable
        case_dir, kp, store = self._create_legacy_case("edge5-traversal", schema_version=2)
        outside = case_dir / "secret_outside.raw"
        outside.write_bytes(b"SECRET_OUTSIDE_DATA")
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-TRAV-01",
            filename="unused.raw",
            payload=b"SECRET_OUTSIDE_DATA",
            stored_image_path="evidence/../secret_outside.raw",
            write_file=False,
        )
        before = self._snapshot_db_structure(case_dir / "case.sqlite")

        with self.assertRaises(MigrationSecurityError):
            migrate_case_database_v3(
                case_dir, key_store_dir=self.keystore_dir, trust_store=store
            )
        after_fail = self._snapshot_db_structure(case_dir / "case.sqlite")
        self.assertEqual(before, after_fail)

        # With quarantine_anomalies=True, anomaly is quarantined without segment row
        report_q = migrate_case_database_v3(
            case_dir,
            key_store_dir=self.keystore_dir,
            trust_store=store,
            quarantine_anomalies=True,
        )
        self.assertEqual(report_q.segments_inserted, 0)
        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        self.assertEqual(ws.get_evidence("EV-TRAV-01").verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(ws.list_evidence_segments(), [])

        # 7b. Non-regular file (directory masquerading as raw file) rejected
        case_dir_dir, kp_d, store_d = self._create_legacy_case("edge5-dirleaf", schema_version=2)
        (case_dir_dir / "evidence" / "EV-DIR.raw").mkdir()
        self._add_legacy_raw_evidence(
            case_dir_dir,
            kp_d,
            schema_version=2,
            evidence_id="EV-DIR-01",
            filename="EV-DIR.raw",
            payload=b"NONEMPTY",
            write_file=False,
        )
        with self.assertRaises(MigrationSecurityError):
            migrate_case_database_v3(
                case_dir_dir, key_store_dir=self.keystore_dir, trust_store=store_d
            )
        self.assertEqual(
            self._snapshot_db_structure(case_dir_dir / "case.sqlite")["schema_versions"], [2]
        )

        # 7c. Real filesystem symlink inside evidence/ (when OS permits symlink creation)
        case_dir_sym, kp_s, store_s = self._create_legacy_case("edge5-symlink", schema_version=2)
        target_outside = self.tmp_dir / "symlink_outside_target.raw"
        target_outside.write_bytes(b"SYMLINK_ESCAPE_PAYLOAD")
        link_path = case_dir_sym / "evidence" / "EV-SYM.raw"
        try:
            os.symlink(target_outside, link_path)
            symlink_created = True
        except OSError:
            symlink_created = False

        if symlink_created:
            self._add_legacy_raw_evidence(
                case_dir_sym,
                kp_s,
                schema_version=2,
                evidence_id="EV-SYM-01",
                filename="EV-SYM.raw",
                payload=b"SYMLINK_ESCAPE_PAYLOAD",
                write_file=False,
            )
            with self.assertRaises(MigrationSecurityError):
                migrate_case_database_v3(
                    case_dir_sym, key_store_dir=self.keystore_dir, trust_store=store_s
                )
            self.assertEqual(
                self._snapshot_db_structure(case_dir_sym / "case.sqlite")["schema_versions"], [2]
            )

    # ---- 8. Edge Case 6: Absolute Historical Paths --------------------------

    def test_08_edge_case_6_absolute_historical_paths_current_and_relocated(self) -> None:
        case_dir, kp, store = self._create_legacy_case("edge6-abs", schema_version=2)
        payload1 = b"CURRENT-ABS-PATH-DATA-" * 64
        payload2 = b"RELOCATED-USB-PATH-DATA-" * 64
        current_abs = str(case_dir / "evidence" / "EV-ABS-CUR.raw")
        relocated_abs = "/mnt/old_usb_mount/old_case/evidence/EV-ABS-REL.raw"
        relocated_missing = "/mnt/old_usb_mount/old_case/evidence/EV-ABS-MISS.raw"

        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-ABS-CUR",
            filename="EV-ABS-CUR.raw",
            payload=payload1,
            stored_image_path=current_abs,
            include_f7_started=True,
        )
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-ABS-REL",
            filename="EV-ABS-REL.raw",
            payload=payload2,
            stored_image_path=relocated_abs,
            include_f7_started=True,
        )
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-ABS-MISS",
            filename="EV-ABS-MISS.raw",
            payload=b"MISSING-DATA",
            stored_image_path=relocated_missing,
            write_file=False,
        )

        report = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store, verify_files=False
        )
        self.assertEqual(report.segments_inserted, 2)

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        rec_cur = ws.get_evidence("EV-ABS-CUR")
        rec_rel = ws.get_evidence("EV-ABS-REL")
        rec_miss = ws.get_evidence("EV-ABS-MISS")
        self.assertEqual(rec_cur.container_relpath, "evidence/EV-ABS-CUR.raw")
        self.assertEqual(rec_rel.container_relpath, "evidence/EV-ABS-REL.raw")
        self.assertEqual(rec_rel.verification_status, STATUS_MIGRATED_PENDING_PHYSICAL_VERIFY)
        self.assertEqual(
            json.loads(rec_rel.e01_metadata_json)["migration_audit"]["rebased_from_absolute_path"],
            relocated_abs,
        )
        # Historical image_path preserved unchanged
        self.assertEqual(rec_rel.image_path, relocated_abs)
        self.assertEqual(rec_miss.verification_status, STATUS_MISSING_ON_DISK)

        # Physical verification of rebased relocated image passes cleanly
        phys = verify_migrated_raw_evidence(
            case_dir, evidence_id="EV-ABS-REL", key_store_dir=self.keystore_dir, trust_store=store
        )
        self.assertEqual(len(phys), 1)
        self.assertTrue(phys[0].passed)
        self.assertEqual(phys[0].verification_status, STATUS_VERIFIED_OK)

    # ---- 9. Edge Case 7: Paths Outside evidence/ Directory ------------------

    def test_09_edge_case_7_paths_outside_evidence_directory_rejected(self) -> None:
        for idx, bad_path in enumerate(
            ("/tmp/evil_outside.raw", "artifacts/not_evidence.raw", "bare_file.raw")
        ):
            case_dir, kp, store = self._create_legacy_case(
                f"edge7-outside-{idx}", schema_version=2
            )
            self._add_legacy_raw_evidence(
                case_dir,
                kp,
                schema_version=2,
                evidence_id=f"EV-OUT-{idx}",
                filename=f"unused-{idx}.raw",
                payload=b"OUTSIDE-DATA",
                stored_image_path=bad_path,
                write_file=False,
            )
            before = self._snapshot_db_structure(case_dir / "case.sqlite")
            with self.assertRaises(MigrationSecurityError) as ctx:
                migrate_case_database_v3(
                    case_dir, key_store_dir=self.keystore_dir, trust_store=store
                )
            self.assertEqual(ctx.exception.code, "MIGRATION_PATH_OUTSIDE_EVIDENCE")
            self.assertEqual(before, self._snapshot_db_structure(case_dir / "case.sqlite"))

    # ---- 10. Edge Case 8: Duplicate Filenames & Conflicting IDs -------------

    def test_10_edge_case_8_duplicate_filenames_and_conflicting_ids_rollback(self) -> None:
        case_dir, kp, store = self._create_legacy_case("edge8-dup", schema_version=2)
        payload = b"DUPLICATE-CLAIM-PAYLOAD" * 16
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-DUP-A",
            filename="SHARED.raw",
            payload=payload,
            stored_image_path="evidence/SHARED.raw",
        )
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-DUP-B",
            filename="SHARED.raw",
            payload=payload,
            stored_image_path="/old/mount/case/evidence/SHARED.raw",
            write_file=False,
        )
        before = self._snapshot_db_structure(case_dir / "case.sqlite")

        with self.assertRaises(MigrationConflictError):
            migrate_case_database_v3(
                case_dir, key_store_dir=self.keystore_dir, trust_store=store
            )

        # Entire transaction must roll back cleanly, leaving v2 DB fully usable
        after = self._snapshot_db_structure(case_dir / "case.sqlite")
        self.assertEqual(before, after)
        self.assertNotIn("evidence_segments", after["tables"])
        self.assertEqual(after["schema_versions"], [2])

        # 10b. Pre-existing conflicting evidence_segments row must abort without INSERT OR REPLACE
        case_dir2, kp2, store2 = self._create_legacy_case("edge8-preexisting-seg", schema_version=2)
        self._add_legacy_raw_evidence(
            case_dir2,
            kp2,
            schema_version=2,
            evidence_id="EV-CONF-01",
            filename="EV-CONF-01.raw",
            payload=b"REAL-PAYLOAD" * 16,
        )
        conn2 = sqlite3.connect(case_dir2 / "case.sqlite")
        conn2.execute(mig_mod.EVIDENCE_SEGMENTS_TABLE_SQL)
        conn2.execute(
            """
            INSERT INTO evidence_segments (
                evidence_id, segment_index, segment_filename, segment_relpath,
                size_bytes, sha256, blake2b, provenance_source, verification_status
            ) VALUES ('EV-CONF-01', 1, 'EV-CONF-01.raw', 'evidence/EV-CONF-01.raw',
                      999, 'deadbeef', 'cafebabe', 'MIGRATED_RAW_DB_ONLY_UNVERIFIED', 'UNVERIFIED')
            """
        )
        conn2.commit()
        conn2.close()

        with self.assertRaises(MigrationConflictError):
            migrate_case_database_v3(
                case_dir2, key_store_dir=self.keystore_dir, trust_store=store2
            )
        # Conflicting row must NOT have been overwritten and schema stays v2
        conn2 = sqlite3.connect(case_dir2 / "case.sqlite")
        seg_row = conn2.execute(
            "SELECT sha256 FROM evidence_segments WHERE evidence_id = 'EV-CONF-01'"
        ).fetchone()
        ver_rows = [r[0] for r in conn2.execute("SELECT version FROM schema_migrations").fetchall()]
        conn2.close()
        self.assertEqual(seg_row[0], "deadbeef")
        self.assertEqual(ver_rows, [2])

    # ---- 11. Edge Case 9: Interrupted Migration & Idempotent Retry ----------

    def test_11_edge_case_9_interrupted_migration_rollback_and_idempotent_retry(self) -> None:
        for schema_ver in (1, 2):
            case_dir, kp, store = self._create_legacy_case(
                f"edge9-interrupt-v{schema_ver}", schema_version=schema_ver
            )
            self._add_legacy_raw_evidence(
                case_dir,
                kp,
                schema_version=schema_ver,
                evidence_id="EV-INT-1",
                filename="EV-INT-1.raw",
                payload=b"FIRST-ITEM-" * 32,
                include_f7_started=(schema_ver == 2),
            )
            self._add_legacy_raw_evidence(
                case_dir,
                kp,
                schema_version=schema_ver,
                evidence_id="EV-INT-2",
                filename="EV-INT-2.raw",
                payload=b"SECOND-ITEM-" * 32,
                include_f7_started=(schema_ver == 2),
            )
            before = self._snapshot_db_structure(case_dir / "case.sqlite")

            # Interrupt 1: Crash immediately after DDL (ALTER TABLE + CREATE TABLE evidence_segments)
            def crash_after_ddl(conn: sqlite3.Connection) -> None:
                raise RuntimeError("Simulated power loss right after Schema v3 DDL")

            with self.assertRaises(RuntimeError):
                migrate_case_database_v3(
                    case_dir,
                    key_store_dir=self.keystore_dir,
                    trust_store=store,
                    test_post_ddl_hook=crash_after_ddl,
                )
            # Both DDL and DML must be rolled back completely!
            self.assertEqual(before, self._snapshot_db_structure(case_dir / "case.sqlite"))

            # Interrupt 2: Crash mid-backfill on the second row (after 1st segment INSERT!)
            def crash_on_second_row(conn: sqlite3.Connection, ev_id: str) -> None:
                if ev_id == "EV-INT-2":
                    raise RuntimeError("Simulated crash mid-backfill after 1st segment inserted")

            with self.assertRaises(RuntimeError):
                migrate_case_database_v3(
                    case_dir,
                    key_store_dir=self.keystore_dir,
                    trust_store=store,
                    test_row_hook=crash_on_second_row,
                )
            self.assertEqual(before, self._snapshot_db_structure(case_dir / "case.sqlite"))

            # Clean retry after two interruptions must succeed atomically with zero duplicates
            report = migrate_case_database_v3(
                case_dir,
                key_store_dir=self.keystore_dir,
                trust_store=store,
                verify_files=True,
            )
            self.assertFalse(report.already_migrated)
            self.assertEqual(report.source_schema_version, schema_ver)
            self.assertEqual(report.segments_inserted, 2)
            ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
            self.assertEqual(ws.get_schema_version(), 3)
            self.assertEqual(len(ws.list_evidence_segments()), 2)

            # Second retry is an idempotent no-op
            report_again = migrate_case_database_v3(
                case_dir, key_store_dir=self.keystore_dir, trust_store=store
            )
            self.assertTrue(report_again.already_migrated)
            self.assertEqual(len(ws.list_evidence_segments()), 2)

    # ---- 12. Trusted-Key Custody States & Non-Promotion of DB-Only ----------

    def test_12_trusted_key_custody_verification_and_non_promotion_of_db_only(self) -> None:
        # 12a. Untrusted signer key (not in TrustedKeyStore): migrates as DB-only, NEVER promoted
        case_dir, kp, store = self._create_legacy_case(
            "custody-untrusted", schema_version=2, register_trusted_key=False
        )
        orig_sha, orig_b2b, orig_size = self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-DBONLY-01",
            filename="EV-DBONLY-01.raw",
            payload=b"DB-ONLY-PROVENANCE-PAYLOAD-" * 64,
            include_f7_started=True,
        )

        # Migrate with verify_files=True: physical hashes match 100%, yet provenance MUST stay DB-only!
        report = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store, verify_files=True
        )
        self.assertFalse(report.custody_trusted)
        self.assertEqual(report.custody_status, "VALID_UNTRUSTED_KEY")

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        rec = ws.get_evidence("EV-DBONLY-01")
        seg = ws.list_evidence_segments("EV-DBONLY-01")[0]
        self.assertEqual(seg.provenance_source, PROVENANCE_MIGRATED_DB_ONLY)
        self.assertEqual(rec.read_error_assurance, ASSURANCE_LEGACY_UNKNOWN)
        self.assertIsNone(rec.source_stream_sha256)
        self.assertIsNone(rec.source_stream_blake2b)
        self.assertEqual(rec.verification_status, STATUS_VERIFIED_DB_ONLY)
        self.assertEqual(seg.verification_status, STATUS_VERIFIED_DB_ONLY)

        # Subsequent verify_migrated_raw_evidence & verify_evidence_image MUST STILL NEVER promote!
        phys = verify_migrated_raw_evidence(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store
        )
        self.assertTrue(phys[0].passed)
        self.assertFalse(phys[0].authenticated_custody)
        self.assertEqual(phys[0].provenance_source, PROVENANCE_MIGRATED_DB_ONLY)
        self.assertEqual(phys[0].verification_status, STATUS_VERIFIED_DB_ONLY)

        ev_rep = verify_evidence_image(ws, "EV-DBONLY-01", actor="Examiner Alice")
        self.assertTrue(ev_rep.passed)
        self.assertEqual(ws.get_evidence("EV-DBONLY-01").verification_status, STATUS_VERIFIED_DB_ONLY)
        self.assertEqual(
            ws.list_evidence_segments("EV-DBONLY-01")[0].provenance_source,
            PROVENANCE_MIGRATED_DB_ONLY,
        )
        self.assertEqual(ws.get_evidence("EV-DBONLY-01").sha256, orig_sha)
        self.assertEqual(ws.get_evidence("EV-DBONLY-01").blake2b, orig_b2b)
        self.assertEqual(ws.get_evidence("EV-DBONLY-01").size_bytes, orig_size)

        # 12b. Explicit mismatched --trusted-pubkey fails closed & rolls back
        case_mismatch, kp_m, _ = self._create_legacy_case("custody-mismatch", schema_version=2)
        rogue_kp = SigningKeyPair.generate()
        before_m = self._snapshot_db_structure(case_mismatch / "case.sqlite")
        with self.assertRaises(MigrationCustodyError):
            migrate_case_database_v3(
                case_mismatch,
                key_store_dir=self.keystore_dir,
                trusted_pubkey=rogue_kp.public_key_hex,
            )
        self.assertEqual(before_m, self._snapshot_db_structure(case_mismatch / "case.sqlite"))

        # 12c. Revoked key in TrustedKeyStore fails closed & rolls back
        case_rev, kp_r, store_r = self._create_legacy_case("custody-revoked", schema_version=2)
        store_r.revoke_key(kp_r.key_id)
        before_r = self._snapshot_db_structure(case_rev / "case.sqlite")
        with self.assertRaises(MigrationCustodyError):
            migrate_case_database_v3(
                case_rev, key_store_dir=self.keystore_dir, trust_store=store_r
            )
        self.assertEqual(before_r, self._snapshot_db_structure(case_rev / "case.sqlite"))

        # 12d. Tampered custody_journal fails closed & rolls back
        case_tamp, kp_t, store_t = self._create_legacy_case("custody-tampered", schema_version=2)
        conn = sqlite3.connect(case_tamp / "case.sqlite")
        conn.execute("UPDATE custody_journal SET action = 'FORGED_INIT' WHERE seq = 1")
        conn.commit()
        conn.close()
        before_t = self._snapshot_db_structure(case_tamp / "case.sqlite")
        with self.assertRaises(MigrationCustodyError):
            migrate_case_database_v3(
                case_tamp, key_store_dir=self.keystore_dir, trust_store=store_t
            )
        self.assertEqual(before_t, self._snapshot_db_structure(case_tamp / "case.sqlite"))

        # 12e. Uncheckpointed tail fails closed & rolls back
        case_tail, kp_u, store_u = self._create_legacy_case("custody-tail", schema_version=2)
        self._add_legacy_raw_evidence(
            case_tail,
            kp_u,
            schema_version=2,
            evidence_id="EV-TAIL-01",
            filename="EV-TAIL-01.raw",
            payload=b"UNCHECKPOINTED-TAIL",
            checkpoint=False,
        )
        before_u = self._snapshot_db_structure(case_tail / "case.sqlite")
        with self.assertRaises(MigrationCustodyError):
            migrate_case_database_v3(
                case_tail, key_store_dir=self.keystore_dir, trust_store=store_u
            )
        self.assertEqual(before_u, self._snapshot_db_structure(case_tail / "case.sqlite"))

    # ---- 13. POSIX Descriptor-Relative Symlink-Safe Traversal Contract ------

    def test_13_posix_descriptor_relative_open_contract_and_eloop_rejection(self) -> None:
        ev_dir = self.tmp_dir / "posix-dirfd-test" / "evidence"
        (ev_dir / "nested").mkdir(parents=True)
        (ev_dir / "nested" / "disk.raw").write_bytes(b"DESCRIPTOR-SAFE-BYTES")

        # Native check on current platform
        fd, st = open_evidence_file_safe(ev_dir, ("nested", "disk.raw"))
        try:
            self.assertTrue(stat_mod.S_ISREG(st.st_mode))
            self.assertEqual(st.st_size, len(b"DESCRIPTOR-SAFE-BYTES"))
        finally:
            os.close(fd)

        # Explicitly verify POSIX dir_fd + O_NOFOLLOW + O_DIRECTORY + ELOOP handling
        # even when unit suite runs on Windows (and natively on Linux)
        open_calls: list[tuple[str, int, int | None]] = []
        closed_fds: list[int] = []
        fake_dir_stat = os.stat_result((stat_mod.S_IFDIR | 0o700, 10, 1, 1, 0, 0, 4096, 0, 0, 0))
        fake_reg_stat = os.stat_result((stat_mod.S_IFREG | 0o400, 20, 1, 1, 0, 0, 512, 0, 0, 0))

        def fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
            open_calls.append((path, flags, dir_fd))
            if path == "symlink_leaf.raw":
                raise OSError(errno.ELOOP, "Too many levels of symbolic links")
            return 100 + len(open_calls)

        def fake_fstat(fd_val: int) -> os.stat_result:
            return fake_reg_stat if fd_val == 103 else fake_dir_stat

        with (
            patch.object(mig_mod, "_supports_posix_dir_fd_open", return_value=True),
            patch.object(mig_mod.os, "open", side_effect=fake_open),
            patch.object(mig_mod.os, "fstat", side_effect=fake_fstat),
            patch.object(mig_mod.os, "close", side_effect=closed_fds.append),
        ):
            out_fd, out_st = open_evidence_file_safe(ev_dir, ("nested", "disk.raw"))
            self.assertEqual(out_fd, 103)
            self.assertEqual(out_st.st_size, 512)
            # Call 1: open root evidence_dir without dir_fd
            self.assertEqual(open_calls[0][0], str(ev_dir))
            self.assertIsNone(open_calls[0][2])
            # Call 2: open intermediate 'nested' rooted at root fd (101)
            self.assertEqual(open_calls[1][0], "nested")
            self.assertEqual(open_calls[1][2], 101)
            # Call 3: open leaf 'disk.raw' rooted at nested fd (102)
            self.assertEqual(open_calls[2][0], "disk.raw")
            self.assertEqual(open_calls[2][2], 102)
            # Verify POSIX security flags when present on host OS
            for flag_name in ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC"):
                flag_val = getattr(os, flag_name, 0)
                if flag_val:
                    self.assertTrue(open_calls[0][1] & flag_val, f"Missing {flag_name} on root open")
                    self.assertTrue(open_calls[1][1] & flag_val, f"Missing {flag_name} on intermediate open")
            for flag_name in ("O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK"):
                flag_val = getattr(os, flag_name, 0)
                if flag_val:
                    self.assertTrue(open_calls[2][1] & flag_val, f"Missing {flag_name} on leaf open")
            self.assertEqual(closed_fds, [101, 102])

            # ELOOP on symlink leaf must raise MigrationSecurityError and close dir fd
            open_calls.clear()
            closed_fds.clear()
            with self.assertRaises(MigrationSecurityError) as ctx:
                open_evidence_file_safe(ev_dir, ("symlink_leaf.raw",))
            self.assertEqual(ctx.exception.code, "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED")
            self.assertEqual(closed_fds, [101])

    # ---- 14. CLI `vestara case migrate` & `vestara evidence verify` ---------

    def test_14_cli_case_migrate_and_evidence_verify_workflow(self) -> None:
        case_dir, kp, _ = self._create_legacy_case("cli-mig", schema_version=2)
        pub_file = case_dir / "keys" / f"{kp.key_id}.ed25519.pub"
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-CLI-01",
            filename="EV-CLI-01.raw",
            payload=b"CLI-MIGRATION-TEST-" * 64,
            include_f7_started=True,
        )

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "case",
                    "migrate",
                    str(case_dir),
                    "--verify-files",
                    "--trusted-pubkey",
                    str(pub_file),
                ]
            )
        self.assertEqual(rc, 0)
        mig_out = json.loads(buf.getvalue())
        self.assertEqual(mig_out["target_schema_version"], 3)
        self.assertTrue(mig_out["custody_trusted"])
        self.assertEqual(mig_out["segments_inserted"], 1)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = main(
                [
                    "evidence",
                    "verify",
                    str(case_dir),
                    "EV-CLI-01",
                    "--trusted-pubkey",
                    str(pub_file),
                ]
            )
        self.assertEqual(rc2, 0)
        ver_out = json.loads(buf2.getvalue())
        self.assertTrue(ver_out["passed"])

    # ---- 15. Concurrent Migration & Missing-Custody-Entry Non-Promotion -----

    def test_15_concurrent_migration_produces_zero_duplicates(self) -> None:
        case_dir, kp, store = self._create_legacy_case("concurrent-mig", schema_version=2)
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-CONC-01",
            filename="EV-CONC-01.raw",
            payload=b"CONCURRENT-MIGRATION-DATA" * 64,
            include_f7_started=True,
        )

        barrier = threading.Barrier(4)
        results: list[object] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def worker() -> None:
            try:
                barrier.wait()
                rep = migrate_case_database_v3(
                    case_dir,
                    key_store_dir=self.keystore_dir,
                    trust_store=store,
                    verify_files=True,
                )
                with lock:
                    results.append(rep)
            except BaseException as exc:  # pragma: no cover
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 4)
        migrated_count = sum(1 for r in results if not r.already_migrated)
        noop_count = sum(1 for r in results if r.already_migrated)
        self.assertEqual(migrated_count, 1)
        self.assertEqual(noop_count, 3)

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        self.assertEqual(ws.get_schema_version(), 3)
        self.assertEqual(len(ws.list_evidence_segments("EV-CONC-01")), 1)

    def test_16_trusted_chain_missing_evidence_entry_and_post_migration_tamper(self) -> None:
        # Trusted chain from CASE_INIT, but EV-NO-CUST-01 has no EVIDENCE_ACQUIRED entry
        case_dir, kp, store = self._create_legacy_case("trusted-no-ev-entry", schema_version=2)
        payload = b"NO-CUSTODY-ROW-DATA-" * 64
        orig_sha, orig_b2b, _ = self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-NO-CUST-01",
            filename="EV-NO-CUST-01.raw",
            payload=payload,
            include_custody=False,
        )
        # Also add a custody-authenticated item that will be tampered AFTER migration
        payload2 = b"POST-MIGRATION-TAMPER-" * 64
        orig_sha2, orig_b2b2, _ = self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-POST-TAMP-01",
            filename="EV-POST-TAMP-01.raw",
            payload=payload2,
            include_f7_started=True,
        )

        report = migrate_case_database_v3(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store, verify_files=False
        )
        self.assertEqual(report.segments_inserted, 2)
        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)

        # EV-NO-CUST-01 must stay MIGRATED_RAW_DB_ONLY_UNVERIFIED even after physical match
        phys1 = verify_migrated_raw_evidence(
            case_dir,
            evidence_id="EV-NO-CUST-01",
            key_store_dir=self.keystore_dir,
            trust_store=store,
        )
        self.assertTrue(phys1[0].passed)
        self.assertEqual(phys1[0].provenance_source, PROVENANCE_MIGRATED_DB_ONLY)
        self.assertEqual(phys1[0].verification_status, STATUS_VERIFIED_DB_ONLY)
        self.assertFalse(phys1[0].authenticated_custody)

        # Tamper EV-POST-TAMP-01 on disk after migration and verify detection + hash preservation
        tampered2 = bytearray(payload2)
        tampered2[0] ^= 0xFF
        (case_dir / "evidence" / "EV-POST-TAMP-01.raw").write_bytes(bytes(tampered2))

        phys2 = verify_migrated_raw_evidence(
            case_dir,
            evidence_id="EV-POST-TAMP-01",
            key_store_dir=self.keystore_dir,
            trust_store=store,
        )
        self.assertFalse(phys2[0].passed)
        self.assertEqual(phys2[0].verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(ws.get_evidence("EV-POST-TAMP-01").sha256, orig_sha2)
        self.assertEqual(ws.get_evidence("EV-POST-TAMP-01").blake2b, orig_b2b2)
        self.assertEqual(
            ws.list_evidence_segments("EV-POST-TAMP-01")[0].provenance_source,
            PROVENANCE_MIGRATED_CUSTODY_MATCHED,
        )

        # Verify verify_evidence_image() also detects tamper and preserves hashes
        rep2 = verify_evidence_image(
            ws, "EV-POST-TAMP-01", actor="Examiner Alice", trust_store=store
        )
        self.assertFalse(rep2.passed)
        self.assertEqual(ws.get_evidence("EV-POST-TAMP-01").verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(ws.get_evidence("EV-POST-TAMP-01").sha256, orig_sha2)
        self.assertEqual(ws.get_evidence("EV-POST-TAMP-01").blake2b, orig_b2b2)

    @unittest.skipUnless(os.name == "posix", "Native Linux POSIX symlink/FIFO/fd-leak verification")
    def test_17_native_posix_symlinks_fifo_and_fd_cleanup(self) -> None:
        """Exercises real Linux kernel dir_fd + O_NOFOLLOW + O_NONBLOCK + /proc/self/fd leak checks."""
        self.assertTrue(mig_mod._supports_posix_dir_fd_open())

        def open_fd_count() -> int:
            return len(os.listdir("/proc/self/fd"))

        baseline_fds = open_fd_count()

        # 1. Intermediate directory symlink inside evidence/
        outside_dir = self.tmp_dir / "outside_target_dir"
        outside_dir.mkdir()
        (outside_dir / "secret.raw").write_bytes(b"OUTSIDE_DIR_SECRET_BYTES")

        case_inter, kp_i, store_i = self._create_legacy_case("posix-inter-sym", schema_version=2)
        os.symlink(outside_dir, case_inter / "evidence" / "sublink")
        self._add_legacy_raw_evidence(
            case_inter,
            kp_i,
            schema_version=2,
            evidence_id="EV-INTER-SYM",
            filename="sublink/secret.raw",
            payload=b"OUTSIDE_DIR_SECRET_BYTES",
            stored_image_path="evidence/sublink/secret.raw",
            write_file=False,
        )
        before_i = self._snapshot_db_structure(case_inter / "case.sqlite")
        with self.assertRaises(MigrationSecurityError) as ctx_i:
            migrate_case_database_v3(
                case_inter, key_store_dir=self.keystore_dir, trust_store=store_i
            )
        self.assertEqual(ctx_i.exception.code, "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED")
        self.assertEqual(before_i, self._snapshot_db_structure(case_inter / "case.sqlite"))

        # 2. Root evidence/ directory itself is a symlink
        case_root_sym, kp_r, store_r = self._create_legacy_case("posix-root-sym", schema_version=2)
        shutil.rmtree(case_root_sym / "evidence")
        os.symlink(outside_dir, case_root_sym / "evidence")
        self._add_legacy_raw_evidence(
            case_root_sym,
            kp_r,
            schema_version=2,
            evidence_id="EV-ROOT-SYM",
            filename="secret.raw",
            payload=b"OUTSIDE_DIR_SECRET_BYTES",
            stored_image_path="evidence/secret.raw",
            write_file=False,
        )
        before_r = self._snapshot_db_structure(case_root_sym / "case.sqlite")
        with self.assertRaises(MigrationSecurityError) as ctx_r:
            migrate_case_database_v3(
                case_root_sym, key_store_dir=self.keystore_dir, trust_store=store_r
            )
        self.assertEqual(ctx_r.exception.code, "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED")
        self.assertEqual(before_r, self._snapshot_db_structure(case_root_sym / "case.sqlite"))

        # 3. Real POSIX FIFO (named pipe) inside evidence/ must be rejected without blocking
        case_fifo, kp_f, store_f = self._create_legacy_case("posix-fifo", schema_version=2)
        fifo_path = case_fifo / "evidence" / "EV-FIFO.raw"
        os.mkfifo(fifo_path)
        self._add_legacy_raw_evidence(
            case_fifo,
            kp_f,
            schema_version=2,
            evidence_id="EV-FIFO-01",
            filename="EV-FIFO.raw",
            payload=b"NONEMPTY",
            write_file=False,
        )
        before_f = self._snapshot_db_structure(case_fifo / "case.sqlite")
        with self.assertRaises(MigrationSecurityError) as ctx_f:
            migrate_case_database_v3(
                case_fifo, key_store_dir=self.keystore_dir, trust_store=store_f
            )
        self.assertEqual(ctx_f.exception.code, "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED")
        self.assertEqual(before_f, self._snapshot_db_structure(case_fifo / "case.sqlite"))

        # 4. Direct open_evidence_file_safe calls across success, ENOENT, ELOOP, FIFO must leak 0 fds
        ev_clean = self.tmp_dir / "posix-fd-clean" / "evidence"
        (ev_clean / "deep").mkdir(parents=True)
        (ev_clean / "deep" / "ok.raw").write_bytes(b"OK_PAYLOAD")
        os.symlink(outside_dir / "secret.raw", ev_clean / "deep" / "leaf_link.raw")

        fd, st = open_evidence_file_safe(ev_clean, ("deep", "ok.raw"))
        try:
            self.assertTrue(stat_mod.S_ISREG(st.st_mode))
            self.assertEqual(st.st_size, len(b"OK_PAYLOAD"))
        finally:
            os.close(fd)

        with self.assertRaises(FileNotFoundError):
            open_evidence_file_safe(ev_clean, ("deep", "does_not_exist.raw"))
        with self.assertRaises(MigrationSecurityError):
            open_evidence_file_safe(ev_clean, ("deep", "leaf_link.raw"))

        # Verify zero leaked file descriptors in /proc/self/fd
        self.assertEqual(open_fd_count(), baseline_fds)

    # ---- 18. Decision 1: Migration History Regression Tests -----------------

    def test_18_migration_history_fresh_v3_direct_v1_and_genuine_v2(self) -> None:
        # 18a. Fresh v3 database -> schema_migrations == [3]
        fresh_dir = self.tmp_dir / "hist-fresh-v3"
        ws_fresh, _ = CaseWorkspace.initialize(
            root_dir=fresh_dir,
            case_id="CASE-FRESH-V3",
            examiner="Examiner Alice",
            key_store_dir=self.keystore_dir,
        )
        fresh_snap = self._snapshot_db_structure(ws_fresh.db_path)
        self.assertEqual(fresh_snap["schema_versions"], [3])

        # 18b. Direct v1 -> v3 database -> schema_migrations == [3], audit preserves migrated_from_schema == 1
        v1_dir, kp1, store1 = self._create_legacy_case("hist-direct-v1", schema_version=1)
        self._add_legacy_raw_evidence(
            v1_dir,
            kp1,
            schema_version=1,
            evidence_id="EV-H-V1",
            filename="EV-H-V1.raw",
            payload=b"DIRECT-V1-HIST-" * 32,
        )
        rep_v1 = migrate_case_database_v3(
            v1_dir, key_store_dir=self.keystore_dir, trust_store=store1
        )
        self.assertEqual(rep_v1.source_schema_version, 1)
        self.assertEqual(rep_v1.target_schema_version, 3)
        v1_snap = self._snapshot_db_structure(v1_dir / "case.sqlite")
        self.assertEqual(v1_snap["schema_versions"], [3])
        ws_v1 = CaseWorkspace(v1_dir, key_store_dir=self.keystore_dir)
        audit_v1 = json.loads(ws_v1.get_evidence("EV-H-V1").e01_metadata_json)["migration_audit"]
        self.assertEqual(audit_v1["migrated_from_schema"], 1)

        # 18c. Genuine v2 -> v3 database -> schema_migrations == [2, 3] with exact original v2 timestamp preserved
        v2_dir, kp2, store2 = self._create_legacy_case("hist-genuine-v2", schema_version=2)
        historical_v2_ts = "2026-01-15T08:30:00Z"
        conn_v2 = sqlite3.connect(v2_dir / "case.sqlite")
        conn_v2.execute(
            "UPDATE schema_migrations SET applied_at = ? WHERE version = 2",
            (historical_v2_ts,),
        )
        conn_v2.commit()
        conn_v2.close()

        self._add_legacy_raw_evidence(
            v2_dir,
            kp2,
            schema_version=2,
            evidence_id="EV-H-V2",
            filename="EV-H-V2.raw",
            payload=b"GENUINE-V2-HIST-" * 32,
            include_f7_started=True,
        )
        rep_v2 = migrate_case_database_v3(
            v2_dir, key_store_dir=self.keystore_dir, trust_store=store2
        )
        self.assertEqual(rep_v2.source_schema_version, 2)
        self.assertEqual(rep_v2.target_schema_version, 3)

        conn_v2 = sqlite3.connect(v2_dir / "case.sqlite")
        mig_rows = conn_v2.execute(
            "SELECT version, applied_at FROM schema_migrations ORDER BY version ASC"
        ).fetchall()
        conn_v2.close()
        self.assertEqual([r[0] for r in mig_rows], [2, 3])
        self.assertEqual(mig_rows[0][1], historical_v2_ts)
        self.assertNotEqual(mig_rows[1][1], historical_v2_ts)

    # ---- 19. Decision 2: Verification Report & CLI Clarity ------------------

    def test_19_verification_report_and_cli_clarity_custody_vs_db_only(self) -> None:
        # 19a. Authenticated custody migrated item
        case_auth, kp_a, store_a = self._create_legacy_case("clarity-auth", schema_version=2)
        pub_a = case_auth / "keys" / f"{kp_a.key_id}.ed25519.pub"
        self._add_legacy_raw_evidence(
            case_auth,
            kp_a,
            schema_version=2,
            evidence_id="EV-AUTH-01",
            filename="EV-AUTH-01.raw",
            payload=b"AUTH-CUSTODY-CLARITY-" * 64,
            include_f7_started=True,
        )
        migrate_case_database_v3(case_auth, key_store_dir=self.keystore_dir, trust_store=store_a)

        # CLI output must clearly state physical integrity verified WITH authenticated custody
        buf_a = io.StringIO()
        with redirect_stdout(buf_a):
            rc_a = main(
                ["evidence", "verify", str(case_auth), "EV-AUTH-01", "--trusted-pubkey", str(pub_a)]
            )
        self.assertEqual(rc_a, 0)
        cli_a = json.loads(buf_a.getvalue())
        self.assertTrue(cli_a["passed"])
        self.assertEqual(cli_a["verification_status"], STATUS_VERIFIED_OK)
        self.assertEqual(cli_a["provenance_source"], PROVENANCE_MIGRATED_CUSTODY_MATCHED)
        self.assertTrue(cli_a["authenticated_custody"])
        self.assertEqual(cli_a["verification_summary"], SUMMARY_PHYSICAL_WITH_CUSTODY)

        # 19b. DB-only migrated item (untrusted key -> MIGRATED_RAW_DB_ONLY_UNVERIFIED)
        case_db, kp_d, store_d = self._create_legacy_case(
            "clarity-dbonly", schema_version=2, register_trusted_key=False
        )
        payload_d = b"DB-ONLY-CLARITY-" * 64
        self._add_legacy_raw_evidence(
            case_db,
            kp_d,
            schema_version=2,
            evidence_id="EV-DB-01",
            filename="EV-DB-01.raw",
            payload=payload_d,
            include_f7_started=True,
        )
        migrate_case_database_v3(case_db, key_store_dir=self.keystore_dir, trust_store=store_d)

        # CLI output must clearly distinguish physical match WITHOUT authenticated custody
        buf_d = io.StringIO()
        with redirect_stdout(buf_d):
            rc_d = main(["evidence", "verify", str(case_db), "EV-DB-01"])
        self.assertEqual(rc_d, 0)
        cli_d = json.loads(buf_d.getvalue())
        self.assertTrue(cli_d["passed"])
        self.assertEqual(cli_d["verification_status"], STATUS_VERIFIED_DB_ONLY)
        self.assertEqual(cli_d["provenance_source"], PROVENANCE_MIGRATED_DB_ONLY)
        self.assertFalse(cli_d["authenticated_custody"])
        self.assertEqual(cli_d["verification_summary"], SUMMARY_PHYSICAL_WITHOUT_CUSTODY)

        # Custody journal entry action must also record DB-only pass distinctly
        ws_d = CaseWorkspace(case_db, key_store_dir=self.keystore_dir)
        with ws_d.connect() as conn:
            last_entry = CustodyChain(conn).list_entries()[-1]
            self.assertEqual(last_entry.action, "EVIDENCE_VERIFY_DB_ONLY_PASS")
            self.assertEqual(
                last_entry.details["verification_summary"], SUMMARY_PHYSICAL_WITHOUT_CUSTODY
            )
            self.assertFalse(last_entry.details["authenticated_custody"])

        # verify_migrated_raw_evidence() must report the exact same distinction
        phys_d = verify_migrated_raw_evidence(
            case_db, key_store_dir=self.keystore_dir, trust_store=store_d
        )
        self.assertEqual(phys_d[0].verification_summary, SUMMARY_PHYSICAL_WITHOUT_CUSTODY)
        self.assertFalse(phys_d[0].authenticated_custody)

        # 19c. Tampered file reports explicit tamper summary
        tampered = bytearray(payload_d)
        tampered[5] ^= 0xFF
        (case_db / "evidence" / "EV-DB-01.raw").write_bytes(bytes(tampered))
        rep_t = verify_evidence_image(ws_d, "EV-DB-01", actor="Examiner Alice")
        self.assertFalse(rep_t.passed)
        self.assertEqual(rep_t.verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(rep_t.verification_summary, SUMMARY_FAILED_TAMPER)

    # ---- 20. Decision 3: WAL Rollback Usability & Journal-Mode Behavior -----

    def test_20_wal_rollback_usability_and_journal_mode_behavior(self) -> None:
        for pre_enable_wal in (False, True):
            label = "wal-preenabled" if pre_enable_wal else "wal-from-delete"
            case_dir, kp, store = self._create_legacy_case(label, schema_version=2)
            self._add_legacy_raw_evidence(
                case_dir,
                kp,
                schema_version=2,
                evidence_id="EV-WAL-1",
                filename="EV-WAL-1.raw",
                payload=b"WAL-ROLLBACK-ITEM-1-" * 32,
                include_f7_started=True,
            )
            self._add_legacy_raw_evidence(
                case_dir,
                kp,
                schema_version=2,
                evidence_id="EV-WAL-2",
                filename="EV-WAL-2.raw",
                payload=b"WAL-ROLLBACK-ITEM-2-" * 32,
                include_f7_started=True,
            )

            db_path = case_dir / "case.sqlite"
            if pre_enable_wal:
                conn_pre = sqlite3.connect(db_path)
                mode_pre = conn_pre.execute("PRAGMA journal_mode = WAL;").fetchone()[0]
                conn_pre.close()
                self.assertEqual(str(mode_pre).lower(), "wal")

            before = self._snapshot_db_structure(db_path)

            # Fail migration AFTER WAL mode is active, DDL ran, and 1st segment row was inserted
            def fail_mid_wal_migration(conn: sqlite3.Connection, ev_id: str) -> None:
                cur_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
                self.assertEqual(cur_mode, "wal")
                if ev_id == "EV-WAL-2":
                    raise RuntimeError("Simulated mid-migration failure under active WAL mode")

            with self.assertRaises(RuntimeError):
                migrate_case_database_v3(
                    case_dir,
                    key_store_dir=self.keystore_dir,
                    trust_store=store,
                    test_row_hook=fail_mid_wal_migration,
                )

            # 1. WAL mode persists on the SQLite header even after rollback (not byte-for-byte rollback from delete)
            conn_chk = sqlite3.connect(db_path)
            post_mode = str(conn_chk.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            integrity = conn_chk.execute("PRAGMA integrity_check;").fetchone()[0]
            ev_count = conn_chk.execute("SELECT COUNT(*) FROM evidence_items").fetchone()[0]
            conn_chk.close()
            self.assertEqual(post_mode, "wal")
            self.assertEqual(integrity, "ok")
            self.assertEqual(ev_count, 2)

            # 2. Schema, data, and migration versions are 100% logically unchanged (no incomplete v3)
            after_fail = self._snapshot_db_structure(db_path)
            self.assertEqual(before, after_fail)
            self.assertEqual(after_fail["schema_versions"], [2])
            self.assertNotIn("evidence_segments", after_fail["tables"])

            # 3. Database reopens cleanly through normal application paths
            ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
            self.assertEqual(ws.get_schema_version(), 2)
            with ws.connect(auto_migrate=False) as conn_app:
                c_res = CustodyChain(conn_app).verify_chain(trust_store=store)
                self.assertTrue(c_res.valid)
                self.assertTrue(c_res.trusted_signer)
                rows = conn_app.execute(
                    "SELECT evidence_id FROM evidence_items ORDER BY evidence_id"
                ).fetchall()
                self.assertEqual([r[0] for r in rows], ["EV-WAL-1", "EV-WAL-2"])

            # 4. Subsequent normal application reopen triggers clean migration to [2, 3]
            rec1 = ws.get_evidence("EV-WAL-1")
            self.assertEqual(rec1.evidence_id, "EV-WAL-1")
            self.assertEqual(ws.get_schema_version(), 3)
            self.assertEqual(
                self._snapshot_db_structure(db_path)["schema_versions"], [2, 3]
            )
            self.assertEqual(len(ws.list_evidence_segments()), 2)

    # ---- 21. F1: Acquisition-Signed Per-Evidence Custody Authentication -----

    def test_21_f1_acquisition_signed_per_evidence_custody_authentication(self) -> None:
        # 21a. Valid trusted chain + matching EVIDENCE_ACQUIRED event -> authenticated_custody=True
        case_ok = self.tmp_dir / "f1-acq-ok"
        ws_ok, kp_ok = CaseWorkspace.initialize(
            root_dir=case_ok,
            case_id="CASE-F1-OK",
            examiner="Examiner Alice",
            key_store_dir=self.keystore_dir,
        )
        store_ok = TrustedKeyStore(self.keystore_dir)
        store_ok.add_key(kp_ok.public_key_hex, label="F1-OK-Key")

        src_ok = self.tmp_dir / "f1_src_ok.raw"
        src_ok.write_bytes(b"F1-AUTHENTICATED-ACQ-DATA-" * 64)
        acquire_into_case(
            workspace=ws_ok,
            source_path=src_ok,
            evidence_id="EV-ACQ-OK",
            label="Legit Acquired Disk",
            actor="Examiner Alice",
        )

        # Both verify_migrated_raw_evidence() and verify_evidence_image() must report authenticated custody
        phys_ok = verify_migrated_raw_evidence(
            case_ok,
            evidence_id="EV-ACQ-OK",
            key_store_dir=self.keystore_dir,
            trust_store=store_ok,
        )
        self.assertEqual(len(phys_ok), 1)
        self.assertTrue(phys_ok[0].passed)
        self.assertTrue(phys_ok[0].authenticated_custody)
        self.assertEqual(phys_ok[0].provenance_source, PROVENANCE_ACQUISITION_SIGNED)
        self.assertEqual(phys_ok[0].verification_status, STATUS_VERIFIED_OK)
        self.assertEqual(phys_ok[0].verification_summary, SUMMARY_PHYSICAL_WITH_CUSTODY)

        rep_ok = verify_evidence_image(
            ws_ok, "EV-ACQ-OK", actor="Examiner Alice", trust_store=store_ok
        )
        self.assertTrue(rep_ok.passed)
        self.assertTrue(rep_ok.authenticated_custody)
        self.assertEqual(rep_ok.provenance_source, PROVENANCE_ACQUISITION_SIGNED)
        self.assertEqual(rep_ok.verification_status, STATUS_VERIFIED_OK)
        self.assertEqual(rep_ok.verification_summary, SUMMARY_PHYSICAL_WITH_CUSTODY)

        # 21b. Valid trusted chain WITHOUT an EVIDENCE_ACQUIRED event for EV-FORGED-01
        forged_payload = b"FORGED-ROW-NO-CUSTODY-EVENT-" * 32
        forged_file = case_ok / "evidence" / "EV-FORGED-01.raw"
        forged_file.write_bytes(forged_payload)
        f_sha = sha256_hex(forged_payload)
        f_b2b = blake2b_256_hex(forged_payload)
        f_sz = len(forged_payload)
        ts = utc_now_iso()
        with ws_ok.connect() as conn:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state,
                    acquired_at, verification_status, image_format,
                    container_relpath, segment_count, total_container_bytes,
                    acquired_stream_sha256, acquired_stream_blake2b, read_error_assurance
                ) VALUES (?, 'Forged', '/dev/sdc', ?, ?, ?, ?, 'offline',
                          'KERNEL_EVIDENCE_LOCKED_RO', ?, 'VERIFIED_AT_ACQUISITION', 'raw',
                          'evidence/EV-FORGED-01.raw', 1, ?, ?, ?, 'VERIFIED_ZERO_ERRORS')
                """,
                ("EV-FORGED-01", str(forged_file), f_sz, f_sha, f_b2b, ts, f_sz, f_sha, f_b2b),
            )
            conn.execute(
                """
                INSERT INTO evidence_segments (
                    evidence_id, segment_index, segment_filename, segment_relpath,
                    size_bytes, sha256, blake2b, provenance_source, verification_status
                ) VALUES ('EV-FORGED-01', 1, 'EV-FORGED-01.raw', 'evidence/EV-FORGED-01.raw',
                          ?, ?, ?, 'ACQUISITION_CUSTODY_SIGNED', 'VERIFIED_AT_ACQUISITION')
                """,
                (f_sz, f_sha, f_b2b),
            )

        # Custody chain is STILL globally VALID_AND_TRUSTED, yet EV-FORGED-01 has NO EVIDENCE_ACQUIRED event!
        phys_noev = verify_migrated_raw_evidence(
            case_ok,
            evidence_id="EV-FORGED-01",
            key_store_dir=self.keystore_dir,
            trust_store=store_ok,
            update_db=False,
        )
        self.assertFalse(phys_noev[0].passed)
        self.assertFalse(phys_noev[0].authenticated_custody)
        self.assertEqual(phys_noev[0].verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(phys_noev[0].verification_summary, SUMMARY_FAILED_TAMPER)
        self.assertTrue(any("Missing signed EVIDENCE_ACQUIRED" in m for m in phys_noev[0].mismatches))

        rep_noev = verify_evidence_image(
            ws_ok, "EV-FORGED-01", actor="Examiner Alice", trust_store=store_ok
        )
        self.assertFalse(rep_noev.passed)
        self.assertFalse(rep_noev.authenticated_custody)
        self.assertEqual(rep_noev.verification_status, STATUS_TAMPER_DETECTED)
        self.assertEqual(rep_noev.verification_summary, SUMMARY_FAILED_TAMPER)
        self.assertTrue(any("Missing signed EVIDENCE_ACQUIRED" in m for m in rep_noev.mismatches))

        # 21c. Matching evidence_id, valid trusted chain, but mismatched sha256, blake2b, OR size_bytes
        for mismatch_field in ("sha256", "blake2b", "size_bytes"):
            case_m = self.tmp_dir / f"f1-mismatch-{mismatch_field}"
            ws_m, kp_m = CaseWorkspace.initialize(
                root_dir=case_m,
                case_id=f"CASE-F1-{mismatch_field.upper()}",
                examiner="Examiner Alice",
                key_store_dir=self.keystore_dir,
            )
            store_m = TrustedKeyStore(self.keystore_dir)
            store_m.add_key(kp_m.public_key_hex, label=f"F1-{mismatch_field}")

            real_bytes = f"REAL-SIGNED-BYTES-{mismatch_field}-".encode() * 32
            alt_bytes = f"ALT-SUBSTITUTED-BYTES-{mismatch_field}-".encode() * 32
            if mismatch_field == "size_bytes":
                alt_bytes = real_bytes + b"EXTRA_TAIL"

            # Record a genuinely signed EVIDENCE_ACQUIRED with the mismatched field while
            # the DB row, segment row, and physical file agree on `real_bytes`
            ev_path = case_m / "evidence" / "EV-MIS-01.raw"
            ev_path.write_bytes(real_bytes)
            r_sha = sha256_hex(real_bytes)
            r_b2b = blake2b_256_hex(real_bytes)
            r_sz = len(real_bytes)
            signed_sha = sha256_hex(alt_bytes) if mismatch_field == "sha256" else r_sha
            signed_b2b = blake2b_256_hex(alt_bytes) if mismatch_field == "blake2b" else r_b2b
            signed_sz = len(alt_bytes) if mismatch_field == "size_bytes" else r_sz
            ts_m = utc_now_iso()

            with ws_m.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence_items (
                        evidence_id, label, source_path, image_path, size_bytes,
                        sha256, blake2b, acquisition_mode, protection_state,
                        acquired_at, verification_status, image_format,
                        container_relpath, segment_count, total_container_bytes,
                        acquired_stream_sha256, acquired_stream_blake2b, read_error_assurance
                    ) VALUES ('EV-MIS-01', 'Mismatch Test', '/dev/sdd', ?, ?, ?, ?, 'offline',
                              'KERNEL_EVIDENCE_LOCKED_RO', ?, 'VERIFIED_AT_ACQUISITION', 'raw',
                              'evidence/EV-MIS-01.raw', 1, ?, ?, ?, 'VERIFIED_ZERO_ERRORS')
                    """,
                    (str(ev_path), r_sz, r_sha, r_b2b, ts_m, r_sz, r_sha, r_b2b),
                )
                conn.execute(
                    """
                    INSERT INTO evidence_segments (
                        evidence_id, segment_index, segment_filename, segment_relpath,
                        size_bytes, sha256, blake2b, provenance_source, verification_status
                    ) VALUES ('EV-MIS-01', 1, 'EV-MIS-01.raw', 'evidence/EV-MIS-01.raw',
                              ?, ?, ?, 'ACQUISITION_CUSTODY_SIGNED', 'VERIFIED_AT_ACQUISITION')
                    """,
                    (r_sz, r_sha, r_b2b),
                )
                chain = CustodyChain(conn)
                chain.append_entry(
                    actor="Examiner Alice",
                    action="EVIDENCE_ACQUIRED",
                    evidence_id="EV-MIS-01",
                    details={
                        "label": "Mismatch Test",
                        "image_path": str(ev_path),
                        "size_bytes": signed_sz,
                        "sha256": signed_sha,
                        "blake2b": signed_b2b,
                    },
                    timestamp=ts_m,
                )
                chain.create_checkpoint(kp_m, timestamp=ts_m)

            # Both helpers must reject authenticated custody and report TAMPER_DETECTED
            phys_m = verify_migrated_raw_evidence(
                case_m,
                evidence_id="EV-MIS-01",
                key_store_dir=self.keystore_dir,
                trust_store=store_m,
                update_db=False,
            )
            self.assertFalse(phys_m[0].passed, f"Expected failure on {mismatch_field}")
            self.assertFalse(phys_m[0].authenticated_custody)
            self.assertEqual(phys_m[0].verification_status, STATUS_TAMPER_DETECTED)
            self.assertTrue(
                any(mismatch_field in m for m in phys_m[0].mismatches),
                f"Expected {mismatch_field} mismatch message, got {phys_m[0].mismatches}",
            )

            rep_m = verify_evidence_image(
                ws_m, "EV-MIS-01", actor="Examiner Alice", trust_store=store_m
            )
            self.assertFalse(rep_m.passed, f"Expected failure on {mismatch_field}")
            self.assertFalse(rep_m.authenticated_custody)
            self.assertEqual(rep_m.verification_status, STATUS_TAMPER_DETECTED)
            self.assertTrue(
                any(mismatch_field in m for m in rep_m.mismatches),
                f"Expected {mismatch_field} mismatch message, got {rep_m.mismatches}",
            )

    # ---- 22. F2: Internal Migration Utility Auditability Classification -----

    def test_22_f2_verify_migrated_raw_evidence_internal_auditability(self) -> None:
        case_dir, kp, store = self._create_legacy_case("f2-auditability", schema_version=2)
        self._add_legacy_raw_evidence(
            case_dir,
            kp,
            schema_version=2,
            evidence_id="EV-F2-01",
            filename="EV-F2-01.raw",
            payload=b"F2-INTERNAL-UTILITY-CHECK-" * 64,
            include_f7_started=True,
        )
        migrate_case_database_v3(case_dir, key_store_dir=self.keystore_dir, trust_store=store)
        before_snap = self._snapshot_db_structure(case_dir / "case.sqlite")

        # Internal utility must mark journaled_in_custody=False and leave custody tables untouched
        phys = verify_migrated_raw_evidence(
            case_dir, key_store_dir=self.keystore_dir, trust_store=store, update_db=True
        )
        self.assertEqual(len(phys), 1)
        self.assertTrue(phys[0].passed)
        self.assertFalse(phys[0].journaled_in_custody)
        self.assertFalse(phys[0].to_dict()["journaled_in_custody"])

        after_phys_snap = self._snapshot_db_structure(case_dir / "case.sqlite")
        self.assertEqual(before_snap["custody_journal"], after_phys_snap["custody_journal"])
        self.assertEqual(before_snap["custody_checkpoints"], after_phys_snap["custody_checkpoints"])

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        last_meta = json.loads(ws.get_evidence("EV-F2-01").e01_metadata_json)["last_physical_verify"]
        self.assertEqual(last_meta["verification_kind"], "INTERNAL_MIGRATION_PHYSICAL_CHECK")
        self.assertFalse(last_meta["journaled_in_custody"])

        # Auditable examiner operation (verify_evidence_image) appends a signed custody entry + checkpoint
        rep = verify_evidence_image(ws, "EV-F2-01", actor="Examiner Alice", trust_store=store)
        self.assertTrue(rep.passed)
        self.assertTrue(rep.authenticated_custody)
        after_examiner_snap = self._snapshot_db_structure(case_dir / "case.sqlite")
        self.assertEqual(
            len(after_examiner_snap["custody_journal"]),
            len(before_snap["custody_journal"]) + 1,
        )
        self.assertEqual(
            len(after_examiner_snap["custody_checkpoints"]),
            len(before_snap["custody_checkpoints"]) + 1,
        )

    # ---- 23. F1 Hardening: Strict JSON Integer size_bytes & Non-Object details --

    def test_23_f1_malformed_custody_size_bytes_and_non_object_details(self) -> None:
        # Test exact numeric-equal float (16.0 == 16), fractional float (16.9),
        # boolean True on a 1-byte file (int(True) == 1 and True == 1 in Python!),
        # null size_bytes, and non-object JSON details (list and string) inside a
        # genuinely hash-linked & Ed25519-checkpointed VALID_AND_TRUSTED chain.
        cases: list[tuple[str, bytes, object, str]] = [
            ("float_exact", b"0123456789abcdef", 16.0, "got float"),
            ("float_frac", b"0123456789abcdef", 16.9, "got float"),
            ("bool_true_1byte", b"X", True, "got bool"),
            ("null_size", b"0123456789abcdef", None, "got NoneType"),
            ("non_object_list", b"0123456789abcdef", ["not", "a", "dict"], "expected JSON object, got list"),
            ("non_object_str", b"0123456789abcdef", "not-a-dict", "expected JSON object, got str"),
        ]

        for name, payload, malformed_val, expected_fragment in cases:
            case_dir = self.tmp_dir / f"f1-malformed-{name}"
            ws, kp = CaseWorkspace.initialize(
                root_dir=case_dir,
                case_id=f"CASE-F1-MAL-{name.upper()}",
                examiner="Examiner Alice",
                key_store_dir=self.keystore_dir,
            )
            store = TrustedKeyStore(self.keystore_dir)
            store.add_key(kp.public_key_hex, label=f"F1-{name}")

            ev_path = case_dir / "evidence" / "EV-MAL-01.raw"
            ev_path.write_bytes(payload)
            r_sha = sha256_hex(payload)
            r_b2b = blake2b_256_hex(payload)
            r_sz = len(payload)
            ts = utc_now_iso()

            if name.startswith("non_object_"):
                details_obj: object = malformed_val
            else:
                details_obj = {
                    "label": f"Malformed {name}",
                    "image_path": str(ev_path),
                    "size_bytes": malformed_val,
                    "sha256": r_sha,
                    "blake2b": r_b2b,
                }

            with ws.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence_items (
                        evidence_id, label, source_path, image_path, size_bytes,
                        sha256, blake2b, acquisition_mode, protection_state,
                        acquired_at, verification_status, image_format,
                        container_relpath, segment_count, total_container_bytes,
                        acquired_stream_sha256, acquired_stream_blake2b, read_error_assurance
                    ) VALUES ('EV-MAL-01', ?, '/dev/sde', ?, ?, ?, ?, 'offline',
                              'KERNEL_EVIDENCE_LOCKED_RO', ?, 'VERIFIED_AT_ACQUISITION', 'raw',
                              'evidence/EV-MAL-01.raw', 1, ?, ?, ?, 'VERIFIED_ZERO_ERRORS')
                    """,
                    (f"Malformed {name}", str(ev_path), r_sz, r_sha, r_b2b, ts, r_sz, r_sha, r_b2b),
                )
                conn.execute(
                    """
                    INSERT INTO evidence_segments (
                        evidence_id, segment_index, segment_filename, segment_relpath,
                        size_bytes, sha256, blake2b, provenance_source, verification_status
                    ) VALUES ('EV-MAL-01', 1, 'EV-MAL-01.raw', 'evidence/EV-MAL-01.raw',
                              ?, ?, ?, 'ACQUISITION_CUSTODY_SIGNED', 'VERIFIED_AT_ACQUISITION')
                    """,
                    (r_sz, r_sha, r_b2b),
                )
                # Insert validly hash-linked + Ed25519-checkpointed custody entry (including non-object details)
                last = conn.execute(
                    "SELECT seq, entry_hash FROM custody_journal ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                next_seq = int(last["seq"]) + 1
                prev_hash = str(last["entry_hash"])
                entry_hash = compute_entry_hash(
                    seq=next_seq,
                    timestamp=ts,
                    actor="Examiner Alice",
                    action="EVIDENCE_ACQUIRED",
                    evidence_id="EV-MAL-01",
                    details=details_obj,  # type: ignore[arg-type]
                    prev_hash=prev_hash,
                )
                details_json = canonical_json_bytes(details_obj).decode("utf-8")
                conn.execute(
                    """
                    INSERT INTO custody_journal
                        (seq, timestamp, actor, action, evidence_id, details_json, prev_hash, entry_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_seq,
                        ts,
                        "Examiner Alice",
                        "EVIDENCE_ACQUIRED",
                        "EV-MAL-01",
                        details_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                chain = CustodyChain(conn)
                chain.create_checkpoint(kp, timestamp=ts)
                # Confirm the custody chain itself is genuinely VALID_AND_TRUSTED
                c_check = chain.verify_chain(trust_store=store)
                self.assertTrue(c_check.valid, f"Chain invalid for {name}: {c_check.errors}")
                self.assertTrue(c_check.trusted_signer)

            # 1. verify_migrated_raw_evidence() must NOT raise and must reject authenticated custody
            phys = verify_migrated_raw_evidence(
                case_dir,
                evidence_id="EV-MAL-01",
                key_store_dir=self.keystore_dir,
                trust_store=store,
                update_db=False,
            )
            self.assertEqual(len(phys), 1)
            self.assertFalse(phys[0].passed, f"{name}: verify_migrated_raw_evidence should fail")
            self.assertFalse(phys[0].authenticated_custody, f"{name}: must not be authenticated")
            self.assertEqual(phys[0].verification_status, STATUS_TAMPER_DETECTED)
            self.assertEqual(phys[0].verification_summary, SUMMARY_FAILED_TAMPER)
            self.assertTrue(
                any(expected_fragment in m for m in phys[0].mismatches),
                f"{name}: expected {expected_fragment!r} in {phys[0].mismatches}",
            )

            # 2. verify_evidence_image() must NOT raise and must reject authenticated custody
            rep = verify_evidence_image(
                ws, "EV-MAL-01", actor="Examiner Alice", trust_store=store
            )
            self.assertFalse(rep.passed, f"{name}: verify_evidence_image should fail")
            self.assertFalse(rep.authenticated_custody, f"{name}: must not be authenticated")
            self.assertEqual(rep.verification_status, STATUS_TAMPER_DETECTED)
            self.assertEqual(rep.verification_summary, SUMMARY_FAILED_TAMPER)
            self.assertTrue(
                any(expected_fragment in m for m in rep.mismatches),
                f"{name}: expected {expected_fragment!r} in {rep.mismatches}",
            )


if __name__ == "__main__":
    unittest.main()
