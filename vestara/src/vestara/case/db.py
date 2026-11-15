# SPDX-License-Identifier: GPL-3.0-or-later
"""SQLite case database and workspace management for VESTARA."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from vestara.common.ed25519 import SigningKeyPair
from vestara.common.time import utc_now_iso

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS case_metadata (
    case_id         TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    examiner        TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    public_key_hex  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_items (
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

CREATE TABLE IF NOT EXISTS custody_journal (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    evidence_id  TEXT,
    details_json TEXT NOT NULL,
    prev_hash    TEXT NOT NULL,
    entry_hash   TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS custody_checkpoints (
    checkpoint_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    up_to_seq       INTEGER NOT NULL REFERENCES custody_journal(seq),
    entry_hash      TEXT NOT NULL,
    timestamp       TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    public_key_hex  TEXT NOT NULL,
    signature_hex   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id      TEXT PRIMARY KEY,
    playbook_id      TEXT NOT NULL,
    step_id          TEXT NOT NULL,
    acquisition_mode TEXT NOT NULL CHECK (acquisition_mode IN ('offline', 'live')),
    source_origin    TEXT NOT NULL,
    stored_path      TEXT NOT NULL,
    size_bytes       INTEGER NOT NULL,
    sha256           TEXT NOT NULL,
    blake2b          TEXT NOT NULL,
    collected_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timeline_events (
    event_id            TEXT PRIMARY KEY,
    timestamp           TEXT NOT NULL,
    source_artifact_id  TEXT NOT NULL REFERENCES artifacts(artifact_id),
    acquisition_mode    TEXT NOT NULL CHECK (acquisition_mode IN ('offline', 'live')),
    event_type          TEXT NOT NULL,
    actor               TEXT NOT NULL,
    subject             TEXT NOT NULL,
    summary             TEXT NOT NULL,
    attributes_json     TEXT NOT NULL,
    artifact_sha256     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correlation_findings (
    finding_id          TEXT PRIMARY KEY,
    rule_id             TEXT NOT NULL,
    title               TEXT NOT NULL,
    severity            TEXT NOT NULL,
    mitre_tactic        TEXT NOT NULL,
    mitre_technique     TEXT NOT NULL,
    acquisition_modes   TEXT NOT NULL,
    first_seen          TEXT NOT NULL,
    last_seen           TEXT NOT NULL,
    rationale           TEXT NOT NULL,
    event_ids_json      TEXT NOT NULL,
    artifact_ids_json   TEXT NOT NULL,
    provenance_json     TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class CaseMetadata:
    case_id: str
    title: str
    examiner: str
    description: str
    created_at: str
    key_id: str
    public_key_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "examiner": self.examiner,
            "description": self.description,
            "created_at": self.created_at,
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
        }


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    label: str
    source_path: str
    image_path: str
    size_bytes: int
    sha256: str
    blake2b: str
    acquisition_mode: str
    protection_state: str
    acquired_at: str
    verified_at: str | None
    verification_status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "label": self.label,
            "source_path": self.source_path,
            "image_path": self.image_path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "blake2b": self.blake2b,
            "acquisition_mode": self.acquisition_mode,
            "protection_state": self.protection_state,
            "acquired_at": self.acquired_at,
            "verified_at": self.verified_at,
            "verification_status": self.verification_status,
        }


class CaseWorkspace:
    """Manages an on-disk case directory (`case.sqlite`, `keys/`, `evidence/`, `exports/`)."""

    def __init__(self, root_dir: Path | str) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.db_path = self.root_dir / "case.sqlite"
        self.keys_dir = self.root_dir / "keys"
        self.evidence_dir = self.root_dir / "evidence"
        self.artifacts_dir = self.root_dir / "artifacts"
        self.exports_dir = self.root_dir / "exports"

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @classmethod
    def initialize(
        cls,
        root_dir: Path | str,
        case_id: str,
        examiner: str,
        title: str = "",
        description: str = "",
        keypair: SigningKeyPair | None = None,
    ) -> tuple[CaseWorkspace, SigningKeyPair]:
        """Create a new case directory, SQLite database, Ed25519 keypair, and initial custody entry."""
        from vestara.evidence.custody import CustodyChain

        ws = cls(root_dir)
        if ws.db_path.exists():
            raise FileExistsError(f"Case database already exists at {ws.db_path}")

        ws.root_dir.mkdir(parents=True, exist_ok=True)
        ws.keys_dir.mkdir(parents=True, exist_ok=True)
        ws.evidence_dir.mkdir(parents=True, exist_ok=True)
        ws.artifacts_dir.mkdir(parents=True, exist_ok=True)
        ws.exports_dir.mkdir(parents=True, exist_ok=True)

        kp = keypair or SigningKeyPair.generate()
        kp.save_keypair_files(ws.keys_dir)
        created_at = utc_now_iso()
        effective_title = title.strip() or f"Investigation {case_id}"

        with ws.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute(
                """
                INSERT INTO case_metadata
                    (case_id, title, examiner, description, created_at, key_id, public_key_hex)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    effective_title,
                    examiner,
                    description,
                    created_at,
                    kp.key_id,
                    kp.public_key_hex,
                ),
            )
            chain = CustodyChain(conn)
            chain.append_entry(
                actor=examiner,
                action="CASE_INIT",
                evidence_id=None,
                details={
                    "case_id": case_id,
                    "title": effective_title,
                    "key_id": kp.key_id,
                    "public_key_hex": kp.public_key_hex,
                },
                timestamp=created_at,
            )
            chain.create_checkpoint(kp, timestamp=created_at)

        return ws, kp

    def load_metadata(self) -> CaseMetadata:
        if not self.db_path.exists():
            raise FileNotFoundError(f"Case database not found at {self.db_path}")
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM case_metadata LIMIT 1").fetchone()
            if row is None:
                raise ValueError(f"case_metadata table is empty in {self.db_path}")
            return CaseMetadata(
                case_id=row["case_id"],
                title=row["title"],
                examiner=row["examiner"],
                description=row["description"],
                created_at=row["created_at"],
                key_id=row["key_id"],
                public_key_hex=row["public_key_hex"],
            )

    def load_signing_keypair(self) -> SigningKeyPair:
        meta = self.load_metadata()
        priv_path = self.keys_dir / f"{meta.key_id}.ed25519.key"
        if not priv_path.exists():
            raise FileNotFoundError(f"Private signing key not found: {priv_path}")
        return SigningKeyPair.load_private_key_file(priv_path)

    def list_evidence(self) -> list[EvidenceRecord]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_items ORDER BY acquired_at ASC, evidence_id ASC"
            ).fetchall()
            return [self._row_to_evidence(r) for r in rows]

    def get_evidence(self, evidence_id: str) -> EvidenceRecord:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_items WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Evidence item not found: {evidence_id}")
            return self._row_to_evidence(row)

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> EvidenceRecord:
        return EvidenceRecord(
            evidence_id=row["evidence_id"],
            label=row["label"],
            source_path=row["source_path"],
            image_path=row["image_path"],
            size_bytes=int(row["size_bytes"]),
            sha256=row["sha256"],
            blake2b=row["blake2b"],
            acquisition_mode=row["acquisition_mode"],
            protection_state=row["protection_state"],
            acquired_at=row["acquired_at"],
            verified_at=row["verified_at"],
            verification_status=row["verification_status"],
        )
