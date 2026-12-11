# SPDX-License-Identifier: GPL-3.0-or-later
"""SQLite case database and workspace management for VESTARA."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from vestara.case.migration import (
    EVIDENCE_SEGMENTS_TABLE_SQL,
    SCHEMA_VERSION_V3,
    SchemaMigrationReport,
    migrate_case_database_v3,
)
from vestara.common.ed25519 import (
    SigningKeyPair,
    TrustedKeyStore,
    compute_public_key_fingerprint,
    get_default_key_store_dir,
)
from vestara.common.time import utc_now_iso

CURRENT_SCHEMA_VERSION = SCHEMA_VERSION_V3

SCHEMA_SQL = (
    """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL
);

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
    evidence_id              TEXT PRIMARY KEY,
    label                    TEXT NOT NULL,
    source_path              TEXT NOT NULL,
    image_path               TEXT NOT NULL,
    size_bytes               INTEGER NOT NULL,
    sha256                   TEXT NOT NULL,
    blake2b                  TEXT NOT NULL,
    acquisition_mode         TEXT NOT NULL CHECK (acquisition_mode IN ('offline', 'live')),
    protection_state         TEXT NOT NULL,
    acquired_at              TEXT NOT NULL,
    started_at               TEXT,
    completed_at             TEXT,
    acquisition_tool         TEXT NOT NULL DEFAULT 'vestara-raw-streamer',
    kernel_release           TEXT NOT NULL DEFAULT '',
    source_metadata_json     TEXT NOT NULL DEFAULT '{}',
    verified_at              TEXT,
    verification_status      TEXT NOT NULL DEFAULT 'UNVERIFIED',
    image_format             TEXT NOT NULL DEFAULT 'raw' CHECK (image_format IN ('raw', 'e01')),
    container_relpath        TEXT NOT NULL DEFAULT '',
    compression_level        TEXT NOT NULL DEFAULT 'none',
    segment_count            INTEGER NOT NULL DEFAULT 1,
    total_container_bytes    INTEGER NOT NULL DEFAULT 0,
    acquisition_tool_version TEXT NOT NULL DEFAULT '',
    error_policy             TEXT NOT NULL DEFAULT '',
    source_stream_sha256     TEXT,
    source_stream_blake2b    TEXT,
    acquired_stream_sha256   TEXT NOT NULL DEFAULT '',
    acquired_stream_blake2b  TEXT NOT NULL DEFAULT '',
    readable_extents_sha256  TEXT,
    read_error_assurance     TEXT NOT NULL DEFAULT 'LEGACY_UNKNOWN_ASSURANCE'
        CHECK (read_error_assurance IN (
            'VERIFIED_ZERO_ERRORS',
            'DEGRADED_ZERO_FILLED',
            'INCOMPLETE_OR_FAILED',
            'LEGACY_FAIL_STOP_INFERRED',
            'LEGACY_UNKNOWN_ASSURANCE'
        )),
    bad_sector_count         INTEGER NOT NULL DEFAULT 0,
    bad_sector_ranges_json   TEXT NOT NULL DEFAULT '[]',
    e01_metadata_json        TEXT NOT NULL DEFAULT '{}'
);
"""
    + EVIDENCE_SEGMENTS_TABLE_SQL
    + """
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
)


def _find_sqlite_sidecars(db_path: Path) -> list[str]:
    """Return any existing SQLite `-wal`, `-shm`, or `-journal` sidecar filenames for `db_path`."""
    candidates: list[Path] = [db_path]
    try:
        resolved = db_path.resolve(strict=True)
        if resolved != db_path:
            candidates.append(resolved)
    except OSError:
        pass

    found: list[str] = []
    seen: set[str] = set()
    for base in candidates:
        base_str = str(base)
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar_str = base_str + suffix
            if sidecar_str in seen:
                continue
            try:
                os.lstat(sidecar_str)
            except FileNotFoundError:
                continue
            seen.add(sidecar_str)
            found.append(Path(sidecar_str).name)
    return found


def open_readonly_sqlite_checked(
    db_path: Path,
    *,
    busy_timeout_ms: int = 5000,
    allow_immutable_fallback: bool = True,
) -> sqlite3.Connection:
    """Open a SQLite database strictly read-only without silently ignoring WAL or journal state.

    First opens using `?mode=ro` with `PRAGMA query_only = ON` so SQLite honors locking
    and reads all committed WAL frames faithfully.

    An `immutable=1` fallback is permitted ONLY when ALL of the following hold:
    - `allow_immutable_fallback` is True;
    - the `?mode=ro` failure is NOT a lock/busy/corruption error;
    - NO `-wal`, `-shm`, or `-journal` sidecar files exist (verified via `lstat` before
      and after opening `immutable=1`);
    - EITHER the containing filesystem is mounted read-only (`ST_RDONLY`), OR BOTH
      the database file AND its containing directory are non-writable (verified by both
      `os.access(..., os.W_OK)` and POSIX write-permission bits `(mode & 0o222) == 0`).

    Otherwise fails closed by raising `sqlite3.OperationalError`.
    """
    if not db_path.is_file():
        raise FileNotFoundError(f"Case database not found at {db_path}")
    resolved_db = db_path.resolve(strict=True)
    base_uri = resolved_db.as_uri()
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(base_uri + "?mode=ro", uri=True, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        conn.execute("PRAGMA query_only = ON;")
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1;").fetchone()
        return conn
    except sqlite3.OperationalError as ro_exc:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            conn = None

        if not allow_immutable_fallback:
            raise

        err_lower = str(ro_exc).lower()
        if any(
            tok in err_lower
            for tok in ("locked", "busy", "malformed", "corrupt", "not a database")
        ):
            raise

        sidecars_before = _find_sqlite_sidecars(db_path)
        if sidecars_before:
            raise sqlite3.OperationalError(
                f"Refusing immutable=1 read-only fallback for {db_path}: SQLite sidecar file(s) "
                f"present ({', '.join(sorted(sidecars_before))}); a consistent read-only snapshot "
                f"cannot be guaranteed without WAL/journal access (original error: {ro_exc})"
            ) from ro_exc

        is_ro_env = False
        try:
            parent_dir = resolved_db.parent
            parent_st = parent_dir.stat()
            db_st = resolved_db.stat()
            if os.name == "posix":
                ro_fs = False
                if hasattr(os, "statvfs") and hasattr(os, "ST_RDONLY"):
                    try:
                        ro_fs = bool(os.statvfs(parent_dir).f_flag & os.ST_RDONLY)
                    except OSError:
                        ro_fs = False
                if ro_fs:
                    is_ro_env = True
                else:
                    parent_no_write = (
                        (not os.access(parent_dir, os.W_OK))
                        and ((parent_st.st_mode & 0o222) == 0)
                    )
                    db_no_write = (
                        (not os.access(resolved_db, os.W_OK))
                        and ((db_st.st_mode & 0o222) == 0)
                    )
                    is_ro_env = parent_no_write and db_no_write
            else:
                is_ro_env = (
                    (not os.access(parent_dir, os.W_OK))
                    and (not os.access(resolved_db, os.W_OK))
                )
        except OSError:
            is_ro_env = False

        if not is_ro_env:
            raise sqlite3.OperationalError(
                f"Read-only SQLite open failed and immutable=1 eligibility not met for {db_path} "
                f"(both database file and containing directory must be non-writable, or filesystem "
                f"must be mounted read-only; original error: {ro_exc})"
            ) from ro_exc

        conn2 = sqlite3.connect(
            base_uri + "?mode=ro&immutable=1", uri=True, isolation_level=None
        )
        conn2.row_factory = sqlite3.Row
        try:
            conn2.execute("PRAGMA query_only = ON;")
            conn2.execute("SELECT 1 FROM sqlite_master LIMIT 1;").fetchone()
            sidecars_after = _find_sqlite_sidecars(db_path)
            if sidecars_after:
                raise sqlite3.OperationalError(
                    f"Refusing immutable=1 read-only snapshot for {db_path}: SQLite sidecar "
                    f"file(s) appeared concurrently ({', '.join(sorted(sidecars_after))})"
                )
            return conn2
        except Exception:
            conn2.close()
            raise
    except Exception:
        if conn is not None:
            conn.close()
        raise


def _db_needs_v3_migration(db_path: Path) -> bool:
    """Return True if an existing case database has `evidence_items` but lacks Schema v3."""
    if not db_path.is_file():
        return False
    conn = open_readonly_sqlite_checked(db_path, allow_immutable_fallback=False)
    try:
        ev_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evidence_items'"
        ).fetchone()
        if ev_tbl is None:
            return False
        mig_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
        ).fetchone()
        if mig_tbl is None:
            return True
        v3_row = conn.execute(
            "SELECT 1 FROM schema_migrations WHERE version = ?",
            (CURRENT_SCHEMA_VERSION,),
        ).fetchone()
        return v3_row is None
    finally:
        conn.close()


def _ensure_migrations(conn: sqlite3.Connection) -> None:
    """Backwards-compatible migration guard for direct connection callers."""
    ev_tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evidence_items'"
    ).fetchone()
    if ev_tbl is None:
        return
    mig_tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
    ).fetchone()
    if mig_tbl is not None:
        v3_row = conn.execute(
            "SELECT 1 FROM schema_migrations WHERE version = ?",
            (CURRENT_SCHEMA_VERSION,),
        ).fetchone()
        if v3_row is not None:
            return
    # Record version 3 if tables were freshly created with Schema v3 columns
    cols = {
        row[1]
        for row in conn.execute("PRAGMA table_info(evidence_items)").fetchall()
    }
    if "read_error_assurance" in cols and "container_relpath" in cols:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (CURRENT_SCHEMA_VERSION, utc_now_iso()),
        )


@dataclass(frozen=True)
class CaseMetadata:
    case_id: str
    title: str
    examiner: str
    description: str
    created_at: str
    key_id: str
    public_key_hex: str

    @property
    def signing_key_fingerprint(self) -> str:
        return compute_public_key_fingerprint(self.public_key_hex)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "examiner": self.examiner,
            "description": self.description,
            "created_at": self.created_at,
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
            "signing_key_fingerprint": self.signing_key_fingerprint,
        }


@dataclass(frozen=True)
class EvidenceSegmentRecord:
    evidence_id: str
    segment_index: int
    segment_filename: str
    segment_relpath: str
    size_bytes: int
    sha256: str
    blake2b: str
    provenance_source: str
    verification_status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "segment_index": self.segment_index,
            "segment_filename": self.segment_filename,
            "segment_relpath": self.segment_relpath,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "blake2b": self.blake2b,
            "provenance_source": self.provenance_source,
            "verification_status": self.verification_status,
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
    started_at: str | None = None
    completed_at: str | None = None
    acquisition_tool: str = "vestara-raw-streamer"
    kernel_release: str = ""
    image_format: str = "raw"
    container_relpath: str = ""
    compression_level: str = "none"
    segment_count: int = 1
    total_container_bytes: int = 0
    acquisition_tool_version: str = ""
    error_policy: str = ""
    source_stream_sha256: str | None = None
    source_stream_blake2b: str | None = None
    acquired_stream_sha256: str = ""
    acquired_stream_blake2b: str = ""
    readable_extents_sha256: str | None = None
    read_error_assurance: str = "LEGACY_UNKNOWN_ASSURANCE"
    bad_sector_count: int = 0
    bad_sector_ranges_json: str = "[]"
    e01_metadata_json: str = "{}"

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
            "started_at": self.started_at or self.acquired_at,
            "completed_at": self.completed_at or self.acquired_at,
            "acquisition_tool": self.acquisition_tool,
            "kernel_release": self.kernel_release,
            "verified_at": self.verified_at,
            "verification_status": self.verification_status,
            "image_format": self.image_format,
            "container_relpath": self.container_relpath,
            "compression_level": self.compression_level,
            "segment_count": self.segment_count,
            "total_container_bytes": self.total_container_bytes,
            "acquisition_tool_version": self.acquisition_tool_version,
            "error_policy": self.error_policy,
            "source_stream_sha256": self.source_stream_sha256,
            "source_stream_blake2b": self.source_stream_blake2b,
            "acquired_stream_sha256": self.acquired_stream_sha256,
            "acquired_stream_blake2b": self.acquired_stream_blake2b,
            "readable_extents_sha256": self.readable_extents_sha256,
            "read_error_assurance": self.read_error_assurance,
            "bad_sector_count": self.bad_sector_count,
            "bad_sector_ranges_json": self.bad_sector_ranges_json,
            "e01_metadata_json": self.e01_metadata_json,
        }


class CaseWorkspace:
    """Manages an on-disk case directory (`case.sqlite`, `keys/`, `evidence/`, `exports/`).

    Private signing keys are stored outside `root_dir` in `private_key_store_dir` (F4).
    Only public keys (`.ed25519.pub`) are stored inside `<root_dir>/keys/`.
    """

    def __init__(
        self,
        root_dir: Path | str,
        key_store_dir: Path | str | None = None,
    ) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.db_path = self.root_dir / "case.sqlite"
        self.keys_dir = self.root_dir / "keys"
        self.evidence_dir = self.root_dir / "evidence"
        self.artifacts_dir = self.root_dir / "artifacts"
        self.exports_dir = self.root_dir / "exports"
        self.private_key_store_dir = (
            Path(key_store_dir).resolve()
            if key_store_dir is not None
            else get_default_key_store_dir()
        )
        if (
            self.private_key_store_dir == self.root_dir
            or self.root_dir in self.private_key_store_dir.parents
        ):
            raise ValueError(
                f"Security violation (F4): private key store ({self.private_key_store_dir}) "
                f"must not reside inside the case workspace ({self.root_dir})."
            )

    @contextmanager
    def connect(self, *, auto_migrate: bool = True) -> Iterator[sqlite3.Connection]:
        if auto_migrate and _db_needs_v3_migration(self.db_path):
            migrate_case_database_v3(
                self.root_dir,
                db_path=self.db_path,
                key_store_dir=self.private_key_store_dir,
            )
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def connect_readonly(
        self,
        *,
        allow_immutable_fallback: bool = True,
    ) -> Iterator[sqlite3.Connection]:
        """Open the case SQLite database strictly read-only without ignoring WAL/journal state."""
        conn = open_readonly_sqlite_checked(
            self.db_path,
            allow_immutable_fallback=allow_immutable_fallback,
        )
        try:
            yield conn
        finally:
            conn.close()

    def migrate_to_v3(
        self,
        *,
        trusted_pubkey: str | Path | None = None,
        trust_store: TrustedKeyStore | None = None,
        verify_files: bool = False,
        quarantine_anomalies: bool = False,
        allow_unauthenticated_custody: bool = False,
    ) -> SchemaMigrationReport:
        """Explicitly run atomic Schema v1/v2 -> v3 migration on this case workspace."""
        return migrate_case_database_v3(
            self.root_dir,
            db_path=self.db_path,
            key_store_dir=self.private_key_store_dir,
            trusted_pubkey=trusted_pubkey,
            trust_store=trust_store,
            verify_files=verify_files,
            quarantine_anomalies=quarantine_anomalies,
            allow_unauthenticated_custody=allow_unauthenticated_custody,
        )

    def get_schema_version(self) -> int:
        """Return the highest applied schema version without triggering migration or writing to disk."""
        with self.connect_readonly() as conn:
            mig_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
            ).fetchone()
            if mig_tbl is None:
                return 1
            row = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
            if row is None or row[0] is None:
                return 1
            return int(row[0])

    @classmethod
    def initialize(
        cls,
        root_dir: Path | str,
        case_id: str,
        examiner: str,
        title: str = "",
        description: str = "",
        keypair: SigningKeyPair | None = None,
        key_store_dir: Path | str | None = None,
    ) -> tuple[CaseWorkspace, SigningKeyPair]:
        """Create a new case directory, SQLite DB, isolated Ed25519 keypair, and initial custody entry."""
        from vestara.evidence.custody import CustodyChain

        ws = cls(root_dir, key_store_dir=key_store_dir)
        if ws.db_path.exists():
            raise FileExistsError(f"Case database already exists at {ws.db_path}")

        ws.root_dir.mkdir(parents=True, exist_ok=True)
        ws.keys_dir.mkdir(parents=True, exist_ok=True)
        ws.evidence_dir.mkdir(parents=True, exist_ok=True)
        ws.artifacts_dir.mkdir(parents=True, exist_ok=True)
        ws.exports_dir.mkdir(parents=True, exist_ok=True)

        kp = keypair or SigningKeyPair.generate()
        kp.save_private_key_file(ws.private_key_store_dir)
        kp.save_public_key_file(ws.keys_dir)
        created_at = utc_now_iso()
        effective_title = title.strip() or f"Investigation {case_id}"

        with ws.connect(auto_migrate=False) as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (CURRENT_SCHEMA_VERSION, created_at),
            )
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
                    "signing_key_fingerprint": kp.fingerprint_sha256,
                },
                timestamp=created_at,
            )
            chain.create_checkpoint(kp, timestamp=created_at)

        return ws, kp

    def _read_connection(self, *, read_only: bool = False):
        """Return a read-only connection whenever possible, preserving writable v1/v2 auto-migration."""
        if read_only or not self.db_path.is_file():
            return self.connect_readonly()
        if not os.access(self.db_path, os.W_OK) or not _db_needs_v3_migration(self.db_path):
            return self.connect_readonly()
        return self.connect(auto_migrate=True)

    def load_metadata(self, *, read_only: bool = False) -> CaseMetadata:
        with self._read_connection(read_only=read_only) as conn:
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
        isolated_priv = self.private_key_store_dir / f"{meta.key_id}.ed25519.key"
        legacy_priv = self.keys_dir / f"{meta.key_id}.ed25519.key"
        if legacy_priv.exists():
            raise PermissionError(
                f"Security violation (F4): legacy in-workspace private key detected at {legacy_priv}. "
                f"Move it to the isolated key store ({self.private_key_store_dir}) before signing."
            )
        if not isolated_priv.exists():
            raise FileNotFoundError(
                f"Private signing key not found in isolated key store: {isolated_priv}"
            )
        return SigningKeyPair.load_private_key_file(isolated_priv)

    def list_evidence(self, *, read_only: bool = False) -> list[EvidenceRecord]:
        with self._read_connection(read_only=read_only) as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_items ORDER BY acquired_at ASC, evidence_id ASC"
            ).fetchall()
            return [self._row_to_evidence(r) for r in rows]

    def get_evidence(self, evidence_id: str, *, read_only: bool = False) -> EvidenceRecord:
        with self._read_connection(read_only=read_only) as conn:
            row = conn.execute(
                "SELECT * FROM evidence_items WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Evidence item not found: {evidence_id}")
            return self._row_to_evidence(row)

    def list_evidence_segments(
        self,
        evidence_id: str | None = None,
        *,
        read_only: bool = False,
    ) -> list[EvidenceSegmentRecord]:
        with self._read_connection(read_only=read_only) as conn:
            tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evidence_segments'"
            ).fetchone()
            if tbl is None:
                return []
            if evidence_id is not None:
                rows = conn.execute(
                    "SELECT * FROM evidence_segments WHERE evidence_id = ? "
                    "ORDER BY segment_index ASC",
                    (evidence_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM evidence_segments "
                    "ORDER BY evidence_id ASC, segment_index ASC"
                ).fetchall()
            return [
                EvidenceSegmentRecord(
                    evidence_id=str(r["evidence_id"]),
                    segment_index=int(r["segment_index"]),
                    segment_filename=str(r["segment_filename"]),
                    segment_relpath=str(r["segment_relpath"]),
                    size_bytes=int(r["size_bytes"]),
                    sha256=str(r["sha256"]),
                    blake2b=str(r["blake2b"]),
                    provenance_source=str(r["provenance_source"]),
                    verification_status=str(r["verification_status"]),
                )
                for r in rows
            ]

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> EvidenceRecord:
        keys = row.keys()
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
            started_at=row["started_at"] if "started_at" in keys else None,
            completed_at=row["completed_at"] if "completed_at" in keys else None,
            acquisition_tool=(
                row["acquisition_tool"]
                if "acquisition_tool" in keys and row["acquisition_tool"]
                else "vestara-raw-streamer"
            ),
            kernel_release=(
                row["kernel_release"]
                if "kernel_release" in keys and row["kernel_release"]
                else ""
            ),
            image_format=(
                str(row["image_format"])
                if "image_format" in keys and row["image_format"]
                else "raw"
            ),
            container_relpath=(
                str(row["container_relpath"])
                if "container_relpath" in keys and row["container_relpath"] is not None
                else ""
            ),
            compression_level=(
                str(row["compression_level"])
                if "compression_level" in keys and row["compression_level"]
                else "none"
            ),
            segment_count=(
                int(row["segment_count"])
                if "segment_count" in keys and row["segment_count"] is not None
                else 1
            ),
            total_container_bytes=(
                int(row["total_container_bytes"])
                if "total_container_bytes" in keys and row["total_container_bytes"] is not None
                else int(row["size_bytes"])
            ),
            acquisition_tool_version=(
                str(row["acquisition_tool_version"])
                if "acquisition_tool_version" in keys and row["acquisition_tool_version"] is not None
                else ""
            ),
            error_policy=(
                str(row["error_policy"])
                if "error_policy" in keys and row["error_policy"] is not None
                else ""
            ),
            source_stream_sha256=(
                row["source_stream_sha256"] if "source_stream_sha256" in keys else None
            ),
            source_stream_blake2b=(
                row["source_stream_blake2b"] if "source_stream_blake2b" in keys else None
            ),
            acquired_stream_sha256=(
                str(row["acquired_stream_sha256"])
                if "acquired_stream_sha256" in keys and row["acquired_stream_sha256"] is not None
                else ""
            ),
            acquired_stream_blake2b=(
                str(row["acquired_stream_blake2b"])
                if "acquired_stream_blake2b" in keys and row["acquired_stream_blake2b"] is not None
                else ""
            ),
            readable_extents_sha256=(
                row["readable_extents_sha256"] if "readable_extents_sha256" in keys else None
            ),
            read_error_assurance=(
                str(row["read_error_assurance"])
                if "read_error_assurance" in keys and row["read_error_assurance"]
                else "LEGACY_UNKNOWN_ASSURANCE"
            ),
            bad_sector_count=(
                int(row["bad_sector_count"])
                if "bad_sector_count" in keys and row["bad_sector_count"] is not None
                else 0
            ),
            bad_sector_ranges_json=(
                str(row["bad_sector_ranges_json"])
                if "bad_sector_ranges_json" in keys and row["bad_sector_ranges_json"] is not None
                else "[]"
            ),
            e01_metadata_json=(
                str(row["e01_metadata_json"])
                if "e01_metadata_json" in keys and row["e01_metadata_json"] is not None
                else "{}"
            ),
        )
