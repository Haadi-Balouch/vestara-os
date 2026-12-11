# SPDX-License-Identifier: GPL-3.0-or-later
"""Production post-acquisition E01 verification orchestrator (Phase 4c, Revision 6).

Implements Revision 2.4 Section 8.2 Stages 0–5 with strict outcome separation:
- Stage 0: Record & unresolved marker pre-checks (`INDETERMINATE` / `PENDING_DB_RECORD`).
- Stage 1: Custody chain & external `TrustedKeyStore` verification BEFORE touching any
  evidence files. Stage 1 failure returns `CUSTODY_TRUST_FAILURE` (exit 4) with ZERO
  evidence-file access and ZERO database/custody mutation.
- Stage 2a: `COMMIT_INTENT.json` consistency checked against the checkpoint-authenticated
  `EVIDENCE_ACQUIRED*` custody entry (sole authoritative baseline). Missing, malformed,
  or inconsistent `COMMIT_INTENT.json` returns `INDETERMINATE_RECOVERY_REQUIRED` (exit 7)
  with ZERO evidence-file access and ZERO database/custody mutation.
- Stage 2b: Immutable SQLite `evidence_items` (31 columns) and `evidence_segments`
  (8xN columns + segment identity) cross-checked against authoritative `EVIDENCE_ACQUIRED*`.
  Any immutable SQLite mismatch returns `INDETERMINATE_RECOVERY_REQUIRED` (exit 7) with
  ZERO evidence-file access and ZERO database/custody mutation, preserving structured
  mismatch details in report diagnostics and `mismatches`.
- Stages 3–5: Phase 4b `Mechanism B` isolated snapshot verification (`verify_e01_snapshot_isolated`),
  separating genuine forensic integrity/mutation failures (`TAMPER_DETECTED`, exit 3)
  from non-tamper infrastructure/resource failures (`OPERATIONAL_ERROR`, exit 8).
- Unified WAL Writer-Reservation Three-Valued Audit Persistence (`CONFIRMED_COMMITTED`,
  `CONFIRMED_ROLLED_BACK`, `INDETERMINATE_AUDIT_COMMIT`): verifies `PRAGMA journal_mode`
  is `"wal"`, acquires `BEGIN IMMEDIATE` on `barrier_conn` before fresh `mode=ro`
  inspection, determines and stores classification strictly while holding `barrier_conn`,
  and overrides any failed barrier release to `INDETERMINATE_AUDIT_COMMIT` (exit 7).

Epistemic scope:
  Successful E01 container verification proves ONLY that stored E01 segments faithfully
  reconstruct the acquired logical stream recorded at acquisition time. It does NOT
  prove that the original physical source device remained unmodified throughout acquisition.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Callable, Mapping

from vestara.case.db import CaseWorkspace, open_readonly_sqlite_checked
from vestara.common.ed25519 import SigningKeyPair, TrustedKeyStore
from vestara.common.time import utc_now_iso
from vestara.evidence.commit_recovery import (
    ACTION_ACQUIRED,
    ACTION_ACQUIRED_WITH_READ_ERRORS,
    ACTION_VERIFY_PASS,
    ACTION_VERIFY_PASS_WITH_READ_ERRORS,
    ACTION_VERIFY_TAMPER_DETECTED,
    VERIFY_AUDIT_SCHEMA_VERSION,
    canonicalize_verify_mismatches,
    validate_verify_custody_details,
)
from vestara.evidence.custody import (
    CustodyChain,
    GENESIS_PREV_HASH,
    STATUS_VALID_AND_TRUSTED,
    compute_entry_hash,
)
from vestara.evidence.durability import (
    ALL_9_EVIDENCE_SEGMENTS_COLUMNS,
    ALL_33_EVIDENCE_ITEMS_COLUMNS,
    EVIDENCE_MANIFEST_DIGEST_DOMAIN,
    MARKER_TYPE_COMMIT_INTENT,
    CaseLifecycleLock,
    CaseLockError,
    MarkerFormatError,
    UnsafeEvidencePathError,
    commit_intent_filename,
    compute_evidence_manifest_sha256,
    final_dir_name,
    indeterminate_marker_filename,
    list_evidence_dir_safe,
    parse_strict_json,
    pending_db_record_filename,
    read_durable_marker,
    validate_evidence_id,
)
from vestara.evidence.ewf_hashing import BadSectorRange
from vestara.evidence.ewf_verify_snapshot import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_STDERR_BYTES,
    DEFAULT_RLIMIT_AS_BYTES,
    DEFAULT_RLIMIT_CPU_SECONDS,
    DEFAULT_SCRATCH_MARGIN_BYTES,
    DEFAULT_WALL_TIMEOUT_SECONDS,
    DEFAULT_WORKER_GID,
    DEFAULT_WORKER_UID,
    SNAPSHOT_INTEGRITY_REASON_CODES,
    SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
    SNAPSHOT_REASON_MANIFEST_DIR_MISSING,
    SNAPSHOT_REASON_MANIFEST_SEGMENT_MISSING,
    SNAPSHOT_REASON_PRE_PARSE_BLAKE2B_MISMATCH,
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
    WorkerOutputLimitExceededError,
    verify_e01_snapshot_isolated,
)
from vestara.evidence.ewf_verify_worker import (
    CONTAINER_INTEGRITY_ERROR_CODES,
    ERROR_CLASS_CONTAINER_INTEGRITY,
)


DEFAULT_SYSTEM_SHIM_PATH = "/usr/lib/vestara/libvestara_ewf_shim.so"
DEFAULT_SYSTEM_LAUNCHER_PATH = "/usr/lib/vestara/vestara_ewf_sandbox_launcher"

EPISTEMIC_CONTAINER_VERIFY_NOTE = (
    "E01 container verification confirms that the stored segments faithfully reconstruct "
    "the acquired logical stream recorded at acquisition time; it does not prove that the "
    "original physical source device remained unmodified throughout acquisition."
)

_IMMUTABLE_ITEM_COLUMNS: tuple[str, ...] = tuple(
    c for c in ALL_33_EVIDENCE_ITEMS_COLUMNS if c not in ("verified_at", "verification_status")
)
_IMMUTABLE_SEGMENT_COLUMNS: tuple[str, ...] = tuple(
    c for c in ALL_9_EVIDENCE_SEGMENTS_COLUMNS if c != "verification_status"
)


class E01VerifyOutcome(str, Enum):
    """Strict machine-readable outcome for post-acquisition E01 verification."""

    VERIFIED_OK = "VERIFIED_OK"
    VERIFIED_WITH_READ_ERRORS = "VERIFIED_WITH_READ_ERRORS"
    CUSTODY_TRUST_FAILURE = "CUSTODY_TRUST_FAILURE"
    INDETERMINATE_RECOVERY_REQUIRED = "INDETERMINATE_RECOVERY_REQUIRED"
    TAMPER_DETECTED = "TAMPER_DETECTED"
    OPERATIONAL_ERROR = "OPERATIONAL_ERROR"


class AuditPersistenceOutcome(str, Enum):
    """Strict three-valued (+ pre-write / read-only) outcome for durable verification audit persistence."""

    NOT_APPLICABLE = "NOT_APPLICABLE"
    READ_ONLY_SKIPPED = "READ_ONLY_SKIPPED"
    NO_WRITE_ATTEMPTED = "NO_WRITE_ATTEMPTED"
    CONFIRMED_COMMITTED = "CONFIRMED_COMMITTED"
    CONFIRMED_ROLLED_BACK = "CONFIRMED_ROLLED_BACK"
    INDETERMINATE_AUDIT_COMMIT = "INDETERMINATE_AUDIT_COMMIT"


_OUTCOME_EXIT_CODES: dict[E01VerifyOutcome, int] = {
    E01VerifyOutcome.VERIFIED_OK: 0,
    E01VerifyOutcome.VERIFIED_WITH_READ_ERRORS: 0,
    E01VerifyOutcome.TAMPER_DETECTED: 3,
    E01VerifyOutcome.CUSTODY_TRUST_FAILURE: 4,
    E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED: 7,
    E01VerifyOutcome.OPERATIONAL_ERROR: 8,
}


@dataclass(frozen=True)
class E01VerificationReport:
    """Structured result from `verify_e01_evidence()`."""

    evidence_id: str
    image_path: str
    passed: bool
    outcome: E01VerifyOutcome
    audit_persistence: AuditPersistenceOutcome
    verification_status: str
    verified_at: str
    custody_seq: int | None
    custody_mutated: bool
    tamper_recorded_in_custody: bool
    authenticated_custody: bool
    concurrent_evidence_mutation_detected: bool
    expected_size_bytes: int
    actual_size_bytes: int | None
    expected_sha256: str
    actual_sha256: str | None
    expected_blake2b: str
    actual_blake2b: str | None
    expected_readable_extents_sha256: str | None
    actual_readable_extents_sha256: str | None
    expected_bad_sector_count: int
    actual_bad_sector_count: int | None
    segment_count: int
    mismatches: tuple[dict[str, str], ...]
    diagnostics: tuple[str, ...]
    isolation_mode: str | None = None
    production_grade_immutability: bool | None = None
    epistemic_scope_note: str = EPISTEMIC_CONTAINER_VERIFY_NOTE

    @property
    def exit_code(self) -> int:
        return _OUTCOME_EXIT_CODES[self.outcome]

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "image_format": "e01",
            "image_path": self.image_path,
            "passed": self.passed,
            "outcome": self.outcome.value,
            "exit_code": self.exit_code,
            "audit_persistence": self.audit_persistence.value,
            "verification_status": self.verification_status,
            "verified_at": self.verified_at,
            "custody_seq": self.custody_seq,
            "custody_mutated": self.custody_mutated,
            "tamper_recorded_in_custody": self.tamper_recorded_in_custody,
            "authenticated_custody": self.authenticated_custody,
            "concurrent_evidence_mutation_detected": self.concurrent_evidence_mutation_detected,
            "expected_size_bytes": self.expected_size_bytes,
            "actual_size_bytes": self.actual_size_bytes,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "expected_blake2b": self.expected_blake2b,
            "actual_blake2b": self.actual_blake2b,
            "expected_readable_extents_sha256": self.expected_readable_extents_sha256,
            "actual_readable_extents_sha256": self.actual_readable_extents_sha256,
            "expected_bad_sector_count": self.expected_bad_sector_count,
            "actual_bad_sector_count": self.actual_bad_sector_count,
            "segment_count": self.segment_count,
            "mismatches": list(self.mismatches),
            "diagnostics": list(self.diagnostics),
            "isolation_mode": self.isolation_mode,
            "production_grade_immutability": self.production_grade_immutability,
            "epistemic_scope_note": self.epistemic_scope_note,
        }


# ---------------------------------------------------------------------------
# SQLite WAL / Durability Helpers
# ---------------------------------------------------------------------------


def _open_readonly_sqlite(
    db_path: Path,
    *,
    busy_timeout_ms: int = 5000,
    allow_immutable_fallback: bool = False,
) -> sqlite3.Connection:
    return open_readonly_sqlite_checked(
        db_path,
        busy_timeout_ms=busy_timeout_ms,
        allow_immutable_fallback=allow_immutable_fallback,
    )


def _assert_journal_mode_wal(conn: sqlite3.Connection, *, context: str) -> None:
    """Verify `PRAGMA journal_mode` actually reports `'wal'` (never assume)."""
    row = conn.execute("PRAGMA journal_mode;").fetchone()
    mode = str(row[0]).strip().lower() if row is not None and row[0] is not None else ""
    if mode != "wal":
        raise sqlite3.OperationalError(
            f"{context}: expected PRAGMA journal_mode == 'wal', observed {mode!r}"
        )


def _open_durable_wal_rw_sqlite(db_path: Path, *, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
    if not db_path.is_file():
        raise FileNotFoundError(f"Case database does not exist: {db_path}")
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        conn.execute("PRAGMA foreign_keys = ON;")
        jm_row = conn.execute("PRAGMA journal_mode = WAL;").fetchone()
        jm_val = str(jm_row[0]).strip().lower() if jm_row is not None and jm_row[0] is not None else ""
        if jm_val != "wal":
            raise sqlite3.OperationalError(
                f"Failed to confirm PRAGMA journal_mode = WAL; observed {jm_val!r}"
            )
        conn.execute("PRAGMA synchronous = FULL;")
        sync_row = conn.execute("PRAGMA synchronous;").fetchone()
        fk_row = conn.execute("PRAGMA foreign_keys;").fetchone()
        if sync_row is None or int(sync_row[0]) != 2:
            raise sqlite3.OperationalError(
                f"Failed to confirm PRAGMA synchronous = FULL (2); observed {sync_row[0] if sync_row else None!r}"
            )
        if fk_row is None or int(fk_row[0]) != 1:
            raise sqlite3.OperationalError(
                f"Failed to confirm PRAGMA foreign_keys = ON (1); observed {fk_row[0] if fk_row else None!r}"
            )
        return conn
    except Exception:
        conn.close()
        raise


def _open_wal_barrier_sqlite(db_path: Path) -> sqlite3.Connection:
    """Open a fresh non-blocking SQLite connection and confirm WAL mode before `BEGIN IMMEDIATE`."""
    if not db_path.is_file():
        raise FileNotFoundError(f"Case database does not exist: {db_path}")
    conn = sqlite3.connect(str(db_path), timeout=0.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 0;")
        _assert_journal_mode_wal(conn, context="WAL writer-reservation barrier")
        return conn
    except Exception:
        conn.close()
        raise


def _query_custody_head(conn: sqlite3.Connection) -> tuple[int, str]:
    row = conn.execute(
        "SELECT seq, entry_hash FROM custody_journal ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return (0, GENESIS_PREV_HASH)
    return (int(row["seq"]), str(row["entry_hash"]))


def _safe_close_conn(conn: sqlite3.Connection | None) -> None:
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def _emit_diagnostic_stderr(tag: str, payload: Mapping[str, Any]) -> None:
    try:
        sys.stderr.write(
            f"[VESTARA-VERIFY:{tag}] "
            + json.dumps(payload, sort_keys=True, ensure_ascii=True)
            + "\n"
        )
        sys.stderr.flush()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Structured Non-Mutation Operational Error Report Builder (F1 Revision 4)
# ---------------------------------------------------------------------------
# Note: Tampering is NEVER inferred from exception-message text, executable
# names, or stderr. Only exact typed exceptions carrying closed allowlisted
# integrity codes can enter the tamper-audit path.

_SNAPSHOT_REASON_TO_MISMATCH_CATEGORY: dict[str, tuple[str, bool]] = {
    SNAPSHOT_REASON_MANIFEST_DIR_MISSING: ("SEGMENT_MISSING_OR_UNSAFE", False),
    SNAPSHOT_REASON_MANIFEST_SEGMENT_MISSING: ("SEGMENT_MISSING_OR_UNSAFE", False),
    SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION: ("CONCURRENT_EVIDENCE_MUTATION", True),
    SNAPSHOT_REASON_PRE_PARSE_SIZE_MISMATCH: ("SEGMENT_PRE_PARSE_HASH_MISMATCH", False),
    SNAPSHOT_REASON_PRE_PARSE_SHA256_MISMATCH: ("SEGMENT_PRE_PARSE_HASH_MISMATCH", False),
    SNAPSHOT_REASON_PRE_PARSE_BLAKE2B_MISMATCH: ("SEGMENT_PRE_PARSE_HASH_MISMATCH", False),
}


def _build_operational_error_report(
    *,
    evidence_id: str,
    image_path: str,
    cur_status: str,
    verified_at: str,
    auth_media_size: int,
    auth_acq_sha256: str,
    auth_acq_blake2b: str,
    auth_v1_sha256: str | None,
    auth_bad_count: int,
    auth_seg_count: int,
    diagnostic: str,
) -> E01VerificationReport:
    """Build a non-mutating `OPERATIONAL_ERROR` (exit 8) report prior to audit persistence."""
    return E01VerificationReport(
        evidence_id=evidence_id,
        image_path=image_path,
        passed=False,
        outcome=E01VerifyOutcome.OPERATIONAL_ERROR,
        audit_persistence=AuditPersistenceOutcome.NOT_APPLICABLE,
        verification_status=cur_status,
        verified_at=verified_at,
        custody_seq=None,
        custody_mutated=False,
        tamper_recorded_in_custody=False,
        authenticated_custody=True,
        concurrent_evidence_mutation_detected=False,
        expected_size_bytes=auth_media_size,
        actual_size_bytes=None,
        expected_sha256=auth_acq_sha256,
        actual_sha256=None,
        expected_blake2b=auth_acq_blake2b,
        actual_blake2b=None,
        expected_readable_extents_sha256=auth_v1_sha256,
        actual_readable_extents_sha256=None,
        expected_bad_sector_count=auth_bad_count,
        actual_bad_sector_count=None,
        segment_count=auth_seg_count,
        mismatches=(),
        diagnostics=(diagnostic,),
    )


# ---------------------------------------------------------------------------
# Unified WAL Writer-Reservation Three-Valued Audit Persistence (Section 4.3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _AuthoritativeBaselineCheck:
    intent_ok: bool
    intent_error: str
    immutable_mismatches: tuple[dict[str, str], ...]
    exp_ev: dict[str, Any] | None
    exp_segs: list[dict[str, Any]] | None
    auth_details: dict[str, Any] | None


class _ImmutableBaselineDriftError(RuntimeError):
    """Raised inside BEGIN IMMEDIATE when immutable DB records or COMMIT_INTENT are invalid."""

    def __init__(
        self,
        message: str,
        *,
        mismatches: tuple[dict[str, str], ...] = (),
    ) -> None:
        super().__init__(message)
        self.mismatches = mismatches


def _validate_authoritative_intent_and_immutable_records(
    conn: sqlite3.Connection,
    *,
    evidence_dir: Path,
    evidence_id: str,
) -> _AuthoritativeBaselineCheck:
    """Validate checkpoint-covered `EVIDENCE_ACQUIRED*`, `COMMIT_INTENT.json`, and every
    immutable `evidence_items` (31 cols) and `evidence_segments` (8xN cols + identity)
    column against the authenticated acquisition baseline."""
    acq_rows = conn.execute(
        "SELECT * FROM custody_journal WHERE evidence_id = ? AND action IN (?, ?) ORDER BY seq ASC",
        (evidence_id, ACTION_ACQUIRED, ACTION_ACQUIRED_WITH_READ_ERRORS),
    ).fetchall()
    checkpoints = CustodyChain(conn).list_checkpoints()
    max_cp_seq = max((cp.up_to_seq for cp in checkpoints), default=0)

    if len(acq_rows) != 1 or max_cp_seq < int(acq_rows[0]["seq"]):
        return _AuthoritativeBaselineCheck(
            intent_ok=False,
            intent_error=(
                f"Expected 1 checkpoint-covered EVIDENCE_ACQUIRED* entry for {evidence_id!r}, "
                f"found {len(acq_rows)} (max_cp_seq={max_cp_seq})"
            ),
            immutable_mismatches=(),
            exp_ev=None,
            exp_segs=None,
            auth_details=None,
        )

    auth_custody_row = acq_rows[0]
    try:
        auth_details = parse_strict_json(
            str(auth_custody_row["details_json"]),
            field_name="EVIDENCE_ACQUIRED.details_json",
        )
        intent_disk = read_durable_marker(
            evidence_dir,
            commit_intent_filename(evidence_id),
            marker_type=MARKER_TYPE_COMMIT_INTENT,
            expected_evidence_id=evidence_id,
        )
    except (MarkerFormatError, UnsafeEvidencePathError, OSError) as exc:
        return _AuthoritativeBaselineCheck(
            intent_ok=False,
            intent_error=f"COMMIT_INTENT_CORRUPT_OR_UNREADABLE: {exc}",
            immutable_mismatches=(),
            exp_ev=None,
            exp_segs=None,
            auth_details=None,
        )

    if intent_disk is None:
        return _AuthoritativeBaselineCheck(
            intent_ok=False,
            intent_error=(
                f"COMMIT_INTENT_MISSING: required COMMIT_INTENT.json absent for {evidence_id!r}; "
                "run 'vestara case recover' to inspect durability state"
            ),
            immutable_mismatches=(),
            exp_ev=None,
            exp_segs=None,
            auth_details=None,
        )

    exp_ev = intent_disk["expected_evidence_fields"]
    exp_segs = intent_disk["expected_segments"]
    exp_custody = intent_disk["expected_custody_entry"]

    for col in ("seq", "timestamp", "actor", "action", "evidence_id", "prev_hash", "entry_hash"):
        if auth_custody_row[col] != exp_custody[col]:
            return _AuthoritativeBaselineCheck(
                intent_ok=False,
                intent_error=(
                    f"COMMIT_INTENT_MISMATCH: expected_custody_entry.{col} "
                    f"({exp_custody[col]!r}) != authoritative custody ({auth_custody_row[col]!r})"
                ),
                immutable_mismatches=(),
                exp_ev=None,
                exp_segs=None,
                auth_details=None,
            )

    if auth_details != exp_custody["details"]:
        return _AuthoritativeBaselineCheck(
            intent_ok=False,
            intent_error=(
                "COMMIT_INTENT_MISMATCH: expected_custody_entry.details disagrees with "
                "authoritative signed EVIDENCE_ACQUIRED* custody entry"
            ),
            immutable_mismatches=(),
            exp_ev=None,
            exp_segs=None,
            auth_details=None,
        )

    recomputed_digest = compute_evidence_manifest_sha256(exp_ev, exp_segs)
    if (
        auth_details.get("evidence_manifest_domain") != EVIDENCE_MANIFEST_DIGEST_DOMAIN
        or auth_details.get("evidence_manifest_sha256") != recomputed_digest
    ):
        return _AuthoritativeBaselineCheck(
            intent_ok=False,
            intent_error=(
                "COMMIT_INTENT_MISMATCH: recomputed evidence_manifest_sha256 disagrees "
                "with authoritative signed EVIDENCE_ACQUIRED* digest"
            ),
            immutable_mismatches=(),
            exp_ev=None,
            exp_segs=None,
            auth_details=None,
        )

    item_row = conn.execute(
        "SELECT * FROM evidence_items WHERE evidence_id = ?",
        (evidence_id,),
    ).fetchone()
    seg_rows = conn.execute(
        "SELECT * FROM evidence_segments WHERE evidence_id = ? ORDER BY segment_index ASC",
        (evidence_id,),
    ).fetchall()

    immutable_mismatches: list[dict[str, str]] = []
    if item_row is None:
        immutable_mismatches.append(
            {
                "category": "SQLITE_CUSTODY_MISMATCH",
                "subject": "evidence_items",
                "detail": f"evidence row {evidence_id!r} missing from database",
            }
        )
    else:
        for col in _IMMUTABLE_ITEM_COLUMNS:
            actual_v = item_row[col]
            expected_v = exp_ev[col]
            if type(actual_v) is not type(expected_v) or actual_v != expected_v:
                immutable_mismatches.append(
                    {
                        "category": "SQLITE_CUSTODY_MISMATCH",
                        "subject": f"evidence_items.{col}",
                        "detail": f"db={actual_v!r} != signed_custody={expected_v!r}",
                    }
                )

    if len(seg_rows) != len(exp_segs):
        immutable_mismatches.append(
            {
                "category": "SQLITE_CUSTODY_MISMATCH",
                "subject": "evidence_segments.count",
                "detail": f"db={len(seg_rows)} != signed_custody={len(exp_segs)}",
            }
        )
    else:
        for idx, (db_seg, exp_seg) in enumerate(zip(seg_rows, exp_segs), start=1):
            for col in _IMMUTABLE_SEGMENT_COLUMNS:
                actual_v = db_seg[col]
                expected_v = exp_seg[col]
                if type(actual_v) is not type(expected_v) or actual_v != expected_v:
                    immutable_mismatches.append(
                        {
                            "category": "SQLITE_CUSTODY_MISMATCH",
                            "subject": f"evidence_segments[{idx}].{col}",
                            "detail": f"db={actual_v!r} != signed_custody={expected_v!r}",
                        }
                    )

    return _AuthoritativeBaselineCheck(
        intent_ok=True,
        intent_error="",
        immutable_mismatches=tuple(immutable_mismatches),
        exp_ev=exp_ev,
        exp_segs=exp_segs,
        auth_details=auth_details,
    )


@dataclass(frozen=True)
class _PreVerifyDbSnapshot:
    head_seq: int
    head_hash: str
    verified_at: str | None
    item_status: str
    segment_statuses: tuple[tuple[int, str], ...]


@dataclass(frozen=True)
class _AuditPersistResult:
    persistence: AuditPersistenceOutcome
    custody_seq: int | None
    diagnostics: tuple[str, ...]
    immutable_baseline_corrupted: bool = False
    immutable_mismatches: tuple[dict[str, str], ...] = ()


def _persist_verify_audit_durable(
    *,
    workspace: CaseWorkspace,
    evidence_id: str,
    actor: str,
    action: str,
    new_status: str,
    verified_at: str,
    details: dict[str, Any],
    trusted_pubkey: str | Path | None,
    trust_store: TrustedKeyStore,
    expected_acquired_sha256: str,
    expected_acquired_blake2b: str,
    expected_readable_extents_sha256: str | None,
    expected_bad_sector_count: int,
    expected_segment_count: int,
    busy_timeout_ms: int = 5000,
    audit_hooks: Mapping[str, Callable[..., Any]] | None = None,
) -> _AuditPersistResult:
    """Persist Stage 2–5 verification outcome with unified WAL writer-barrier confirmation."""
    hooks = audit_hooks or {}
    diags: list[str] = []

    # Validate canonical details strictly before touching lock or DB.
    validate_verify_custody_details(
        details,
        action=action,
        expected_evidence_id=evidence_id,
        expected_timestamp=verified_at,
        expected_acquired_stream_sha256=expected_acquired_sha256,
        expected_acquired_stream_blake2b=expected_acquired_blake2b,
        expected_readable_extents_sha256=expected_readable_extents_sha256,
        expected_bad_sector_count=expected_bad_sector_count,
        expected_segment_count=expected_segment_count,
    )

    lock = CaseLifecycleLock(workspace.root_dir)
    try:
        lock.acquire(blocking=False)
    except (CaseLockError, OSError, UnsafeEvidencePathError) as exc:
        return _AuditPersistResult(
            persistence=AuditPersistenceOutcome.NO_WRITE_ATTEMPTED,
            custody_seq=None,
            diagnostics=(f"Failed acquiring CaseLifecycleLock before audit write: {exc}",),
        )

    try:
        # 1. Pre-Write Preparation (BEFORE opening any RW connection — strictly read-only!).
        try:
            ro_pre = _open_readonly_sqlite(workspace.db_path, busy_timeout_ms=busy_timeout_ms)
            try:
                _assert_journal_mode_wal(ro_pre, context="pre-write audit snapshot")
                meta_row = ro_pre.execute(
                    "SELECT key_id, public_key_hex FROM case_metadata LIMIT 1"
                ).fetchone()
                if meta_row is None:
                    raise RuntimeError("Case metadata missing from case database")
                meta_key_id = str(meta_row["key_id"])
                meta_pub_hex = str(meta_row["public_key_hex"])
                priv_path = workspace.private_key_store_dir / f"{meta_key_id}.ed25519.key"
                if not priv_path.is_file():
                    raise FileNotFoundError(
                        f"Private signing key not found in isolated key store: {priv_path}"
                    )
                kp: SigningKeyPair = SigningKeyPair.load_private_key_file(priv_path)
                if kp.public_key_hex != meta_pub_hex:
                    raise ValueError("Loaded signing keypair does not match case metadata public key")
                c_pre = CustodyChain(ro_pre).verify_chain(
                    trusted_pubkey=trusted_pubkey, trust_store=trust_store
                )
                if (
                    not c_pre.valid
                    or c_pre.status != STATUS_VALID_AND_TRUSTED
                    or not c_pre.trusted_signer
                    or c_pre.errors
                ):
                    raise RuntimeError(
                        f"Custody chain no longer trusted prior to audit write: status={c_pre.status}"
                    )
                pre_head_seq, pre_head_hash = _query_custody_head(ro_pre)
                item_pre = ro_pre.execute(
                    "SELECT verified_at, verification_status FROM evidence_items WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                if item_pre is None:
                    raise _ImmutableBaselineDriftError(
                        f"Evidence row {evidence_id!r} disappeared before audit write"
                    )
                seg_pre_rows = ro_pre.execute(
                    "SELECT segment_index, verification_status FROM evidence_segments "
                    "WHERE evidence_id = ? ORDER BY segment_index ASC",
                    (evidence_id,),
                ).fetchall()
                pre_snap = _PreVerifyDbSnapshot(
                    head_seq=pre_head_seq,
                    head_hash=pre_head_hash,
                    verified_at=item_pre["verified_at"],
                    item_status=str(item_pre["verification_status"]),
                    segment_statuses=tuple(
                        (int(r["segment_index"]), str(r["verification_status"])) for r in seg_pre_rows
                    ),
                )
            finally:
                ro_pre.close()
        except _ImmutableBaselineDriftError as drift_exc:
            diag_msg = str(drift_exc)
            _emit_diagnostic_stderr(
                "IMMUTABLE_BASELINE_DRIFT",
                {"evidence_id": evidence_id, "diagnostics": [diag_msg]},
            )
            return _AuditPersistResult(
                persistence=AuditPersistenceOutcome.NO_WRITE_ATTEMPTED,
                custody_seq=None,
                diagnostics=(diag_msg,),
                immutable_baseline_corrupted=True,
            )
        except Exception as exc:
            return _AuditPersistResult(
                persistence=AuditPersistenceOutcome.NO_WRITE_ATTEMPTED,
                custody_seq=None,
                diagnostics=(f"Pre-write audit preparation failed (zero write attempted): {exc}",),
            )

        expected_seq = pre_snap.head_seq + 1
        expected_entry_hash = compute_entry_hash(
            seq=expected_seq,
            timestamp=verified_at,
            actor=actor,
            action=action,
            evidence_id=evidence_id,
            details=details,
            prev_hash=pre_snap.head_hash,
        )

        # 2. Open RW Connection & Execute Explicit WAL Transaction.
        conn: sqlite3.Connection | None = None
        try:
            conn = _open_durable_wal_rw_sqlite(workspace.db_path, busy_timeout_ms=busy_timeout_ms)
        except Exception as exc:
            return _AuditPersistResult(
                persistence=AuditPersistenceOutcome.NO_WRITE_ATTEMPTED,
                custody_seq=None,
                diagnostics=(f"Failed opening RW connection for audit write: {exc}",),
            )

        write_exc: Exception | None = None
        try:
            if "before_begin_immediate" in hooks:
                hooks["before_begin_immediate"](conn)
            conn.execute("BEGIN IMMEDIATE;")
            if "after_begin_immediate" in hooks:
                hooks["after_begin_immediate"](conn)

            # Re-verify custody head & trust inside BEGIN IMMEDIATE.
            c_in = CustodyChain(conn).verify_chain(
                trusted_pubkey=trusted_pubkey, trust_store=trust_store
            )
            if (
                not c_in.valid
                or c_in.status != STATUS_VALID_AND_TRUSTED
                or not c_in.trusted_signer
                or c_in.errors
            ):
                raise RuntimeError(f"Custody chain untrusted inside BEGIN IMMEDIATE: {c_in.status}")
            live_head_seq, live_head_hash = _query_custody_head(conn)
            if live_head_seq != pre_snap.head_seq or live_head_hash != pre_snap.head_hash:
                raise RuntimeError(
                    f"Custody head drifted inside BEGIN IMMEDIATE: "
                    f"expected=({pre_snap.head_seq}, {pre_snap.head_hash}), "
                    f"live=({live_head_seq}, {live_head_hash})"
                )

            # Revalidate authoritative EVIDENCE_ACQUIRED*, COMMIT_INTENT.json, all 31
            # immutable evidence_items columns, and all 8xN immutable evidence_segments
            # columns + segment identity strictly INSIDE BEGIN IMMEDIATE before any write!
            in_tx_base = _validate_authoritative_intent_and_immutable_records(
                conn,
                evidence_dir=workspace.evidence_dir,
                evidence_id=evidence_id,
            )
            if not in_tx_base.intent_ok:
                raise _ImmutableBaselineDriftError(
                    f"Authoritative acquisition baseline / COMMIT_INTENT invalid inside "
                    f"BEGIN IMMEDIATE: {in_tx_base.intent_error}"
                )
            canonical_live_imm = (
                tuple(canonicalize_verify_mismatches(list(in_tx_base.immutable_mismatches)))
                if in_tx_base.immutable_mismatches
                else ()
            )
            if canonical_live_imm != ():
                raise _ImmutableBaselineDriftError(
                    f"Immutable SQLite evidence records do not match authenticated acquisition "
                    f"baseline inside BEGIN IMMEDIATE: live_mismatches={list(canonical_live_imm)!r}",
                    mismatches=canonical_live_imm,
                )
            live_seg_indexes = tuple(
                int(r["segment_index"])
                for r in conn.execute(
                    "SELECT segment_index FROM evidence_segments WHERE evidence_id = ? "
                    "ORDER BY segment_index ASC",
                    (evidence_id,),
                ).fetchall()
            )
            pre_seg_indexes = tuple(idx for idx, _ in pre_snap.segment_statuses)
            if live_seg_indexes != pre_seg_indexes:
                raise _ImmutableBaselineDriftError(
                    f"Segment index sequence drifted inside BEGIN IMMEDIATE: "
                    f"live={live_seg_indexes!r} != pre_snap={pre_seg_indexes!r}"
                )

            if "before_update" in hooks:
                hooks["before_update"](conn)
            conn.execute(
                "UPDATE evidence_items SET verified_at = ?, verification_status = ? WHERE evidence_id = ?",
                (verified_at, new_status, evidence_id),
            )
            conn.execute(
                "UPDATE evidence_segments SET verification_status = ? WHERE evidence_id = ?",
                (new_status, evidence_id),
            )
            if "after_update" in hooks:
                hooks["after_update"](conn)

            chain = CustodyChain(conn)
            if "before_append_entry" in hooks:
                hooks["before_append_entry"](conn)
            entry = chain.append_entry(
                actor=actor,
                action=action,
                evidence_id=evidence_id,
                details=details,
                timestamp=verified_at,
            )
            if entry.seq != expected_seq or entry.entry_hash != expected_entry_hash:
                raise RuntimeError(
                    f"Appended audit custody entry mismatch: got=({entry.seq}, {entry.entry_hash}), "
                    f"expected=({expected_seq}, {expected_entry_hash})"
                )
            if "after_append_entry" in hooks:
                hooks["after_append_entry"](conn)

            if "before_create_checkpoint" in hooks:
                hooks["before_create_checkpoint"](conn)
            chain.create_checkpoint(kp, timestamp=verified_at)
            if "after_create_checkpoint" in hooks:
                hooks["after_create_checkpoint"](conn)

            if "before_commit" in hooks:
                hooks["before_commit"](conn)
            if "commit_fn" in hooks:
                hooks["commit_fn"](conn)
            else:
                conn.execute("COMMIT;")
            if "after_commit" in hooks:
                hooks["after_commit"](conn)

            conn.close()
            conn = None
            return _AuditPersistResult(
                persistence=AuditPersistenceOutcome.CONFIRMED_COMMITTED,
                custody_seq=expected_seq,
                diagnostics=(),
            )
        except _ImmutableBaselineDriftError as drift_exc:
            # Zero SQL writes were issued inside BEGIN IMMEDIATE; abort without mutating DB
            # and return INDETERMINATE_RECOVERY_REQUIRED.
            diags.append(str(drift_exc))
            rollback_ok = True
            if conn is not None:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                    conn.close()
                    conn = None
                except Exception as rb_exc:
                    rollback_ok = False
                    diags.append(
                        f"Failed releasing BEGIN IMMEDIATE after immutable baseline drift: "
                        f"{type(rb_exc).__name__}: {rb_exc}"
                    )
                    _safe_close_conn(conn)
                    conn = None
            _emit_diagnostic_stderr(
                "IMMUTABLE_BASELINE_DRIFT",
                {"evidence_id": evidence_id, "diagnostics": diags},
            )
            return _AuditPersistResult(
                persistence=(
                    AuditPersistenceOutcome.NO_WRITE_ATTEMPTED
                    if rollback_ok
                    else AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT
                ),
                custody_seq=None,
                diagnostics=tuple(diags),
                immutable_baseline_corrupted=True,
                immutable_mismatches=drift_exc.mismatches,
            )
        except Exception as exc:
            write_exc = exc
            diags.append(f"Audit write transaction exception: {type(exc).__name__}: {exc}")

        # 3. Unified Fresh-Connection Verification With WAL Writer-Reservation Barrier
        #    (Revision 6 Section 4.3 Steps A–E: covers pre-COMMIT, COMMIT, and ROLLBACK errors).
        # Step A: Best-effort ROLLBACK if in transaction (never treated as proof!).
        if conn is not None:
            try:
                if conn.in_transaction:
                    if "before_rollback" in hooks:
                        hooks["before_rollback"](conn)
                    conn.execute("ROLLBACK;")
                    if "after_rollback" in hooks:
                        hooks["after_rollback"](conn)
            except Exception as rb_exc:
                diags.append(f"Best-effort ROLLBACK error: {type(rb_exc).__name__}: {rb_exc}")
            # Step B: Unconditionally dispose of original connection.
            _safe_close_conn(conn)
            conn = None

        if "before_barrier_acquire" in hooks:
            hooks["before_barrier_acquire"]()

        # Step C: Acquire WAL single-writer reservation (`BEGIN IMMEDIATE`, zero DB writes).
        barrier_conn: sqlite3.Connection | None = None
        try:
            barrier_conn = _open_wal_barrier_sqlite(workspace.db_path)
            barrier_conn.execute("BEGIN IMMEDIATE;")
        except Exception as bar_exc:
            _safe_close_conn(barrier_conn)
            diags.append(
                f"WAL writer-reservation barrier failed (competing writer or DB error): "
                f"{type(bar_exc).__name__}: {bar_exc}"
            )
            _emit_diagnostic_stderr(
                "INDETERMINATE_AUDIT_COMMIT",
                {"evidence_id": evidence_id, "diagnostics": diags},
            )
            return _AuditPersistResult(
                persistence=AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT,
                custody_seq=None,
                diagnostics=tuple(diags),
            )

        # Step D: Strictly WHILE holding `barrier_conn` (`WAL_WRITE_LOCK`), run fresh `mode=ro`
        #         inspection and determine + store `classified_result` BEFORE releasing barrier!
        classified_persistence = AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT
        classified_seq: int | None = None
        ro_post: sqlite3.Connection | None = None
        try:
            if "open_ro_post_fn" in hooks:
                ro_post = hooks["open_ro_post_fn"](workspace.db_path)
            else:
                ro_post = _open_readonly_sqlite(workspace.db_path, busy_timeout_ms=0)
            _assert_journal_mode_wal(ro_post, context="fresh mode=ro audit verification")

            c_post = CustodyChain(ro_post).verify_chain(
                trusted_pubkey=trusted_pubkey, trust_store=trust_store
            )
            if (
                not c_post.valid
                or c_post.status != STATUS_VALID_AND_TRUSTED
                or not c_post.trusted_signer
                or c_post.errors
            ):
                diags.append(
                    f"Fresh mode=ro custody verification failed: status={c_post.status}, "
                    f"errors={c_post.errors}"
                )
                classified_persistence = AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT
            else:
                actual_head_seq, actual_head_hash = _query_custody_head(ro_post)
                exp_row = ro_post.execute(
                    "SELECT seq, entry_hash, action, timestamp, evidence_id, details_json "
                    "FROM custody_journal WHERE seq = ?",
                    (expected_seq,),
                ).fetchone()
                item_post = ro_post.execute(
                    "SELECT verified_at, verification_status FROM evidence_items WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                seg_post_rows = ro_post.execute(
                    "SELECT segment_index, verification_status FROM evidence_segments "
                    "WHERE evidence_id = ? ORDER BY segment_index ASC",
                    (evidence_id,),
                ).fetchall()
                seg_post_tuple = tuple(
                    (int(r["segment_index"]), str(r["verification_status"])) for r in seg_post_rows
                )
                checkpoints = CustodyChain(ro_post).list_checkpoints()
                max_cp_seq = max((cp.up_to_seq for cp in checkpoints), default=0)

                entry_present_and_exact = (
                    exp_row is not None
                    and int(exp_row["seq"]) == expected_seq
                    and str(exp_row["entry_hash"]) == expected_entry_hash
                    and str(exp_row["action"]) == action
                    and str(exp_row["timestamp"]) == verified_at
                    and str(exp_row["evidence_id"]) == evidence_id
                )
                expected_post_segments = tuple(
                    (seg_idx, new_status) for seg_idx, _ in pre_snap.segment_statuses
                )
                seg_identity_matches_updated = seg_post_tuple == expected_post_segments
                post_base = _validate_authoritative_intent_and_immutable_records(
                    ro_post,
                    evidence_dir=workspace.evidence_dir,
                    evidence_id=evidence_id,
                )
                canonical_post_imm = (
                    tuple(canonicalize_verify_mismatches(list(post_base.immutable_mismatches)))
                    if post_base.immutable_mismatches
                    else ()
                )
                post_baseline_intact = post_base.intent_ok and (canonical_post_imm == ())
                rows_match_updated = (
                    item_post is not None
                    and item_post["verified_at"] == verified_at
                    and str(item_post["verification_status"]) == new_status
                    and seg_identity_matches_updated
                    and post_baseline_intact
                )
                rows_match_pre = (
                    item_post is not None
                    and item_post["verified_at"] == pre_snap.verified_at
                    and str(item_post["verification_status"]) == pre_snap.item_status
                    and seg_post_tuple == pre_snap.segment_statuses
                    and post_baseline_intact
                )

                if entry_present_and_exact and max_cp_seq >= expected_seq and rows_match_updated:
                    classified_persistence = AuditPersistenceOutcome.CONFIRMED_COMMITTED
                    classified_seq = expected_seq
                elif (
                    exp_row is None
                    and actual_head_seq == pre_snap.head_seq
                    and actual_head_hash == pre_snap.head_hash
                    and rows_match_pre
                ):
                    classified_persistence = AuditPersistenceOutcome.CONFIRMED_ROLLED_BACK
                    classified_seq = None
                else:
                    diags.append(
                        f"Fresh mode=ro observed partial or unexpected DB state: "
                        f"head=({actual_head_seq}, {actual_head_hash}), "
                        f"pre_head=({pre_snap.head_seq}, {pre_snap.head_hash}), "
                        f"entry_exact={entry_present_and_exact}, max_cp_seq={max_cp_seq}, "
                        f"rows_updated={rows_match_updated}, rows_pre={rows_match_pre}, "
                        f"seg_identity_match={seg_identity_matches_updated}, "
                        f"seg_post={seg_post_tuple!r}, expected_post={expected_post_segments!r}, "
                        f"post_baseline_intact={post_baseline_intact}"
                    )
                    classified_persistence = AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT
        except Exception as ro_exc:
            diags.append(f"Fresh mode=ro audit verification failed: {type(ro_exc).__name__}: {ro_exc}")
            classified_persistence = AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT
            classified_seq = None
        finally:
            _safe_close_conn(ro_post)
            ro_post = None

        # Notify optional test hook while `barrier_conn` STILL holds `BEGIN IMMEDIATE`!
        if "on_classified_in_barrier" in hooks:
            hooks["on_classified_in_barrier"](classified_persistence, barrier_conn.in_transaction)

        # Step E: Release `barrier_conn` with zero DB writes; ANY failure overrides to INDETERMINATE!
        release_failed = False
        try:
            if "before_barrier_release" in hooks:
                hooks["before_barrier_release"](barrier_conn)
            barrier_conn.execute("ROLLBACK;")
            if "after_barrier_rollback" in hooks:
                hooks["after_barrier_rollback"](barrier_conn)
            barrier_conn.close()
            barrier_conn = None
        except Exception as rel_exc:
            release_failed = True
            diags.append(
                f"WAL writer-reservation barrier release failed (overriding to INDETERMINATE): "
                f"{type(rel_exc).__name__}: {rel_exc}"
            )
            _safe_close_conn(barrier_conn)
            barrier_conn = None

        if release_failed:
            classified_persistence = AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT
            classified_seq = None

        if classified_persistence == AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT:
            _emit_diagnostic_stderr(
                "INDETERMINATE_AUDIT_COMMIT",
                {
                    "evidence_id": evidence_id,
                    "write_error": f"{type(write_exc).__name__}: {write_exc}" if write_exc else None,
                    "diagnostics": diags,
                },
            )

        return _AuditPersistResult(
            persistence=classified_persistence,
            custody_seq=classified_seq,
            diagnostics=tuple(diags),
        )
    finally:
        lock.release()


# ---------------------------------------------------------------------------
# Main Public E01 Verification Orchestrator (Stages 0–5)
# ---------------------------------------------------------------------------


def verify_e01_evidence(
    workspace: CaseWorkspace,
    evidence_id: str,
    actor: str,
    *,
    trusted_pubkey: str | Path | None = None,
    trust_store: TrustedKeyStore | None = None,
    launcher_path: str | os.PathLike[str] = DEFAULT_SYSTEM_LAUNCHER_PATH,
    shim_path: str | os.PathLike[str] = DEFAULT_SYSTEM_SHIM_PATH,
    expected_launcher_sha256: str | None = None,
    expected_shim_sha256: str | None = None,
    verify_scratch_dir: str | os.PathLike[str] | None = None,
    rlimit_as_bytes: int = DEFAULT_RLIMIT_AS_BYTES,
    rlimit_cpu_seconds: int = DEFAULT_RLIMIT_CPU_SECONDS,
    timeout_seconds: float = DEFAULT_WALL_TIMEOUT_SECONDS,
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    scratch_margin_bytes: int = DEFAULT_SCRATCH_MARGIN_BYTES,
    worker_uid: int = DEFAULT_WORKER_UID,
    worker_gid: int = DEFAULT_WORKER_GID,
    rehash_snapshot_post_parse: bool = True,
    read_only: bool = False,
    _allow_unprivileged_userns_test_mode: bool = False,
    _python_src_override: str | os.PathLike[str] | None = None,
    _after_orig_open_hook: Callable[[Path, str], None] | None = None,
    _after_snapshot_auth_hook: Callable[[Path, Path], None] | None = None,
    _during_worker_hook: Callable[[Path, Path, int], None] | None = None,
    _audit_hooks: Mapping[str, Callable[..., Any]] | None = None,
    _verify_snapshot_fn: Callable[..., IsolatedVerificationResult] | None = None,
) -> E01VerificationReport:
    """Execute Revision 2.4 Section 8.2 Stages 0–5 E01 verification."""
    eid = validate_evidence_id(evidence_id)
    if type(actor) is not str or not actor.strip():
        raise ValueError("actor must be a non-empty string")

    verified_at = utc_now_iso()
    expected_ev_dir = workspace.evidence_dir / final_dir_name(eid)

    # ------------------------------------------------------------------
    # Stage 0: Read-only record & unresolved marker pre-checks
    # ------------------------------------------------------------------
    ro_conn = _open_readonly_sqlite(
        workspace.db_path,
        allow_immutable_fallback=read_only,
    )
    try:
        item_row = ro_conn.execute(
            "SELECT * FROM evidence_items WHERE evidence_id = ?",
            (eid,),
        ).fetchone()
        if item_row is None:
            raise KeyError(f"Evidence ID {eid!r} not found in case database")
        if str(item_row["image_format"]) != "e01":
            raise ValueError(
                f"verify_e01_evidence() requires image_format='e01', got {item_row['image_format']!r}"
            )
        cur_status = str(item_row["verification_status"])
        if cur_status in ("INCOMPLETE_FAILED", "MISSING_ON_DISK"):
            raise ValueError(
                f"Refusing to verify E01 evidence {eid!r}: status is {cur_status}"
            )

        seg_rows = ro_conn.execute(
            "SELECT * FROM evidence_segments WHERE evidence_id = ? ORDER BY segment_index ASC",
            (eid,),
        ).fetchall()

        rec_size = int(item_row["size_bytes"])
        rec_acq_sha256 = str(item_row["acquired_stream_sha256"] or item_row["sha256"])
        rec_acq_blake2b = str(item_row["acquired_stream_blake2b"] or item_row["blake2b"])
        rec_v1_sha256 = item_row["readable_extents_sha256"]
        rec_bad_count = int(item_row["bad_sector_count"])
        rec_seg_count = int(item_row["segment_count"])

        # Check for unresolved INDETERMINATE / PENDING_DB_RECORD markers before Stage 1/file access
        try:
            ev_entries = list_evidence_dir_safe(workspace.evidence_dir)
        except (UnsafeEvidencePathError, OSError) as exc:
            return E01VerificationReport(
                evidence_id=eid,
                image_path=str(expected_ev_dir),
                passed=False,
                outcome=E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED,
                audit_persistence=AuditPersistenceOutcome.NOT_APPLICABLE,
                verification_status=cur_status,
                verified_at=verified_at,
                custody_seq=None,
                custody_mutated=False,
                tamper_recorded_in_custody=False,
                authenticated_custody=False,
                concurrent_evidence_mutation_detected=False,
                expected_size_bytes=rec_size,
                actual_size_bytes=None,
                expected_sha256=rec_acq_sha256,
                actual_sha256=None,
                expected_blake2b=rec_acq_blake2b,
                actual_blake2b=None,
                expected_readable_extents_sha256=rec_v1_sha256,
                actual_readable_extents_sha256=None,
                expected_bad_sector_count=rec_bad_count,
                actual_bad_sector_count=None,
                segment_count=rec_seg_count,
                mismatches=(),
                diagnostics=(f"Evidence directory unsafe or unreadable: {exc}",),
            )

        indet_name = indeterminate_marker_filename(eid)
        pending_name = pending_db_record_filename(eid)
        if ev_entries is not None and (indet_name in ev_entries or pending_name in ev_entries):
            found = [n for n in (indet_name, pending_name) if n in ev_entries]
            return E01VerificationReport(
                evidence_id=eid,
                image_path=str(expected_ev_dir),
                passed=False,
                outcome=E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED,
                audit_persistence=AuditPersistenceOutcome.NOT_APPLICABLE,
                verification_status=cur_status,
                verified_at=verified_at,
                custody_seq=None,
                custody_mutated=False,
                tamper_recorded_in_custody=False,
                authenticated_custody=False,
                concurrent_evidence_mutation_detected=False,
                expected_size_bytes=rec_size,
                actual_size_bytes=None,
                expected_sha256=rec_acq_sha256,
                actual_sha256=None,
                expected_blake2b=rec_acq_blake2b,
                actual_blake2b=None,
                expected_readable_extents_sha256=rec_v1_sha256,
                actual_readable_extents_sha256=None,
                expected_bad_sector_count=rec_bad_count,
                actual_bad_sector_count=None,
                segment_count=rec_seg_count,
                mismatches=(),
                diagnostics=(
                    f"Unresolved recovery marker(s) present for {eid!r}: {found}; "
                    "run 'vestara case recover' before verifying",
                ),
            )

        # ------------------------------------------------------------------
        # Stage 1: Custody chain & TrustedKeyStore verification (ZERO file access,
        # ZERO DB/custody mutation on failure!)
        # ------------------------------------------------------------------
        try:
            effective_store = trust_store or TrustedKeyStore(workspace.private_key_store_dir)
            chain = CustodyChain(ro_conn)
            c_res = chain.verify_chain(
                trusted_pubkey=trusted_pubkey,
                trust_store=effective_store,
            )
        except Exception as exc:
            diag = (f"Stage 1 custody/trust-store verification exception: {type(exc).__name__}: {exc}",)
            _emit_diagnostic_stderr("CUSTODY_TRUST_FAILURE", {"evidence_id": eid, "diagnostics": list(diag)})
            return E01VerificationReport(
                evidence_id=eid,
                image_path=str(expected_ev_dir),
                passed=False,
                outcome=E01VerifyOutcome.CUSTODY_TRUST_FAILURE,
                audit_persistence=AuditPersistenceOutcome.NOT_APPLICABLE,
                verification_status=cur_status,
                verified_at=verified_at,
                custody_seq=None,
                custody_mutated=False,
                tamper_recorded_in_custody=False,
                authenticated_custody=False,
                concurrent_evidence_mutation_detected=False,
                expected_size_bytes=rec_size,
                actual_size_bytes=None,
                expected_sha256=rec_acq_sha256,
                actual_sha256=None,
                expected_blake2b=rec_acq_blake2b,
                actual_blake2b=None,
                expected_readable_extents_sha256=rec_v1_sha256,
                actual_readable_extents_sha256=None,
                expected_bad_sector_count=rec_bad_count,
                actual_bad_sector_count=None,
                segment_count=rec_seg_count,
                mismatches=(),
                diagnostics=diag,
            )

        if (
            not c_res.valid
            or c_res.status != STATUS_VALID_AND_TRUSTED
            or not c_res.trusted_signer
            or c_res.errors
        ):
            diag = (
                f"Stage 1 custody trust verification failed: status={c_res.status}, "
                f"trusted_signer={c_res.trusted_signer}, errors={c_res.errors}",
            )
            _emit_diagnostic_stderr("CUSTODY_TRUST_FAILURE", {"evidence_id": eid, "diagnostics": list(diag)})
            return E01VerificationReport(
                evidence_id=eid,
                image_path=str(expected_ev_dir),
                passed=False,
                outcome=E01VerifyOutcome.CUSTODY_TRUST_FAILURE,
                audit_persistence=AuditPersistenceOutcome.NOT_APPLICABLE,
                verification_status=cur_status,
                verified_at=verified_at,
                custody_seq=None,
                custody_mutated=False,
                tamper_recorded_in_custody=False,
                authenticated_custody=False,
                concurrent_evidence_mutation_detected=False,
                expected_size_bytes=rec_size,
                actual_size_bytes=None,
                expected_sha256=rec_acq_sha256,
                actual_sha256=None,
                expected_blake2b=rec_acq_blake2b,
                actual_blake2b=None,
                expected_readable_extents_sha256=rec_v1_sha256,
                actual_readable_extents_sha256=None,
                expected_bad_sector_count=rec_bad_count,
                actual_bad_sector_count=None,
                segment_count=rec_seg_count,
                mismatches=(),
                diagnostics=diag,
            )

        # ------------------------------------------------------------------
        # Stage 2a & 2b: Locate authoritative signed EVIDENCE_ACQUIRED* entry,
        # verify COMMIT_INTENT.json against it (missing/corrupt/mismatched ->
        # INDETERMINATE, exit 7, ZERO file access, ZERO DB/custody mutation!),
        # and cross-check all immutable SQLite fields against that baseline.
        # ------------------------------------------------------------------
        stage2_base = _validate_authoritative_intent_and_immutable_records(
            ro_conn,
            evidence_dir=workspace.evidence_dir,
            evidence_id=eid,
        )
        if not stage2_base.intent_ok:
            return E01VerificationReport(
                evidence_id=eid,
                image_path=str(expected_ev_dir),
                passed=False,
                outcome=E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED,
                audit_persistence=AuditPersistenceOutcome.NOT_APPLICABLE,
                verification_status=cur_status,
                verified_at=verified_at,
                custody_seq=None,
                custody_mutated=False,
                tamper_recorded_in_custody=False,
                authenticated_custody=True,
                concurrent_evidence_mutation_detected=False,
                expected_size_bytes=rec_size,
                actual_size_bytes=None,
                expected_sha256=rec_acq_sha256,
                actual_sha256=None,
                expected_blake2b=rec_acq_blake2b,
                actual_blake2b=None,
                expected_readable_extents_sha256=rec_v1_sha256,
                actual_readable_extents_sha256=None,
                expected_bad_sector_count=rec_bad_count,
                actual_bad_sector_count=None,
                segment_count=rec_seg_count,
                mismatches=(),
                diagnostics=(stage2_base.intent_error,),
            )

        assert stage2_base.exp_ev is not None
        assert stage2_base.auth_details is not None
        exp_ev = stage2_base.exp_ev
        auth_details = stage2_base.auth_details

        # Authoritative expected values strictly from authenticated EVIDENCE_ACQUIRED* + verified intent
        auth_media_size = int(exp_ev["size_bytes"])
        auth_acq_sha256 = str(exp_ev["acquired_stream_sha256"])
        auth_acq_blake2b = str(exp_ev["acquired_stream_blake2b"])
        auth_v1_sha256 = exp_ev["readable_extents_sha256"]
        auth_bad_count = int(exp_ev["bad_sector_count"])
        auth_seg_count = int(exp_ev["segment_count"])
        auth_bad_ranges_raw = json.loads(str(exp_ev["bad_sector_ranges_json"]))
        auth_bad_ranges = tuple(
            BadSectorRange(
                start_sector=int(r["start_sector"]),
                sector_count=int(r["sector_count"]),
                byte_offset=int(r["byte_offset"]),
                byte_length=int(r["byte_length"]),
            )
            for r in auth_bad_ranges_raw
        )

        if stage2_base.immutable_mismatches:
            canonical_stage2_mismatches = canonicalize_verify_mismatches(
                list(stage2_base.immutable_mismatches)
            )
            stage2_diags = (
                f"IMMUTABLE_BASELINE_CORRUPTED: {len(canonical_stage2_mismatches)} immutable "
                f"SQLite mismatch(es) against authenticated EVIDENCE_ACQUIRED* baseline; "
                "refusing verification audit write (zero DB/custody mutation, recovery required)",
                *(
                    f"{m['category']} {m['subject']}: {m['detail']}"
                    for m in canonical_stage2_mismatches
                ),
            )
            _emit_diagnostic_stderr(
                "IMMUTABLE_BASELINE_CORRUPTED",
                {
                    "evidence_id": eid,
                    "mismatches": canonical_stage2_mismatches,
                    "diagnostics": list(stage2_diags),
                },
            )
            return E01VerificationReport(
                evidence_id=eid,
                image_path=str(expected_ev_dir),
                passed=False,
                outcome=E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED,
                audit_persistence=AuditPersistenceOutcome.NOT_APPLICABLE,
                verification_status=cur_status,
                verified_at=verified_at,
                custody_seq=None,
                custody_mutated=False,
                tamper_recorded_in_custody=False,
                authenticated_custody=True,
                concurrent_evidence_mutation_detected=False,
                expected_size_bytes=auth_media_size,
                actual_size_bytes=None,
                expected_sha256=auth_acq_sha256,
                actual_sha256=None,
                expected_blake2b=auth_acq_blake2b,
                actual_blake2b=None,
                expected_readable_extents_sha256=auth_v1_sha256,
                actual_readable_extents_sha256=None,
                expected_bad_sector_count=auth_bad_count,
                actual_bad_sector_count=None,
                segment_count=auth_seg_count,
                mismatches=tuple(canonical_stage2_mismatches),
                diagnostics=stage2_diags,
            )

        # Build segment manifest strictly from authoritative signed custody entry
        auth_manifest = tuple(
            SegmentManifestEntry(
                segment_filename=str(seg["segment_filename"]),
                expected_size_bytes=int(seg["size_bytes"]),
                expected_sha256=str(seg["sha256"]),
                expected_blake2b=str(seg["blake2b"]),
            )
            for seg in auth_details["segments"]
        )
    finally:
        ro_conn.close()

    # ------------------------------------------------------------------
    # Stages 3–5: Isolated Verification (only reached when Stage 2b baseline is intact)
    # ------------------------------------------------------------------
    mismatches: list[dict[str, str]] = []
    concurrent_mut = False
    actual_size: int | None = None
    actual_sha256: str | None = None
    actual_blake2b: str | None = None
    actual_v1_sha256: str | None = None
    actual_bad_count: int | None = None
    iso_mode: str | None = None
    prod_imm: bool | None = None
    extra_diags: list[str] = []

    if not mismatches:
        run_iso = _verify_snapshot_fn or verify_e01_snapshot_isolated
        try:
            iso_res = run_iso(
                evidence_id=eid,
                evidence_dir=expected_ev_dir,
                segments=auth_manifest,
                launcher_path=launcher_path,
                shim_path=shim_path,
                expected_launcher_sha256=expected_launcher_sha256,
                expected_shim_sha256=expected_shim_sha256,
                scratch_parent_dir=verify_scratch_dir or workspace.evidence_dir,
                expected_media_size_bytes=auth_media_size,
                expected_acquired_sha256=auth_acq_sha256,
                expected_acquired_blake2b=auth_acq_blake2b,
                expected_bad_sector_ranges=auth_bad_ranges,
                compute_readable_extents_v1=True,
                rlimit_as_bytes=rlimit_as_bytes,
                rlimit_cpu_seconds=rlimit_cpu_seconds,
                timeout_seconds=timeout_seconds,
                max_stderr_bytes=max_stderr_bytes,
                max_response_bytes=max_response_bytes,
                scratch_margin_bytes=scratch_margin_bytes,
                worker_uid=worker_uid,
                worker_gid=worker_gid,
                rehash_snapshot_post_parse=rehash_snapshot_post_parse,
                _allow_unprivileged_userns_test_mode=_allow_unprivileged_userns_test_mode,
                _python_src_override=_python_src_override,
                _after_orig_open_hook=_after_orig_open_hook,
                _after_snapshot_auth_hook=_after_snapshot_auth_hook,
                _during_worker_hook=_during_worker_hook,
            )
        except SandboxContainerIntegrityError as exc:
            # Strict fail-closed check: only exact SandboxContainerIntegrityError with
            # closed allowlisted error_class & error_code enters the tamper path.
            if (
                type(exc) is not SandboxContainerIntegrityError
                or exc.error_class != ERROR_CLASS_CONTAINER_INTEGRITY
                or type(exc.error_code) is not str
                or exc.error_code not in CONTAINER_INTEGRITY_ERROR_CODES
            ):
                return _build_operational_error_report(
                    evidence_id=eid,
                    image_path=str(expected_ev_dir),
                    cur_status=cur_status,
                    verified_at=verified_at,
                    auth_media_size=auth_media_size,
                    auth_acq_sha256=auth_acq_sha256,
                    auth_acq_blake2b=auth_acq_blake2b,
                    auth_v1_sha256=auth_v1_sha256,
                    auth_bad_count=auth_bad_count,
                    auth_seg_count=auth_seg_count,
                    diagnostic=(
                        f"Operational worker error (unrecognized integrity exception/code "
                        f"{type(exc).__name__}/{getattr(exc, 'error_code', None)!r}): {exc}"
                    ),
                )
            detail_msg = exc.worker_error_message or str(exc)
            mismatches.append(
                {
                    "category": "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                    "subject": final_dir_name(eid),
                    "detail": f"{exc.error_code}: {detail_msg}",
                }
            )
        except SnapshotIntegrityError as exc:
            # Strict fail-closed check: only exact SnapshotIntegrityError with a closed
            # Stage 3 authoritative-evidence reason_code enters the tamper path.
            reason_code = getattr(exc, "reason_code", None)
            if (
                type(exc) is not SnapshotIntegrityError
                or type(reason_code) is not str
                or reason_code not in SNAPSHOT_INTEGRITY_REASON_CODES
                or reason_code not in _SNAPSHOT_REASON_TO_MISMATCH_CATEGORY
            ):
                return _build_operational_error_report(
                    evidence_id=eid,
                    image_path=str(expected_ev_dir),
                    cur_status=cur_status,
                    verified_at=verified_at,
                    auth_media_size=auth_media_size,
                    auth_acq_sha256=auth_acq_sha256,
                    auth_acq_blake2b=auth_acq_blake2b,
                    auth_v1_sha256=auth_v1_sha256,
                    auth_bad_count=auth_bad_count,
                    auth_seg_count=auth_seg_count,
                    diagnostic=(
                        f"Operational snapshot error (unspecified/unrecognized reason_code "
                        f"{reason_code!r} on {type(exc).__name__}): {exc}"
                    ),
                )
            category, is_concurrent_mut = _SNAPSHOT_REASON_TO_MISMATCH_CATEGORY[reason_code]
            if is_concurrent_mut:
                concurrent_mut = True
            mismatches.append(
                {
                    "category": category,
                    "subject": final_dir_name(eid),
                    "detail": f"{reason_code}: {exc}",
                }
            )
        except (
            SandboxUnavailableError,
            InsufficientScratchSpaceError,
            LauncherValidationError,
            SandboxTimeoutError,
            WorkerOutputLimitExceededError,
            SnapshotOperationalIOError,
            SnapshotIsolationError,
            SnapshotArtifactIntegrityError,
            SandboxWorkerOperationalError,
            SandboxWorkerExecutionError,
            UnsafeEvidencePathError,
            OSError,
        ) as op_exc:
            # All operational, isolation, Stage 5a private-snapshot, unsafe-path,
            # unrelated FileNotFoundError/OSError, and unclassified worker failures
            # return OPERATIONAL_ERROR (exit 8) with ZERO DB/custody mutation.
            return _build_operational_error_report(
                evidence_id=eid,
                image_path=str(expected_ev_dir),
                cur_status=cur_status,
                verified_at=verified_at,
                auth_media_size=auth_media_size,
                auth_acq_sha256=auth_acq_sha256,
                auth_acq_blake2b=auth_acq_blake2b,
                auth_v1_sha256=auth_v1_sha256,
                auth_bad_count=auth_bad_count,
                auth_seg_count=auth_seg_count,
                diagnostic=f"Operational verification error ({type(op_exc).__name__}): {op_exc}",
            )
        else:
            iso_mode = iso_res.isolation_mode
            prod_imm = iso_res.production_grade_immutability
            actual_size = iso_res.media_size_bytes
            actual_sha256 = iso_res.computed_acquired_sha256
            actual_blake2b = iso_res.computed_acquired_blake2b
            actual_v1_sha256 = (
                iso_res.readable_extents_v1.readable_extents_sha256
                if iso_res.readable_extents_v1 is not None
                else None
            )
            actual_bad_count = sum(r.sector_count for r in iso_res.bad_sector_ranges)

            if iso_res.media_size_bytes != auth_media_size or iso_res.total_bytes_read != auth_media_size:
                mismatches.append(
                    {
                        "category": "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                        "subject": "media_size_bytes",
                        "detail": (
                            f"expected={auth_media_size}, media_size={iso_res.media_size_bytes}, "
                            f"total_bytes_read={iso_res.total_bytes_read}"
                        ),
                    }
                )
            if iso_res.computed_acquired_sha256 != auth_acq_sha256:
                mismatches.append(
                    {
                        "category": "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                        "subject": "acquired_stream_sha256",
                        "detail": f"expected={auth_acq_sha256}, actual={iso_res.computed_acquired_sha256}",
                    }
                )
            if iso_res.computed_acquired_blake2b != auth_acq_blake2b:
                mismatches.append(
                    {
                        "category": "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                        "subject": "acquired_stream_blake2b",
                        "detail": f"expected={auth_acq_blake2b}, actual={iso_res.computed_acquired_blake2b}",
                    }
                )
            if auth_v1_sha256 is not None and actual_v1_sha256 != auth_v1_sha256:
                mismatches.append(
                    {
                        "category": "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                        "subject": "readable_extents_sha256",
                        "detail": f"expected={auth_v1_sha256}, actual={actual_v1_sha256}",
                    }
                )
            if tuple(iso_res.bad_sector_ranges) != auth_bad_ranges:
                mismatches.append(
                    {
                        "category": "CONTAINER_PARSE_OR_STREAM_MISMATCH",
                        "subject": "bad_sector_ranges",
                        "detail": (
                            f"expected={[(r.start_sector, r.sector_count) for r in auth_bad_ranges]}, "
                            f"actual={[(r.start_sector, r.sector_count) for r in iso_res.bad_sector_ranges]}"
                        ),
                    }
                )
            if iso_res.concurrent_evidence_mutation_detected:
                concurrent_mut = True
                for detail_msg in iso_res.concurrent_mutation_details or ("concurrent mutation detected",):
                    mismatches.append(
                        {
                            "category": "CONCURRENT_EVIDENCE_MUTATION",
                            "subject": final_dir_name(eid),
                            "detail": str(detail_msg),
                        }
                    )

    # ------------------------------------------------------------------
    # Build Conditional Canonical `vestara.e01.verify.v1` Audit Payload & Persist
    # ------------------------------------------------------------------
    canonical_mismatches = canonicalize_verify_mismatches(mismatches) if mismatches else []
    if canonical_mismatches:
        intended_outcome = E01VerifyOutcome.TAMPER_DETECTED
        action = ACTION_VERIFY_TAMPER_DETECTED
        new_status = "TAMPER_DETECTED"
        passed_flag = False
    elif auth_bad_count > 0:
        intended_outcome = E01VerifyOutcome.VERIFIED_WITH_READ_ERRORS
        action = ACTION_VERIFY_PASS_WITH_READ_ERRORS
        new_status = "VERIFIED_WITH_READ_ERRORS"
        passed_flag = True
    else:
        intended_outcome = E01VerifyOutcome.VERIFIED_OK
        action = ACTION_VERIFY_PASS
        new_status = "VERIFIED_OK"
        passed_flag = True

    audit_details: dict[str, Any] = {
        "schema_version": VERIFY_AUDIT_SCHEMA_VERSION,
        "evidence_id": eid,
        "verified_at": verified_at,
        "authenticated_custody": True,
        "expected_acquired_stream_sha256": auth_acq_sha256,
        "expected_acquired_stream_blake2b": auth_acq_blake2b,
        "expected_readable_extents_sha256": auth_v1_sha256,
        "expected_bad_sector_count": auth_bad_count,
        "segment_count": auth_seg_count,
        "concurrent_evidence_mutation_detected": concurrent_mut,
        "passed": passed_flag,
        "verification_status": new_status,
        "mismatches": canonical_mismatches,
    }

    if read_only:
        return E01VerificationReport(
            evidence_id=eid,
            image_path=str(expected_ev_dir),
            passed=passed_flag,
            outcome=intended_outcome,
            audit_persistence=AuditPersistenceOutcome.READ_ONLY_SKIPPED,
            verification_status=new_status,
            verified_at=verified_at,
            custody_seq=None,
            custody_mutated=False,
            tamper_recorded_in_custody=False,
            authenticated_custody=True,
            concurrent_evidence_mutation_detected=concurrent_mut,
            expected_size_bytes=auth_media_size,
            actual_size_bytes=actual_size,
            expected_sha256=auth_acq_sha256,
            actual_sha256=actual_sha256,
            expected_blake2b=auth_acq_blake2b,
            actual_blake2b=actual_blake2b,
            expected_readable_extents_sha256=auth_v1_sha256,
            actual_readable_extents_sha256=actual_v1_sha256,
            expected_bad_sector_count=auth_bad_count,
            actual_bad_sector_count=actual_bad_count,
            segment_count=auth_seg_count,
            mismatches=tuple(canonical_mismatches),
            diagnostics=tuple(extra_diags),
            isolation_mode=iso_mode,
            production_grade_immutability=prod_imm,
        )

    persist_res = _persist_verify_audit_durable(
        workspace=workspace,
        evidence_id=eid,
        actor=actor,
        action=action,
        new_status=new_status,
        verified_at=verified_at,
        details=audit_details,
        trusted_pubkey=trusted_pubkey,
        trust_store=effective_store,
        expected_acquired_sha256=auth_acq_sha256,
        expected_acquired_blake2b=auth_acq_blake2b,
        expected_readable_extents_sha256=auth_v1_sha256,
        expected_bad_sector_count=auth_bad_count,
        expected_segment_count=auth_seg_count,
        audit_hooks=_audit_hooks,
    )
    extra_diags.extend(persist_res.diagnostics)

    if persist_res.immutable_baseline_corrupted:
        merged_mismatches: list[dict[str, str]] = list(canonical_mismatches)
        for imm_m in persist_res.immutable_mismatches:
            if imm_m not in merged_mismatches:
                merged_mismatches.append(imm_m)
        final_imm_mismatches = (
            tuple(canonicalize_verify_mismatches(merged_mismatches)) if merged_mismatches else ()
        )
        return E01VerificationReport(
            evidence_id=eid,
            image_path=str(expected_ev_dir),
            passed=False,
            outcome=E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED,
            audit_persistence=persist_res.persistence,
            verification_status=cur_status,
            verified_at=verified_at,
            custody_seq=None,
            custody_mutated=False,
            tamper_recorded_in_custody=False,
            authenticated_custody=True,
            concurrent_evidence_mutation_detected=concurrent_mut,
            expected_size_bytes=auth_media_size,
            actual_size_bytes=actual_size,
            expected_sha256=auth_acq_sha256,
            actual_sha256=actual_sha256,
            expected_blake2b=auth_acq_blake2b,
            actual_blake2b=actual_blake2b,
            expected_readable_extents_sha256=auth_v1_sha256,
            actual_readable_extents_sha256=actual_v1_sha256,
            expected_bad_sector_count=auth_bad_count,
            actual_bad_sector_count=actual_bad_count,
            segment_count=auth_seg_count,
            mismatches=final_imm_mismatches,
            diagnostics=tuple(extra_diags),
            isolation_mode=iso_mode,
            production_grade_immutability=prod_imm,
        )

    if persist_res.persistence == AuditPersistenceOutcome.CONFIRMED_COMMITTED:
        return E01VerificationReport(
            evidence_id=eid,
            image_path=str(expected_ev_dir),
            passed=passed_flag,
            outcome=intended_outcome,
            audit_persistence=AuditPersistenceOutcome.CONFIRMED_COMMITTED,
            verification_status=new_status,
            verified_at=verified_at,
            custody_seq=persist_res.custody_seq,
            custody_mutated=True,
            tamper_recorded_in_custody=(intended_outcome == E01VerifyOutcome.TAMPER_DETECTED),
            authenticated_custody=True,
            concurrent_evidence_mutation_detected=concurrent_mut,
            expected_size_bytes=auth_media_size,
            actual_size_bytes=actual_size,
            expected_sha256=auth_acq_sha256,
            actual_sha256=actual_sha256,
            expected_blake2b=auth_acq_blake2b,
            actual_blake2b=actual_blake2b,
            expected_readable_extents_sha256=auth_v1_sha256,
            actual_readable_extents_sha256=actual_v1_sha256,
            expected_bad_sector_count=auth_bad_count,
            actual_bad_sector_count=actual_bad_count,
            segment_count=auth_seg_count,
            mismatches=tuple(canonical_mismatches),
            diagnostics=tuple(extra_diags),
            isolation_mode=iso_mode,
            production_grade_immutability=prod_imm,
        )

    if persist_res.persistence in (
        AuditPersistenceOutcome.NO_WRITE_ATTEMPTED,
        AuditPersistenceOutcome.CONFIRMED_ROLLED_BACK,
    ):
        return E01VerificationReport(
            evidence_id=eid,
            image_path=str(expected_ev_dir),
            passed=False,
            outcome=E01VerifyOutcome.OPERATIONAL_ERROR,
            audit_persistence=persist_res.persistence,
            verification_status=cur_status,
            verified_at=verified_at,
            custody_seq=None,
            custody_mutated=False,
            tamper_recorded_in_custody=False,
            authenticated_custody=True,
            concurrent_evidence_mutation_detected=concurrent_mut,
            expected_size_bytes=auth_media_size,
            actual_size_bytes=actual_size,
            expected_sha256=auth_acq_sha256,
            actual_sha256=actual_sha256,
            expected_blake2b=auth_acq_blake2b,
            actual_blake2b=actual_blake2b,
            expected_readable_extents_sha256=auth_v1_sha256,
            actual_readable_extents_sha256=actual_v1_sha256,
            expected_bad_sector_count=auth_bad_count,
            actual_bad_sector_count=actual_bad_count,
            segment_count=auth_seg_count,
            mismatches=tuple(canonical_mismatches),
            diagnostics=tuple(extra_diags),
            isolation_mode=iso_mode,
            production_grade_immutability=prod_imm,
        )

    # INDETERMINATE_AUDIT_COMMIT (exit 7, zero further DB writes)
    return E01VerificationReport(
        evidence_id=eid,
        image_path=str(expected_ev_dir),
        passed=False,
        outcome=E01VerifyOutcome.INDETERMINATE_RECOVERY_REQUIRED,
        audit_persistence=AuditPersistenceOutcome.INDETERMINATE_AUDIT_COMMIT,
        verification_status=cur_status,
        verified_at=verified_at,
        custody_seq=None,
        custody_mutated=False,
        tamper_recorded_in_custody=False,
        authenticated_custody=True,
        concurrent_evidence_mutation_detected=concurrent_mut,
        expected_size_bytes=auth_media_size,
        actual_size_bytes=actual_size,
        expected_sha256=auth_acq_sha256,
        actual_sha256=actual_sha256,
        expected_blake2b=auth_acq_blake2b,
        actual_blake2b=actual_blake2b,
        expected_readable_extents_sha256=auth_v1_sha256,
        actual_readable_extents_sha256=actual_v1_sha256,
        expected_bad_sector_count=auth_bad_count,
        actual_bad_sector_count=actual_bad_count,
        segment_count=auth_seg_count,
        mismatches=tuple(canonical_mismatches),
        diagnostics=tuple(extra_diags),
        isolation_mode=iso_mode,
        production_grade_immutability=prod_imm,
    )
