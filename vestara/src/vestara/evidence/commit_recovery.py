# SPDX-License-Identifier: GPL-3.0-or-later
"""Commit recovery state machine, Barrier 5 SQLite commit, and reconciliation (Phase 3c).

Implements the standalone commit-durability and crash-recovery state machine specified in
VESTARA OS v0.2.0 Phase 3c (Revision 7):
- Step 4 durable acquisition-start checkpoint (`record_acquisition_started`).
- Under-lock custody head pre-computation and domain-separated canonical manifest digest
  binding (`compute_evidence_manifest_sha256`, `E1`/`E2`) over all 33 `evidence_items`
  columns and all 9 columns of every `evidence_segments` row.
- Atomic pre-Barrier-5 publication and permanent retention of
  `evidence/<id>.e01.COMMIT_INTENT.json` (`C1`/`D1`/`B6`).
- Barrier 5 single-transaction SQLite commit (`isolation_level=None`, verified
  `PRAGMA synchronous = FULL`, `BEGIN IMMEDIATE`, inside-transaction `CustodyHeadDriftError`
  guard, runtime `conn.in_transaction` assertions across `CustodyChain`, unconditional
  connection disposal on ambiguous commit, and `PRAGMA wal_checkpoint(TRUNCATE)` tuple check).
- Fresh `mode=ro` exact reconciliation (`reconcile_commit_state`) comparing all 33
  `evidence_items` columns, all 9 columns of `1..N` `evidence_segments`, all 8 columns of
  `custody_journal`, authenticated `evidence_manifest_sha256`, independent hash-chain &
  trusted Ed25519 checkpoint verification, strict UTC enforcement (`B2`), and on-disk
  `evidence/<id>.e01/` revalidation (`B6`).
- Complete 7-source serialized idempotent recovery (`recover_interrupted_acquisitions`)
  enforcing Section 3.4's exhaustive 16-row artifact/intent/database matrix (`B3`/`B4`/`C2`).

Scope & threat-boundary honesty:
- `CommitOutcome.COMMITTED` represents a successful commit-state reconciliation confirming
  that durable intent, all 33 evidence fields, all 9xN segment rows, the 8-column custody
  entry, the authenticated `evidence_manifest_sha256`, the trusted Ed25519 checkpoint, and
  the on-disk `evidence/<id>.e01/` directory structure, regular-file types, and byte sizes
  are consistent with a completed Barrier 5 commit.
- With default `verify_segment_digests=False`, `COMMITTED` does NOT guarantee that every
  segment file's raw bytes were re-hashed during routine recovery. Enabling
  `verify_segment_digests=True` hashes the bytes observed through the opened file
  descriptors (`hash_fd`), which checks observed descriptor contents but does NOT protect
  against a concurrent privileged (`T4`) external writer modifying files during verification.
  Full forensic E01 media/container verification belongs to Phase 4.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import errno
import json
import os
from pathlib import Path
import re
import sqlite3
import stat as stat_mod
from typing import Any, Callable, Sequence

if os.name == "posix":
    import fcntl
else:  # pragma: no cover - Windows host compatibility only
    fcntl = None  # type: ignore[assignment]

from vestara.common.ed25519 import SigningKeyPair, TrustedKeyStore
from vestara.common.hashing import canonical_json_bytes, hash_fd
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import (
    CustodyChain,
    CustodyEntry,
    GENESIS_PREV_HASH,
    STATUS_VALID_AND_TRUSTED,
    compute_entry_hash,
)
from vestara.evidence.durability import (
    ALL_8_CUSTODY_JOURNAL_KEYS,
    ALL_9_EVIDENCE_SEGMENTS_COLUMNS,
    ALL_33_EVIDENCE_ITEMS_COLUMNS,
    COMMITTED_CUSTODY_ACTIONS,
    COMMITTED_VERIFICATION_STATUSES,
    EVIDENCE_MANIFEST_DIGEST_DOMAIN,
    FAILURE_CUSTODY_ACTIONS,
    MARKER_SCHEMA_VERSION,
    MARKER_TYPE_COMMIT_INTENT,
    MARKER_TYPE_INDETERMINATE,
    MARKER_TYPE_PENDING_DB_RECORD,
    PROVENANCE_ACQUISITION_SIGNED,
    CaseLifecycleLock,
    CaseLockError,
    DurabilityError,
    MarkerConflictError,
    MarkerFormatError,
    PromotionConflictError,
    UnsafeEvidencePathError,
    _check_windows_non_symlink_dir,
    cleanup_stale_marker_temps,
    commit_intent_filename,
    compute_evidence_manifest_sha256,
    final_dir_name,
    indeterminate_marker_filename,
    is_hex64,
    is_strict_int,
    is_valid_quarantine_relpath,
    list_evidence_dir_safe,
    markers_agree_on_expected_manifest,
    open_evidence_dir_anchored_posix,
    parse_evidence_dir_entry,
    parse_strict_json,
    pending_db_record_filename,
    promote_staging_directory_durable,
    quarantine_evidence_directory,
    read_durable_marker,
    staging_dir_name,
    unlink_durable_marker,
    validate_commit_intent_marker,
    validate_evidence_id,
    validate_expected_custody_entry,
    validate_expected_evidence_fields,
    validate_expected_segments,
    validate_iso_utc,
    validate_safe_segment_filename,
    verify_evidence_dir_anchor_posix,
    write_atomic_durable_marker,
)

ACTION_ACQUISITION_STARTED = "EVIDENCE_ACQUISITION_STARTED"
ACTION_ACQUIRED = "EVIDENCE_ACQUIRED"
ACTION_ACQUIRED_WITH_READ_ERRORS = "EVIDENCE_ACQUIRED_WITH_READ_ERRORS"
ACTION_INTERRUPTED = "EVIDENCE_ACQUISITION_INTERRUPTED"
ACTION_FAILED = "EVIDENCE_ACQUISITION_FAILED"

ACTION_VERIFY_PASS = "EVIDENCE_VERIFY_PASS"
ACTION_VERIFY_PASS_WITH_READ_ERRORS = "EVIDENCE_VERIFY_PASS_WITH_READ_ERRORS"
ACTION_VERIFY_TAMPER_DETECTED = "EVIDENCE_VERIFY_TAMPER_DETECTED"

POST_VERIFY_CUSTODY_ACTIONS: frozenset[str] = frozenset(
    {
        ACTION_VERIFY_PASS,
        ACTION_VERIFY_PASS_WITH_READ_ERRORS,
        ACTION_VERIFY_TAMPER_DETECTED,
    }
)

VERIFY_AUDIT_SCHEMA_VERSION = "vestara.e01.verify.v1"

ALLOWED_VERIFY_MISMATCH_CATEGORIES: frozenset[str] = frozenset(
    {
        "SQLITE_CUSTODY_MISMATCH",
        "SEGMENT_MISSING_OR_UNSAFE",
        "SEGMENT_PRE_PARSE_HASH_MISMATCH",
        "CONTAINER_PARSE_OR_STREAM_MISMATCH",
        "CONCURRENT_EVIDENCE_MUTATION",
    }
)

EXPECTED_VERIFY_MISMATCH_KEYS: frozenset[str] = frozenset(
    {"category", "subject", "detail"}
)

EXPECTED_VERIFY_V1_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "evidence_id",
        "verified_at",
        "authenticated_custody",
        "expected_acquired_stream_sha256",
        "expected_acquired_stream_blake2b",
        "expected_readable_extents_sha256",
        "expected_bad_sector_count",
        "segment_count",
        "concurrent_evidence_mutation_detected",
        "passed",
        "verification_status",
        "mismatches",
    }
)

_VERIFY_ACTION_TO_STATUS: dict[str, str] = {
    ACTION_VERIFY_PASS: "VERIFIED_OK",
    ACTION_VERIFY_PASS_WITH_READ_ERRORS: "VERIFIED_WITH_READ_ERRORS",
    ACTION_VERIFY_TAMPER_DETECTED: "TAMPER_DETECTED",
}

DEFAULT_BUSY_TIMEOUT_MS = 5000

_RESERVED_CUSTODY_DETAIL_KEYS: frozenset[str] = frozenset(
    {
        "evidence_manifest_domain",
        "evidence_manifest_sha256",
        "size_bytes",
        "segment_count",
        "total_container_bytes",
        "bad_sector_count",
        "acquired_stream_sha256",
        "acquired_stream_blake2b",
        "source_stream_sha256",
        "source_stream_blake2b",
        "readable_extents_sha256",
        "read_error_assurance",
        "container_relpath",
        "segments",
    }
)


# ---------------------------------------------------------------------------
# Exceptions & Enums
# ---------------------------------------------------------------------------


class CommitRecoveryError(RuntimeError):
    """Base error for Phase 3c commit-recovery operations."""


class CustodyHeadDriftError(CommitRecoveryError):
    """Raised when Barrier 5 detects custody_journal head drift inside BEGIN IMMEDIATE (`E1`)."""


class InconsistentRecoveryStateError(CommitRecoveryError):
    """Raised when DB, markers, or directories violate fail-closed consistency invariants (`R7`/`B3`/`B4`)."""


class CommitOutcome(str, Enum):
    """Three-valued outcome of commit execution or read-only reconciliation."""

    COMMITTED = "COMMITTED"
    NOT_COMMITTED = "NOT_COMMITTED"
    INDETERMINATE = "INDETERMINATE"


class RecoveryAction(str, Enum):
    """Discrete action taken by `recover_interrupted_acquisitions()` for one `evidence_id`."""

    NO_ACTION_NEEDED = "NO_ACTION_NEEDED"
    RECONCILED_COMMITTED = "RECONCILED_COMMITTED"
    RECORDED_INTERRUPTED_NO_ARTIFACT = "RECORDED_INTERRUPTED_NO_ARTIFACT"
    QUARANTINED_AND_RECORDED = "QUARANTINED_AND_RECORDED"
    QUARANTINED_PENDING_DB = "QUARANTINED_PENDING_DB"
    RECORDED_PENDING_QUARANTINE = "RECORDED_PENDING_QUARANTINE"
    CLEANED_STALE_POST_FAILURE_MARKERS = "CLEANED_STALE_POST_FAILURE_MARKERS"
    PRESERVED_INDETERMINATE = "PRESERVED_INDETERMINATE"


# ---------------------------------------------------------------------------
# Payload & Result Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SegmentCommitSpec:
    """Complete 9-column specification for one committed `evidence_segments` row (Table B)."""

    evidence_id: str
    segment_index: int
    segment_filename: str
    segment_relpath: str
    size_bytes: int
    sha256: str
    blake2b: str
    provenance_source: str = PROVENANCE_ACQUISITION_SIGNED
    verification_status: str = "VERIFIED_AT_ACQUISITION"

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
class EvidenceCommitPayload:
    """Complete 33-column `evidence_items` + 9xN `evidence_segments` + custody payload (`B1`/`E1`/`E2`)."""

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
    started_at: str | None
    completed_at: str | None
    acquisition_tool: str
    kernel_release: str
    source_metadata_json: str
    verified_at: str
    verification_status: str
    image_format: str
    container_relpath: str
    compression_level: str
    segment_count: int
    total_container_bytes: int
    acquisition_tool_version: str
    error_policy: str
    source_stream_sha256: str | None
    source_stream_blake2b: str | None
    acquired_stream_sha256: str
    acquired_stream_blake2b: str
    readable_extents_sha256: str | None
    read_error_assurance: str
    bad_sector_count: int
    bad_sector_ranges_json: str
    e01_metadata_json: str
    segments: tuple[SegmentCommitSpec, ...]
    actor: str
    custody_timestamp: str | None = None
    extra_custody_details: dict[str, Any] = field(default_factory=dict)

    def to_evidence_fields_dict(self) -> dict[str, Any]:
        """Return exact 33-key `evidence_items` dict matching Table A."""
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
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "acquisition_tool": self.acquisition_tool,
            "kernel_release": self.kernel_release,
            "source_metadata_json": self.source_metadata_json,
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

    def to_segments_list(self) -> list[dict[str, Any]]:
        """Return ordered list of exact 9-key segment dicts matching Table B."""
        return [seg.to_dict() for seg in self.segments]

    def build_custody_details(self) -> dict[str, Any]:
        """Build canonical `custody_journal.details` embedding `evidence_manifest_sha256` (`E2`)."""
        ev_fields = self.to_evidence_fields_dict()
        seg_list = self.to_segments_list()
        validate_expected_evidence_fields(ev_fields, expected_evidence_id=self.evidence_id, committed=True)
        validate_expected_segments(seg_list, expected_evidence_fields=ev_fields)

        manifest_sha256 = compute_evidence_manifest_sha256(ev_fields, seg_list)
        details: dict[str, Any] = {}
        for k, v in self.extra_custody_details.items():
            if k in _RESERVED_CUSTODY_DETAIL_KEYS:
                raise MarkerFormatError(f"extra_custody_details must not override reserved key {k!r}")
            details[k] = v

        details.update(
            {
                "evidence_manifest_domain": EVIDENCE_MANIFEST_DIGEST_DOMAIN,
                "evidence_manifest_sha256": manifest_sha256,
                "size_bytes": self.size_bytes,
                "segment_count": self.segment_count,
                "total_container_bytes": self.total_container_bytes,
                "bad_sector_count": self.bad_sector_count,
                "acquired_stream_sha256": self.acquired_stream_sha256,
                "acquired_stream_blake2b": self.acquired_stream_blake2b,
                "source_stream_sha256": self.source_stream_sha256,
                "source_stream_blake2b": self.source_stream_blake2b,
                "readable_extents_sha256": self.readable_extents_sha256,
                "read_error_assurance": self.read_error_assurance,
                "container_relpath": self.container_relpath,
                "segments": seg_list,
            }
        )
        return details


@dataclass(frozen=True)
class ReconciliationResult:
    """Result of fresh `mode=ro` reconciliation for one `evidence_id`."""

    evidence_id: str
    outcome: CommitOutcome
    reason: str
    error_code: str | None = None
    segment_digests_verified: bool = False
    commit_intent: dict[str, Any] | None = None
    indeterminate_marker: dict[str, Any] | None = None


@dataclass(frozen=True)
class CommitResult:
    """Result of `commit_evidence_durable()`."""

    evidence_id: str
    outcome: CommitOutcome
    reason: str
    commit_intent_relpath: str | None = None
    indeterminate_marker_relpath: str | None = None
    quarantined_relpath: str | None = None
    pending_db_marker_relpath: str | None = None
    wal_checkpoint_warning: str | None = None
    custody_entry: CustodyEntry | None = None


@dataclass(frozen=True)
class RecoveryItemResult:
    """Per-candidate result produced by `recover_interrupted_acquisitions()`."""

    evidence_id: str
    outcome: CommitOutcome
    action: RecoveryAction
    reason: str
    error_code: str | None = None
    error_type: str | None = None
    quarantined_relpaths: tuple[str, ...] = ()
    segment_digests_verified: bool = False


@dataclass(frozen=True)
class RecoveryReport:
    """Aggregate report returned by `recover_interrupted_acquisitions()`."""

    case_dir: str
    cleaned_temp_markers: tuple[str, ...]
    items: tuple[RecoveryItemResult, ...]

    def by_evidence_id(self, evidence_id: str) -> RecoveryItemResult | None:
        for item in self.items:
            if item.evidence_id == evidence_id:
                return item
        return None


def canonicalize_verify_mismatches(
    mismatches: Sequence[dict[str, str]],
) -> list[dict[str, str]]:
    """Validate, deduplicate, and canonically sort `EVIDENCE_VERIFY_TAMPER_DETECTED` mismatches."""
    seen: set[tuple[str, str, str]] = set()
    normalized: list[tuple[str, str, str]] = []
    for idx, item in enumerate(mismatches):
        if not isinstance(item, dict):
            raise MarkerFormatError(f"mismatches[{idx}] must be a JSON object")
        if set(item.keys()) != EXPECTED_VERIFY_MISMATCH_KEYS:
            raise MarkerFormatError(
                f"mismatches[{idx}] keys must be exact {sorted(EXPECTED_VERIFY_MISMATCH_KEYS)}"
            )
        cat = item["category"]
        subj = item["subject"]
        det = item["detail"]
        if type(cat) is not str or cat not in ALLOWED_VERIFY_MISMATCH_CATEGORIES:
            raise MarkerFormatError(f"mismatches[{idx}].category invalid: {cat!r}")
        if type(subj) is not str or not subj.strip():
            raise MarkerFormatError(f"mismatches[{idx}].subject must be a non-empty string")
        if type(det) is not str or not det.strip():
            raise MarkerFormatError(f"mismatches[{idx}].detail must be a non-empty string")
        key = (cat, subj, det)
        if key not in seen:
            seen.add(key)
            normalized.append(key)
    normalized.sort()
    return [
        {"category": cat, "subject": subj, "detail": det}
        for cat, subj, det in normalized
    ]


def validate_verify_custody_details(
    details: Any,
    *,
    action: str,
    expected_evidence_id: str,
    expected_timestamp: str,
    expected_acquired_stream_sha256: str,
    expected_acquired_stream_blake2b: str,
    expected_readable_extents_sha256: str | None,
    expected_bad_sector_count: int,
    expected_segment_count: int,
) -> dict[str, Any]:
    """Strictly validate conditional `vestara.e01.verify.v1` custody `details` (closed schema)."""
    if action not in POST_VERIFY_CUSTODY_ACTIONS:
        raise MarkerFormatError(f"Unsupported post-verify custody action: {action!r}")
    if not isinstance(details, dict):
        raise MarkerFormatError("Post-verify custody details must be a JSON object")

    actual_keys = set(details.keys())
    if actual_keys != EXPECTED_VERIFY_V1_TOP_LEVEL_KEYS:
        extra = sorted(actual_keys - EXPECTED_VERIFY_V1_TOP_LEVEL_KEYS)
        missing = sorted(EXPECTED_VERIFY_V1_TOP_LEVEL_KEYS - actual_keys)
        raise MarkerFormatError(
            f"Post-verify details top-level key mismatch: missing={missing}, extra={extra}"
        )

    if details["schema_version"] != VERIFY_AUDIT_SCHEMA_VERSION:
        raise MarkerFormatError(
            f"Unsupported verify schema_version: {details['schema_version']!r}"
        )
    if details["evidence_id"] != expected_evidence_id:
        raise MarkerFormatError(
            f"verify details.evidence_id ({details['evidence_id']!r}) != {expected_evidence_id!r}"
        )
    verified_at = validate_iso_utc(details["verified_at"], field_name="details.verified_at")
    if verified_at != expected_timestamp:
        raise MarkerFormatError(
            f"verify details.verified_at ({verified_at!r}) != custody timestamp ({expected_timestamp!r})"
        )
    if details["authenticated_custody"] is not True:
        raise MarkerFormatError("verify details.authenticated_custody must be strict True")

    if details["expected_acquired_stream_sha256"] != expected_acquired_stream_sha256:
        raise MarkerFormatError("verify details.expected_acquired_stream_sha256 mismatch")
    if details["expected_acquired_stream_blake2b"] != expected_acquired_stream_blake2b:
        raise MarkerFormatError("verify details.expected_acquired_stream_blake2b mismatch")
    if details["expected_readable_extents_sha256"] != expected_readable_extents_sha256:
        raise MarkerFormatError("verify details.expected_readable_extents_sha256 mismatch")
    if not is_strict_int(details["expected_bad_sector_count"]) or (
        details["expected_bad_sector_count"] != expected_bad_sector_count
    ):
        raise MarkerFormatError("verify details.expected_bad_sector_count mismatch")
    if not is_strict_int(details["segment_count"]) or (
        details["segment_count"] != expected_segment_count
    ):
        raise MarkerFormatError("verify details.segment_count mismatch")

    passed = details["passed"]
    vstatus = details["verification_status"]
    mut_detected = details["concurrent_evidence_mutation_detected"]
    mismatches = details["mismatches"]
    if type(passed) is not bool:
        raise MarkerFormatError("verify details.passed must be a strict bool")
    if type(mut_detected) is not bool:
        raise MarkerFormatError(
            "verify details.concurrent_evidence_mutation_detected must be a strict bool"
        )
    if type(vstatus) is not str or vstatus != _VERIFY_ACTION_TO_STATUS[action]:
        raise MarkerFormatError(
            f"verify details.verification_status ({vstatus!r}) disagrees with action {action!r}"
        )
    if not isinstance(mismatches, list):
        raise MarkerFormatError("verify details.mismatches must be a list")

    if action == ACTION_VERIFY_PASS:
        if passed is not True:
            raise MarkerFormatError("EVIDENCE_VERIFY_PASS requires passed=True")
        if expected_bad_sector_count != 0:
            raise MarkerFormatError(
                "EVIDENCE_VERIFY_PASS (VERIFIED_OK) is forbidden when bad_sector_count > 0"
            )
        if mut_detected is not False:
            raise MarkerFormatError(
                "EVIDENCE_VERIFY_PASS forbids concurrent_evidence_mutation_detected=True"
            )
        if len(mismatches) != 0:
            raise MarkerFormatError("EVIDENCE_VERIFY_PASS requires empty mismatches list")
    elif action == ACTION_VERIFY_PASS_WITH_READ_ERRORS:
        if passed is not True:
            raise MarkerFormatError("EVIDENCE_VERIFY_PASS_WITH_READ_ERRORS requires passed=True")
        if expected_bad_sector_count <= 0:
            raise MarkerFormatError(
                "EVIDENCE_VERIFY_PASS_WITH_READ_ERRORS requires bad_sector_count > 0"
            )
        if mut_detected is not False:
            raise MarkerFormatError(
                "EVIDENCE_VERIFY_PASS_WITH_READ_ERRORS forbids concurrent_evidence_mutation_detected=True"
            )
        if len(mismatches) != 0:
            raise MarkerFormatError(
                "EVIDENCE_VERIFY_PASS_WITH_READ_ERRORS requires empty mismatches list"
            )
    else:  # ACTION_VERIFY_TAMPER_DETECTED
        if passed is not False:
            raise MarkerFormatError("EVIDENCE_VERIFY_TAMPER_DETECTED requires passed=False")
        if len(mismatches) < 1:
            raise MarkerFormatError(
                "EVIDENCE_VERIFY_TAMPER_DETECTED requires at least one structured mismatch"
            )
        seen_tuples: list[tuple[str, str, str]] = []
        has_mut_cat = False
        for idx, item in enumerate(mismatches):
            if not isinstance(item, dict):
                raise MarkerFormatError(f"mismatches[{idx}] must be a JSON object")
            if set(item.keys()) != EXPECTED_VERIFY_MISMATCH_KEYS:
                raise MarkerFormatError(
                    f"mismatches[{idx}] keys must be exact {sorted(EXPECTED_VERIFY_MISMATCH_KEYS)}"
                )
            cat = item["category"]
            subj = item["subject"]
            det = item["detail"]
            if type(cat) is not str or cat not in ALLOWED_VERIFY_MISMATCH_CATEGORIES:
                raise MarkerFormatError(f"mismatches[{idx}].category invalid: {cat!r}")
            if type(subj) is not str or not subj.strip():
                raise MarkerFormatError(f"mismatches[{idx}].subject must be a non-empty string")
            if type(det) is not str or not det.strip():
                raise MarkerFormatError(f"mismatches[{idx}].detail must be a non-empty string")
            if cat == "CONCURRENT_EVIDENCE_MUTATION":
                has_mut_cat = True
            seen_tuples.append((cat, subj, det))
        if len(set(seen_tuples)) != len(seen_tuples):
            raise MarkerFormatError("verify details.mismatches contains duplicate entries")
        if seen_tuples != sorted(seen_tuples):
            raise MarkerFormatError(
                "verify details.mismatches is not in canonical sorted order"
            )
        if mut_detected and not has_mut_cat:
            raise MarkerFormatError(
                "concurrent_evidence_mutation_detected=True requires a CONCURRENT_EVIDENCE_MUTATION mismatch"
            )

    return details


# ---------------------------------------------------------------------------
# Intent Manifest Builder (E1, E2)
# ---------------------------------------------------------------------------


def build_commit_intent_manifest(
    payload: EvidenceCommitPayload,
    *,
    seq: int,
    prev_hash: str,
    created_at_utc: str | None = None,
) -> dict[str, Any]:
    """Construct and strictly validate a complete `COMMIT_INTENT` manifest (`B1`, `B2`, `E1`, `E2`)."""
    eid = validate_evidence_id(payload.evidence_id)
    ev_fields = validate_expected_evidence_fields(
        payload.to_evidence_fields_dict(),
        expected_evidence_id=eid,
        committed=True,
    )
    seg_list = validate_expected_segments(
        payload.to_segments_list(),
        expected_evidence_fields=ev_fields,
    )
    details = payload.build_custody_details()
    custody_ts = payload.custody_timestamp if payload.custody_timestamp is not None else utc_now_iso()
    validate_iso_utc(custody_ts, field_name="custody_timestamp")
    created_ts = created_at_utc if created_at_utc is not None else utc_now_iso()
    validate_iso_utc(created_ts, field_name="created_at_utc")

    action = (
        ACTION_ACQUIRED
        if payload.bad_sector_count == 0
        else ACTION_ACQUIRED_WITH_READ_ERRORS
    )
    entry_hash = compute_entry_hash(
        seq=seq,
        timestamp=custody_ts,
        actor=payload.actor,
        action=action,
        evidence_id=eid,
        details=details,
        prev_hash=prev_hash,
    )
    expected_custody_entry = {
        "seq": seq,
        "timestamp": custody_ts,
        "actor": payload.actor,
        "action": action,
        "evidence_id": eid,
        "details": details,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }
    manifest = {
        "schema_version": MARKER_SCHEMA_VERSION,
        "marker_type": MARKER_TYPE_COMMIT_INTENT,
        "evidence_id": eid,
        "created_at_utc": created_ts,
        "evidence_dir_relpath": f"evidence/{eid}.e01",
        "expected_evidence_fields": ev_fields,
        "expected_segments": seg_list,
        "expected_custody_entry": expected_custody_entry,
    }
    return validate_commit_intent_marker(manifest, expected_evidence_id=eid)


def build_indeterminate_marker_payload(
    commit_intent: dict[str, Any],
    *,
    commit_error: str,
    reconciliation_error: str,
    created_at_utc: str | None = None,
) -> dict[str, Any]:
    """Build the supplemental `INDETERMINATE_RECONCILIATION_REQUIRED` payload from `COMMIT_INTENT` (`D2`)."""
    validated_intent = validate_commit_intent_marker(commit_intent)
    created_ts = created_at_utc if created_at_utc is not None else utc_now_iso()
    validate_iso_utc(created_ts, field_name="created_at_utc")
    return {
        "schema_version": MARKER_SCHEMA_VERSION,
        "marker_type": MARKER_TYPE_INDETERMINATE,
        "evidence_id": validated_intent["evidence_id"],
        "created_at_utc": created_ts,
        "evidence_dir_relpath": validated_intent["evidence_dir_relpath"],
        "expected_evidence_fields": validated_intent["expected_evidence_fields"],
        "expected_segments": validated_intent["expected_segments"],
        "expected_custody_entry": validated_intent["expected_custody_entry"],
        "state": "INDETERMINATE",
        "commit_error": commit_error or "Ambiguous commit error",
        "reconciliation_error": reconciliation_error or "Reconciliation returned INDETERMINATE",
    }


# ---------------------------------------------------------------------------
# SQLite Connection Helpers (R6)
# ---------------------------------------------------------------------------


def _open_durable_rw_connection(
    db_path: Path,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> sqlite3.Connection:
    """Open an explicit-transaction RW SQLite connection with verified `PRAGMA synchronous = FULL`."""
    if not db_path.is_file():
        raise CommitRecoveryError(f"Case database does not exist: {db_path}")
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")

        sync_row = conn.execute("PRAGMA synchronous;").fetchone()
        fk_row = conn.execute("PRAGMA foreign_keys;").fetchone()
        if sync_row is None or int(sync_row[0]) != 2:
            raise CommitRecoveryError(
                f"Failed to enforce PRAGMA synchronous = FULL (2); observed {sync_row[0] if sync_row else None!r}"
            )
        if fk_row is None or int(fk_row[0]) != 1:
            raise CommitRecoveryError(
                f"Failed to enforce PRAGMA foreign_keys = ON (1); observed {fk_row[0] if fk_row else None!r}"
            )
        return conn
    except Exception:
        conn.close()
        raise


def _open_readonly_connection(
    db_path: Path,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> sqlite3.Connection:
    """Open a fresh `mode=ro` SQLite connection for independent reconciliation."""
    if not db_path.is_file():
        raise CommitRecoveryError(f"Case database does not exist: {db_path}")
    uri = db_path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        return conn
    except Exception:
        conn.close()
        raise


def _get_custody_head(conn: sqlite3.Connection) -> tuple[int, str]:
    """Return `(next_seq, prev_hash)` from the current `custody_journal` head."""
    row = conn.execute(
        "SELECT seq, entry_hash FROM custody_journal ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return (1, GENESIS_PREV_HASH)
    return (int(row["seq"]) + 1, str(row["entry_hash"]))


def _has_open_start_entry(conn: sqlite3.Connection, evidence_id: str) -> bool:
    """Return True iff `evidence_id` has `EVIDENCE_ACQUISITION_STARTED` and zero terminal entries."""
    rows = conn.execute(
        "SELECT action FROM custody_journal WHERE evidence_id = ? ORDER BY seq ASC",
        (evidence_id,),
    ).fetchall()
    actions = [str(r["action"]) for r in rows]
    has_start = ACTION_ACQUISITION_STARTED in actions
    has_terminal = any(a in COMMITTED_CUSTODY_ACTIONS or a in FAILURE_CUSTODY_ACTIONS for a in actions)
    return has_start and not has_terminal


# ---------------------------------------------------------------------------
# Step 4 Durable Start Checkpoint
# ---------------------------------------------------------------------------


def record_acquisition_started(
    case_dir: Path | str,
    evidence_id: str,
    *,
    actor: str,
    keypair: SigningKeyPair,
    details: dict[str, Any] | None = None,
    timestamp: str | None = None,
    lock: CaseLifecycleLock | None = None,
) -> CustodyEntry:
    """Durably commit Step 4 (`EVIDENCE_ACQUISITION_STARTED` + Ed25519 checkpoint) under lock."""
    eid = validate_evidence_id(evidence_id)
    if type(actor) is not str or not actor:
        raise ValueError("actor must be a non-empty string")
    ts = timestamp if timestamp is not None else utc_now_iso()
    validate_iso_utc(ts, field_name="timestamp")

    cdir = Path(case_dir).resolve()
    db_path = cdir / "case.sqlite"
    details_obj = dict(details) if details is not None else {}

    def _run() -> CustodyEntry:
        conn = _open_durable_rw_connection(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            assert conn.in_transaction, "Expected active SQLite transaction after BEGIN IMMEDIATE"

            existing_item = conn.execute(
                "SELECT evidence_id FROM evidence_items WHERE evidence_id = ?",
                (eid,),
            ).fetchone()
            if existing_item is not None:
                raise CommitRecoveryError(f"evidence_items already contains {eid!r}")
            existing_custody = conn.execute(
                "SELECT seq FROM custody_journal WHERE evidence_id = ? LIMIT 1",
                (eid,),
            ).fetchone()
            if existing_custody is not None:
                raise CommitRecoveryError(f"custody_journal already contains entries for {eid!r}")

            custody = CustodyChain(conn)
            entry = custody.append_entry(
                actor=actor,
                action=ACTION_ACQUISITION_STARTED,
                evidence_id=eid,
                details=details_obj,
                timestamp=ts,
            )
            assert conn.in_transaction, "CustodyChain.append_entry unexpectedly altered transaction state"
            custody.create_checkpoint(keypair, timestamp=ts)
            assert conn.in_transaction, "CustodyChain.create_checkpoint unexpectedly altered transaction state"
            conn.execute("COMMIT;")
            return entry
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()

    if lock is not None:
        lock.assert_held_for(cdir)
        return _run()
    with CaseLifecycleLock(cdir):
        return _run()


# ---------------------------------------------------------------------------
# On-Disk Final Evidence Directory Revalidation (B6, Clarification C)
# ---------------------------------------------------------------------------


def _revalidate_on_disk_final_dir(
    evidence_dir: Path,
    evidence_id: str,
    expected_segments: list[dict[str, Any]],
    *,
    verify_segment_digests: bool = False,
) -> tuple[bool, str | None]:
    """Revalidate `evidence/<id>.e01/` against `expected_segments` (`B6`).

    - Always validates that `<id>.e01/` is a real non-symlink directory, its exact entry
      set equals `{seg["segment_filename"]}`, and every segment is a regular non-symlink
      file whose `fstat().st_size` equals `seg["size_bytes"]`.
    - When `verify_segment_digests=True`, additionally hashes the bytes observed through
      each already-open segment file descriptor (`hash_fd`) against `sha256` and `blake2b`.
      Note (Clarification C): this checks the bytes observed through the opened file
      descriptors and does NOT protect against a concurrent privileged (`T4`) writer
      modifying files during verification.
    """
    final_name = final_dir_name(evidence_id)
    expected_by_name = {seg["segment_filename"]: seg for seg in expected_segments}

    if os.name == "posix":
        case_dir_fd: int | None = None
        ev_fd: int | None = None
        final_fd: int | None = None
        try:
            try:
                case_dir_fd, ev_fd, _, ev_st = open_evidence_dir_anchored_posix(evidence_dir)
            except (UnsafeEvidencePathError, OSError) as exc:
                return (False, f"Cannot safely open evidence directory: {exc}")
            try:
                final_fd = os.open(
                    final_name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=ev_fd,
                )
                final_st = os.fstat(final_fd)
            except OSError as exc:
                return (False, f"Final evidence directory missing or unsafe ({final_name}): {exc}")

            if not stat_mod.S_ISDIR(final_st.st_mode) or final_st.st_dev != ev_st.st_dev:
                return (False, f"Final evidence directory {final_name} failed directory/device check")

            actual_entries = sorted(os.listdir(final_fd))
            if set(actual_entries) != set(expected_by_name.keys()):
                return (
                    False,
                    f"On-disk segment set ({actual_entries}) != expected ({sorted(expected_by_name.keys())})",
                )

            seg_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            for seg_name in actual_entries:
                exp_seg = expected_by_name[seg_name]
                seg_fd: int | None = None
                try:
                    try:
                        seg_fd = os.open(seg_name, seg_flags, dir_fd=final_fd)
                    except OSError as exc:
                        return (False, f"Cannot safely open segment {seg_name!r}: {exc}")
                    seg_st = os.fstat(seg_fd)
                    if not stat_mod.S_ISREG(seg_st.st_mode):
                        return (False, f"Segment {seg_name!r} is not a regular file")
                    if seg_st.st_size != exp_seg["size_bytes"]:
                        return (
                            False,
                            f"Segment {seg_name!r} on-disk size ({seg_st.st_size}) != expected ({exp_seg['size_bytes']})",
                        )
                    if verify_segment_digests:
                        hashes = hash_fd(seg_fd)
                        if (
                            hashes.size_bytes != exp_seg["size_bytes"]
                            or hashes.sha256 != exp_seg["sha256"]
                            or hashes.blake2b != exp_seg["blake2b"]
                        ):
                            return (
                                False,
                                f"Segment {seg_name!r} observed descriptor digest/size mismatch",
                            )
                finally:
                    if seg_fd is not None:
                        os.close(seg_fd)
            return (True, None)
        finally:
            if final_fd is not None:
                os.close(final_fd)
            if ev_fd is not None:
                os.close(ev_fd)
            if case_dir_fd is not None:
                os.close(case_dir_fd)

    # Windows developer-host compatibility path.
    try:
        ev_lst = os.lstat(evidence_dir)
    except OSError as exc:
        return (False, f"Evidence directory missing or unreadable ({evidence_dir}): {exc}")
    if stat_mod.S_ISLNK(ev_lst.st_mode) or not stat_mod.S_ISDIR(ev_lst.st_mode):
        return (False, f"Evidence directory {evidence_dir} is a symlink or non-directory")
    final_path = evidence_dir / final_name
    try:
        l_st = os.lstat(final_path)
    except OSError as exc:
        return (False, f"Final evidence directory missing or unreadable ({final_path}): {exc}")
    if stat_mod.S_ISLNK(l_st.st_mode) or not stat_mod.S_ISDIR(l_st.st_mode):
        return (False, f"Final evidence directory {final_path} is not a real directory")
    actual_entries = sorted(os.listdir(final_path))
    if set(actual_entries) != set(expected_by_name.keys()):
        return (
            False,
            f"On-disk segment set ({actual_entries}) != expected ({sorted(expected_by_name.keys())})",
        )
    for seg_name in actual_entries:
        exp_seg = expected_by_name[seg_name]
        seg_path = final_path / seg_name
        try:
            s_lst = os.lstat(seg_path)
        except OSError as exc:
            return (False, f"Cannot lstat segment {seg_name!r}: {exc}")
        if stat_mod.S_ISLNK(s_lst.st_mode) or not stat_mod.S_ISREG(s_lst.st_mode):
            return (False, f"Segment {seg_name!r} is not a regular non-symlink file")
        seg_fd = os.open(str(seg_path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            seg_st = os.fstat(seg_fd)
            if not stat_mod.S_ISREG(seg_st.st_mode):
                return (False, f"Segment {seg_name!r} is not a regular file")
            if seg_st.st_size != exp_seg["size_bytes"]:
                return (
                    False,
                    f"Segment {seg_name!r} on-disk size ({seg_st.st_size}) != expected ({exp_seg['size_bytes']})",
                )
            if verify_segment_digests:
                hashes = hash_fd(seg_fd)
                if (
                    hashes.size_bytes != exp_seg["size_bytes"]
                    or hashes.sha256 != exp_seg["sha256"]
                    or hashes.blake2b != exp_seg["blake2b"]
                ):
                    return (
                        False,
                        f"Segment {seg_name!r} observed descriptor digest/size mismatch",
                    )
        finally:
            os.close(seg_fd)
    return (True, None)


# ---------------------------------------------------------------------------
# Fresh Read-Only Reconciliation (R4, B1, B2, B6, C1, D1, D2, E1, E2)
# ---------------------------------------------------------------------------


def _load_optional_marker(
    evidence_dir: Path,
    evidence_id: str,
    marker_type: str,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Return `(exists, parsed_data, error_msg)` for an optional marker file."""
    if marker_type == MARKER_TYPE_COMMIT_INTENT:
        fname = commit_intent_filename(evidence_id)
    elif marker_type == MARKER_TYPE_INDETERMINATE:
        fname = indeterminate_marker_filename(evidence_id)
    elif marker_type == MARKER_TYPE_PENDING_DB_RECORD:
        fname = pending_db_record_filename(evidence_id)
    else:
        return (False, None, f"Unsupported marker_type: {marker_type!r}")

    try:
        data = read_durable_marker(
            evidence_dir,
            fname,
            marker_type=marker_type,
            expected_evidence_id=evidence_id,
        )
        return (True, data, None)
    except FileNotFoundError:
        return (False, None, None)
    except (MarkerFormatError, UnsafeEvidencePathError, OSError) as exc:
        return (True, None, f"{type(exc).__name__}: {exc}")


def reconcile_commit_state(
    case_dir: Path | str,
    evidence_id: str,
    trusted_key_store: TrustedKeyStore,
    *,
    expected_commit_intent: dict[str, Any] | None = None,
    verify_segment_digests: bool = False,
    verify_on_disk_final_dir: bool = True,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> ReconciliationResult:
    """Independently reconcile committed vs. uncommitted vs. indeterminate state via fresh `mode=ro` SQLite.

    Enforces:
    - Exact 33-column `evidence_items` equality (`B1`).
    - Exact 9-column `evidence_segments` equality for contiguous `1..N` (`B1`/`E2`).
    - Exact 8-column `custody_journal` equality against `expected_custody_entry` (`E1`).
    - Domain-separated `evidence_manifest_sha256` verification over all 33 evidence + 9xN
      segment columns bound inside the Ed25519-authenticated custody entry (`E2`).
    - Independent full hash-chain + trusted Ed25519 checkpoint verification (`STATUS_VALID_AND_TRUSTED`)
      with strict UTC timestamps (`B2`).
    - Permanent `COMMIT_INTENT.json` presence & dual-manifest agreement with
      `INDETERMINATE_RECONCILIATION_REQUIRED.json` (`D1`/`D2`/`B6`).
    - Mandatory on-disk `evidence/<id>.e01/` structure, regular-file, and byte-size
      revalidation (plus optional observed-descriptor SHA-256/BLAKE2b verification when
      `verify_segment_digests=True`, `B6`, Clarification C).
    """
    eid = validate_evidence_id(evidence_id)
    cdir = Path(case_dir).resolve()
    ev_dir = cdir / "evidence"
    db_path = cdir / "case.sqlite"

    # 1. Load and validate on-disk COMMIT_INTENT and INDETERMINATE markers.
    intent_exists, intent_disk, intent_err = _load_optional_marker(
        ev_dir, eid, MARKER_TYPE_COMMIT_INTENT
    )
    if intent_exists and intent_err is not None:
        return ReconciliationResult(
            evidence_id=eid,
            outcome=CommitOutcome.INDETERMINATE,
            reason=f"COMMIT_INTENT marker invalid/tampered: {intent_err}",
            error_code="INVALID_COMMIT_INTENT",
        )

    indet_exists, indet_disk, indet_err = _load_optional_marker(
        ev_dir, eid, MARKER_TYPE_INDETERMINATE
    )
    if indet_exists and indet_err is not None:
        return ReconciliationResult(
            evidence_id=eid,
            outcome=CommitOutcome.INDETERMINATE,
            reason=f"INDETERMINATE marker invalid/tampered: {indet_err}",
            error_code="INVALID_INDETERMINATE_MARKER",
            commit_intent=intent_disk,
        )

    if intent_disk is not None and indet_disk is not None:
        if not markers_agree_on_expected_manifest(intent_disk, indet_disk):
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason="COMMIT_INTENT and INDETERMINATE markers disagree on expected manifest",
                error_code="MARKER_CONFLICT",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

    if expected_commit_intent is not None:
        try:
            validated_caller = validate_commit_intent_marker(
                expected_commit_intent, expected_evidence_id=eid
            )
        except MarkerFormatError as exc:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=f"Caller expected_commit_intent invalid: {exc}",
                error_code="INVALID_CALLER_INTENT",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )
        if intent_disk is not None:
            if (
                canonical_json_bytes(intent_disk["expected_evidence_fields"])
                != canonical_json_bytes(validated_caller["expected_evidence_fields"])
                or canonical_json_bytes(intent_disk["expected_segments"])
                != canonical_json_bytes(validated_caller["expected_segments"])
                or canonical_json_bytes(intent_disk["expected_custody_entry"])
                != canonical_json_bytes(validated_caller["expected_custody_entry"])
            ):
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason="On-disk COMMIT_INTENT disagrees with caller expected_commit_intent",
                    error_code="MARKER_CONFLICT",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )

    # 2. Open fresh mode=ro SQLite connection.
    try:
        conn = _open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
    except Exception as exc:
        return ReconciliationResult(
            evidence_id=eid,
            outcome=CommitOutcome.INDETERMINATE,
            reason=f"Cannot open case.sqlite read-only: {exc}",
            error_code="DB_UNAVAILABLE",
            commit_intent=intent_disk,
            indeterminate_marker=indet_disk,
        )

    try:
        try:
            item_row = conn.execute(
                "SELECT * FROM evidence_items WHERE evidence_id = ?",
                (eid,),
            ).fetchone()
            seg_rows = conn.execute(
                "SELECT * FROM evidence_segments WHERE evidence_id = ? ORDER BY segment_index ASC",
                (eid,),
            ).fetchall()
            custody_rows = conn.execute(
                "SELECT * FROM custody_journal WHERE evidence_id = ? ORDER BY seq ASC",
                (eid,),
            ).fetchall()
        except sqlite3.Error as exc:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=f"SQLite read error during reconciliation: {exc}",
                error_code="DB_READ_ERROR",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

        committed_custody_rows = [
            r for r in custody_rows if str(r["action"]) in COMMITTED_CUSTODY_ACTIONS
        ]
        failure_custody_rows = [
            r for r in custody_rows if str(r["action"]) in FAILURE_CUSTODY_ACTIONS
        ]

        # 3. Clean NOT_COMMITTED case: zero item, zero segment, zero terminal custody rows.
        if (
            item_row is None
            and not seg_rows
            and not committed_custody_rows
            and not failure_custody_rows
        ):
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.NOT_COMMITTED,
                reason="Fresh read-only SQLite confirms zero evidence, segment, and terminal custody rows",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

        # 4. Any DB row exists: primary COMMIT_INTENT.json MUST exist on disk (never trust DB alone!).
        if intent_disk is None:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason="SQLite contains evidence/custody rows but primary COMMIT_INTENT.json is missing",
                error_code="MISSING_COMMIT_INTENT",
                indeterminate_marker=indet_disk,
            )

        # Any failure row present alongside committed check is inconsistent.
        if failure_custody_rows:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason="Conflicting failure custody entries present during commit reconciliation",
                error_code="CONFLICTING_FAILURE_RECORDS",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

        if item_row is None:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason="Partial commit: evidence_items row missing while segment/custody rows exist",
                error_code="MISSING_EVIDENCE_ITEM",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

        exp_ev = intent_disk["expected_evidence_fields"]
        exp_segs = intent_disk["expected_segments"]
        exp_custody = intent_disk["expected_custody_entry"]

        # 5. Exact immutable evidence_items comparison (31 immutable columns; verified_at and
        # verification_status are reconciled in Step 8b against COMMIT_INTENT or the latest
        # checkpoint-authenticated EVIDENCE_VERIFY_* entry).
        item_cols = set(item_row.keys())
        if not set(ALL_33_EVIDENCE_ITEMS_COLUMNS).issubset(item_cols):
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason="Database evidence_items table lacks Schema v3 columns",
                error_code="SCHEMA_MISMATCH",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )
        _post_verify_mutable_item_cols = frozenset({"verified_at", "verification_status"})
        for col in ALL_33_EVIDENCE_ITEMS_COLUMNS:
            if col in _post_verify_mutable_item_cols:
                continue
            actual_val = item_row[col]
            expected_val = exp_ev[col]
            if type(actual_val) is not type(expected_val) or actual_val != expected_val:
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason=(
                        f"evidence_items.{col} mismatch: db={actual_val!r} "
                        f"({type(actual_val).__name__}) != intent={expected_val!r} "
                        f"({type(expected_val).__name__})"
                    ),
                    error_code=f"EVIDENCE_FIELD_MISMATCH:{col}",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )

        # 6. Exact immutable evidence_segments comparison across 1..N (8 immutable columns;
        # verification_status is reconciled in Step 8b).
        if len(seg_rows) != len(exp_segs):
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=f"evidence_segments count ({len(seg_rows)}) != expected ({len(exp_segs)})",
                error_code="SEGMENT_COUNT_MISMATCH",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )
        for idx, (db_seg, exp_seg) in enumerate(zip(seg_rows, exp_segs), start=1):
            for col in ALL_9_EVIDENCE_SEGMENTS_COLUMNS:
                if col == "verification_status":
                    continue
                actual_val = db_seg[col]
                expected_val = exp_seg[col]
                if type(actual_val) is not type(expected_val) or actual_val != expected_val:
                    return ReconciliationResult(
                        evidence_id=eid,
                        outcome=CommitOutcome.INDETERMINATE,
                        reason=(
                            f"evidence_segments[{idx}].{col} mismatch: db={actual_val!r} != intent={expected_val!r}"
                        ),
                        error_code=f"SEGMENT_FIELD_MISMATCH:{col}",
                        commit_intent=intent_disk,
                        indeterminate_marker=indet_disk,
                    )

        # 7. Exact 8-column custody_journal comparison (E1) + authenticated manifest digest (E2).
        if len(committed_custody_rows) != 1:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=f"Expected exactly 1 committed custody entry, found {len(committed_custody_rows)}",
                error_code="CUSTODY_ENTRY_COUNT_MISMATCH",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )
        db_custody = committed_custody_rows[0]

        for col in ("seq", "timestamp", "actor", "action", "evidence_id", "prev_hash", "entry_hash"):
            actual_val = db_custody[col]
            expected_val = exp_custody[col]
            if type(actual_val) is not type(expected_val) or actual_val != expected_val:
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason=(
                        f"custody_journal.{col} mismatch: db={actual_val!r} != intent={expected_val!r}"
                    ),
                    error_code=f"CUSTODY_FIELD_MISMATCH:{col}",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )

        # Exact canonical JSON + parsed object comparison on details_json.
        expected_details_json = canonical_json_bytes(exp_custody["details"]).decode("utf-8")
        actual_details_json = db_custody["details_json"]
        if type(actual_details_json) is not str or actual_details_json != expected_details_json:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason="custody_journal.details_json does not match canonical expected_custody_entry.details",
                error_code="CUSTODY_FIELD_MISMATCH:details_json",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )
        try:
            parsed_db_details = parse_strict_json(actual_details_json, field_name="custody_journal.details_json")
        except MarkerFormatError as exc:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=f"custody_journal.details_json invalid strict JSON: {exc}",
                error_code="CUSTODY_FIELD_MISMATCH:details_json",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )
        if parsed_db_details != exp_custody["details"]:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason="Parsed custody_journal.details differs from expected_custody_entry.details",
                error_code="CUSTODY_FIELD_MISMATCH:details",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

        # Independently verify E2 domain-separated manifest digest against authenticated custody details.
        recomputed_manifest_sha256 = compute_evidence_manifest_sha256(exp_ev, exp_segs)
        if (
            parsed_db_details.get("evidence_manifest_domain") != EVIDENCE_MANIFEST_DIGEST_DOMAIN
            or parsed_db_details.get("evidence_manifest_sha256") != recomputed_manifest_sha256
        ):
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason="Authenticated custody evidence_manifest_sha256 does not match reconstructed manifest",
                error_code="MANIFEST_DIGEST_MISMATCH",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

        # 8. Independently verify full custody hash chain, Ed25519 signature, trusted key,
        # covering checkpoint (up_to_seq >= seq), and strict UTC timestamps (B2, E1, E2).
        custody_chain = CustodyChain(conn)
        try:
            verify_res = custody_chain.verify_chain(trust_store=trusted_key_store)
        except Exception as exc:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=f"CustodyChain.verify_chain failed: {exc}",
                error_code="CUSTODY_VERIFY_EXCEPTION",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

        if (
            not verify_res.valid
            or verify_res.status != STATUS_VALID_AND_TRUSTED
            or not verify_res.trusted_signer
            or verify_res.errors
        ):
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=(
                    f"Custody journal verification failed: status={verify_res.status}, "
                    f"errors={verify_res.errors}"
                ),
                error_code="CUSTODY_CHAIN_UNTRUSTED_OR_INVALID",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )

        # Enforce B2 strict UTC on all custody entries for this evidence_id and covering checkpoints.
        for crow in custody_rows:
            try:
                validate_iso_utc(crow["timestamp"], field_name="custody_journal.timestamp")
            except MarkerFormatError as exc:
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason=f"Non-UTC custody_journal.timestamp: {exc}",
                    error_code="NON_UTC_TIMESTAMP",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )

        checkpoints = custody_chain.list_checkpoints()
        covering_checkpoints = [cp for cp in checkpoints if cp.up_to_seq >= exp_custody["seq"]]
        if not covering_checkpoints:
            return ReconciliationResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=f"No trusted checkpoint covers custody seq {exp_custody['seq']}",
                error_code="MISSING_COVERING_CHECKPOINT",
                commit_intent=intent_disk,
                indeterminate_marker=indet_disk,
            )
        for cp in covering_checkpoints:
            try:
                validate_iso_utc(cp.timestamp, field_name="custody_checkpoints.timestamp")
            except MarkerFormatError as exc:
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason=f"Non-UTC custody_checkpoints.timestamp: {exc}",
                    error_code="NON_UTC_CHECKPOINT_TIMESTAMP",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )

        # 8b. Reconcile post-verify mutable columns (`verified_at`, `verification_status` on
        # evidence_items & `verification_status` on evidence_segments) strictly against either
        # COMMIT_INTENT.json (when zero post-verify entries exist) OR the latest checkpoint-
        # authenticated EVIDENCE_VERIFY_* custody entry conforming to vestara.e01.verify.v1.
        post_verify_rows = [
            r
            for r in custody_rows
            if int(r["seq"]) > int(exp_custody["seq"])
            and str(r["action"]) in POST_VERIFY_CUSTODY_ACTIONS
        ]
        if not post_verify_rows:
            for col in ("verified_at", "verification_status"):
                actual_val = item_row[col]
                expected_val = exp_ev[col]
                if type(actual_val) is not type(expected_val) or actual_val != expected_val:
                    return ReconciliationResult(
                        evidence_id=eid,
                        outcome=CommitOutcome.INDETERMINATE,
                        reason=(
                            f"evidence_items.{col} mismatch: db={actual_val!r} "
                            f"({type(actual_val).__name__}) != intent={expected_val!r} "
                            f"({type(expected_val).__name__})"
                        ),
                        error_code=f"EVIDENCE_FIELD_MISMATCH:{col}",
                        commit_intent=intent_disk,
                        indeterminate_marker=indet_disk,
                    )
            for idx, (db_seg, exp_seg) in enumerate(zip(seg_rows, exp_segs), start=1):
                actual_val = db_seg["verification_status"]
                expected_val = exp_seg["verification_status"]
                if type(actual_val) is not type(expected_val) or actual_val != expected_val:
                    return ReconciliationResult(
                        evidence_id=eid,
                        outcome=CommitOutcome.INDETERMINATE,
                        reason=(
                            f"evidence_segments[{idx}].verification_status mismatch: "
                            f"db={actual_val!r} != intent={expected_val!r}"
                        ),
                        error_code="SEGMENT_FIELD_MISMATCH:verification_status",
                        commit_intent=intent_disk,
                        indeterminate_marker=indet_disk,
                    )
        else:
            max_cp_seq = max((cp.up_to_seq for cp in checkpoints), default=0)
            latest_pv_row = post_verify_rows[-1]
            if max_cp_seq < int(latest_pv_row["seq"]):
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason=(
                        f"Post-verify custody entry seq {latest_pv_row['seq']} is not covered "
                        f"by any trusted checkpoint (max up_to_seq={max_cp_seq})"
                    ),
                    error_code="UNCHECKPOINTED_POST_VERIFY_ENTRY",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )
            latest_pv_details: dict[str, Any] | None = None
            for pv_row in post_verify_rows:
                try:
                    pv_parsed = parse_strict_json(
                        str(pv_row["details_json"]),
                        field_name="custody_journal.details_json",
                    )
                    validated_pv = validate_verify_custody_details(
                        pv_parsed,
                        action=str(pv_row["action"]),
                        expected_evidence_id=eid,
                        expected_timestamp=str(pv_row["timestamp"]),
                        expected_acquired_stream_sha256=str(exp_ev["acquired_stream_sha256"]),
                        expected_acquired_stream_blake2b=str(exp_ev["acquired_stream_blake2b"]),
                        expected_readable_extents_sha256=exp_ev["readable_extents_sha256"],
                        expected_bad_sector_count=int(exp_ev["bad_sector_count"]),
                        expected_segment_count=int(exp_ev["segment_count"]),
                    )
                except MarkerFormatError as exc:
                    return ReconciliationResult(
                        evidence_id=eid,
                        outcome=CommitOutcome.INDETERMINATE,
                        reason=(
                            f"Invalid post-verify custody entry at seq {pv_row['seq']}: {exc}"
                        ),
                        error_code="POST_VERIFY_SCHEMA_INVALID",
                        commit_intent=intent_disk,
                        indeterminate_marker=indet_disk,
                    )
                latest_pv_details = validated_pv

            assert latest_pv_details is not None
            expected_verified_at = str(latest_pv_row["timestamp"])
            expected_vstatus = str(latest_pv_details["verification_status"])
            if (
                type(item_row["verified_at"]) is not str
                or item_row["verified_at"] != expected_verified_at
            ):
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason=(
                        f"evidence_items.verified_at ({item_row['verified_at']!r}) != "
                        f"latest signed post-verify entry timestamp ({expected_verified_at!r})"
                    ),
                    error_code="EVIDENCE_FIELD_MISMATCH:verified_at",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )
            if (
                type(item_row["verification_status"]) is not str
                or item_row["verification_status"] != expected_vstatus
            ):
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason=(
                        f"evidence_items.verification_status ({item_row['verification_status']!r}) != "
                        f"latest signed post-verify entry status ({expected_vstatus!r})"
                    ),
                    error_code="EVIDENCE_FIELD_MISMATCH:verification_status",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )
            for idx, db_seg in enumerate(seg_rows, start=1):
                if (
                    type(db_seg["verification_status"]) is not str
                    or db_seg["verification_status"] != expected_vstatus
                ):
                    return ReconciliationResult(
                        evidence_id=eid,
                        outcome=CommitOutcome.INDETERMINATE,
                        reason=(
                            f"evidence_segments[{idx}].verification_status "
                            f"({db_seg['verification_status']!r}) != latest signed post-verify "
                            f"entry status ({expected_vstatus!r})"
                        ),
                        error_code="SEGMENT_FIELD_MISMATCH:verification_status",
                        commit_intent=intent_disk,
                        indeterminate_marker=indet_disk,
                    )

        # 9. Mandatory on-disk evidence/<id>.e01/ revalidation (B6, Clarification C).
        if verify_on_disk_final_dir:
            ok_disk, disk_err = _revalidate_on_disk_final_dir(
                ev_dir,
                eid,
                exp_segs,
                verify_segment_digests=verify_segment_digests,
            )
            if not ok_disk:
                return ReconciliationResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    reason=f"On-disk evidence directory revalidation failed: {disk_err}",
                    error_code="ON_DISK_EVIDENCE_MISMATCH",
                    commit_intent=intent_disk,
                    indeterminate_marker=indet_disk,
                )

        return ReconciliationResult(
            evidence_id=eid,
            outcome=CommitOutcome.COMMITTED,
            reason=(
                "Commit-state reconciliation succeeded (all 33 evidence fields, 9xN segments, "
                "8 custody fields, authenticated manifest digest, trusted checkpoint, and "
                + ("on-disk segment digests verified)" if verify_segment_digests else "on-disk structure/sizes verified)")
            ),
            segment_digests_verified=verify_segment_digests,
            commit_intent=intent_disk,
            indeterminate_marker=indet_disk,
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Failure Recording & Quarantine Helper (Invariant P3)
# ---------------------------------------------------------------------------


def _record_incomplete_failed_transaction(
    db_path: Path,
    *,
    evidence_id: str,
    actor: str,
    keypair: SigningKeyPair,
    failure_action: str,
    failure_reason: str,
    quarantined_relpaths: Sequence[str],
    disk_artifact_present: bool,
    timestamp: str | None = None,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> CustodyEntry:
    """Commit `INCOMPLETE_FAILED` + signed failure custody + checkpoint in one transaction."""
    eid = validate_evidence_id(evidence_id)
    if failure_action not in FAILURE_CUSTODY_ACTIONS:
        raise ValueError(f"Invalid failure_action: {failure_action!r}")
    ts = timestamp if timestamp is not None else utc_now_iso()
    validate_iso_utc(ts, field_name="timestamp")

    sorted_qpaths = sorted(set(quarantined_relpaths))
    for qp in sorted_qpaths:
        if not is_valid_quarantine_relpath(qp, eid):
            raise UnsafeEvidencePathError(f"Invalid quarantined relpath: {qp!r}")

    primary_rel = ""
    if sorted_qpaths:
        canonical_primary = f"evidence/{eid}.e01.incomplete"
        primary_rel = canonical_primary if canonical_primary in sorted_qpaths else sorted_qpaths[0]

    e01_meta_str = canonical_json_bytes(
        {
            "disk_artifact_present": bool(disk_artifact_present),
            "failure_action": failure_action,
            "failure_reason": failure_reason,
            "quarantined_relpaths": sorted_qpaths,
        }
    ).decode("utf-8")

    conn = _open_durable_rw_connection(db_path, busy_timeout_ms=busy_timeout_ms)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        assert conn.in_transaction, "Expected active SQLite transaction after BEGIN IMMEDIATE"

        conn.execute(
            """
            INSERT INTO evidence_items (
                evidence_id, label, source_path, image_path, size_bytes,
                sha256, blake2b, acquisition_mode, protection_state,
                acquired_at, started_at, completed_at, acquisition_tool,
                kernel_release, source_metadata_json, verified_at,
                verification_status, image_format, container_relpath,
                compression_level, segment_count, total_container_bytes,
                acquisition_tool_version, error_policy,
                source_stream_sha256, source_stream_blake2b,
                acquired_stream_sha256, acquired_stream_blake2b,
                readable_extents_sha256, read_error_assurance,
                bad_sector_count, bad_sector_ranges_json, e01_metadata_json
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?,
                ?, ?,
                ?, ?,
                ?, ?,
                ?, ?, ?
            )
            """,
            (
                eid,
                f"incomplete:{eid}",
                "unavailable",
                primary_rel,
                0,
                "",
                "",
                "offline",
                "UNKNOWN",
                ts,
                None,
                ts,
                "vestara-commit-recovery",
                "",
                "{}",
                None,
                "INCOMPLETE_FAILED",
                "e01",
                primary_rel,
                "none",
                0,
                0,
                "",
                "",
                None,
                None,
                "",
                "",
                None,
                "INCOMPLETE_OR_FAILED",
                0,
                "[]",
                e01_meta_str,
            ),
        )

        custody = CustodyChain(conn)
        entry = custody.append_entry(
            actor=actor,
            action=failure_action,
            evidence_id=eid,
            details={
                "disk_artifact_present": bool(disk_artifact_present),
                "failure_reason": failure_reason,
                "quarantined_relpath": primary_rel,
                "quarantined_relpaths": sorted_qpaths,
            },
            timestamp=ts,
        )
        assert conn.in_transaction, "CustodyChain.append_entry unexpectedly altered transaction state"
        custody.create_checkpoint(keypair, timestamp=ts)
        assert conn.in_transaction, "CustodyChain.create_checkpoint unexpectedly altered transaction state"
        conn.execute("COMMIT;")
        return entry
    except Exception:
        if conn.in_transaction:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
        raise
    finally:
        conn.close()


def _discover_quarantine_relpaths(evidence_dir: Path, evidence_id: str) -> list[str]:
    """Deterministically collect ALL primary and nonce-named quarantine dirs for `evidence_id` (`B3`)."""
    eid = validate_evidence_id(evidence_id)
    entries = list_evidence_dir_safe(evidence_dir)
    if entries is None:
        return []
    found: list[str] = []
    for name in entries:
        parsed = parse_evidence_dir_entry(name)
        if parsed is None:
            continue
        kind, parsed_id = parsed
        if parsed_id == eid and kind in ("quarantine_primary", "quarantine_nonce"):
            found.append(f"evidence/{name}")
    return sorted(found)


# ---------------------------------------------------------------------------
# Barrier 1-5 Durable Commit Pipeline (R1-R8, C1, D1, D2, B1-B6, E1, E2)
# ---------------------------------------------------------------------------


def commit_evidence_durable(
    case_dir: Path | str,
    payload: EvidenceCommitPayload,
    *,
    keypair: SigningKeyPair,
    trusted_key_store: TrustedKeyStore,
    already_promoted: bool = False,
    lock: CaseLifecycleLock | None = None,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    fsync_fn: Callable[[int], None] | None = None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None = None,
    after_barrier_hook: Callable[[str], None] | None = None,
    intent_write_fn: Callable[..., Any] | None = None,
    before_commit_hook: Callable[[sqlite3.Connection], None] | None = None,
    commit_fn: Callable[[sqlite3.Connection], None] | None = None,
    after_commit_hook: Callable[[], None] | None = None,
    wal_checkpoint_fn: Callable[[sqlite3.Connection], tuple[int, int, int]] | None = None,
    failure_db_record_fn: Callable[..., CustodyEntry] | None = None,
    pending_marker_write_fn: Callable[..., Any] | None = None,
    indeterminate_marker_write_fn: Callable[..., Any] | None = None,
) -> CommitResult:
    """Execute Barriers 1-4 -> atomic `COMMIT_INTENT.json` -> Barrier 5 SQLite commit.

    Strict durability & preservation invariants:
    - Holds `CaseLifecycleLock` across promotion, custody head pre-computation,
      `COMMIT_INTENT.json` publication, and Barrier 5 commit.
    - `COMMIT_INTENT.json` is retained permanently on `COMMITTED` (`D1`/`B6`).
    - On `CustodyHeadDriftError` inside `BEGIN IMMEDIATE`, rolls back immediately with zero
      rows written and propagates `CustodyHeadDriftError` (`E1`).
    - On any other Barrier 5 / commit error, disposes the connection unconditionally (`R6`),
      reconciles via fresh `mode=ro` SQLite, and enforces Invariants P1 (`INDETERMINATE`),
      P2 (`COMMITTED`), and P3 (`NOT_COMMITTED` quarantine).
    - `PRAGMA wal_checkpoint(TRUNCATE)` return tuple `(busy, log, checkpointed)` is checked;
      busy/incomplete or errors emit a warning while strictly preserving `COMMITTED` (`R6`).
    """
    eid = validate_evidence_id(payload.evidence_id)
    cdir = Path(case_dir).resolve()
    ev_dir = cdir / "evidence"
    db_path = cdir / "case.sqlite"

    # Pre-validate payload before touching filesystem or DB.
    ev_fields = validate_expected_evidence_fields(
        payload.to_evidence_fields_dict(), expected_evidence_id=eid, committed=True
    )
    seg_list = validate_expected_segments(
        payload.to_segments_list(), expected_evidence_fields=ev_fields
    )
    expected_seg_names = [s["segment_filename"] for s in seg_list]
    expected_seg_sizes = {s["segment_filename"]: s["size_bytes"] for s in seg_list}

    def _run_under_lock(active_lock: CaseLifecycleLock) -> CommitResult:
        # Step A: Barriers 1-4 staging promotion (unless already promoted by caller/test).
        if not already_promoted:
            promote_staging_directory_durable(
                ev_dir,
                eid,
                expected_segment_filenames=expected_seg_names,
                expected_segment_sizes=expected_seg_sizes,
                lock=active_lock,
                fsync_fn=fsync_fn,
                renameat2_fn=renameat2_fn,
                after_barrier_hook=after_barrier_hook,
            )

        # Step B (E1/E2): Under lock, verify open Step 4 start entry and pre-compute
        # exact custody_journal head (seq, prev_hash, entry_hash) + evidence_manifest_sha256.
        ro_pre = _open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
        try:
            if not _has_open_start_entry(ro_pre, eid):
                raise CommitRecoveryError(
                    f"Cannot commit {eid!r}: missing open EVIDENCE_ACQUISITION_STARTED entry"
                )
            expected_seq, expected_prev_hash = _get_custody_head(ro_pre)
        finally:
            ro_pre.close()

        commit_intent = build_commit_intent_manifest(
            payload,
            seq=expected_seq,
            prev_hash=expected_prev_hash,
        )

        # Step C: Atomically publish evidence/<id>.e01.COMMIT_INTENT.json BEFORE Barrier 5.
        try:
            if intent_write_fn is not None:
                intent_res = intent_write_fn(
                    ev_dir, eid, MARKER_TYPE_COMMIT_INTENT, commit_intent
                )
            else:
                intent_res = write_atomic_durable_marker(
                    ev_dir,
                    eid,
                    MARKER_TYPE_COMMIT_INTENT,
                    commit_intent,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                )
        except Exception as intent_exc:
            # Barrier 5 was NEVER attempted -> strictly pre-commit NOT_COMMITTED (Invariant P3).
            return _quarantine_uncommitted_final_dir(
                cdir=cdir,
                ev_dir=ev_dir,
                db_path=db_path,
                evidence_id=eid,
                actor=payload.actor,
                keypair=keypair,
                failure_action=ACTION_FAILED,
                failure_reason=f"Pre-Barrier-5 COMMIT_INTENT publication failed: {intent_exc}",
                lock=active_lock,
                busy_timeout_ms=busy_timeout_ms,
                fsync_fn=fsync_fn,
                renameat2_fn=renameat2_fn,
                failure_db_record_fn=failure_db_record_fn,
                pending_marker_write_fn=pending_marker_write_fn,
                unlink_intent_after_db=False,
            )

        intent_relpath = (
            intent_res.marker_relpath
            if hasattr(intent_res, "marker_relpath")
            else f"evidence/{commit_intent_filename(eid)}"
        )

        # Step D: Barrier 5 single-transaction SQLite commit.
        exp_custody = commit_intent["expected_custody_entry"]
        commit_error: Exception | None = None
        committed_entry: CustodyEntry | None = None

        conn: sqlite3.Connection | None = None
        try:
            conn = _open_durable_rw_connection(db_path, busy_timeout_ms=busy_timeout_ms)
            conn.execute("BEGIN IMMEDIATE;")
            assert conn.in_transaction, "Expected active SQLite transaction after BEGIN IMMEDIATE"

            # E1 Head-Drift Guard inside BEGIN IMMEDIATE before writing any row.
            live_next_seq, live_prev_hash = _get_custody_head(conn)
            if live_next_seq != exp_custody["seq"] or live_prev_hash != exp_custody["prev_hash"]:
                conn.execute("ROLLBACK;")
                raise CustodyHeadDriftError(
                    f"Custody journal head drifted before Barrier 5 write: "
                    f"expected (seq={exp_custody['seq']}, prev_hash={exp_custody['prev_hash']}), "
                    f"live (seq={live_next_seq}, prev_hash={live_prev_hash})"
                )

            cols_sql = ", ".join(ALL_33_EVIDENCE_ITEMS_COLUMNS)
            placeholders_sql = ", ".join("?" for _ in ALL_33_EVIDENCE_ITEMS_COLUMNS)
            conn.execute(
                f"INSERT INTO evidence_items ({cols_sql}) VALUES ({placeholders_sql})",
                tuple(ev_fields[c] for c in ALL_33_EVIDENCE_ITEMS_COLUMNS),
            )

            seg_cols_sql = ", ".join(ALL_9_EVIDENCE_SEGMENTS_COLUMNS)
            seg_placeholders_sql = ", ".join("?" for _ in ALL_9_EVIDENCE_SEGMENTS_COLUMNS)
            for seg in seg_list:
                conn.execute(
                    f"INSERT INTO evidence_segments ({seg_cols_sql}) VALUES ({seg_placeholders_sql})",
                    tuple(seg[c] for c in ALL_9_EVIDENCE_SEGMENTS_COLUMNS),
                )

            custody = CustodyChain(conn)
            committed_entry = custody.append_entry(
                actor=exp_custody["actor"],
                action=exp_custody["action"],
                evidence_id=exp_custody["evidence_id"],
                details=exp_custody["details"],
                timestamp=exp_custody["timestamp"],
            )
            assert conn.in_transaction, "CustodyChain.append_entry unexpectedly altered transaction state"

            # Assert exact 8-column match inside transaction prior to COMMIT.
            if (
                committed_entry.seq != exp_custody["seq"]
                or committed_entry.timestamp != exp_custody["timestamp"]
                or committed_entry.actor != exp_custody["actor"]
                or committed_entry.action != exp_custody["action"]
                or committed_entry.evidence_id != exp_custody["evidence_id"]
                or committed_entry.details != exp_custody["details"]
                or committed_entry.prev_hash != exp_custody["prev_hash"]
                or committed_entry.entry_hash != exp_custody["entry_hash"]
            ):
                raise CommitRecoveryError("Appended CustodyEntry diverged from expected_custody_entry")

            checkpoint_ts = utc_now_iso()
            custody.create_checkpoint(keypair, timestamp=checkpoint_ts)
            assert conn.in_transaction, "CustodyChain.create_checkpoint unexpectedly altered transaction state"

            if before_commit_hook is not None:
                before_commit_hook(conn)

            if commit_fn is not None:
                commit_fn(conn)
            else:
                conn.execute("COMMIT;")
        except CustodyHeadDriftError:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
                conn = None
            raise
        except Exception as exc:
            commit_error = exc
            if conn is not None and conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
        finally:
            # Unconditional connection disposal on error/ambiguous commit (R6).
            if conn is not None and commit_error is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
                conn = None

        # Step E: Handle Barrier 5 error via fresh mode=ro reconciliation.
        if commit_error is not None:
            recon = reconcile_commit_state(
                cdir,
                eid,
                trusted_key_store,
                expected_commit_intent=commit_intent,
                verify_segment_digests=False,
                verify_on_disk_final_dir=True,
                busy_timeout_ms=busy_timeout_ms,
            )
            if recon.outcome == CommitOutcome.COMMITTED:
                # Invariant P2: NEVER move, modify, or delete <id>.e01/ or COMMIT_INTENT.json.
                return CommitResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.COMMITTED,
                    reason=(
                        f"Ambiguous commit error ({commit_error}) resolved as COMMITTED "
                        f"via fresh read-only reconciliation"
                    ),
                    commit_intent_relpath=intent_relpath,
                    custody_entry=committed_entry,
                )
            if recon.outcome == CommitOutcome.NOT_COMMITTED:
                # Invariant P3: quarantine promoted dir, record INCOMPLETE_FAILED, unlink intent after DB.
                return _quarantine_uncommitted_final_dir(
                    cdir=cdir,
                    ev_dir=ev_dir,
                    db_path=db_path,
                    evidence_id=eid,
                    actor=payload.actor,
                    keypair=keypair,
                    failure_action=ACTION_FAILED,
                    failure_reason=f"Barrier 5 failed and reconciled NOT_COMMITTED: {commit_error}",
                    lock=active_lock,
                    busy_timeout_ms=busy_timeout_ms,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                    failure_db_record_fn=failure_db_record_fn,
                    pending_marker_write_fn=pending_marker_write_fn,
                    unlink_intent_after_db=True,
                )

            # Invariant P1: INDETERMINATE — preserve <id>.e01/ and COMMIT_INTENT.json untouched;
            # best-effort publish supplemental INDETERMINATE_RECONCILIATION_REQUIRED.json.
            indet_relpath: str | None = None
            indet_payload = build_indeterminate_marker_payload(
                commit_intent,
                commit_error=f"{type(commit_error).__name__}: {commit_error}",
                reconciliation_error=recon.reason,
            )
            try:
                if indeterminate_marker_write_fn is not None:
                    indet_res = indeterminate_marker_write_fn(
                        ev_dir, eid, MARKER_TYPE_INDETERMINATE, indet_payload
                    )
                else:
                    indet_res = write_atomic_durable_marker(
                        ev_dir,
                        eid,
                        MARKER_TYPE_INDETERMINATE,
                        indet_payload,
                        fsync_fn=fsync_fn,
                        renameat2_fn=renameat2_fn,
                    )
                indet_relpath = (
                    indet_res.marker_relpath
                    if hasattr(indet_res, "marker_relpath")
                    else f"evidence/{indeterminate_marker_filename(eid)}"
                )
            except Exception:
                # Even if marker write fails (e.g. ENOSPC/EROFS), Invariant P1 STILL holds!
                indet_relpath = None

            return CommitResult(
                evidence_id=eid,
                outcome=CommitOutcome.INDETERMINATE,
                reason=f"Barrier 5 error ({commit_error}); reconciliation INDETERMINATE: {recon.reason}",
                commit_intent_relpath=intent_relpath,
                indeterminate_marker_relpath=indet_relpath,
            )

        # Step F: Clean COMMIT succeeded -> optional post-commit hook + wal_checkpoint(TRUNCATE).
        # COMMIT_INTENT.json is retained PERMANENTLY (D1/B6).
        wal_warning: str | None = None
        try:
            if after_commit_hook is not None:
                after_commit_hook()

            assert conn is not None
            try:
                if wal_checkpoint_fn is not None:
                    busy, log_frames, checkpointed = wal_checkpoint_fn(conn)
                else:
                    cp_row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                    if cp_row is None:
                        busy, log_frames, checkpointed = (1, 0, 0)
                    else:
                        busy, log_frames, checkpointed = (
                            int(cp_row[0]),
                            int(cp_row[1]),
                            int(cp_row[2]),
                        )
                if busy != 0 or (log_frames > 0 and checkpointed < log_frames):
                    wal_warning = (
                        f"PRAGMA wal_checkpoint(TRUNCATE) incomplete: "
                        f"busy={busy}, log={log_frames}, checkpointed={checkpointed}"
                    )
            except Exception as wal_exc:
                wal_warning = f"PRAGMA wal_checkpoint(TRUNCATE) raised: {wal_exc}"
        finally:
            if conn is not None:
                conn.close()

        return CommitResult(
            evidence_id=eid,
            outcome=CommitOutcome.COMMITTED,
            reason="Barrier 5 SQLite commit succeeded; COMMIT_INTENT.json retained permanently",
            commit_intent_relpath=intent_relpath,
            wal_checkpoint_warning=wal_warning,
            custody_entry=committed_entry,
        )

    if lock is not None:
        lock.assert_held_for(cdir)
        return _run_under_lock(lock)
    with CaseLifecycleLock(cdir) as acquired_lock:
        return _run_under_lock(acquired_lock)


def _quarantine_uncommitted_final_dir(
    *,
    cdir: Path,
    ev_dir: Path,
    db_path: Path,
    evidence_id: str,
    actor: str,
    keypair: SigningKeyPair,
    failure_action: str,
    failure_reason: str,
    lock: CaseLifecycleLock,
    busy_timeout_ms: int,
    fsync_fn: Callable[[int], None] | None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None,
    failure_db_record_fn: Callable[..., CustodyEntry] | None,
    pending_marker_write_fn: Callable[..., Any] | None,
    unlink_intent_after_db: bool,
) -> CommitResult:
    """Quarantine `evidence/<id>.e01/`, commit `INCOMPLETE_FAILED` (or best-effort `PENDING_DB_RECORD`)."""
    qres = quarantine_evidence_directory(
        ev_dir,
        evidence_id,
        final_dir_name(evidence_id),
        lock=lock,
        fsync_fn=fsync_fn,
        renameat2_fn=renameat2_fn,
    )
    all_qpaths = _discover_quarantine_relpaths(ev_dir, evidence_id)
    if qres.quarantined_relpath not in all_qpaths:
        all_qpaths = sorted(set(all_qpaths) | {qres.quarantined_relpath})

    try:
        if failure_db_record_fn is not None:
            failure_db_record_fn(
                db_path,
                evidence_id=evidence_id,
                actor=actor,
                keypair=keypair,
                failure_action=failure_action,
                failure_reason=failure_reason,
                quarantined_relpaths=all_qpaths,
                disk_artifact_present=True,
                busy_timeout_ms=busy_timeout_ms,
            )
        else:
            _record_incomplete_failed_transaction(
                db_path,
                evidence_id=evidence_id,
                actor=actor,
                keypair=keypair,
                failure_action=failure_action,
                failure_reason=failure_reason,
                quarantined_relpaths=all_qpaths,
                disk_artifact_present=True,
                busy_timeout_ms=busy_timeout_ms,
            )
    except Exception as db_exc:
        # Quarantine is NEVER undone! Best-effort publish PENDING_DB_RECORD.json.
        pending_rel: str | None = None
        pending_payload = {
            "schema_version": MARKER_SCHEMA_VERSION,
            "marker_type": MARKER_TYPE_PENDING_DB_RECORD,
            "evidence_id": evidence_id,
            "created_at_utc": utc_now_iso(),
            "state": "NOT_COMMITTED",
            "quarantined_relpath": qres.quarantined_relpath,
            "quarantined_relpaths": all_qpaths,
            "failure_action": failure_action,
            "failure_reason": failure_reason,
            "db_error": f"{type(db_exc).__name__}: {db_exc}",
        }
        try:
            if pending_marker_write_fn is not None:
                p_res = pending_marker_write_fn(
                    ev_dir, evidence_id, MARKER_TYPE_PENDING_DB_RECORD, pending_payload
                )
            else:
                p_res = write_atomic_durable_marker(
                    ev_dir,
                    evidence_id,
                    MARKER_TYPE_PENDING_DB_RECORD,
                    pending_payload,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                )
            pending_rel = (
                p_res.marker_relpath
                if hasattr(p_res, "marker_relpath")
                else f"evidence/{pending_db_record_filename(evidence_id)}"
            )
        except Exception:
            # Even if ENOSPC prevents writing PENDING_DB_RECORD.json, Scenario B recovery
            # rediscovers evidence_id via open start entry + quarantine directory!
            pending_rel = None
        return CommitResult(
            evidence_id=evidence_id,
            outcome=CommitOutcome.NOT_COMMITTED,
            reason=f"{failure_reason}; quarantined to {qres.quarantined_relpath}; DB failure record pending ({db_exc})",
            quarantined_relpath=qres.quarantined_relpath,
            pending_db_marker_relpath=pending_rel,
        )

    # Strictly AFTER quarantine AND failure DB commit, unlink COMMIT_INTENT/INDETERMINATE + dir fsync (D5).
    if unlink_intent_after_db:
        unlink_durable_marker(ev_dir, commit_intent_filename(evidence_id), fsync_fn=fsync_fn)
        unlink_durable_marker(ev_dir, indeterminate_marker_filename(evidence_id), fsync_fn=fsync_fn)

    return CommitResult(
        evidence_id=evidence_id,
        outcome=CommitOutcome.NOT_COMMITTED,
        reason=f"{failure_reason}; quarantined to {qres.quarantined_relpath} and recorded INCOMPLETE_FAILED",
        quarantined_relpath=qres.quarantined_relpath,
    )


# ---------------------------------------------------------------------------
# Database Consistency Assessment for Recovery (R7, B3, B4)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _DbCandidateState:
    kind: str  # DB_UNAVAILABLE, DB_NONE_WITH_START, DB_NONE_NO_START, DB_COMMITTED_*, DB_FAILED_CONSISTENT, DB_INCONSISTENT
    reason: str
    recorded_quarantine_relpaths: tuple[str, ...] = ()
    reconciliation: ReconciliationResult | None = None


def _assess_db_state_for_candidate(
    cdir: Path,
    db_path: Path,
    evidence_id: str,
    quarantine_relpaths_on_disk: list[str],
    trusted_key_store: TrustedKeyStore,
    *,
    verify_segment_digests: bool,
    busy_timeout_ms: int,
) -> _DbCandidateState:
    """Classify SQLite state for `evidence_id` per Section 3.4, checking `R7` & `B3` invariants."""
    try:
        conn = _open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
    except Exception as exc:
        return _DbCandidateState(kind="DB_UNAVAILABLE", reason=f"Database unavailable: {exc}")

    try:
        try:
            item_row = conn.execute(
                "SELECT * FROM evidence_items WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            seg_rows = conn.execute(
                "SELECT * FROM evidence_segments WHERE evidence_id = ? ORDER BY segment_index ASC",
                (evidence_id,),
            ).fetchall()
            custody_rows = conn.execute(
                "SELECT * FROM custody_journal WHERE evidence_id = ? ORDER BY seq ASC",
                (evidence_id,),
            ).fetchall()
        except sqlite3.Error as exc:
            return _DbCandidateState(kind="DB_UNAVAILABLE", reason=f"SQLite read error: {exc}")

        start_rows = [r for r in custody_rows if str(r["action"]) == ACTION_ACQUISITION_STARTED]
        committed_rows = [r for r in custody_rows if str(r["action"]) in COMMITTED_CUSTODY_ACTIONS]
        failure_rows = [r for r in custody_rows if str(r["action"]) in FAILURE_CUSTODY_ACTIONS]

        # Check R7 conflicting acquired + failed entries immediately.
        if committed_rows and failure_rows:
            return _DbCandidateState(
                kind="DB_INCONSISTENT",
                reason="Both EVIDENCE_ACQUIRED* and EVIDENCE_ACQUISITION_INTERRUPTED/FAILED rows exist",
            )

        # Case 1: Zero item, zero segment, zero terminal custody rows.
        if item_row is None and not seg_rows and not committed_rows and not failure_rows:
            if not start_rows:
                return _DbCandidateState(
                    kind="DB_NONE_NO_START",
                    reason="No evidence/segment/terminal rows and no EVIDENCE_ACQUISITION_STARTED record",
                )
            # Verify custody chain + strict UTC on start entry before trusting DB_NONE_WITH_START.
            custody = CustodyChain(conn)
            vres = custody.verify_chain(trust_store=trusted_key_store)
            if not vres.valid or vres.status != STATUS_VALID_AND_TRUSTED or not vres.trusted_signer:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason=f"Custody chain untrusted/invalid for open start record: {vres.status}",
                )
            for srow in start_rows:
                try:
                    validate_iso_utc(srow["timestamp"], field_name="custody_journal.timestamp")
                except MarkerFormatError as exc:
                    return _DbCandidateState(
                        kind="DB_INCONSISTENT",
                        reason=f"Non-UTC timestamp on start custody entry: {exc}",
                    )
            return _DbCandidateState(
                kind="DB_NONE_WITH_START",
                reason="Open EVIDENCE_ACQUISITION_STARTED with zero item/segment/terminal rows",
            )

        # Case 2: INCOMPLETE_FAILED or failure custody rows present -> strict R7 consistency check.
        is_failed_item = (
            item_row is not None and str(item_row["verification_status"]) == "INCOMPLETE_FAILED"
        )
        if is_failed_item or failure_rows:
            if not is_failed_item:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason="Failure custody entry exists without matching INCOMPLETE_FAILED evidence_items row",
                )
            if len(failure_rows) != 1:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason=f"INCOMPLETE_FAILED item requires exactly 1 failure custody entry, found {len(failure_rows)}",
                )
            if seg_rows:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason="INCOMPLETE_FAILED evidence_items row has non-empty evidence_segments",
                )
            if committed_rows:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason="INCOMPLETE_FAILED item conflicts with EVIDENCE_ACQUIRED* custody entry",
                )
            if str(item_row["read_error_assurance"]) != "INCOMPLETE_OR_FAILED":
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason=f"INCOMPLETE_FAILED item has invalid read_error_assurance={item_row['read_error_assurance']!r}",
                )

            # Verify custody chain + strict UTC timestamps on failure record.
            custody = CustodyChain(conn)
            vres = custody.verify_chain(trust_store=trusted_key_store)
            if not vres.valid or vres.status != STATUS_VALID_AND_TRUSTED or not vres.trusted_signer:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason=f"Custody chain untrusted/invalid on INCOMPLETE_FAILED record: {vres.status}",
                )
            f_row = failure_rows[0]
            try:
                validate_iso_utc(item_row["acquired_at"], field_name="evidence_items.acquired_at")
                validate_iso_utc(f_row["timestamp"], field_name="custody_journal.timestamp")
                f_details = parse_strict_json(f_row["details_json"], field_name="failure details_json")
                if not isinstance(f_details, dict):
                    raise MarkerFormatError("failure details_json must be a JSON object")
                item_meta = parse_strict_json(item_row["e01_metadata_json"], field_name="e01_metadata_json")
                if not isinstance(item_meta, dict):
                    raise MarkerFormatError("e01_metadata_json must be a JSON object")
            except MarkerFormatError as exc:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason=f"Malformed INCOMPLETE_FAILED metadata/timestamp: {exc}",
                )

            rec_qpaths_raw = f_details.get("quarantined_relpaths")
            if rec_qpaths_raw is None:
                # Backward-compatible fallback if only container_relpath recorded.
                c_rel = str(item_row["container_relpath"])
                rec_qpaths = [c_rel] if c_rel else []
            else:
                if not isinstance(rec_qpaths_raw, list) or not all(
                    is_valid_quarantine_relpath(p, evidence_id) for p in rec_qpaths_raw
                ):
                    return _DbCandidateState(
                        kind="DB_INCONSISTENT",
                        reason="Invalid quarantined_relpaths inside failure custody details",
                    )
                rec_qpaths = sorted(set(rec_qpaths_raw))

            # B3: Any unrecorded split-brain .incomplete.<16hex>/ dir on disk fails closed!
            unrecorded = sorted(set(quarantine_relpaths_on_disk) - set(rec_qpaths))
            if unrecorded:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason=(
                        f"Unrecorded split-brain quarantine directory(ies) on disk not in "
                        f"INCOMPLETE_FAILED record: {unrecorded}"
                    ),
                )
            missing_recorded = sorted(set(rec_qpaths) - set(quarantine_relpaths_on_disk))
            if missing_recorded:
                return _DbCandidateState(
                    kind="DB_INCONSISTENT",
                    reason=f"Recorded quarantine directory(ies) missing on disk: {missing_recorded}",
                )

            return _DbCandidateState(
                kind="DB_FAILED_CONSISTENT",
                reason="Consistent INCOMPLETE_FAILED item, signed failure custody entry, and quarantine dirs",
                recorded_quarantine_relpaths=tuple(rec_qpaths),
            )

    finally:
        conn.close()

    # Case 3: Committed item/segment/custody rows exist -> delegate to full reconcile_commit_state.
    recon = reconcile_commit_state(
        cdir,
        evidence_id,
        trusted_key_store,
        verify_segment_digests=verify_segment_digests,
        verify_on_disk_final_dir=True,
        busy_timeout_ms=busy_timeout_ms,
    )
    if recon.outcome == CommitOutcome.COMMITTED:
        return _DbCandidateState(
            kind="DB_COMMITTED_VALID",
            reason=recon.reason,
            reconciliation=recon,
        )
    return _DbCandidateState(
        kind="DB_COMMITTED_MISMATCH_OR_NO_INTENT",
        reason=recon.reason,
        reconciliation=recon,
    )


# ---------------------------------------------------------------------------
# Complete 7-Source Serialized Idempotent Recovery (R5, R7, B3, B4, B6, C2, D5)
# ---------------------------------------------------------------------------


_RAW_INCOMPLETE_NONCE_HEX_RE = re.compile(r"^[0-9a-f]{16}$", re.ASCII)

_RAW_VERIFY_CUSTODY_ACTIONS: frozenset[str] = frozenset(
    {
        ACTION_VERIFY_PASS,
        ACTION_VERIFY_PASS_WITH_READ_ERRORS,
        "EVIDENCE_VERIFY_DB_ONLY_PASS",
        ACTION_VERIFY_TAMPER_DETECTED,
    }
)


def _parse_raw_evidence_dir_entry(name: str) -> tuple[str, str] | None:
    """Parse a raw evidence filename using the strict shared `validate_raw_evidence_id()` grammar.

    Arbitrary or non-conforming filenames return `None` and are never interpreted as valid IDs.
    Suffixes are matched strictly in longest/most-specific order.
    """
    from vestara.evidence.verify import validate_raw_evidence_id

    if "/" in name or "\\" in name or "\x00" in name:
        return None

    marker = ".raw.incomplete."
    if marker in name:
        idx = name.rfind(marker)
        stem = name[:idx]
        nonce = name[idx + len(marker) :]
        if _RAW_INCOMPLETE_NONCE_HEX_RE.fullmatch(nonce):
            try:
                eid = validate_raw_evidence_id(stem)
            except UnsafeEvidencePathError:
                return None
            return ("raw_incomplete_nonce", eid)
        return None

    if name.endswith(".raw.incomplete"):
        stem = name[: -len(".raw.incomplete")]
        try:
            eid = validate_raw_evidence_id(stem)
        except UnsafeEvidencePathError:
            return None
        return ("raw_incomplete_primary", eid)

    if name.endswith(".raw.part"):
        stem = name[: -len(".raw.part")]
        try:
            eid = validate_raw_evidence_id(stem)
        except UnsafeEvidencePathError:
            return None
        return ("raw_part", eid)

    if name.endswith(".raw"):
        stem = name[: -len(".raw")]
        try:
            eid = validate_raw_evidence_id(stem)
        except UnsafeEvidencePathError:
            return None
        return ("raw_final", eid)

    return None


def _custody_details_identify_raw(details: dict[str, Any]) -> bool:
    if details.get("image_format") == "raw":
        return True
    s_rel = details.get("staging_relpath")
    if isinstance(s_rel, str) and s_rel.endswith(".raw.part"):
        return True
    s_path = details.get("staging_path")
    if isinstance(s_path, str) and s_path.replace("\\", "/").endswith(".raw.part"):
        return True
    f_rel = details.get("final_relpath")
    if isinstance(f_rel, str) and f_rel.endswith(".raw"):
        return True
    r_rel = details.get("retained_incomplete_relpath")
    if isinstance(r_rel, str) and ".raw.incomplete" in r_rel:
        return True
    return False


def _check_raw_entry_is_regular_file(evidence_dir: Path, filename: str) -> tuple[bool, str | None]:
    """Verify `evidence/<filename>` is a real non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK`)."""
    if os.name == "posix":
        case_dir_fd: int | None = None
        ev_fd: int | None = None
        fd: int | None = None
        try:
            case_dir_fd, ev_fd, _, _ = open_evidence_dir_anchored_posix(evidence_dir)
            fd = os.open(
                filename,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=ev_fd,
            )
            st = os.fstat(fd)
            if not stat_mod.S_ISREG(st.st_mode):
                return (False, f"evidence/{filename} is not a regular file")
            return (True, None)
        except (UnsafeEvidencePathError, OSError) as exc:
            return (False, f"evidence/{filename} failed safe regular-file check: {exc}")
        finally:
            if fd is not None:
                os.close(fd)
            if ev_fd is not None:
                os.close(ev_fd)
            if case_dir_fd is not None:
                os.close(case_dir_fd)

    path = evidence_dir / filename
    try:
        st = os.lstat(path)
    except OSError as exc:
        return (False, f"evidence/{filename} unreadable: {exc}")
    if stat_mod.S_ISLNK(st.st_mode) or not stat_mod.S_ISREG(st.st_mode):
        return (False, f"evidence/{filename} is a symlink or non-regular file")
    return (True, None)


def _stable_read_hash_raw_artifact(
    evidence_dir: Path,
    filename: str,
    *,
    hash_fd_fn: Callable[[int], Any] | None = None,
) -> tuple[str, Any, str | None]:
    """Hash a raw artifact through an open descriptor with pre/post `fstat` stability checks.

    Returns `(status, hashes_or_none, error_reason)` where `status` is one of:
    - `"OK"`: descriptor was a regular file and pre/post `fstat` + directory-entry identity agreed.
    - `"UNSAFE"`: symlink, non-regular file, or anchor violation (`RAW_ARTIFACT_UNSAFE_TYPE`).
    - `"UNSTABLE"`: inode, size, mtime_ns, ctime_ns, nlink, or dir entry changed during hashing
      (`RAW_ARTIFACT_UNSTABLE_READ`).

    Note: This is a detection mechanism for observably unstable reads or concurrent swaps, not
    a kernel immutability guarantee against privileged concurrent writers.
    """
    hasher = hash_fd_fn if hash_fd_fn is not None else hash_fd
    if os.name == "posix":
        case_dir_fd: int | None = None
        ev_fd: int | None = None
        fd: int | None = None
        try:
            case_dir_fd, ev_fd, leaf_name, ev_st = open_evidence_dir_anchored_posix(evidence_dir)
            try:
                fd = os.open(
                    filename,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=ev_fd,
                )
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENXIO, errno.ENOTDIR):
                    return ("UNSAFE", None, f"Unsafe raw artifact {filename!r}: {exc}")
                return ("UNSTABLE", None, f"Failed opening raw artifact {filename!r}: {exc}")

            st_before = os.fstat(fd)
            if not stat_mod.S_ISREG(st_before.st_mode):
                return ("UNSAFE", None, f"Raw artifact {filename!r} is not a regular file")

            if fcntl is not None:
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                if flags & os.O_NONBLOCK:
                    fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)

            actual = hasher(fd)
            st_after = os.fstat(fd)

            try:
                verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
                l_after = os.lstat(filename, dir_fd=ev_fd)
            except (UnsafeEvidencePathError, OSError) as exc:
                return (
                    "UNSTABLE",
                    None,
                    f"Directory anchor or entry changed while hashing {filename!r}: {exc}",
                )

            if (
                (st_after.st_dev, st_after.st_ino) != (st_before.st_dev, st_before.st_ino)
                or int(st_after.st_size) != int(st_before.st_size)
                or int(st_after.st_size) != int(actual.size_bytes)
                or st_after.st_mtime_ns != st_before.st_mtime_ns
                or st_after.st_ctime_ns != st_before.st_ctime_ns
                or st_after.st_nlink != st_before.st_nlink
                or not stat_mod.S_ISREG(l_after.st_mode)
                or (l_after.st_dev, l_after.st_ino) != (st_before.st_dev, st_before.st_ino)
            ):
                return (
                    "UNSTABLE",
                    None,
                    f"Concurrent modification detected while hashing evidence/{filename}",
                )
            return ("OK", actual, None)
        except UnsafeEvidencePathError as exc:
            return ("UNSAFE", None, str(exc))
        except OSError as exc:
            return ("UNSTABLE", None, f"I/O error hashing evidence/{filename}: {exc}")
        finally:
            if fd is not None:
                os.close(fd)
            if ev_fd is not None:
                os.close(ev_fd)
            if case_dir_fd is not None:
                os.close(case_dir_fd)

    # Windows developer-host compatibility path (non-production).
    fd_win: int | None = None
    try:
        _check_windows_non_symlink_dir(evidence_dir)
        file_path = evidence_dir / filename
        l_before = os.lstat(file_path)
        if stat_mod.S_ISLNK(l_before.st_mode) or not stat_mod.S_ISREG(l_before.st_mode):
            return ("UNSAFE", None, f"Raw artifact {filename!r} is a symlink or non-regular file")
        fd_win = os.open(file_path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        st_before = os.fstat(fd_win)
        if not stat_mod.S_ISREG(st_before.st_mode):
            return ("UNSAFE", None, f"Raw artifact {filename!r} is not a regular file")
        actual = hasher(fd_win)
        st_after = os.fstat(fd_win)
        l_after = os.lstat(file_path)
        if (
            (st_after.st_dev, st_after.st_ino) != (st_before.st_dev, st_before.st_ino)
            or int(st_after.st_size) != int(st_before.st_size)
            or int(st_after.st_size) != int(actual.size_bytes)
            or st_after.st_mtime_ns != st_before.st_mtime_ns
            or st_after.st_ctime_ns != st_before.st_ctime_ns
            or st_after.st_nlink != st_before.st_nlink
            or stat_mod.S_ISLNK(l_after.st_mode)
            or not stat_mod.S_ISREG(l_after.st_mode)
            or (l_after.st_dev, l_after.st_ino) != (st_before.st_dev, st_before.st_ino)
        ):
            return (
                "UNSTABLE",
                None,
                f"Concurrent modification detected while hashing evidence/{filename}",
            )
        return ("OK", actual, None)
    except UnsafeEvidencePathError as exc:
        return ("UNSAFE", None, str(exc))
    except OSError as exc:
        return ("UNSTABLE", None, f"I/O error hashing evidence/{filename}: {exc}")
    finally:
        if fd_win is not None:
            os.close(fd_win)


def _classify_raw_custody_sequence(custody_rows: Sequence[sqlite3.Row]) -> str:
    """Classify the exact custody sequence for a raw `evidence_id`.

    Returns one of:
    - `"EMPTY"`: zero custody rows for this `evidence_id`.
    - `"OPEN_START"`: strictly `[EVIDENCE_ACQUISITION_STARTED]`.
    - `"TERMINAL_FAILED"`: strictly `[EVIDENCE_ACQUISITION_STARTED, EVIDENCE_ACQUISITION_FAILED]`.
    - `"TERMINAL_INTERRUPTED"`: strictly `[EVIDENCE_ACQUISITION_STARTED, EVIDENCE_ACQUISITION_INTERRUPTED]`.
    - `"COMMITTED_NEW"`: `[STARTED, ACQUIRED, *(EVIDENCE_VERIFY_*)]`.
    - `"COMMITTED_LEGACY"`: `[ACQUIRED, *(EVIDENCE_VERIFY_*)]`.
    - `"ANOMALOUS"`: any duplicate, mixed, out-of-order, verification-only (without an
      acquisition event), or unsupported event (including `EVIDENCE_ACQUIRED_WITH_READ_ERRORS`
      on raw evidence).
    """
    if not custody_rows:
        return "EMPTY"
    seqs = [int(r["seq"]) for r in custody_rows]
    if any(seqs[i] >= seqs[i + 1] for i in range(len(seqs) - 1)):
        return "ANOMALOUS"
    actions = [str(r["action"]) for r in custody_rows]

    if actions == [ACTION_ACQUISITION_STARTED]:
        return "OPEN_START"
    if actions == [ACTION_ACQUISITION_STARTED, ACTION_FAILED]:
        return "TERMINAL_FAILED"
    if actions == [ACTION_ACQUISITION_STARTED, ACTION_INTERRUPTED]:
        return "TERMINAL_INTERRUPTED"
    if (
        len(actions) >= 2
        and actions[0] == ACTION_ACQUISITION_STARTED
        and actions[1] == ACTION_ACQUIRED
        and all(a in _RAW_VERIFY_CUSTODY_ACTIONS for a in actions[2:])
    ):
        return "COMMITTED_NEW"
    if (
        len(actions) >= 1
        and actions[0] == ACTION_ACQUIRED
        and all(a in _RAW_VERIFY_CUSTODY_ACTIONS for a in actions[1:])
    ):
        return "COMMITTED_LEGACY"
    return "ANOMALOUS"


def _recover_raw_candidate(
    *,
    cdir: Path,
    ev_dir: Path,
    db_path: Path,
    eid: str,
    raw_entries: list[tuple[str, str]],
    has_e01_disk_artifacts: bool,
    db_readable: bool,
    trusted_key_store: TrustedKeyStore,
    lock: CaseLifecycleLock,
    raise_on_inconsistent: bool,
    busy_timeout_ms: int,
) -> RecoveryItemResult | None:
    """Classify one raw recovery candidate under the already-held `CaseLifecycleLock` (R-1..R-9).

    Never acquires a nested lock, never deletes or promotes ambiguous artifacts, and returns
    `None` only for clean committed or migrated legacy raw evidence (R-9).
    """
    lock.assert_held_for(cdir)

    raw_relpaths = tuple(sorted(f"evidence/{fname}" for _, fname in raw_entries))
    quarantine_relpaths = tuple(
        sorted(
            f"evidence/{fname}"
            for kind, fname in raw_entries
            if kind in ("raw_incomplete_primary", "raw_incomplete_nonce")
        )
    )

    def _emit_indeterminate(
        reason: str,
        *,
        error_code: str,
        inconsistent: bool = False,
    ) -> RecoveryItemResult:
        if raise_on_inconsistent and inconsistent:
            raise InconsistentRecoveryStateError(f"[{eid}] {reason}")
        return RecoveryItemResult(
            evidence_id=eid,
            outcome=CommitOutcome.INDETERMINATE,
            action=RecoveryAction.PRESERVED_INDETERMINATE,
            reason=reason,
            error_code=error_code,
            error_type="InconsistentRecoveryStateError" if inconsistent else None,
            quarantined_relpaths=quarantine_relpaths or raw_relpaths,
        )

    # Precedence 1 (R-8): Unsafe artifact type or unreadable DB -> fail closed.
    for _, fname in raw_entries:
        ok, err = _check_raw_entry_is_regular_file(ev_dir, fname)
        if not ok:
            return _emit_indeterminate(
                err or f"Unsafe raw artifact: evidence/{fname}",
                error_code="RAW_ARTIFACT_UNSAFE_TYPE",
            )

    if not db_readable:
        return _emit_indeterminate(
            "Case database is unavailable/unreadable; preserving raw artifacts untouched",
            error_code="DB_UNAVAILABLE",
        )

    try:
        conn = _open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
    except Exception as exc:
        return _emit_indeterminate(
            f"Case database unavailable: {exc}",
            error_code="DB_UNAVAILABLE",
        )

    try:
        try:
            item_row = conn.execute(
                "SELECT * FROM evidence_items WHERE evidence_id = ?",
                (eid,),
            ).fetchone()
            seg_rows = conn.execute(
                "SELECT * FROM evidence_segments WHERE evidence_id = ? ORDER BY segment_index ASC",
                (eid,),
            ).fetchall()
            custody_rows = conn.execute(
                "SELECT * FROM custody_journal WHERE evidence_id = ? ORDER BY seq ASC",
                (eid,),
            ).fetchall()
        except sqlite3.Error as exc:
            return _emit_indeterminate(
                f"SQLite read error inspecting raw candidate: {exc}",
                error_code="DB_UNAVAILABLE",
            )

        # Precedence 2 (R-5): Cross-format conflict, multiple raw artifacts, or anomalous custody.
        if has_e01_disk_artifacts:
            return _emit_indeterminate(
                f"Cross-format artifact conflict: both E01 and raw artifacts exist for {eid!r}",
                error_code="RAW_CONFLICTING_ARTIFACTS",
                inconsistent=True,
            )
        if item_row is not None and str(item_row["image_format"]) != "raw":
            return _emit_indeterminate(
                f"Cross-format DB conflict: evidence_items.image_format={item_row['image_format']!r} "
                f"conflicts with raw artifacts for {eid!r}",
                error_code="RAW_CONFLICTING_ARTIFACTS",
                inconsistent=True,
            )
        if len(raw_entries) > 1:
            return _emit_indeterminate(
                f"Multiple conflicting raw artifacts present on disk for {eid!r}: {list(raw_relpaths)}",
                error_code="RAW_CONFLICTING_ARTIFACTS",
                inconsistent=True,
            )

        seq_kind = _classify_raw_custody_sequence(custody_rows)
        if seq_kind == "ANOMALOUS":
            return _emit_indeterminate(
                f"Anomalous custody event sequence for raw evidence {eid!r}: "
                f"{[str(r['action']) for r in custody_rows]}",
                error_code="RAW_ANOMALOUS_CUSTODY_SEQUENCE",
                inconsistent=True,
            )

        is_committed_item = (
            item_row is not None
            and str(item_row["image_format"]) == "raw"
            and str(item_row["verification_status"]) != "INCOMPLETE_FAILED"
        )
        single_kind = raw_entries[0][0] if len(raw_entries) == 1 else None
        single_name = raw_entries[0][1] if len(raw_entries) == 1 else None

        if is_committed_item and single_kind in (
            "raw_part",
            "raw_incomplete_primary",
            "raw_incomplete_nonce",
        ):
            return _emit_indeterminate(
                f"Committed raw evidence row conflicts with staging/quarantine artifact evidence/{single_name}",
                error_code="RAW_CONFLICTING_ARTIFACTS",
                inconsistent=True,
            )

        # Precedence 3 (R-1..R-4): Open raw acquisition or orphaned single raw artifact without terminal DB record.
        if seq_kind == "OPEN_START":
            if item_row is not None or seg_rows:
                return _emit_indeterminate(
                    f"Open raw EVIDENCE_ACQUISITION_STARTED conflicts with existing DB item/segment rows for {eid!r}",
                    error_code="RAW_CONFLICTING_ARTIFACTS",
                    inconsistent=True,
                )
            if single_kind is None:
                return _emit_indeterminate(
                    "Open raw EVIDENCE_ACQUISITION_STARTED with no raw artifacts on disk; preserved untouched",
                    error_code="RAW_OPEN_START_NO_ARTIFACT",
                )
            if single_kind == "raw_part":
                return _emit_indeterminate(
                    f"Interrupted raw acquisition staging file evidence/{single_name}; preserved untouched",
                    error_code="RAW_INTERRUPTED_STAGING_PART",
                )
            if single_kind == "raw_final":
                return _emit_indeterminate(
                    f"Promoted raw evidence file evidence/{single_name} without committed DB record; preserved untouched",
                    error_code="RAW_PROMOTED_UNCOMMITTED",
                )
            return _emit_indeterminate(
                f"Quarantined raw file evidence/{single_name} without terminal failure DB record; preserved untouched",
                error_code="RAW_QUARANTINE_UNCOMMITTED",
            )

        if seq_kind == "EMPTY" and item_row is None and not seg_rows:
            if single_kind == "raw_part":
                return _emit_indeterminate(
                    f"Orphan raw staging file evidence/{single_name} without DB/custody record; preserved untouched",
                    error_code="RAW_INTERRUPTED_STAGING_PART",
                )
            if single_kind == "raw_final":
                return _emit_indeterminate(
                    f"Uncommitted raw file evidence/{single_name} without DB/custody record; preserved untouched",
                    error_code="RAW_PROMOTED_UNCOMMITTED",
                )
            if single_kind in ("raw_incomplete_primary", "raw_incomplete_nonce"):
                return _emit_indeterminate(
                    f"Orphan raw quarantine file evidence/{single_name} without terminal DB record; preserved untouched",
                    error_code="RAW_QUARANTINE_UNCOMMITTED",
                )

        def _verify_trusted_chain_and_parse_details(
            rows: Sequence[sqlite3.Row],
        ) -> tuple[bool, list[dict[str, Any]], str | None]:
            custody = CustodyChain(conn)
            vres = custody.verify_chain(trust_store=trusted_key_store)
            if not vres.valid or vres.status != STATUS_VALID_AND_TRUSTED or not vres.trusted_signer:
                return (
                    False,
                    [],
                    f"Custody chain untrusted or invalid ({vres.status})",
                )
            parsed_details: list[dict[str, Any]] = []
            for r in rows:
                try:
                    validate_iso_utc(r["timestamp"], field_name="custody_journal.timestamp")
                    d_obj = parse_strict_json(r["details_json"], field_name="custody.details_json")
                    if not isinstance(d_obj, dict):
                        raise MarkerFormatError("custody details_json must be a JSON object")
                    parsed_details.append(d_obj)
                except MarkerFormatError as exc:
                    return (False, [], f"Invalid custody timestamp or details_json: {exc}")
            return (True, parsed_details, None)

        # Precedence 4 (R-6 / R-7): Terminal raw failure (`EVIDENCE_ACQUISITION_FAILED`).
        if seq_kind == "TERMINAL_FAILED":
            ok_chain, parsed_list, chain_err = _verify_trusted_chain_and_parse_details(custody_rows)
            if not ok_chain:
                return _emit_indeterminate(
                    f"Terminal raw failure custody verification failed: {chain_err}",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )
            fail_details = parsed_list[1]
            if seg_rows:
                return _emit_indeterminate(
                    "Terminal raw failure has unexpected evidence_segments rows",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )
            if fail_details.get("image_format") != "raw":
                return _emit_indeterminate(
                    "Terminal raw failure custody details missing image_format='raw'",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )

            # R-6(b): Zero-artifact terminal Step 10 failure (single exact representation).
            if single_kind is None:
                if item_row is not None:
                    return _emit_indeterminate(
                        "Zero-artifact terminal raw failure unexpectedly has an evidence_items row (missing recorded file?)",
                        error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                        inconsistent=True,
                    )
                if not (
                    "retained_incomplete_path" in fail_details
                    and fail_details["retained_incomplete_path"] is None
                    and "retained_incomplete_relpath" in fail_details
                    and fail_details["retained_incomplete_relpath"] is None
                    and "retained_size_bytes" in fail_details
                    and is_strict_int(fail_details["retained_size_bytes"])
                    and fail_details["retained_size_bytes"] == 0
                    and "retained_sha256" in fail_details
                    and fail_details["retained_sha256"] is None
                    and "retained_blake2b" in fail_details
                    and fail_details["retained_blake2b"] is None
                ):
                    return _emit_indeterminate(
                        "Zero-artifact terminal raw failure custody details do not match exact zero-byte schema",
                        error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                        inconsistent=True,
                    )
                return RecoveryItemResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.NOT_COMMITTED,
                    action=RecoveryAction.NO_ACTION_NEEDED,
                    reason="Verified terminal zero-artifact raw EVIDENCE_ACQUISITION_FAILED state",
                )

            # R-6(a): Retained partial artifact terminal Step 10 failure.
            if single_kind not in ("raw_incomplete_primary", "raw_incomplete_nonce") or single_name is None:
                return _emit_indeterminate(
                    f"Terminal raw failure conflicts with non-quarantine artifact evidence/{single_name}",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )
            if item_row is None:
                return _emit_indeterminate(
                    f"Terminal raw failure has on-disk evidence/{single_name} without INCOMPLETE_FAILED DB row",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )
            expected_rel = f"evidence/{single_name}"
            try:
                validate_iso_utc(item_row["acquired_at"], field_name="evidence_items.acquired_at")
            except MarkerFormatError as exc:
                return _emit_indeterminate(
                    f"Invalid acquired_at timestamp on INCOMPLETE_FAILED row: {exc}",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )
            item_size = item_row["size_bytes"]
            item_sha = str(item_row["sha256"])
            item_b2b = str(item_row["blake2b"])
            if not (
                str(item_row["image_format"]) == "raw"
                and str(item_row["verification_status"]) == "INCOMPLETE_FAILED"
                and str(item_row["read_error_assurance"]) == "INCOMPLETE_OR_FAILED"
                and is_strict_int(item_row["segment_count"])
                and item_row["segment_count"] == 0
                and is_strict_int(item_size)
                and item_size > 0
                and is_hex64(item_sha)
                and is_hex64(item_b2b)
                and str(item_row["container_relpath"]) == expected_rel
            ):
                return _emit_indeterminate(
                    "Terminal raw failure DB row violates INCOMPLETE_FAILED raw schema/identity invariants",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )
            if not (
                fail_details.get("retained_incomplete_relpath") == expected_rel
                and isinstance(fail_details.get("retained_incomplete_path"), str)
                and bool(fail_details["retained_incomplete_path"])
                and is_strict_int(fail_details.get("retained_size_bytes"))
                and fail_details["retained_size_bytes"] == item_size
                and fail_details.get("retained_sha256") == item_sha
                and fail_details.get("retained_blake2b") == item_b2b
            ):
                return _emit_indeterminate(
                    "Signed EVIDENCE_ACQUISITION_FAILED custody details missing or inconsistent with DB/file identity",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )

            read_status, actual, read_err = _stable_read_hash_raw_artifact(ev_dir, single_name)
            if read_status == "UNSAFE":
                return _emit_indeterminate(
                    read_err or f"Unsafe raw artifact evidence/{single_name}",
                    error_code="RAW_ARTIFACT_UNSAFE_TYPE",
                )
            if read_status == "UNSTABLE":
                return _emit_indeterminate(
                    read_err or f"Unstable read hashing evidence/{single_name}",
                    error_code="RAW_ARTIFACT_UNSTABLE_READ",
                )
            if (
                actual.size_bytes != item_size
                or actual.sha256 != item_sha
                or actual.blake2b != item_b2b
            ):
                return _emit_indeterminate(
                    f"Quarantined raw artifact evidence/{single_name} digest/size disagrees with DB and signed custody",
                    error_code="RAW_TERMINAL_FAILURE_MISMATCH",
                    inconsistent=True,
                )
            return RecoveryItemResult(
                evidence_id=eid,
                outcome=CommitOutcome.NOT_COMMITTED,
                action=RecoveryAction.NO_ACTION_NEEDED,
                reason=f"Verified terminal raw EVIDENCE_ACQUISITION_FAILED state for {expected_rel}; preserved untouched",
                quarantined_relpaths=(expected_rel,),
            )

        # Precedence 5 (R-6b / R-7b): Terminal raw interruption (`EVIDENCE_ACQUISITION_INTERRUPTED`).
        if seq_kind == "TERMINAL_INTERRUPTED":
            ok_chain, parsed_list, chain_err = _verify_trusted_chain_and_parse_details(custody_rows)
            if not ok_chain:
                return _emit_indeterminate(
                    f"Terminal raw interruption custody verification failed: {chain_err}",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )
            int_details = parsed_list[1]
            if seg_rows:
                return _emit_indeterminate(
                    "Terminal raw interruption has unexpected evidence_segments rows",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )
            if int_details.get("image_format") != "raw":
                return _emit_indeterminate(
                    "Terminal raw interruption custody details missing image_format='raw'",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )
            if item_row is None:
                return _emit_indeterminate(
                    "Terminal raw interruption missing required INCOMPLETE_FAILED evidence_items row",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )
            try:
                validate_iso_utc(item_row["acquired_at"], field_name="evidence_items.acquired_at")
            except MarkerFormatError as exc:
                return _emit_indeterminate(
                    f"Invalid acquired_at timestamp on interrupted INCOMPLETE_FAILED row: {exc}",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )

            # R-6b(b): Zero-artifact terminal raw interruption (exact Revision 5 specification).
            if single_kind is None:
                db_ok = (
                    str(item_row["image_format"]) == "raw"
                    and str(item_row["verification_status"]) == "INCOMPLETE_FAILED"
                    and str(item_row["read_error_assurance"]) == "INCOMPLETE_OR_FAILED"
                    and is_strict_int(item_row["size_bytes"])
                    and item_row["size_bytes"] == 0
                    and is_strict_int(item_row["total_container_bytes"])
                    and item_row["total_container_bytes"] == 0
                    and is_strict_int(item_row["segment_count"])
                    and item_row["segment_count"] == 0
                    and str(item_row["sha256"]) == ""
                    and str(item_row["blake2b"]) == ""
                    and str(item_row["acquired_stream_sha256"]) == ""
                    and str(item_row["acquired_stream_blake2b"]) == ""
                    and item_row["source_stream_sha256"] is None
                    and item_row["source_stream_blake2b"] is None
                    and str(item_row["image_path"]) == ""
                    and str(item_row["container_relpath"]) == ""
                    and item_row["verified_at"] is None
                )
                details_ok = (
                    "disk_artifact_present" in int_details
                    and int_details["disk_artifact_present"] is False
                    and "retained_incomplete_relpath" in int_details
                    and int_details["retained_incomplete_relpath"] is None
                    and "retained_incomplete_path" in int_details
                    and int_details["retained_incomplete_path"] is None
                    and "retained_size_bytes" in int_details
                    and is_strict_int(int_details["retained_size_bytes"])
                    and int_details["retained_size_bytes"] == 0
                    and "retained_sha256" in int_details
                    and int_details["retained_sha256"] is None
                    and "retained_blake2b" in int_details
                    and int_details["retained_blake2b"] is None
                )
                if not (db_ok and details_ok):
                    return _emit_indeterminate(
                        "Zero-artifact terminal raw interruption violates exact R-6b(b) DB or signed custody schema",
                        error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                        inconsistent=True,
                    )
                return RecoveryItemResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.NOT_COMMITTED,
                    action=RecoveryAction.NO_ACTION_NEEDED,
                    reason="Verified terminal zero-artifact raw EVIDENCE_ACQUISITION_INTERRUPTED state; preserved untouched",
                )

            # R-6b(a): Retained partial artifact terminal raw interruption.
            if single_kind not in ("raw_incomplete_primary", "raw_incomplete_nonce") or single_name is None:
                return _emit_indeterminate(
                    f"Terminal raw interruption conflicts with non-quarantine artifact evidence/{single_name}",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )
            expected_rel = f"evidence/{single_name}"
            item_size = item_row["size_bytes"]
            item_sha = str(item_row["sha256"])
            item_b2b = str(item_row["blake2b"])
            if not (
                str(item_row["image_format"]) == "raw"
                and str(item_row["verification_status"]) == "INCOMPLETE_FAILED"
                and str(item_row["read_error_assurance"]) == "INCOMPLETE_OR_FAILED"
                and is_strict_int(item_row["segment_count"])
                and item_row["segment_count"] == 0
                and is_strict_int(item_size)
                and item_size > 0
                and is_hex64(item_sha)
                and is_hex64(item_b2b)
                and str(item_row["container_relpath"]) == expected_rel
            ):
                return _emit_indeterminate(
                    "Terminal raw interruption DB row violates INCOMPLETE_FAILED raw schema/identity invariants",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )
            if not (
                int_details.get("retained_incomplete_relpath") == expected_rel
                and is_strict_int(int_details.get("retained_size_bytes"))
                and int_details["retained_size_bytes"] == item_size
                and int_details.get("retained_sha256") == item_sha
                and int_details.get("retained_blake2b") == item_b2b
            ):
                return _emit_indeterminate(
                    "Signed EVIDENCE_ACQUISITION_INTERRUPTED details missing or inconsistent with DB/file identity",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )

            read_status, actual, read_err = _stable_read_hash_raw_artifact(ev_dir, single_name)
            if read_status == "UNSAFE":
                return _emit_indeterminate(
                    read_err or f"Unsafe raw artifact evidence/{single_name}",
                    error_code="RAW_ARTIFACT_UNSAFE_TYPE",
                )
            if read_status == "UNSTABLE":
                return _emit_indeterminate(
                    read_err or f"Unstable read hashing evidence/{single_name}",
                    error_code="RAW_ARTIFACT_UNSTABLE_READ",
                )
            if (
                actual.size_bytes != item_size
                or actual.sha256 != item_sha
                or actual.blake2b != item_b2b
            ):
                return _emit_indeterminate(
                    f"Interrupted raw artifact evidence/{single_name} digest/size disagrees with DB and signed custody",
                    error_code="RAW_TERMINAL_INTERRUPTION_MISMATCH",
                    inconsistent=True,
                )
            return RecoveryItemResult(
                evidence_id=eid,
                outcome=CommitOutcome.NOT_COMMITTED,
                action=RecoveryAction.NO_ACTION_NEEDED,
                reason=f"Verified terminal raw EVIDENCE_ACQUISITION_INTERRUPTED state for {expected_rel}; preserved untouched",
                quarantined_relpaths=(expected_rel,),
            )

        # Precedence 6 (R-9): Clean committed or migrated legacy raw evidence -> leave untouched.
        if (
            is_committed_item
            and seq_kind in ("COMMITTED_NEW", "COMMITTED_LEGACY", "EMPTY")
            and single_kind in (None, "raw_final")
        ):
            return None

        # Catch-all fail-closed for any remaining inconsistent raw DB/custody/artifact state
        # (e.g., INCOMPLETE_FAILED raw row with EMPTY custody, or COMMITTED custody with no DB row).
        return _emit_indeterminate(
            f"Inconsistent raw recovery state (seq={seq_kind}, db_status="
            f"{item_row['verification_status'] if item_row is not None else None!r}, "
            f"artifacts={list(raw_relpaths)})",
            error_code="RAW_TERMINAL_FAILURE_MISMATCH",
            inconsistent=True,
        )
    finally:
        conn.close()


def _check_dir_entry_is_real_dir(evidence_dir: Path, dirname: str) -> tuple[bool, str | None]:
    """Verify `evidence/<dirname>` is a real non-symlink directory (`O_NOFOLLOW`)."""
    if os.name == "posix":
        case_dir_fd: int | None = None
        ev_fd: int | None = None
        sub_fd: int | None = None
        try:
            case_dir_fd, ev_fd, _, _ = open_evidence_dir_anchored_posix(evidence_dir)
            sub_fd = os.open(
                dirname,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=ev_fd,
            )
            st = os.fstat(sub_fd)
            if not stat_mod.S_ISDIR(st.st_mode):
                return (False, f"evidence/{dirname} is not a directory")
            return (True, None)
        except (UnsafeEvidencePathError, OSError) as exc:
            return (False, f"evidence/{dirname} failed non-symlink directory check: {exc}")
        finally:
            if sub_fd is not None:
                os.close(sub_fd)
            if ev_fd is not None:
                os.close(ev_fd)
            if case_dir_fd is not None:
                os.close(case_dir_fd)

    path = evidence_dir / dirname
    try:
        st = os.lstat(path)
    except OSError as exc:
        return (False, f"evidence/{dirname} unreadable: {exc}")
    if stat_mod.S_ISLNK(st.st_mode) or not stat_mod.S_ISDIR(st.st_mode):
        return (False, f"evidence/{dirname} is a symlink or non-directory")
    return (True, None)


def recover_interrupted_acquisitions(
    case_dir: Path | str,
    *,
    actor: str,
    keypair: SigningKeyPair,
    trusted_key_store: TrustedKeyStore,
    blocking_lock: bool = True,
    verify_segment_digests: bool = False,
    raise_on_inconsistent: bool = False,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    fsync_fn: Callable[[int], None] | None = None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None = None,
    failure_db_record_fn: Callable[..., CustodyEntry] | None = None,
    pending_marker_write_fn: Callable[..., Any] | None = None,
) -> RecoveryReport:
    """Run serialized, idempotent 7-source crash recovery enforcing Section 3.4's 16-row matrix.

    Candidate discovery sources (`C2`, `B3`):
      1. `evidence/<id>.e01.COMMIT_INTENT.json`
      2. `evidence/<id>.e01.INDETERMINATE_RECONCILIATION_REQUIRED.json`
      3. `evidence/<id>.e01.incomplete.PENDING_DB_RECORD.json`
      4. `evidence/.staging.<id>.e01/`
      5. `evidence/<id>.e01/`
      6. ALL quarantine directories `evidence/<id>.e01.incomplete/` AND
         `evidence/<id>.e01.incomplete.<16hex>/` (deterministic scan, zero nonce guessing)
      7. Every open `EVIDENCE_ACQUISITION_STARTED` entry in `case.sqlite` (even with zero
         disk artifacts — Scenario A).

    Legacy Phase 2 migrated raw evidence (`evidence/<id>.raw`) without an open
    `EVIDENCE_ACQUISITION_STARTED` entry is outside all 7 sources and left untouched.
    """
    cdir = Path(case_dir).resolve()
    ev_dir = cdir / "evidence"
    db_path = cdir / "case.sqlite"

    lock = CaseLifecycleLock(cdir)
    lock.acquire(blocking=blocking_lock)
    try:
        # Validate `evidence/` via anchored O_NOFOLLOW open BEFORE any temp cleanup or scan!
        # Raises UnsafeEvidencePathError if `case/evidence` is a symlink (even dangling)
        # or non-directory; returns None only on genuine ENOENT.
        pre_entries = list_evidence_dir_safe(ev_dir)
        cleaned_temps: list[str] = []
        if pre_entries is not None:
            cleaned_temps = cleanup_stale_marker_temps(ev_dir, lock=lock, fsync_fn=fsync_fn)

        # Build disk inventory from Sources 1-6 (E01) plus raw-artifact scan under lock.
        disk_inventory: dict[str, dict[str, Any]] = {}
        raw_disk_entries: dict[str, list[tuple[str, str]]] = {}
        raw_candidate_eids: set[str] = set()

        def _ensure_inv(eid: str) -> dict[str, Any]:
            if eid not in disk_inventory:
                disk_inventory[eid] = {
                    "staging": False,
                    "final": False,
                    "quarantine_dirs": [],  # list of relpaths
                    "has_intent": False,
                    "has_indet": False,
                    "has_pending": False,
                    "dir_anomalies": [],
                }
            return disk_inventory[eid]

        ev_entries = list_evidence_dir_safe(ev_dir)
        if ev_entries is not None:
            for name in ev_entries:
                parsed = parse_evidence_dir_entry(name)
                if parsed is not None:
                    kind, eid = parsed
                    if kind == "marker_temp":
                        continue
                    inv = _ensure_inv(eid)
                    if kind == "staging":
                        inv["staging"] = True
                        ok, err = _check_dir_entry_is_real_dir(ev_dir, name)
                        if not ok:
                            inv["dir_anomalies"].append(err)
                    elif kind == "final":
                        inv["final"] = True
                        ok, err = _check_dir_entry_is_real_dir(ev_dir, name)
                        if not ok:
                            inv["dir_anomalies"].append(err)
                    elif kind in ("quarantine_primary", "quarantine_nonce"):
                        inv["quarantine_dirs"].append(f"evidence/{name}")
                        ok, err = _check_dir_entry_is_real_dir(ev_dir, name)
                        if not ok:
                            inv["dir_anomalies"].append(err)
                    elif kind == "commit_intent":
                        inv["has_intent"] = True
                    elif kind == "indeterminate":
                        inv["has_indet"] = True
                    elif kind == "pending_db_record":
                        inv["has_pending"] = True
                    continue

                raw_parsed = _parse_raw_evidence_dir_entry(name)
                if raw_parsed is not None:
                    raw_kind, raw_eid = raw_parsed
                    raw_disk_entries.setdefault(raw_eid, []).append((raw_kind, name))
                    raw_candidate_eids.add(raw_eid)

        # Source 7: Open EVIDENCE_ACQUISITION_STARTED entries + raw DB/custody candidates in case.sqlite.
        db_readable = True
        try:
            ro_conn = _open_readonly_connection(db_path, busy_timeout_ms=busy_timeout_ms)
            try:
                from vestara.evidence.verify import validate_raw_evidence_id

                # Discover raw-associated DB/custody candidates (e.g., R-1 open raw start with 0 files,
                # R-6(b) / R-6b(b) zero-artifact terminal raw failures/interruptions, R-7 / R-7b missing
                # recorded files, and R-5 anomalous custody sequences on raw evidence).
                raw_db_item_eids: set[str] = set()
                for item_r in ro_conn.execute(
                    "SELECT evidence_id, verification_status FROM evidence_items WHERE image_format = 'raw'"
                ).fetchall():
                    try:
                        r_eid = validate_raw_evidence_id(item_r["evidence_id"])
                    except UnsafeEvidencePathError:
                        continue
                    raw_db_item_eids.add(r_eid)
                    if str(item_r["verification_status"]) == "INCOMPLETE_FAILED":
                        raw_candidate_eids.add(r_eid)

                custody_eids = [
                    row["evidence_id"]
                    for row in ro_conn.execute(
                        "SELECT DISTINCT evidence_id FROM custody_journal WHERE evidence_id IS NOT NULL ORDER BY evidence_id ASC"
                    ).fetchall()
                ]
                for raw_eid in custody_eids:
                    try:
                        eid = validate_evidence_id(raw_eid)
                    except UnsafeEvidencePathError:
                        continue
                    c_rows = ro_conn.execute(
                        "SELECT seq, action, details_json FROM custody_journal WHERE evidence_id = ? ORDER BY seq ASC",
                        (eid,),
                    ).fetchall()
                    is_raw_identified = eid in raw_db_item_eids or eid in raw_disk_entries
                    if not is_raw_identified:
                        for cr in c_rows:
                            try:
                                d_obj = parse_strict_json(
                                    cr["details_json"], field_name="custody.details_json"
                                )
                            except MarkerFormatError:
                                continue
                            if isinstance(d_obj, dict) and _custody_details_identify_raw(d_obj):
                                is_raw_identified = True
                                break

                    if is_raw_identified:
                        try:
                            validate_raw_evidence_id(eid)
                        except UnsafeEvidencePathError:
                            continue
                        seq_kind = _classify_raw_custody_sequence(c_rows)
                        if seq_kind in (
                            "OPEN_START",
                            "TERMINAL_FAILED",
                            "TERMINAL_INTERRUPTED",
                            "ANOMALOUS",
                        ):
                            raw_candidate_eids.add(eid)
                        continue

                    # Pure E01 candidate (unmodified Source 7 open-start discovery).
                    if _has_open_start_entry(ro_conn, eid):
                        _ensure_inv(eid)
            finally:
                ro_conn.close()
        except Exception:
            db_readable = False

        results: list[RecoveryItemResult] = []
        for eid in sorted(set(disk_inventory.keys()) | raw_candidate_eids):
            if eid in raw_candidate_eids:
                raw_res = _recover_raw_candidate(
                    cdir=cdir,
                    ev_dir=ev_dir,
                    db_path=db_path,
                    eid=eid,
                    raw_entries=sorted(raw_disk_entries.get(eid, [])),
                    has_e01_disk_artifacts=(eid in disk_inventory),
                    db_readable=db_readable,
                    trusted_key_store=trusted_key_store,
                    lock=lock,
                    raise_on_inconsistent=raise_on_inconsistent,
                    busy_timeout_ms=busy_timeout_ms,
                )
                if raw_res is not None:
                    results.append(raw_res)
                continue

            inv = disk_inventory[eid]
            qdirs: list[str] = sorted(inv["quarantine_dirs"])
            has_staging: bool = inv["staging"]
            has_final: bool = inv["final"]
            has_quarantine: bool = bool(qdirs)
            has_intent: bool = inv["has_intent"]
            has_indet: bool = inv["has_indet"]
            has_pending: bool = inv["has_pending"]

            def _emit_indeterminate(
                reason: str,
                *,
                error_code: str,
                error_type: str | None = None,
            ) -> RecoveryItemResult:
                if raise_on_inconsistent and error_type == "InconsistentRecoveryStateError":
                    raise InconsistentRecoveryStateError(f"[{eid}] {reason}")
                return RecoveryItemResult(
                    evidence_id=eid,
                    outcome=CommitOutcome.INDETERMINATE,
                    action=RecoveryAction.PRESERVED_INDETERMINATE,
                    reason=reason,
                    error_code=error_code,
                    error_type=error_type,
                    quarantined_relpaths=tuple(qdirs),
                )

            # Symlink or non-directory anomaly on any evidence directory -> fail closed!
            if inv["dir_anomalies"]:
                results.append(
                    _emit_indeterminate(
                        f"Unsafe directory anomaly: {'; '.join(inv['dir_anomalies'])}",
                        error_code="UNSAFE_EVIDENCE_PATH",
                        error_type="UnsafeEvidencePathError",
                    )
                )
                continue

            # If DB unreadable -> Row 15 INDETERMINATE (Invariant P1).
            if not db_readable:
                results.append(
                    _emit_indeterminate(
                        "Case database is unavailable/unreadable; preserving all artifacts untouched",
                        error_code="DB_UNAVAILABLE",
                    )
                )
                continue

            # Validate any markers present on disk BEFORE applying matrix rows.
            _, intent_data, intent_err = _load_optional_marker(ev_dir, eid, MARKER_TYPE_COMMIT_INTENT)
            _, indet_data, indet_err = _load_optional_marker(ev_dir, eid, MARKER_TYPE_INDETERMINATE)
            _, pend_data, pend_err = _load_optional_marker(ev_dir, eid, MARKER_TYPE_PENDING_DB_RECORD)

            # Row 9: Orphaned COMMIT_INTENT with missing final/staging/quarantine (ANY DB state).
            if not has_staging and not has_final and not has_quarantine and has_intent:
                results.append(
                    _emit_indeterminate(
                        "Orphaned COMMIT_INTENT.json with missing evidence/<id>.e01/ directory",
                        error_code="ORPHANED_INTENT_MISSING_FINAL_DIR",
                        error_type="InconsistentRecoveryStateError",
                    )
                )
                continue

            # Row 10: Orphaned INDETERMINATE or PENDING marker with missing directories (ANY DB state).
            if not has_staging and not has_final and not has_quarantine and (has_indet or has_pending):
                results.append(
                    _emit_indeterminate(
                        "Orphaned recovery marker without its referenced evidence directory",
                        error_code="ORPHANED_MARKER_MISSING_EVIDENCE_DIR",
                        error_type="InconsistentRecoveryStateError",
                    )
                )
                continue

            # Row 11: STAGING alongside COMMIT_INTENT or INDETERMINATE (ANY DB state).
            if has_staging and not has_final and (has_intent or has_indet):
                results.append(
                    _emit_indeterminate(
                        "COMMIT_INTENT/INDETERMINATE marker is forbidden alongside staging directory",
                        error_code="STAGING_WITH_COMMIT_INTENT",
                        error_type="InconsistentRecoveryStateError",
                    )
                )
                continue

            # Row 12: Simultaneous staging AND final directories (split-brain, ANY DB state).
            if has_staging and has_final:
                results.append(
                    _emit_indeterminate(
                        "Split-brain: both .staging.<id>.e01/ and <id>.e01/ exist simultaneously",
                        error_code="SPLIT_BRAIN_STAGING_AND_FINAL",
                        error_type="InconsistentRecoveryStateError",
                    )
                )
                continue

            # Row 13: Final dir + PENDING marker, OR any corrupt/conflicting marker.
            if has_final and has_pending:
                results.append(
                    _emit_indeterminate(
                        "Contradictory state: final <id>.e01/ exists alongside PENDING_DB_RECORD.json",
                        error_code="FINAL_WITH_PENDING_MARKER",
                        error_type="InconsistentRecoveryStateError",
                    )
                )
                continue
            if intent_err is not None:
                results.append(
                    _emit_indeterminate(
                        f"Malformed/tampered COMMIT_INTENT.json: {intent_err}",
                        error_code="INVALID_COMMIT_INTENT",
                        error_type="MarkerFormatError",
                    )
                )
                continue
            if indet_err is not None:
                results.append(
                    _emit_indeterminate(
                        f"Malformed/tampered INDETERMINATE marker: {indet_err}",
                        error_code="INVALID_INDETERMINATE_MARKER",
                        error_type="MarkerFormatError",
                    )
                )
                continue
            if pend_err is not None:
                results.append(
                    _emit_indeterminate(
                        f"Malformed/tampered PENDING_DB_RECORD marker: {pend_err}",
                        error_code="INVALID_PENDING_MARKER",
                        error_type="MarkerFormatError",
                    )
                )
                continue
            if intent_data is not None and indet_data is not None:
                if not markers_agree_on_expected_manifest(intent_data, indet_data):
                    results.append(
                        _emit_indeterminate(
                            "COMMIT_INTENT and INDETERMINATE markers disagree on expected manifest",
                            error_code="MARKER_CONFLICT",
                            error_type="MarkerConflictError",
                        )
                    )
                    continue
            if indet_data is not None and intent_data is None and has_final:
                results.append(
                    _emit_indeterminate(
                        "INDETERMINATE marker exists without primary COMMIT_INTENT.json",
                        error_code="MISSING_PRIMARY_COMMIT_INTENT",
                        error_type="InconsistentRecoveryStateError",
                    )
                )
                continue
            if pend_data is not None:
                missing_listed = [
                    p for p in pend_data["quarantined_relpaths"] if p not in qdirs
                ]
                if missing_listed:
                    results.append(
                        _emit_indeterminate(
                            f"PENDING_DB_RECORD references missing quarantine directory(ies): {missing_listed}",
                            error_code="PENDING_MARKER_MISSING_QUARANTINE_DIR",
                            error_type="InconsistentRecoveryStateError",
                        )
                    )
                    continue

            # Assess SQLite state for candidate.
            db_state = _assess_db_state_for_candidate(
                cdir,
                db_path,
                eid,
                qdirs,
                trusted_key_store,
                verify_segment_digests=verify_segment_digests,
                busy_timeout_ms=busy_timeout_ms,
            )

            # Row 14: Disk artifacts/markers exist with DB_NONE_NO_START.
            if db_state.kind == "DB_NONE_NO_START":
                results.append(
                    _emit_indeterminate(
                        "Disk artifact/marker exists without any EVIDENCE_ACQUISITION_STARTED record in case.sqlite",
                        error_code="UNTRACKED_ARTIFACT_WITHOUT_START_RECORD",
                        error_type="InconsistentRecoveryStateError",
                    )
                )
                continue

            # Row 15: DB_UNAVAILABLE, DB_INCONSISTENT, DB_COMMITTED_MISMATCH_OR_NO_INTENT.
            if db_state.kind == "DB_UNAVAILABLE":
                results.append(_emit_indeterminate(db_state.reason, error_code="DB_UNAVAILABLE"))
                continue
            if db_state.kind == "DB_INCONSISTENT":
                results.append(
                    _emit_indeterminate(
                        db_state.reason,
                        error_code="DB_INCONSISTENT",
                        error_type="InconsistentRecoveryStateError",
                    )
                )
                continue
            if db_state.kind == "DB_COMMITTED_MISMATCH_OR_NO_INTENT":
                err_code = (
                    db_state.reconciliation.error_code
                    if db_state.reconciliation is not None and db_state.reconciliation.error_code
                    else "COMMITTED_RECONCILIATION_MISMATCH"
                )
                results.append(_emit_indeterminate(db_state.reason, error_code=err_code))
                continue

            # Row 5 & Row 6: DB_COMMITTED_VALID.
            if db_state.kind == "DB_COMMITTED_VALID":
                if not has_final or has_staging or has_quarantine or has_pending or not has_intent:
                    results.append(
                        _emit_indeterminate(
                            "Committed DB conflicts with staging/quarantine/missing-final/pending state",
                            error_code="COMMITTED_SPLIT_BRAIN",
                            error_type="InconsistentRecoveryStateError",
                        )
                    )
                    continue
                if has_indet:
                    # Row 6: unlink ONLY INDETERMINATE marker + dir fsync; retain COMMIT_INTENT permanently!
                    unlink_durable_marker(
                        ev_dir, indeterminate_marker_filename(eid), fsync_fn=fsync_fn
                    )
                    results.append(
                        RecoveryItemResult(
                            evidence_id=eid,
                            outcome=CommitOutcome.COMMITTED,
                            action=RecoveryAction.RECONCILED_COMMITTED,
                            reason="Reconciled COMMITTED; cleared supplemental INDETERMINATE marker; retained COMMIT_INTENT.json",
                            segment_digests_verified=verify_segment_digests,
                        )
                    )
                else:
                    # Row 5: clean COMMITTED -> NO_ACTION_NEEDED!
                    results.append(
                        RecoveryItemResult(
                            evidence_id=eid,
                            outcome=CommitOutcome.COMMITTED,
                            action=RecoveryAction.NO_ACTION_NEEDED,
                            reason="Reconciled COMMITTED against permanently retained COMMIT_INTENT.json; no action needed",
                            segment_digests_verified=verify_segment_digests,
                        )
                    )
                continue

            # Row 1: STARTED_NO_ARTIFACT (Scenario A).
            if (
                db_state.kind == "DB_NONE_WITH_START"
                and not has_staging
                and not has_final
                and not has_quarantine
                and not has_intent
                and not has_indet
                and not has_pending
            ):
                if failure_db_record_fn is not None:
                    failure_db_record_fn(
                        db_path,
                        evidence_id=eid,
                        actor=actor,
                        keypair=keypair,
                        failure_action=ACTION_INTERRUPTED,
                        failure_reason="Acquisition interrupted after Step 4 start checkpoint with no disk artifacts",
                        quarantined_relpaths=[],
                        disk_artifact_present=False,
                        busy_timeout_ms=busy_timeout_ms,
                    )
                else:
                    _record_incomplete_failed_transaction(
                        db_path,
                        evidence_id=eid,
                        actor=actor,
                        keypair=keypair,
                        failure_action=ACTION_INTERRUPTED,
                        failure_reason="Acquisition interrupted after Step 4 start checkpoint with no disk artifacts",
                        quarantined_relpaths=[],
                        disk_artifact_present=False,
                        busy_timeout_ms=busy_timeout_ms,
                    )
                results.append(
                    RecoveryItemResult(
                        evidence_id=eid,
                        outcome=CommitOutcome.NOT_COMMITTED,
                        action=RecoveryAction.RECORDED_INTERRUPTED_NO_ARTIFACT,
                        reason="Recorded INCOMPLETE_FAILED and EVIDENCE_ACQUISITION_INTERRUPTED for open start with zero disk artifacts",
                    )
                )
                continue

            # Row 2 & Row 3: STAGING / STAGING_WITH_PRIOR_QUARANTINE.
            if (
                db_state.kind == "DB_NONE_WITH_START"
                and has_staging
                and not has_final
                and not has_intent
                and not has_indet
            ):
                qres = quarantine_evidence_directory(
                    ev_dir,
                    eid,
                    staging_dir_name(eid),
                    lock=lock,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                )
                all_qpaths = sorted(set(qdirs) | {qres.quarantined_relpath})
                res = _finalize_quarantined_failure_recovery(
                    ev_dir=ev_dir,
                    db_path=db_path,
                    evidence_id=eid,
                    actor=actor,
                    keypair=keypair,
                    failure_action=ACTION_INTERRUPTED,
                    failure_reason="Recovered interrupted staging directory into quarantine",
                    primary_qpath=qres.quarantined_relpath,
                    all_qpaths=all_qpaths,
                    unlink_intent=False,
                    unlink_indet=False,
                    unlink_pending=has_pending,
                    busy_timeout_ms=busy_timeout_ms,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                    failure_db_record_fn=failure_db_record_fn,
                    pending_marker_write_fn=pending_marker_write_fn,
                    success_action=RecoveryAction.QUARANTINED_AND_RECORDED,
                )
                results.append(res)
                continue

            # Row 4: PROMOTED_UNCOMMITTED (F-CP3 / pre-commit F-CP4a).
            if (
                db_state.kind == "DB_NONE_WITH_START"
                and not has_staging
                and has_final
                and not has_pending
            ):
                qres = quarantine_evidence_directory(
                    ev_dir,
                    eid,
                    final_dir_name(eid),
                    lock=lock,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                )
                all_qpaths = sorted(set(qdirs) | {qres.quarantined_relpath})
                res = _finalize_quarantined_failure_recovery(
                    ev_dir=ev_dir,
                    db_path=db_path,
                    evidence_id=eid,
                    actor=actor,
                    keypair=keypair,
                    failure_action=ACTION_INTERRUPTED,
                    failure_reason="Recovered promoted-but-uncommitted evidence directory into quarantine",
                    primary_qpath=qres.quarantined_relpath,
                    all_qpaths=all_qpaths,
                    unlink_intent=has_intent,
                    unlink_indet=has_indet,
                    unlink_pending=False,
                    busy_timeout_ms=busy_timeout_ms,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                    failure_db_record_fn=failure_db_record_fn,
                    pending_marker_write_fn=pending_marker_write_fn,
                    success_action=RecoveryAction.QUARANTINED_AND_RECORDED,
                )
                results.append(res)
                continue

            # Row 7: QUARANTINED_PENDING_DB (Scenario B, with or without PENDING_DB_RECORD.json).
            if (
                db_state.kind == "DB_NONE_WITH_START"
                and not has_staging
                and not has_final
                and has_quarantine
            ):
                failure_act = (
                    pend_data["failure_action"] if pend_data is not None else ACTION_INTERRUPTED
                )
                failure_rsn = (
                    pend_data["failure_reason"]
                    if pend_data is not None
                    else "Recovered quarantined incomplete directory with pending DB failure record"
                )
                primary_qp = (
                    pend_data["quarantined_relpath"] if pend_data is not None else qdirs[0]
                )
                res = _finalize_quarantined_failure_recovery(
                    ev_dir=ev_dir,
                    db_path=db_path,
                    evidence_id=eid,
                    actor=actor,
                    keypair=keypair,
                    failure_action=failure_act,
                    failure_reason=failure_rsn,
                    primary_qpath=primary_qp,
                    all_qpaths=qdirs,
                    unlink_intent=has_intent,
                    unlink_indet=has_indet,
                    unlink_pending=has_pending,
                    busy_timeout_ms=busy_timeout_ms,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                    failure_db_record_fn=failure_db_record_fn,
                    pending_marker_write_fn=pending_marker_write_fn,
                    success_action=RecoveryAction.RECORDED_PENDING_QUARANTINE,
                )
                results.append(res)
                continue

            # Row 8: QUARANTINED_RECORDED (including D5 post-unlink dir-fsync crash recovery).
            if (
                db_state.kind == "DB_FAILED_CONSISTENT"
                and not has_staging
                and not has_final
                and has_quarantine
            ):
                removed_any = False
                if has_pending:
                    removed_any = (
                        unlink_durable_marker(
                            ev_dir, pending_db_record_filename(eid), fsync_fn=fsync_fn
                        )
                        or removed_any
                    )
                if has_intent:
                    removed_any = (
                        unlink_durable_marker(
                            ev_dir, commit_intent_filename(eid), fsync_fn=fsync_fn
                        )
                        or removed_any
                    )
                if has_indet:
                    removed_any = (
                        unlink_durable_marker(
                            ev_dir, indeterminate_marker_filename(eid), fsync_fn=fsync_fn
                        )
                        or removed_any
                    )
                if removed_any:
                    results.append(
                        RecoveryItemResult(
                            evidence_id=eid,
                            outcome=CommitOutcome.NOT_COMMITTED,
                            action=RecoveryAction.CLEANED_STALE_POST_FAILURE_MARKERS,
                            reason="Idempotently unlinked leftover post-failure marker(s) with zero duplicate DB rows",
                            quarantined_relpaths=tuple(qdirs),
                        )
                    )
                else:
                    results.append(
                        RecoveryItemResult(
                            evidence_id=eid,
                            outcome=CommitOutcome.NOT_COMMITTED,
                            action=RecoveryAction.NO_ACTION_NEEDED,
                            reason="Terminal QUARANTINED_RECORDED state already consistent; preserved untouched",
                            quarantined_relpaths=tuple(qdirs),
                        )
                    )
                continue

            # Row 16: Default fail-closed catch-all for any unenumerated combination.
            results.append(
                _emit_indeterminate(
                    f"Unhandled artifact/DB state combination (db={db_state.kind}, "
                    f"staging={has_staging}, final={has_final}, quarantine={has_quarantine})",
                    error_code="UNHANDLED_STATE_COMBINATION",
                    error_type="InconsistentRecoveryStateError",
                )
            )

        return RecoveryReport(
            case_dir=str(cdir),
            cleaned_temp_markers=tuple(cleaned_temps),
            items=tuple(results),
        )
    finally:
        lock.release()


def _finalize_quarantined_failure_recovery(
    *,
    ev_dir: Path,
    db_path: Path,
    evidence_id: str,
    actor: str,
    keypair: SigningKeyPair,
    failure_action: str,
    failure_reason: str,
    primary_qpath: str,
    all_qpaths: list[str],
    unlink_intent: bool,
    unlink_indet: bool,
    unlink_pending: bool,
    busy_timeout_ms: int,
    fsync_fn: Callable[[int], None] | None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None,
    failure_db_record_fn: Callable[..., CustodyEntry] | None,
    pending_marker_write_fn: Callable[..., Any] | None,
    success_action: RecoveryAction,
) -> RecoveryItemResult:
    """Commit `INCOMPLETE_FAILED` for already-quarantined evidence, then unlink leftover markers."""
    try:
        if failure_db_record_fn is not None:
            failure_db_record_fn(
                db_path,
                evidence_id=evidence_id,
                actor=actor,
                keypair=keypair,
                failure_action=failure_action,
                failure_reason=failure_reason,
                quarantined_relpaths=all_qpaths,
                disk_artifact_present=True,
                busy_timeout_ms=busy_timeout_ms,
            )
        else:
            _record_incomplete_failed_transaction(
                db_path,
                evidence_id=evidence_id,
                actor=actor,
                keypair=keypair,
                failure_action=failure_action,
                failure_reason=failure_reason,
                quarantined_relpaths=all_qpaths,
                disk_artifact_present=True,
                busy_timeout_ms=busy_timeout_ms,
            )
    except Exception as db_exc:
        pending_payload = {
            "schema_version": MARKER_SCHEMA_VERSION,
            "marker_type": MARKER_TYPE_PENDING_DB_RECORD,
            "evidence_id": evidence_id,
            "created_at_utc": utc_now_iso(),
            "state": "NOT_COMMITTED",
            "quarantined_relpath": primary_qpath,
            "quarantined_relpaths": sorted(set(all_qpaths)),
            "failure_action": failure_action,
            "failure_reason": failure_reason,
            "db_error": f"{type(db_exc).__name__}: {db_exc}",
        }
        try:
            if pending_marker_write_fn is not None:
                pending_marker_write_fn(
                    ev_dir, evidence_id, MARKER_TYPE_PENDING_DB_RECORD, pending_payload
                )
            else:
                write_atomic_durable_marker(
                    ev_dir,
                    evidence_id,
                    MARKER_TYPE_PENDING_DB_RECORD,
                    pending_payload,
                    fsync_fn=fsync_fn,
                    renameat2_fn=renameat2_fn,
                )
        except Exception:
            pass
        return RecoveryItemResult(
            evidence_id=evidence_id,
            outcome=CommitOutcome.NOT_COMMITTED,
            action=RecoveryAction.QUARANTINED_PENDING_DB,
            reason=f"Quarantined cleanly; DB failure record deferred ({db_exc})",
            quarantined_relpaths=tuple(all_qpaths),
        )

    # Strictly AFTER failure DB commit, unlink leftover valid markers + dir fsync (D5).
    if unlink_pending:
        unlink_durable_marker(ev_dir, pending_db_record_filename(evidence_id), fsync_fn=fsync_fn)
    if unlink_intent:
        unlink_durable_marker(ev_dir, commit_intent_filename(evidence_id), fsync_fn=fsync_fn)
    if unlink_indet:
        unlink_durable_marker(ev_dir, indeterminate_marker_filename(evidence_id), fsync_fn=fsync_fn)

    return RecoveryItemResult(
        evidence_id=evidence_id,
        outcome=CommitOutcome.NOT_COMMITTED,
        action=success_action,
        reason=f"{failure_reason}; recorded INCOMPLETE_FAILED for {all_qpaths}",
        quarantined_relpaths=tuple(all_qpaths),
    )
