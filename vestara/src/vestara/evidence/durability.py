# SPDX-License-Identifier: GPL-3.0-or-later
"""Filesystem durability barriers, per-case locking, and atomic marker primitives (Phase 3c).

Implements the standalone filesystem durability layer specified in VESTARA OS v0.2.0
Phase 3c (Revision 7):
- `CaseLifecycleLock`: per-case exclusive advisory `flock(LOCK_EX)` serialization anchored
  at `<case_dir>/.vestara_case.lock` (never unlinked, inode-verified) with explicit
  defense-in-depth `os.register_at_fork` cleanup on POSIX.
- Descriptor-relative (`dir_fd`) Barriers 1-4 (`promote_staging_directory_durable`) using
  Barrier 1 `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat()` regular-file
  validation, Barrier 2 staging-dir `fsync`, Barrier 3 Linux `renameat2(RENAME_NOREPLACE)`,
  and Barrier 4 parent-dir `fsync` + anchor recheck.
- No-overwrite atomic publication and strict schema/UTC/manifest-digest/custody-hash
  validation for all three canonical marker files (`COMMIT_INTENT`,
  `INDETERMINATE_RECONCILIATION_REQUIRED`, `PENDING_DB_RECORD`).
- Domain-separated canonical manifest digest `compute_evidence_manifest_sha256()` binding
  all 33 `evidence_items` columns and all 9 columns of every `evidence_segments` row.
- Lock-guarded stale `.marker.*.tmp` cleanup and deterministic non-destructive split-brain
  quarantine (`evidence/<id>.e01.incomplete/` and `evidence/<id>.e01.incomplete.<16hex>/`).

Threat-boundary honesty:
- Descriptor-relative (`dir_fd`) opens with `O_NOFOLLOW` eliminate common path-traversal
  and symlink-swap TOCTOU hazards within the VESTARA process model, but cannot defeat a
  privileged (`T4`) external/root actor mutating the writable case filesystem concurrently
  or modifying files after promotion/commit.
- Production VESTARA OS targets Debian 13 Linux exclusively, where native `dir_fd`,
  `O_DIRECTORY`, `O_NOFOLLOW`, `O_CLOEXEC`, `libc.renameat2(RENAME_NOREPLACE)`, and
  `fcntl.flock` are mandatory with zero fallback. Minimal non-POSIX compatibility paths
  guarded strictly by `os.name == "nt"` exist solely to allow unit-testing higher-level
  recovery logic on Windows developer hosts.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from datetime import datetime, timedelta
import errno
import json
import os
from pathlib import Path
import re
import secrets
import stat as stat_mod
import sys
import threading
from typing import Any, Callable, Sequence
import weakref

from vestara.common.hashing import canonical_json_bytes, canonical_json_sha256
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import GENESIS_PREV_HASH, compute_entry_hash

if os.name == "posix":
    import fcntl
else:  # pragma: no cover - Windows host compatibility only
    fcntl = None  # type: ignore[assignment]
    import msvcrt


# ---------------------------------------------------------------------------
# Constants & Schema Contracts (Revision 7)
# ---------------------------------------------------------------------------

EVIDENCE_MANIFEST_DIGEST_DOMAIN = "vestara.evidence.manifest.v1"

MARKER_SCHEMA_VERSION = 1
MARKER_TYPE_COMMIT_INTENT = "COMMIT_INTENT"
MARKER_TYPE_INDETERMINATE = "INDETERMINATE_RECONCILIATION_REQUIRED"
MARKER_TYPE_PENDING_DB_RECORD = "PENDING_DB_RECORD"

CASE_LOCK_FILENAME = ".vestara_case.lock"

# Linux uapi/linux/fs.h RENAME_NOREPLACE flag.
RENAME_NOREPLACE = 1

# Bounded maximum marker size (16 MiB) to prevent memory exhaustion on corrupt files.
MAX_MARKER_BYTES = 16 * 1024 * 1024

# Maximum retries when generating a unique 16-hex nonce for split-brain quarantine.
MAX_QUARANTINE_NONCE_ATTEMPTS = 16

PROVENANCE_ACQUISITION_SIGNED = "ACQUISITION_CUSTODY_SIGNED"

READ_ERROR_ASSURANCE_ENUM: frozenset[str] = frozenset(
    {
        "VERIFIED_ZERO_ERRORS",
        "DEGRADED_ZERO_FILLED",
        "INCOMPLETE_OR_FAILED",
        "LEGACY_FAIL_STOP_INFERRED",
        "LEGACY_UNKNOWN_ASSURANCE",
    }
)

COMMITTED_VERIFICATION_STATUSES: frozenset[str] = frozenset(
    {
        "VERIFIED_AT_ACQUISITION",
        "ACQUIRED_WITH_READ_ERRORS_VERIFIED",
    }
)

COMMITTED_CUSTODY_ACTIONS: frozenset[str] = frozenset(
    {
        "EVIDENCE_ACQUIRED",
        "EVIDENCE_ACQUIRED_WITH_READ_ERRORS",
    }
)

FAILURE_CUSTODY_ACTIONS: frozenset[str] = frozenset(
    {
        "EVIDENCE_ACQUISITION_INTERRUPTED",
        "EVIDENCE_ACQUISITION_FAILED",
    }
)

ALL_33_EVIDENCE_ITEMS_COLUMNS: tuple[str, ...] = (
    "evidence_id",
    "label",
    "source_path",
    "image_path",
    "size_bytes",
    "sha256",
    "blake2b",
    "acquisition_mode",
    "protection_state",
    "acquired_at",
    "started_at",
    "completed_at",
    "acquisition_tool",
    "kernel_release",
    "source_metadata_json",
    "verified_at",
    "verification_status",
    "image_format",
    "container_relpath",
    "compression_level",
    "segment_count",
    "total_container_bytes",
    "acquisition_tool_version",
    "error_policy",
    "source_stream_sha256",
    "source_stream_blake2b",
    "acquired_stream_sha256",
    "acquired_stream_blake2b",
    "readable_extents_sha256",
    "read_error_assurance",
    "bad_sector_count",
    "bad_sector_ranges_json",
    "e01_metadata_json",
)
_ALL_33_EVIDENCE_ITEMS_KEYSET: frozenset[str] = frozenset(ALL_33_EVIDENCE_ITEMS_COLUMNS)

ALL_9_EVIDENCE_SEGMENTS_COLUMNS: tuple[str, ...] = (
    "evidence_id",
    "segment_index",
    "segment_filename",
    "segment_relpath",
    "size_bytes",
    "sha256",
    "blake2b",
    "provenance_source",
    "verification_status",
)
_ALL_9_EVIDENCE_SEGMENTS_KEYSET: frozenset[str] = frozenset(ALL_9_EVIDENCE_SEGMENTS_COLUMNS)

ALL_8_CUSTODY_JOURNAL_KEYS: tuple[str, ...] = (
    "seq",
    "timestamp",
    "actor",
    "action",
    "evidence_id",
    "details",
    "prev_hash",
    "entry_hash",
)
_ALL_8_CUSTODY_JOURNAL_KEYSET: frozenset[str] = frozenset(ALL_8_CUSTODY_JOURNAL_KEYS)

_COMMIT_INTENT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "marker_type",
        "evidence_id",
        "created_at_utc",
        "evidence_dir_relpath",
        "expected_evidence_fields",
        "expected_segments",
        "expected_custody_entry",
    }
)

_INDETERMINATE_MARKER_KEYS: frozenset[str] = _COMMIT_INTENT_KEYS | frozenset(
    {
        "state",
        "commit_error",
        "reconciliation_error",
    }
)

_PENDING_DB_RECORD_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "marker_type",
        "evidence_id",
        "created_at_utc",
        "state",
        "quarantined_relpath",
        "quarantined_relpaths",
        "failure_action",
        "failure_reason",
        "db_error",
    }
)

_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
_ISO_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$"
)

_STAGING_DIR_RE = re.compile(r"^\.staging\.([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.e01$")
_FINAL_DIR_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.e01$")
_QUARANTINE_PRIMARY_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.e01\.incomplete$")
_QUARANTINE_NONCE_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.e01\.incomplete\.([0-9a-f]{16})$"
)
_COMMIT_INTENT_FILE_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.e01\.COMMIT_INTENT\.json$"
)
_INDETERMINATE_FILE_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.e01\.INDETERMINATE_RECONCILIATION_REQUIRED\.json$"
)
_PENDING_DB_FILE_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.e01\.incomplete\.PENDING_DB_RECORD\.json$"
)
_MARKER_TEMP_FILE_RE = re.compile(
    r"^\.marker\.([A-Za-z0-9][A-Za-z0-9._-]{0,127})\.([0-9a-f]{32})\.tmp$"
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class DurabilityError(RuntimeError):
    """Base error for Phase 3c durability and marker operations."""


class UnsupportedDurabilityPrimitiveError(DurabilityError):
    """Raised when required atomic kernel primitives (e.g., renameat2) are unavailable."""


class UnsafeEvidencePathError(DurabilityError):
    """Raised on unsafe evidence IDs, symlinks, non-regular files, or directory swaps."""


class PromotionConflictError(DurabilityError):
    """Raised when atomic Barrier 3 promotion hits an existing destination (`EEXIST`)."""


class MarkerFormatError(DurabilityError):
    """Raised when a marker/intent payload fails strict JSON, type, UTC, or digest rules."""


class MarkerConflictError(DurabilityError):
    """Raised when an existing marker/intent conflicts with the payload being published."""


class CaseLockError(DurabilityError):
    """Raised when `CaseLifecycleLock` cannot be acquired or is not actively held."""


# ---------------------------------------------------------------------------
# Result Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PromotionResult:
    """Outcome of descriptor-relative Barriers 1-4 staging promotion."""

    evidence_id: str
    staging_relpath: str
    final_relpath: str
    synced_segments: tuple[str, ...]
    final_dev: int
    final_ino: int


@dataclass(frozen=True)
class MarkerWriteResult:
    """Outcome of no-overwrite atomic marker/intent publication."""

    marker_type: str
    marker_relpath: str
    reused_existing: bool
    data: dict[str, Any]


@dataclass(frozen=True)
class QuarantineResult:
    """Outcome of non-destructive split-brain-safe quarantine rename."""

    evidence_id: str
    source_relpath: str
    quarantined_relpath: str
    used_nonce: str | None


# ---------------------------------------------------------------------------
# Validation Primitives (B1, B2, B3, D3, E1, E2)
# ---------------------------------------------------------------------------


def is_strict_int(value: Any) -> bool:
    """Return True iff `value` is an exact `int` (rejects `bool`, `float`, `str`, `None`)."""
    return type(value) is int


def is_hex64(value: Any) -> bool:
    """Return True iff `value` is a 64-character lowercase hexadecimal string."""
    return type(value) is str and bool(_HEX64_RE.fullmatch(value))


def validate_iso_utc(value: Any, *, field_name: str = "timestamp") -> str:
    """Validate an actual UTC ISO-8601 timestamp (`utcoffset() == timedelta(0)`).

    Accepts only trailing uppercase `Z` or explicit `+00:00` with no leading/trailing
    whitespace, rejecting non-UTC offsets (such as `+05:00` or `-04:00`), `-00:00`,
    naive timestamps, lowercase `z`, and date-only strings.
    """
    if type(value) is not str or not value:
        raise MarkerFormatError(f"{field_name} must be a non-empty UTC ISO-8601 string")
    if value != value.strip():
        raise MarkerFormatError(f"{field_name} must not have leading or trailing whitespace")
    if not _ISO_UTC_RE.fullmatch(value):
        raise MarkerFormatError(
            f"{field_name} must be an ISO-8601 UTC timestamp ending in 'Z' or '+00:00': {value!r}"
        )
    parse_str = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(parse_str)
    except ValueError as exc:
        raise MarkerFormatError(f"{field_name} is not a valid calendar UTC timestamp: {value!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        raise MarkerFormatError(f"{field_name} must have UTC offset strictly equal to zero: {value!r}")
    return value


def validate_evidence_id(evidence_id: Any) -> str:
    """Validate `evidence_id` for unambiguous bijective directory and marker naming (`B3`)."""
    if type(evidence_id) is not str or not _EVIDENCE_ID_RE.fullmatch(evidence_id):
        raise UnsafeEvidencePathError(f"Invalid evidence_id: {evidence_id!r}")
    if ".." in evidence_id:
        raise UnsafeEvidencePathError(f"evidence_id must not contain '..': {evidence_id!r}")
    if ".e01" in evidence_id.lower():
        raise UnsafeEvidencePathError(
            f"evidence_id must not contain '.e01' (reserved canonical suffix): {evidence_id!r}"
        )
    return evidence_id


def validate_safe_segment_filename(filename: Any) -> str:
    """Validate a single-component safe segment filename inside `<id>.e01/`."""
    if type(filename) is not str or not filename:
        raise MarkerFormatError(f"segment_filename must be a non-empty string: {filename!r}")
    if "/" in filename or "\\" in filename or "\x00" in filename:
        raise UnsafeEvidencePathError(f"segment_filename contains illegal separator/NUL: {filename!r}")
    if filename in (".", "..") or ".." in filename:
        raise UnsafeEvidencePathError(f"segment_filename contains illegal traversal token: {filename!r}")
    return filename


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise MarkerFormatError(f"Duplicate JSON key rejected: {key!r}")
        result[key] = val
    return result


def _reject_non_finite_json_constant(token: str) -> Any:
    raise MarkerFormatError(f"Non-finite JSON constant rejected: {token!r}")


def parse_strict_json(raw_text: str, *, field_name: str = "json") -> Any:
    """Parse JSON strictly, rejecting duplicate keys and `NaN`/`Infinity` constants."""
    if type(raw_text) is not str:
        raise MarkerFormatError(f"{field_name} must be a string")
    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_finite_json_constant,
        )
    except MarkerFormatError:
        raise
    except Exception as exc:
        raise MarkerFormatError(f"{field_name} is not valid strict JSON: {exc}") from exc


def validate_json_object_str(value: Any, *, field_name: str) -> str:
    """Validate that `value` is a strict JSON string encoding a JSON object (`dict`)."""
    if type(value) is not str:
        raise MarkerFormatError(f"{field_name} must be a JSON object string")
    parsed = parse_strict_json(value, field_name=field_name)
    if not isinstance(parsed, dict):
        raise MarkerFormatError(f"{field_name} must decode to a JSON object")
    return value


def validate_json_list_str(value: Any, *, field_name: str) -> str:
    """Validate that `value` is a strict JSON string encoding a JSON array (`list`)."""
    if type(value) is not str:
        raise MarkerFormatError(f"{field_name} must be a JSON list string")
    parsed = parse_strict_json(value, field_name=field_name)
    if not isinstance(parsed, list):
        raise MarkerFormatError(f"{field_name} must decode to a JSON list")
    return value


def compute_evidence_manifest_sha256(
    expected_evidence_fields: dict[str, Any],
    expected_segments: list[dict[str, Any]],
) -> str:
    """Compute the domain-separated SHA-256 digest of the complete evidence manifest (`E2`).

    Uses the project's canonical JSON serializer over `EVIDENCE_MANIFEST_DIGEST_DOMAIN`
    (`"vestara.evidence.manifest.v1"`), all 33 `evidence_items` columns in
    `expected_evidence_fields`, and all 9 columns of every segment in `expected_segments`.
    """
    return canonical_json_sha256(
        {
            "domain": EVIDENCE_MANIFEST_DIGEST_DOMAIN,
            "evidence_fields": expected_evidence_fields,
            "segments": expected_segments,
        }
    )


# ---------------------------------------------------------------------------
# Canonical Path Builders & Discovery Parsers (B3, D5)
# ---------------------------------------------------------------------------


def staging_dir_name(evidence_id: str) -> str:
    eid = validate_evidence_id(evidence_id)
    return f".staging.{eid}.e01"


def final_dir_name(evidence_id: str) -> str:
    eid = validate_evidence_id(evidence_id)
    return f"{eid}.e01"


def quarantine_dir_name(evidence_id: str, nonce: str | None = None) -> str:
    eid = validate_evidence_id(evidence_id)
    if nonce is None:
        return f"{eid}.e01.incomplete"
    if type(nonce) is not str or not _HEX16_RE.fullmatch(nonce):
        raise UnsafeEvidencePathError(f"Invalid quarantine nonce (must be 16 lowercase hex): {nonce!r}")
    return f"{eid}.e01.incomplete.{nonce}"


def commit_intent_filename(evidence_id: str) -> str:
    eid = validate_evidence_id(evidence_id)
    return f"{eid}.e01.COMMIT_INTENT.json"


def indeterminate_marker_filename(evidence_id: str) -> str:
    eid = validate_evidence_id(evidence_id)
    return f"{eid}.e01.INDETERMINATE_RECONCILIATION_REQUIRED.json"


def pending_db_record_filename(evidence_id: str) -> str:
    eid = validate_evidence_id(evidence_id)
    return f"{eid}.e01.incomplete.PENDING_DB_RECORD.json"


def marker_filename_for_type(evidence_id: str, marker_type: str) -> str:
    if marker_type == MARKER_TYPE_COMMIT_INTENT:
        return commit_intent_filename(evidence_id)
    if marker_type == MARKER_TYPE_INDETERMINATE:
        return indeterminate_marker_filename(evidence_id)
    if marker_type == MARKER_TYPE_PENDING_DB_RECORD:
        return pending_db_record_filename(evidence_id)
    raise MarkerFormatError(f"Unknown marker_type: {marker_type!r}")


def marker_temp_filename(evidence_id: str, nonce_hex: str | None = None) -> str:
    eid = validate_evidence_id(evidence_id)
    tok = nonce_hex if nonce_hex is not None else secrets.token_hex(16)
    if type(tok) is not str or not re.fullmatch(r"^[0-9a-f]{32}$", tok):
        raise UnsafeEvidencePathError(f"Invalid marker temp nonce: {tok!r}")
    return f".marker.{eid}.{tok}.tmp"


def is_valid_quarantine_relpath(relpath: Any, evidence_id: str) -> bool:
    """Return True iff `relpath` matches `evidence/<id>.e01.incomplete` or `...<16hex>`."""
    eid = validate_evidence_id(evidence_id)
    if type(relpath) is not str or not relpath.startswith("evidence/"):
        return False
    leaf = relpath[len("evidence/") :]
    if "/" in leaf or "\\" in leaf:
        return False
    if leaf == f"{eid}.e01.incomplete":
        return True
    prefix = f"{eid}.e01.incomplete."
    if leaf.startswith(prefix):
        suffix = leaf[len(prefix) :]
        return bool(_HEX16_RE.fullmatch(suffix))
    return False


def parse_evidence_dir_entry(entry_name: str) -> tuple[str, str] | None:
    """Classify an entry inside `evidence/` into `(kind, evidence_id)` or `None`.

    Kinds returned:
      - `"commit_intent"`
      - `"indeterminate"`
      - `"pending_db_record"`
      - `"staging"`
      - `"final"`
      - `"quarantine_primary"`
      - `"quarantine_nonce"`
      - `"marker_temp"`

    Because valid `evidence_id`s never contain `.e01`, classification is bijective.
    """
    for kind, pattern in (
        ("commit_intent", _COMMIT_INTENT_FILE_RE),
        ("indeterminate", _INDETERMINATE_FILE_RE),
        ("pending_db_record", _PENDING_DB_FILE_RE),
        ("staging", _STAGING_DIR_RE),
        ("quarantine_primary", _QUARANTINE_PRIMARY_RE),
        ("quarantine_nonce", _QUARANTINE_NONCE_RE),
        ("final", _FINAL_DIR_RE),
        ("marker_temp", _MARKER_TEMP_FILE_RE),
    ):
        match = pattern.fullmatch(entry_name)
        if match is not None:
            candidate_id = match.group(1)
            try:
                validate_evidence_id(candidate_id)
            except UnsafeEvidencePathError:
                return None
            return (kind, candidate_id)
    return None


# ---------------------------------------------------------------------------
# Full Schema Validators (Tables A, B, C, D — B1, B2, B3, D2, D3, E1, E2)
# ---------------------------------------------------------------------------


def validate_expected_evidence_fields(
    fields: Any,
    *,
    expected_evidence_id: str | None = None,
    committed: bool = True,
) -> dict[str, Any]:
    """Strictly validate all 33 `evidence_items` columns per Table A (`B1`, `B2`)."""
    if not isinstance(fields, dict):
        raise MarkerFormatError("expected_evidence_fields must be a JSON object")
    keys = frozenset(fields.keys())
    if keys != _ALL_33_EVIDENCE_ITEMS_KEYSET:
        missing = sorted(_ALL_33_EVIDENCE_ITEMS_KEYSET - keys)
        extra = sorted(keys - _ALL_33_EVIDENCE_ITEMS_KEYSET)
        raise MarkerFormatError(
            f"expected_evidence_fields key mismatch (missing={missing}, extra={extra})"
        )

    try:
        eid = validate_evidence_id(fields["evidence_id"])
    except UnsafeEvidencePathError as exc:
        raise MarkerFormatError(str(exc)) from exc
    if expected_evidence_id is not None and eid != expected_evidence_id:
        raise MarkerFormatError(
            f"expected_evidence_fields.evidence_id ({eid!r}) != target ({expected_evidence_id!r})"
        )

    for non_empty_str_field in ("label", "source_path", "protection_state", "acquisition_tool"):
        val = fields[non_empty_str_field]
        if type(val) is not str or not val:
            raise MarkerFormatError(f"{non_empty_str_field} must be a non-empty string")

    for plain_str_field in ("kernel_release", "acquisition_tool_version"):
        if type(fields[plain_str_field]) is not str:
            raise MarkerFormatError(f"{plain_str_field} must be a string")

    if fields["acquisition_mode"] not in ("offline", "live"):
        raise MarkerFormatError(f"Invalid acquisition_mode: {fields['acquisition_mode']!r}")

    validate_iso_utc(fields["acquired_at"], field_name="acquired_at")
    for opt_ts in ("started_at", "completed_at"):
        if fields[opt_ts] is not None:
            validate_iso_utc(fields[opt_ts], field_name=opt_ts)

    validate_json_object_str(fields["source_metadata_json"], field_name="source_metadata_json")
    validate_json_list_str(fields["bad_sector_ranges_json"], field_name="bad_sector_ranges_json")
    validate_json_object_str(fields["e01_metadata_json"], field_name="e01_metadata_json")

    if fields["image_format"] not in ("e01", "raw"):
        raise MarkerFormatError(f"Invalid image_format: {fields['image_format']!r}")
    if fields["compression_level"] not in ("none", "fast", "best"):
        raise MarkerFormatError(f"Invalid compression_level: {fields['compression_level']!r}")
    if fields["error_policy"] not in ("abort", "zero-continue", ""):
        raise MarkerFormatError(f"Invalid error_policy: {fields['error_policy']!r}")

    assurance = fields["read_error_assurance"]
    if type(assurance) is not str or assurance not in READ_ERROR_ASSURANCE_ENUM:
        raise MarkerFormatError(f"Invalid read_error_assurance: {assurance!r}")

    for int_field in ("size_bytes", "segment_count", "total_container_bytes", "bad_sector_count"):
        if not is_strict_int(fields[int_field]):
            raise MarkerFormatError(f"{int_field} must be a strict int (got {type(fields[int_field]).__name__})")

    size_bytes = fields["size_bytes"]
    segment_count = fields["segment_count"]
    total_container_bytes = fields["total_container_bytes"]
    bad_sector_count = fields["bad_sector_count"]

    if bad_sector_count < 0:
        raise MarkerFormatError("bad_sector_count must be >= 0")

    if committed:
        if fields["image_format"] != "e01":
            raise MarkerFormatError(f"Committed Phase 3c E01 record must have image_format='e01', got {fields['image_format']!r}")
        expected_rel = f"evidence/{eid}.e01"
        if fields["container_relpath"] != expected_rel:
            raise MarkerFormatError(
                f"container_relpath must be {expected_rel!r}, got {fields['container_relpath']!r}"
            )
        if fields["image_path"] != expected_rel:
            raise MarkerFormatError(
                f"image_path must equal container_relpath ({expected_rel!r}), got {fields['image_path']!r}"
            )
        if size_bytes < 1:
            raise MarkerFormatError("Committed size_bytes must be >= 1")
        if segment_count < 1:
            raise MarkerFormatError("Committed segment_count must be >= 1")
        if total_container_bytes < 1:
            raise MarkerFormatError("Committed total_container_bytes must be >= 1")

        if fields["verified_at"] is None:
            raise MarkerFormatError("Committed verified_at must be a non-null UTC ISO-8601 timestamp")
        validate_iso_utc(fields["verified_at"], field_name="verified_at")

        vstatus = fields["verification_status"]
        if vstatus not in COMMITTED_VERIFICATION_STATUSES:
            raise MarkerFormatError(f"Invalid committed verification_status: {vstatus!r}")

        acq_sha = fields["acquired_stream_sha256"]
        acq_b2b = fields["acquired_stream_blake2b"]
        if not is_hex64(acq_sha) or not is_hex64(acq_b2b):
            raise MarkerFormatError("Committed acquired_stream_sha256 and acquired_stream_blake2b must be HEX64")
        if fields["sha256"] != acq_sha:
            raise MarkerFormatError("Committed sha256 must equal acquired_stream_sha256")
        if fields["blake2b"] != acq_b2b:
            raise MarkerFormatError("Committed blake2b must equal acquired_stream_blake2b")

        src_sha = fields["source_stream_sha256"]
        src_b2b = fields["source_stream_blake2b"]
        read_ext = fields["readable_extents_sha256"]
        if bad_sector_count == 0:
            if assurance != "VERIFIED_ZERO_ERRORS":
                raise MarkerFormatError("bad_sector_count == 0 requires read_error_assurance == 'VERIFIED_ZERO_ERRORS'")
            if vstatus != "VERIFIED_AT_ACQUISITION":
                raise MarkerFormatError("bad_sector_count == 0 requires verification_status == 'VERIFIED_AT_ACQUISITION'")
            if not is_hex64(src_sha) or not is_hex64(src_b2b):
                raise MarkerFormatError("bad_sector_count == 0 requires HEX64 source_stream_sha256 and source_stream_blake2b")
            if read_ext is not None and not is_hex64(read_ext):
                raise MarkerFormatError("readable_extents_sha256 must be None or HEX64")
            if fields["bad_sector_ranges_json"] != "[]":
                raise MarkerFormatError("bad_sector_count == 0 requires bad_sector_ranges_json == '[]'")
        else:
            if assurance != "DEGRADED_ZERO_FILLED":
                raise MarkerFormatError("bad_sector_count > 0 requires read_error_assurance == 'DEGRADED_ZERO_FILLED'")
            if vstatus != "ACQUIRED_WITH_READ_ERRORS_VERIFIED":
                raise MarkerFormatError(
                    "bad_sector_count > 0 requires verification_status == 'ACQUIRED_WITH_READ_ERRORS_VERIFIED'"
                )
            if src_sha is not None or src_b2b is not None:
                raise MarkerFormatError("bad_sector_count > 0 requires source_stream_sha256 and source_stream_blake2b to be None")
            if not is_hex64(read_ext):
                raise MarkerFormatError("bad_sector_count > 0 requires HEX64 readable_extents_sha256")
    else:
        if fields["verification_status"] != "INCOMPLETE_FAILED":
            raise MarkerFormatError("Failed record requires verification_status == 'INCOMPLETE_FAILED'")
        if assurance != "INCOMPLETE_OR_FAILED":
            raise MarkerFormatError("Failed record requires read_error_assurance == 'INCOMPLETE_OR_FAILED'")
        if size_bytes < 0:
            raise MarkerFormatError("Failed size_bytes must be >= 0")
        if segment_count != 0 or total_container_bytes != 0:
            raise MarkerFormatError("Failed record requires segment_count == 0 and total_container_bytes == 0")
        if fields["verified_at"] is not None:
            raise MarkerFormatError("Failed record requires verified_at to be None")
        if fields["sha256"] != "" or fields["blake2b"] != "":
            raise MarkerFormatError("Failed record requires empty sha256 and blake2b")
        if fields["acquired_stream_sha256"] != "" or fields["acquired_stream_blake2b"] != "":
            raise MarkerFormatError("Failed record requires empty acquired_stream hashes")
        if fields["source_stream_sha256"] is not None or fields["source_stream_blake2b"] is not None:
            raise MarkerFormatError("Failed record requires null source_stream hashes")
        if fields["readable_extents_sha256"] is not None:
            raise MarkerFormatError("Failed record requires null readable_extents_sha256")
        rel = fields["container_relpath"]
        if rel != "" and not is_valid_quarantine_relpath(rel, eid):
            raise MarkerFormatError(f"Failed container_relpath invalid: {rel!r}")
        if fields["image_path"] != rel:
            raise MarkerFormatError("Failed image_path must equal container_relpath")

    return fields


def validate_expected_segments(
    segments: Any,
    *,
    expected_evidence_fields: dict[str, Any],
) -> list[dict[str, Any]]:
    """Strictly validate all 9 `evidence_segments` columns for segments `1..N` per Table B."""
    if not isinstance(segments, list):
        raise MarkerFormatError("expected_segments must be a JSON list")
    expected_count = expected_evidence_fields["segment_count"]
    if len(segments) != expected_count:
        raise MarkerFormatError(
            f"expected_segments length ({len(segments)}) != segment_count ({expected_count})"
        )

    eid = expected_evidence_fields["evidence_id"]
    container_relpath = expected_evidence_fields["container_relpath"]
    parent_vstatus = expected_evidence_fields["verification_status"]

    seen_filenames: set[str] = set()
    total_bytes = 0
    for idx, seg in enumerate(segments, start=1):
        if not isinstance(seg, dict):
            raise MarkerFormatError(f"expected_segments[{idx - 1}] must be a JSON object")
        keys = frozenset(seg.keys())
        if keys != _ALL_9_EVIDENCE_SEGMENTS_KEYSET:
            missing = sorted(_ALL_9_EVIDENCE_SEGMENTS_KEYSET - keys)
            extra = sorted(keys - _ALL_9_EVIDENCE_SEGMENTS_KEYSET)
            raise MarkerFormatError(
                f"expected_segments[{idx - 1}] key mismatch (missing={missing}, extra={extra})"
            )
        if seg["evidence_id"] != eid:
            raise MarkerFormatError(f"Segment {idx} evidence_id mismatch: {seg['evidence_id']!r} != {eid!r}")
        if not is_strict_int(seg["segment_index"]) or seg["segment_index"] != idx:
            raise MarkerFormatError(f"Segment index must be contiguous strict int {idx}, got {seg['segment_index']!r}")
        try:
            fname = validate_safe_segment_filename(seg["segment_filename"])
        except UnsafeEvidencePathError as exc:
            raise MarkerFormatError(str(exc)) from exc
        if fname in seen_filenames:
            raise MarkerFormatError(f"Duplicate segment_filename in expected_segments: {fname!r}")
        seen_filenames.add(fname)

        expected_seg_relpath = f"{container_relpath}/{fname}"
        if seg["segment_relpath"] != expected_seg_relpath:
            raise MarkerFormatError(
                f"Segment {idx} segment_relpath ({seg['segment_relpath']!r}) != {expected_seg_relpath!r}"
            )
        if not is_strict_int(seg["size_bytes"]) or seg["size_bytes"] < 1:
            raise MarkerFormatError(f"Segment {idx} size_bytes must be strict int >= 1")
        total_bytes += seg["size_bytes"]
        if not is_hex64(seg["sha256"]) or not is_hex64(seg["blake2b"]):
            raise MarkerFormatError(f"Segment {idx} sha256 and blake2b must be HEX64")
        if seg["provenance_source"] != PROVENANCE_ACQUISITION_SIGNED:
            raise MarkerFormatError(
                f"Segment {idx} provenance_source must be {PROVENANCE_ACQUISITION_SIGNED!r}, got {seg['provenance_source']!r}"
            )
        if seg["verification_status"] != parent_vstatus:
            raise MarkerFormatError(
                f"Segment {idx} verification_status ({seg['verification_status']!r}) != parent ({parent_vstatus!r})"
            )

    if total_bytes != expected_evidence_fields["total_container_bytes"]:
        raise MarkerFormatError(
            f"Sum of segment size_bytes ({total_bytes}) != total_container_bytes "
            f"({expected_evidence_fields['total_container_bytes']})"
        )
    return segments


def validate_expected_custody_entry(
    entry: Any,
    *,
    expected_evidence_fields: dict[str, Any],
    expected_segments: list[dict[str, Any]],
) -> dict[str, Any]:
    """Strictly validate all 8 `custody_journal` fields, `evidence_manifest_sha256` (`E2`),
    and `compute_entry_hash()` self-consistency (`E1`) per Table C."""
    if not isinstance(entry, dict):
        raise MarkerFormatError("expected_custody_entry must be a JSON object")
    keys = frozenset(entry.keys())
    if keys != _ALL_8_CUSTODY_JOURNAL_KEYSET:
        missing = sorted(_ALL_8_CUSTODY_JOURNAL_KEYSET - keys)
        extra = sorted(keys - _ALL_8_CUSTODY_JOURNAL_KEYSET)
        raise MarkerFormatError(
            f"expected_custody_entry key mismatch (missing={missing}, extra={extra})"
        )

    eid = expected_evidence_fields["evidence_id"]
    if not is_strict_int(entry["seq"]) or entry["seq"] < 1:
        raise MarkerFormatError(f"expected_custody_entry.seq must be strict int >= 1, got {entry['seq']!r}")
    validate_iso_utc(entry["timestamp"], field_name="expected_custody_entry.timestamp")
    if type(entry["actor"]) is not str or not entry["actor"]:
        raise MarkerFormatError("expected_custody_entry.actor must be a non-empty string")
    if entry["evidence_id"] != eid:
        raise MarkerFormatError(
            f"expected_custody_entry.evidence_id ({entry['evidence_id']!r}) != {eid!r}"
        )

    expected_action = (
        "EVIDENCE_ACQUIRED"
        if expected_evidence_fields["bad_sector_count"] == 0
        else "EVIDENCE_ACQUIRED_WITH_READ_ERRORS"
    )
    if entry["action"] != expected_action:
        raise MarkerFormatError(
            f"expected_custody_entry.action ({entry['action']!r}) != {expected_action!r}"
        )

    if not is_hex64(entry["prev_hash"]):
        raise MarkerFormatError("expected_custody_entry.prev_hash must be HEX64")
    if entry["seq"] == 1 and entry["prev_hash"] != GENESIS_PREV_HASH:
        raise MarkerFormatError("expected_custody_entry.seq == 1 requires GENESIS_PREV_HASH")
    if not is_hex64(entry["entry_hash"]):
        raise MarkerFormatError("expected_custody_entry.entry_hash must be HEX64")

    details = entry["details"]
    if not isinstance(details, dict):
        raise MarkerFormatError("expected_custody_entry.details must be a JSON object")

    # E2: verify domain-separated manifest digest binding all 33 evidence + all 9xN segment fields.
    if details.get("evidence_manifest_domain") != EVIDENCE_MANIFEST_DIGEST_DOMAIN:
        raise MarkerFormatError(
            f"expected_custody_entry.details.evidence_manifest_domain must be "
            f"{EVIDENCE_MANIFEST_DIGEST_DOMAIN!r}, got {details.get('evidence_manifest_domain')!r}"
        )
    expected_manifest_digest = compute_evidence_manifest_sha256(
        expected_evidence_fields,
        expected_segments,
    )
    actual_manifest_digest = details.get("evidence_manifest_sha256")
    if not is_hex64(actual_manifest_digest) or actual_manifest_digest != expected_manifest_digest:
        raise MarkerFormatError(
            "expected_custody_entry.details.evidence_manifest_sha256 does not match "
            "compute_evidence_manifest_sha256(expected_evidence_fields, expected_segments)"
        )

    # Verify required Table C detail fields match Table A with exact types.
    for key in (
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
    ):
        if key not in details:
            raise MarkerFormatError(f"expected_custody_entry.details missing required key: {key!r}")
        if type(details[key]) is not type(expected_evidence_fields[key]) or details[key] != expected_evidence_fields[key]:
            raise MarkerFormatError(
                f"expected_custody_entry.details[{key!r}] ({details[key]!r}) != "
                f"expected_evidence_fields[{key!r}] ({expected_evidence_fields[key]!r})"
            )

    # Verify details["segments"] matches all 9 columns of expected_segments exactly.
    detail_segments = details.get("segments")
    if not isinstance(detail_segments, list) or detail_segments != expected_segments:
        raise MarkerFormatError(
            "expected_custody_entry.details['segments'] must match expected_segments (all 9 columns) exactly"
        )
    # Also ensure strict int types inside detail_segments (since in Python True == 1).
    for seg_a, seg_b in zip(detail_segments, expected_segments):
        if type(seg_a.get("segment_index")) is not int or type(seg_a.get("size_bytes")) is not int:
            raise MarkerFormatError("Non-strict integer in expected_custody_entry.details['segments']")

    # E1: mathematical self-consistency of entry_hash.
    computed_hash = compute_entry_hash(
        seq=entry["seq"],
        timestamp=entry["timestamp"],
        actor=entry["actor"],
        action=entry["action"],
        evidence_id=entry["evidence_id"],
        details=details,
        prev_hash=entry["prev_hash"],
    )
    if entry["entry_hash"] != computed_hash:
        raise MarkerFormatError(
            f"expected_custody_entry.entry_hash ({entry['entry_hash']!r}) != computed ({computed_hash!r})"
        )
    return entry


def validate_commit_intent_marker(
    data: Any,
    *,
    expected_evidence_id: str | None = None,
) -> dict[str, Any]:
    """Validate `evidence/<id>.e01.COMMIT_INTENT.json` strictly per Table D."""
    if not isinstance(data, dict):
        raise MarkerFormatError("COMMIT_INTENT marker must be a JSON object")
    keys = frozenset(data.keys())
    if keys != _COMMIT_INTENT_KEYS:
        missing = sorted(_COMMIT_INTENT_KEYS - keys)
        extra = sorted(keys - _COMMIT_INTENT_KEYS)
        raise MarkerFormatError(f"COMMIT_INTENT key mismatch (missing={missing}, extra={extra})")
    if not is_strict_int(data["schema_version"]) or data["schema_version"] != MARKER_SCHEMA_VERSION:
        raise MarkerFormatError(f"Invalid COMMIT_INTENT schema_version: {data['schema_version']!r}")
    if data["marker_type"] != MARKER_TYPE_COMMIT_INTENT:
        raise MarkerFormatError(f"Invalid COMMIT_INTENT marker_type: {data['marker_type']!r}")
    try:
        eid = validate_evidence_id(data["evidence_id"])
    except UnsafeEvidencePathError as exc:
        raise MarkerFormatError(str(exc)) from exc
    if expected_evidence_id is not None and eid != expected_evidence_id:
        raise MarkerFormatError(f"COMMIT_INTENT evidence_id ({eid!r}) != filename id ({expected_evidence_id!r})")
    validate_iso_utc(data["created_at_utc"], field_name="created_at_utc")
    expected_dir_rel = f"evidence/{eid}.e01"
    if data["evidence_dir_relpath"] != expected_dir_rel:
        raise MarkerFormatError(
            f"COMMIT_INTENT evidence_dir_relpath ({data['evidence_dir_relpath']!r}) != {expected_dir_rel!r}"
        )
    ev_fields = validate_expected_evidence_fields(
        data["expected_evidence_fields"],
        expected_evidence_id=eid,
        committed=True,
    )
    segments = validate_expected_segments(
        data["expected_segments"],
        expected_evidence_fields=ev_fields,
    )
    validate_expected_custody_entry(
        data["expected_custody_entry"],
        expected_evidence_fields=ev_fields,
        expected_segments=segments,
    )
    return data


def validate_indeterminate_marker(
    data: Any,
    *,
    expected_evidence_id: str | None = None,
) -> dict[str, Any]:
    """Validate `evidence/<id>.e01.INDETERMINATE_RECONCILIATION_REQUIRED.json` per Table D."""
    if not isinstance(data, dict):
        raise MarkerFormatError("INDETERMINATE marker must be a JSON object")
    keys = frozenset(data.keys())
    if keys != _INDETERMINATE_MARKER_KEYS:
        missing = sorted(_INDETERMINATE_MARKER_KEYS - keys)
        extra = sorted(keys - _INDETERMINATE_MARKER_KEYS)
        raise MarkerFormatError(f"INDETERMINATE marker key mismatch (missing={missing}, extra={extra})")
    if not is_strict_int(data["schema_version"]) or data["schema_version"] != MARKER_SCHEMA_VERSION:
        raise MarkerFormatError(f"Invalid INDETERMINATE schema_version: {data['schema_version']!r}")
    if data["marker_type"] != MARKER_TYPE_INDETERMINATE:
        raise MarkerFormatError(f"Invalid INDETERMINATE marker_type: {data['marker_type']!r}")
    if data["state"] != "INDETERMINATE":
        raise MarkerFormatError(f"INDETERMINATE marker state must be 'INDETERMINATE', got {data['state']!r}")
    for diag_key in ("commit_error", "reconciliation_error"):
        if type(data[diag_key]) is not str or not data[diag_key]:
            raise MarkerFormatError(f"INDETERMINATE marker {diag_key} must be a non-empty string")
    try:
        eid = validate_evidence_id(data["evidence_id"])
    except UnsafeEvidencePathError as exc:
        raise MarkerFormatError(str(exc)) from exc
    if expected_evidence_id is not None and eid != expected_evidence_id:
        raise MarkerFormatError(
            f"INDETERMINATE evidence_id ({eid!r}) != filename id ({expected_evidence_id!r})"
        )
    validate_iso_utc(data["created_at_utc"], field_name="created_at_utc")
    expected_dir_rel = f"evidence/{eid}.e01"
    if data["evidence_dir_relpath"] != expected_dir_rel:
        raise MarkerFormatError(
            f"INDETERMINATE evidence_dir_relpath ({data['evidence_dir_relpath']!r}) != {expected_dir_rel!r}"
        )
    ev_fields = validate_expected_evidence_fields(
        data["expected_evidence_fields"],
        expected_evidence_id=eid,
        committed=True,
    )
    segments = validate_expected_segments(
        data["expected_segments"],
        expected_evidence_fields=ev_fields,
    )
    validate_expected_custody_entry(
        data["expected_custody_entry"],
        expected_evidence_fields=ev_fields,
        expected_segments=segments,
    )
    return data


def validate_pending_db_record_marker(
    data: Any,
    *,
    expected_evidence_id: str | None = None,
) -> dict[str, Any]:
    """Validate `evidence/<id>.e01.incomplete.PENDING_DB_RECORD.json` per Table D (`B3`)."""
    if not isinstance(data, dict):
        raise MarkerFormatError("PENDING_DB_RECORD marker must be a JSON object")
    keys = frozenset(data.keys())
    if keys != _PENDING_DB_RECORD_KEYS:
        missing = sorted(_PENDING_DB_RECORD_KEYS - keys)
        extra = sorted(keys - _PENDING_DB_RECORD_KEYS)
        raise MarkerFormatError(
            f"PENDING_DB_RECORD key mismatch (missing={missing}, extra={extra})"
        )
    if not is_strict_int(data["schema_version"]) or data["schema_version"] != MARKER_SCHEMA_VERSION:
        raise MarkerFormatError(f"Invalid PENDING_DB_RECORD schema_version: {data['schema_version']!r}")
    if data["marker_type"] != MARKER_TYPE_PENDING_DB_RECORD:
        raise MarkerFormatError(f"Invalid PENDING_DB_RECORD marker_type: {data['marker_type']!r}")
    try:
        eid = validate_evidence_id(data["evidence_id"])
    except UnsafeEvidencePathError as exc:
        raise MarkerFormatError(str(exc)) from exc
    if expected_evidence_id is not None and eid != expected_evidence_id:
        raise MarkerFormatError(
            f"PENDING_DB_RECORD evidence_id ({eid!r}) != filename id ({expected_evidence_id!r})"
        )
    validate_iso_utc(data["created_at_utc"], field_name="created_at_utc")
    if data["state"] != "NOT_COMMITTED":
        raise MarkerFormatError(f"PENDING_DB_RECORD state must be 'NOT_COMMITTED', got {data['state']!r}")
    qpath = data["quarantined_relpath"]
    if not is_valid_quarantine_relpath(qpath, eid):
        raise MarkerFormatError(f"Invalid PENDING_DB_RECORD quarantined_relpath: {qpath!r}")
    qpaths = data["quarantined_relpaths"]
    if not isinstance(qpaths, list) or not qpaths:
        raise MarkerFormatError("PENDING_DB_RECORD quarantined_relpaths must be a non-empty list")
    for p in qpaths:
        if not is_valid_quarantine_relpath(p, eid):
            raise MarkerFormatError(f"Invalid path in PENDING_DB_RECORD quarantined_relpaths: {p!r}")
    if len(set(qpaths)) != len(qpaths) or qpaths != sorted(qpaths):
        raise MarkerFormatError("PENDING_DB_RECORD quarantined_relpaths must be unique and sorted")
    if qpath not in qpaths:
        raise MarkerFormatError("PENDING_DB_RECORD quarantined_relpath must appear in quarantined_relpaths")
    if data["failure_action"] not in FAILURE_CUSTODY_ACTIONS:
        raise MarkerFormatError(f"Invalid PENDING_DB_RECORD failure_action: {data['failure_action']!r}")
    for diag_key in ("failure_reason", "db_error"):
        if type(data[diag_key]) is not str or not data[diag_key]:
            raise MarkerFormatError(f"PENDING_DB_RECORD {diag_key} must be a non-empty string")
    return data


def validate_marker_payload(
    data: Any,
    *,
    marker_type: str,
    expected_evidence_id: str | None = None,
) -> dict[str, Any]:
    """Dispatch strict schema validation for any of the three canonical marker types."""
    if marker_type == MARKER_TYPE_COMMIT_INTENT:
        return validate_commit_intent_marker(data, expected_evidence_id=expected_evidence_id)
    if marker_type == MARKER_TYPE_INDETERMINATE:
        return validate_indeterminate_marker(data, expected_evidence_id=expected_evidence_id)
    if marker_type == MARKER_TYPE_PENDING_DB_RECORD:
        return validate_pending_db_record_marker(data, expected_evidence_id=expected_evidence_id)
    raise MarkerFormatError(f"Unsupported marker_type: {marker_type!r}")


def _binding_projection(marker_type: str, data: dict[str, Any]) -> dict[str, Any]:
    """Return all binding fields used for compatible `EEXIST` marker reuse comparison (`R2`)."""
    if marker_type == MARKER_TYPE_COMMIT_INTENT:
        return {
            "schema_version": data["schema_version"],
            "marker_type": data["marker_type"],
            "evidence_id": data["evidence_id"],
            "evidence_dir_relpath": data["evidence_dir_relpath"],
            "expected_evidence_fields": data["expected_evidence_fields"],
            "expected_segments": data["expected_segments"],
            "expected_custody_entry": data["expected_custody_entry"],
        }
    if marker_type == MARKER_TYPE_INDETERMINATE:
        return {
            "schema_version": data["schema_version"],
            "marker_type": data["marker_type"],
            "evidence_id": data["evidence_id"],
            "evidence_dir_relpath": data["evidence_dir_relpath"],
            "state": data["state"],
            "expected_evidence_fields": data["expected_evidence_fields"],
            "expected_segments": data["expected_segments"],
            "expected_custody_entry": data["expected_custody_entry"],
        }
    if marker_type == MARKER_TYPE_PENDING_DB_RECORD:
        return {
            "schema_version": data["schema_version"],
            "marker_type": data["marker_type"],
            "evidence_id": data["evidence_id"],
            "state": data["state"],
            "quarantined_relpath": data["quarantined_relpath"],
            "quarantined_relpaths": data["quarantined_relpaths"],
            "failure_action": data["failure_action"],
        }
    raise MarkerFormatError(f"Unsupported marker_type: {marker_type!r}")


def markers_agree_on_expected_manifest(
    commit_intent: dict[str, Any],
    indeterminate_marker: dict[str, Any],
) -> bool:
    """Return True iff `COMMIT_INTENT` and `INDETERMINATE` have 100% identical expected manifests (`D2`, `E1`)."""
    return (
        commit_intent["evidence_id"] == indeterminate_marker["evidence_id"]
        and canonical_json_bytes(commit_intent["expected_evidence_fields"])
        == canonical_json_bytes(indeterminate_marker["expected_evidence_fields"])
        and canonical_json_bytes(commit_intent["expected_segments"])
        == canonical_json_bytes(indeterminate_marker["expected_segments"])
        and canonical_json_bytes(commit_intent["expected_custody_entry"])
        == canonical_json_bytes(indeterminate_marker["expected_custody_entry"])
    )


# ---------------------------------------------------------------------------
# Low-Level OS Primitives (Linux renameat2 / dir_fd / O_NOFOLLOW)
# ---------------------------------------------------------------------------


_LIBC_RENAMEAT2_LOCK = threading.Lock()
_LIBC_RENAMEAT2_LOADED = False
_LIBC_RENAMEAT2_FUNC: Any = None


def _get_linux_renameat2() -> Any:
    """Resolve `libc.renameat2` on Linux, caching the bound ctypes function."""
    global _LIBC_RENAMEAT2_LOADED, _LIBC_RENAMEAT2_FUNC
    if _LIBC_RENAMEAT2_LOADED:
        return _LIBC_RENAMEAT2_FUNC
    with _LIBC_RENAMEAT2_LOCK:
        if _LIBC_RENAMEAT2_LOADED:
            return _LIBC_RENAMEAT2_FUNC
        if sys.platform.startswith("linux"):
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                fn = libc.renameat2
                fn.argtypes = [
                    ctypes.c_int,
                    ctypes.c_char_p,
                    ctypes.c_int,
                    ctypes.c_char_p,
                    ctypes.c_uint,
                ]
                fn.restype = ctypes.c_int
                _LIBC_RENAMEAT2_FUNC = fn
            except (AttributeError, OSError):
                _LIBC_RENAMEAT2_FUNC = None
        _LIBC_RENAMEAT2_LOADED = True
        return _LIBC_RENAMEAT2_FUNC


def _posix_renameat2_noreplace(
    old_dir_fd: int,
    old_name: str,
    new_dir_fd: int,
    new_name: str,
    *,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None = None,
) -> None:
    """Execute Linux `renameat2(..., RENAME_NOREPLACE)` failing closed if unavailable (`R1`)."""
    if renameat2_fn is not None:
        try:
            renameat2_fn(old_dir_fd, old_name, new_dir_fd, new_name, RENAME_NOREPLACE)
            return
        except OSError as exc:
            if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL):
                raise UnsupportedDurabilityPrimitiveError(
                    f"Atomic renameat2(RENAME_NOREPLACE) unavailable on filesystem/kernel: {exc}"
                ) from exc
            raise

    fn = _get_linux_renameat2()
    if fn is None:
        raise UnsupportedDurabilityPrimitiveError(
            "libc.renameat2(RENAME_NOREPLACE) is unavailable; refusing non-atomic fallback"
        )
    ctypes.set_errno(0)
    rc = fn(
        old_dir_fd,
        os.fsencode(old_name),
        new_dir_fd,
        os.fsencode(new_name),
        RENAME_NOREPLACE,
    )
    if rc != 0:
        err = ctypes.get_errno()
        if err == errno.EEXIST:
            raise FileExistsError(err, os.strerror(err), new_name)
        if err in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL):
            raise UnsupportedDurabilityPrimitiveError(
                f"Atomic renameat2(RENAME_NOREPLACE) not supported (errno={err}: {os.strerror(err)})"
            )
        raise OSError(err, os.strerror(err), old_name, None, new_name)


def _open_dir_fd_posix(dir_path: Path) -> tuple[int, os.stat_result]:
    """Open a directory descriptor on POSIX with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(dir_path, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafeEvidencePathError(f"Expected real directory (not symlink): {dir_path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat_mod.S_ISDIR(st.st_mode):
            raise UnsafeEvidencePathError(f"Opened path is not a directory: {dir_path}")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def _open_subdir_fd_posix(parent_fd: int, subdir_name: str) -> tuple[int, os.stat_result]:
    """Open a child directory relative to `parent_fd` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(subdir_name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafeEvidencePathError(
                f"Expected real child directory (not symlink): {subdir_name!r}"
            ) from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat_mod.S_ISDIR(st.st_mode):
            raise UnsafeEvidencePathError(f"Child entry is not a directory: {subdir_name!r}")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def _anchor_evidence_dir_parts(evidence_dir: Path | str) -> tuple[Path, str, Path]:
    """Split `evidence_dir` into `(case_dir, leaf_name, abs_evidence_path)` WITHOUT following symlinks.

    Never calls `Path.resolve()` on `evidence_dir`, ensuring a symlinked `case/evidence`
    is preserved as the literal child name opened relative to `case_dir_fd` with `O_NOFOLLOW`.
    """
    raw = Path(evidence_dir)
    if ".." in raw.parts:
        raise UnsafeEvidencePathError(f"evidence_dir must not contain '..': {evidence_dir!r}")
    abs_path = Path(os.path.abspath(os.fspath(raw)))
    leaf_name = abs_path.name
    if not leaf_name or leaf_name in (".", "..") or "/" in leaf_name or "\\" in leaf_name:
        raise UnsafeEvidencePathError(f"Invalid evidence_dir path: {evidence_dir!r}")
    return abs_path.parent, leaf_name, abs_path


def open_evidence_dir_anchored_posix(
    evidence_dir: Path | str,
) -> tuple[int, int, str, os.stat_result]:
    """Open `case_dir_fd`, then open literal child `evidence` relative to it with `O_NOFOLLOW`.

    Returns `(case_dir_fd, ev_fd, leaf_name, ev_st)`. Caller must close both `ev_fd` and
    `case_dir_fd`. Rejects symlinked `case_dir` OR symlinked `evidence` (`ELOOP`) with
    `UnsafeEvidencePathError`, and raises `FileNotFoundError` only on genuine `ENOENT`.
    """
    case_dir, leaf_name, _ = _anchor_evidence_dir_parts(evidence_dir)
    case_dir_fd, _ = _open_dir_fd_posix(case_dir)
    try:
        ev_fd, ev_st = _open_subdir_fd_posix(case_dir_fd, leaf_name)
        return case_dir_fd, ev_fd, leaf_name, ev_st
    except Exception:
        os.close(case_dir_fd)
        raise


def verify_evidence_dir_anchor_posix(
    case_dir_fd: int,
    leaf_name: str,
    expected_st: os.stat_result,
) -> None:
    """Re-verify via `lstat(leaf_name, dir_fd=case_dir_fd)` that `evidence/` kept its identity."""
    try:
        cur_st = os.lstat(leaf_name, dir_fd=case_dir_fd)
    except OSError as exc:
        raise UnsafeEvidencePathError(
            f"Anchor evidence directory disappeared or unreadable: {leaf_name!r}"
        ) from exc
    if not stat_mod.S_ISDIR(cur_st.st_mode):
        raise UnsafeEvidencePathError(
            f"Anchor evidence directory replaced by non-directory: {leaf_name!r}"
        )
    if (cur_st.st_dev, cur_st.st_ino) != (expected_st.st_dev, expected_st.st_ino):
        raise UnsafeEvidencePathError(
            f"Anchor evidence directory identity changed during operation: {leaf_name!r}"
        )


def list_evidence_dir_safe(evidence_dir: Path | str) -> list[str] | None:
    """Safely list entries of `evidence_dir` without following symlinks on `evidence/`.

    Returns `None` ONLY if `evidence_dir` genuinely does not exist (`ENOENT`); raises
    `UnsafeEvidencePathError` if `evidence_dir` (or its parent case dir) is a symlink
    or non-directory.
    """
    _, _, ev_path = _anchor_evidence_dir_parts(evidence_dir)
    if os.name == "posix":
        try:
            case_dir_fd, ev_fd, _, _ = open_evidence_dir_anchored_posix(ev_path)
        except FileNotFoundError:
            return None
        try:
            return sorted(os.listdir(ev_fd))
        finally:
            os.close(ev_fd)
            os.close(case_dir_fd)

    try:
        _check_windows_non_symlink_dir(ev_path)
    except FileNotFoundError:
        return None
    return sorted(os.listdir(ev_path))


def _do_fsync(fd: int, fsync_fn: Callable[[int], None] | None) -> None:
    if fsync_fn is not None:
        fsync_fn(fd)
    else:
        os.fsync(fd)


def _check_windows_non_symlink_dir(dir_path: Path) -> os.stat_result:
    """Windows-host compatibility directory check (non-production)."""
    try:
        st = os.lstat(dir_path)
    except OSError as exc:
        raise FileNotFoundError(f"Directory does not exist: {dir_path}") from exc
    if stat_mod.S_ISLNK(st.st_mode) or not stat_mod.S_ISDIR(st.st_mode):
        raise UnsafeEvidencePathError(f"Expected real directory (not symlink): {dir_path}")
    return st


# ---------------------------------------------------------------------------
# CaseLifecycleLock (R3, R5, C4, D4)
# ---------------------------------------------------------------------------


_ACTIVE_LOCKS_GUARD = threading.Lock()
_ACTIVE_LOCKS: "weakref.WeakSet[CaseLifecycleLock]" = weakref.WeakSet()
_AT_FORK_REGISTERED = False


def _after_fork_in_child() -> None:  # pragma: no cover - exercised in Linux fork tests
    """Defense-in-depth at-fork callback closing tracked lock descriptors in Python children.

    Explicit qualification (`D4`): this callback closes only descriptors tracked by live
    `CaseLifecycleLock` objects inside Python's `os.fork()`. It does NOT close arbitrary
    duplicated descriptors (`os.dup(lock.fd)`) or descriptors inherited via non-Python
    fork paths. Recovery therefore ALWAYS acquires the real kernel `flock(LOCK_EX)`.
    """
    # Do not acquire _ACTIVE_LOCKS_GUARD unconditionally after fork; reset to a fresh lock
    # in the child process and snapshot tracked handles defensively.
    locks_snapshot = list(_ACTIVE_LOCKS)
    for lock_obj in locks_snapshot:
        fd = lock_obj._fd
        lock_obj._fd = None
        lock_obj._held = False
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _ensure_at_fork_registered() -> None:
    global _AT_FORK_REGISTERED
    if os.name != "posix" or not hasattr(os, "register_at_fork"):
        return
    with _ACTIVE_LOCKS_GUARD:
        if not _AT_FORK_REGISTERED:
            os.register_at_fork(after_in_child=_after_fork_in_child)
            _AT_FORK_REGISTERED = True


class CaseLifecycleLock:
    """Per-case exclusive serialization lock backed by `<case_dir>/.vestara_case.lock`.

    Kernel `flock(LOCK_EX)` lifetime semantics (`C4`/`D4`):
    - Bound to the kernel open file description; released only when the LAST descriptor
      referencing that open file description closes across all processes.
    - `O_CLOEXEC` prevents inheritance across `execve()`, NOT across `fork()`.
    - Callers MUST NOT call `os.fork()` while holding this lock; spawn child processes
      via `subprocess(..., close_fds=True)`.
    - The lock file is NEVER unlinked on release, preventing unlink-recreate split locks.
    """

    def __init__(self, case_dir: Path | str) -> None:
        self._case_dir = Path(case_dir).resolve()
        self._lock_path = self._case_dir / CASE_LOCK_FILENAME
        self._fd: int | None = None
        self._held: bool = False
        self._inode_id: tuple[int, int] | None = None
        _ensure_at_fork_registered()

    @property
    def case_dir(self) -> Path:
        return self._case_dir

    @property
    def lock_path(self) -> Path:
        return self._lock_path

    @property
    def fd(self) -> int | None:
        return self._fd

    @property
    def is_held(self) -> bool:
        return self._held and self._fd is not None

    def acquire(self, *, blocking: bool = True) -> "CaseLifecycleLock":
        if self._held:
            return self
        if os.name == "posix":
            self._acquire_posix(blocking=blocking)
        else:
            self._acquire_windows(blocking=blocking)
        with _ACTIVE_LOCKS_GUARD:
            _ACTIVE_LOCKS.add(self)
        return self

    def _acquire_posix(self, *, blocking: bool) -> None:
        assert fcntl is not None
        case_dir_fd, _ = _open_dir_fd_posix(self._case_dir)
        lock_fd: int | None = None
        try:
            open_flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                lock_fd = os.open(CASE_LOCK_FILENAME, open_flags, 0o600, dir_fd=case_dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise UnsafeEvidencePathError(
                        f"Case lock file must not be a symlink: {self._lock_path}"
                    ) from exc
                raise CaseLockError(f"Failed to open case lock {self._lock_path}: {exc}") from exc

            f_st = os.fstat(lock_fd)
            if not stat_mod.S_ISREG(f_st.st_mode):
                raise UnsafeEvidencePathError(
                    f"Case lock path is not a regular file: {self._lock_path}"
                )

            flock_flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
            try:
                fcntl.flock(lock_fd, flock_flags)
            except BlockingIOError as exc:
                raise CaseLockError(
                    f"Case lock already held by another process: {self._lock_path}"
                ) from exc
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise CaseLockError(
                        f"Case lock already held by another process: {self._lock_path}"
                    ) from exc
                raise CaseLockError(f"flock failed on {self._lock_path}: {exc}") from exc

            # Re-verify inode identity after acquiring LOCK_EX (guards against external unlink).
            l_st = os.lstat(CASE_LOCK_FILENAME, dir_fd=case_dir_fd)
            if not stat_mod.S_ISREG(l_st.st_mode) or (f_st.st_dev, f_st.st_ino) != (
                l_st.st_dev,
                l_st.st_ino,
            ):
                raise CaseLockError(
                    f"Case lock inode mismatch after LOCK_EX: {self._lock_path}"
                )

            self._fd = lock_fd
            self._held = True
            self._inode_id = (f_st.st_dev, f_st.st_ino)
            lock_fd = None
        finally:
            os.close(case_dir_fd)
            if lock_fd is not None:
                try:
                    os.close(lock_fd)
                except OSError:
                    pass

    def _acquire_windows(self, *, blocking: bool) -> None:  # pragma: no cover - Windows host only
        _check_windows_non_symlink_dir(self._case_dir)
        lock_fd: int | None = None
        try:
            open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0)
            lock_fd = os.open(str(self._lock_path), open_flags, 0o600)
            st = os.fstat(lock_fd)
            if not stat_mod.S_ISREG(st.st_mode):
                raise UnsafeEvidencePathError(f"Case lock path is not a regular file: {self._lock_path}")
            # Ensure at least 1 byte exists for msvcrt byte-range lock.
            if st.st_size == 0:
                os.write(lock_fd, b"\x00")
            os.lseek(lock_fd, 0, os.SEEK_SET)
            mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
            try:
                msvcrt.locking(lock_fd, mode, 1)
            except OSError as exc:
                raise CaseLockError(
                    f"Case lock already held by another process: {self._lock_path}"
                ) from exc
            self._fd = lock_fd
            self._held = True
            self._inode_id = (st.st_dev, st.st_ino)
            lock_fd = None
        finally:
            if lock_fd is not None:
                try:
                    os.close(lock_fd)
                except OSError:
                    pass

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        self._held = False
        self._inode_id = None
        if fd is None:
            return
        try:
            if os.name == "posix" and fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            elif os.name == "nt":  # pragma: no cover - Windows host only
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def assert_held_for(self, case_dir: Path | str) -> None:
        """Fail closed (`CaseLockError`) unless this lock is actively held for `case_dir`."""
        target = Path(case_dir).resolve()
        if not self.is_held:
            raise CaseLockError(f"CaseLifecycleLock is not actively held for {target}")
        if self._case_dir != target:
            raise CaseLockError(
                f"CaseLifecycleLock is held for {self._case_dir}, not {target}"
            )

    def __enter__(self) -> "CaseLifecycleLock":
        return self.acquire(blocking=True)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


# ---------------------------------------------------------------------------
# Barriers 1-4: Descriptor-Relative Durable Staging Promotion (R1, R8, B5)
# ---------------------------------------------------------------------------


def promote_staging_directory_durable(
    evidence_dir: Path | str,
    evidence_id: str,
    expected_segment_filenames: Sequence[str] | None = None,
    expected_segment_sizes: dict[str, int] | None = None,
    *,
    lock: CaseLifecycleLock | None = None,
    fsync_fn: Callable[[int], None] | None = None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None = None,
    after_barrier_hook: Callable[[str], None] | None = None,
) -> PromotionResult:
    """Promote `evidence/.staging.<id>.e01/` -> `evidence/<id>.e01/` via Barriers 1-4.

    Exact Barrier Order:
    - Barrier 1 (`B5`): Open each segment relative to `staging_dir_fd` with
      `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, validate `S_ISREG(fstat)`,
      same `st_dev`, and `st_size >= 1` (and exact expected size if supplied) BEFORE
      calling `os.fsync(seg_fd)`.
    - Barrier 2: `os.fsync(staging_dir_fd)`.
    - Barrier 3 (`R1`): Atomic descriptor-relative `renameat2(..., RENAME_NOREPLACE)`
      (fails closed with `UnsupportedDurabilityPrimitiveError` if unavailable; never
      falls back to check-then-`os.rename` on POSIX).
    - Barrier 4: `os.fsync(evidence_dir_fd)` + post-op anchor recheck.
    """
    eid = validate_evidence_id(evidence_id)
    case_dir, _, ev_dir = _anchor_evidence_dir_parts(evidence_dir)
    if lock is not None:
        lock.assert_held_for(case_dir)

    staging_name = staging_dir_name(eid)
    final_name = final_dir_name(eid)

    expected_set: set[str] | None = None
    if expected_segment_filenames is not None:
        expected_list = [validate_safe_segment_filename(f) for f in expected_segment_filenames]
        if not expected_list:
            raise UnsafeEvidencePathError("expected_segment_filenames must be non-empty")
        expected_set = set(expected_list)
        if len(expected_set) != len(expected_list):
            raise UnsafeEvidencePathError("expected_segment_filenames contains duplicates")

    if os.name == "posix":
        return _promote_staging_posix(
            ev_dir=ev_dir,
            eid=eid,
            staging_name=staging_name,
            final_name=final_name,
            expected_set=expected_set,
            expected_segment_sizes=expected_segment_sizes,
            fsync_fn=fsync_fn,
            renameat2_fn=renameat2_fn,
            after_barrier_hook=after_barrier_hook,
        )
    return _promote_staging_windows(
        ev_dir=ev_dir,
        eid=eid,
        staging_name=staging_name,
        final_name=final_name,
        expected_set=expected_set,
        expected_segment_sizes=expected_segment_sizes,
        fsync_fn=fsync_fn,
        renameat2_fn=renameat2_fn,
        after_barrier_hook=after_barrier_hook,
    )


def _promote_staging_posix(
    *,
    ev_dir: Path,
    eid: str,
    staging_name: str,
    final_name: str,
    expected_set: set[str] | None,
    expected_segment_sizes: dict[str, int] | None,
    fsync_fn: Callable[[int], None] | None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None,
    after_barrier_hook: Callable[[str], None] | None,
) -> PromotionResult:
    case_dir_fd, ev_fd, leaf_name, ev_st = open_evidence_dir_anchored_posix(ev_dir)
    staging_fd: int | None = None
    try:
        staging_fd, staging_st = _open_subdir_fd_posix(ev_fd, staging_name)
        if staging_st.st_dev != ev_st.st_dev:
            raise UnsafeEvidencePathError(
                f"Staging directory {staging_name!r} resides on different filesystem than {ev_dir}"
            )

        entries = sorted(os.listdir(staging_fd))
        if not entries:
            raise UnsafeEvidencePathError(f"Staging directory is empty: {staging_name!r}")
        for name in entries:
            validate_safe_segment_filename(name)
        if expected_set is not None and set(entries) != expected_set:
            raise UnsafeEvidencePathError(
                f"Staging directory entries ({entries}) do not match expected segments ({sorted(expected_set)})"
            )

        # Barrier 1 (B5): explicit O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC + fstat() before fsync.
        seg_open_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        synced: list[str] = []
        for seg_name in entries:
            seg_fd: int | None = None
            try:
                try:
                    seg_fd = os.open(seg_name, seg_open_flags, dir_fd=staging_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENXIO):
                        raise UnsafeEvidencePathError(
                            f"Refusing non-regular/symlink segment in Barrier 1: {seg_name!r}"
                        ) from exc
                    raise
                seg_st = os.fstat(seg_fd)
                if not stat_mod.S_ISREG(seg_st.st_mode):
                    raise UnsafeEvidencePathError(
                        f"Barrier 1 rejected non-regular file before fsync: {seg_name!r}"
                    )
                if seg_st.st_dev != staging_st.st_dev:
                    raise UnsafeEvidencePathError(
                        f"Barrier 1 segment {seg_name!r} resides on unexpected device"
                    )
                if seg_st.st_size < 1:
                    raise UnsafeEvidencePathError(
                        f"Barrier 1 rejected empty segment file: {seg_name!r}"
                    )
                if expected_segment_sizes is not None:
                    exp_sz = expected_segment_sizes.get(seg_name)
                    if exp_sz is None or seg_st.st_size != exp_sz:
                        raise UnsafeEvidencePathError(
                            f"Barrier 1 segment {seg_name!r} size {seg_st.st_size} != expected {exp_sz}"
                        )
                _do_fsync(seg_fd, fsync_fn)
                synced.append(seg_name)
            finally:
                if seg_fd is not None:
                    os.close(seg_fd)

        if after_barrier_hook is not None:
            after_barrier_hook("barrier_1")

        # Barrier 2: fsync staging directory descriptor.
        _do_fsync(staging_fd, fsync_fn)
        os.close(staging_fd)
        staging_fd = None

        if after_barrier_hook is not None:
            after_barrier_hook("barrier_2")

        # Barrier 3 (R1): atomic no-replace rename relative to evidence_dir_fd.
        try:
            _posix_renameat2_noreplace(
                ev_fd,
                staging_name,
                ev_fd,
                final_name,
                renameat2_fn=renameat2_fn,
            )
        except FileExistsError as exc:
            raise PromotionConflictError(
                f"Final evidence directory already exists (RENAME_NOREPLACE): evidence/{final_name}"
            ) from exc

        if after_barrier_hook is not None:
            after_barrier_hook("barrier_3")

        # Barrier 4: fsync evidence_dir_fd + post-op anchor recheck.
        _do_fsync(ev_fd, fsync_fn)
        verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
        final_st = os.lstat(final_name, dir_fd=ev_fd)
        if not stat_mod.S_ISDIR(final_st.st_mode) or (final_st.st_dev, final_st.st_ino) != (
            staging_st.st_dev,
            staging_st.st_ino,
        ):
            raise UnsafeEvidencePathError(
                f"Post-promotion anchor check failed for evidence/{final_name}"
            )

        if after_barrier_hook is not None:
            after_barrier_hook("barrier_4")

        return PromotionResult(
            evidence_id=eid,
            staging_relpath=f"evidence/{staging_name}",
            final_relpath=f"evidence/{final_name}",
            synced_segments=tuple(synced),
            final_dev=final_st.st_dev,
            final_ino=final_st.st_ino,
        )
    finally:
        if staging_fd is not None:
            os.close(staging_fd)
        os.close(ev_fd)
        os.close(case_dir_fd)


def _promote_staging_windows(  # pragma: no cover - Windows developer host only
    *,
    ev_dir: Path,
    eid: str,
    staging_name: str,
    final_name: str,
    expected_set: set[str] | None,
    expected_segment_sizes: dict[str, int] | None,
    fsync_fn: Callable[[int], None] | None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None,
    after_barrier_hook: Callable[[str], None] | None,
) -> PromotionResult:
    ev_st = _check_windows_non_symlink_dir(ev_dir)
    staging_path = ev_dir / staging_name
    final_path = ev_dir / final_name
    staging_st = _check_windows_non_symlink_dir(staging_path)

    entries = sorted(os.listdir(staging_path))
    if not entries:
        raise UnsafeEvidencePathError(f"Staging directory is empty: {staging_name!r}")
    for name in entries:
        validate_safe_segment_filename(name)
    if expected_set is not None and set(entries) != expected_set:
        raise UnsafeEvidencePathError(
            f"Staging directory entries ({entries}) do not match expected segments ({sorted(expected_set)})"
        )

    synced: list[str] = []
    for seg_name in entries:
        seg_path = staging_path / seg_name
        l_st = os.lstat(seg_path)
        if stat_mod.S_ISLNK(l_st.st_mode) or not stat_mod.S_ISREG(l_st.st_mode):
            raise UnsafeEvidencePathError(
                f"Barrier 1 rejected non-regular/symlink file before fsync: {seg_name!r}"
            )
        # On Windows, CRT _commit() / FlushFileBuffers requires write access on the handle.
        seg_fd = os.open(str(seg_path), os.O_RDWR | getattr(os, "O_BINARY", 0))
        try:
            seg_st = os.fstat(seg_fd)
            if not stat_mod.S_ISREG(seg_st.st_mode):
                raise UnsafeEvidencePathError(
                    f"Barrier 1 rejected non-regular file before fsync: {seg_name!r}"
                )
            if seg_st.st_size < 1:
                raise UnsafeEvidencePathError(f"Barrier 1 rejected empty segment file: {seg_name!r}")
            if expected_segment_sizes is not None:
                exp_sz = expected_segment_sizes.get(seg_name)
                if exp_sz is None or seg_st.st_size != exp_sz:
                    raise UnsafeEvidencePathError(
                        f"Barrier 1 segment {seg_name!r} size {seg_st.st_size} != expected {exp_sz}"
                    )
            _do_fsync(seg_fd, fsync_fn)
            synced.append(seg_name)
        finally:
            os.close(seg_fd)

    if after_barrier_hook is not None:
        after_barrier_hook("barrier_1")
    if after_barrier_hook is not None:
        after_barrier_hook("barrier_2")

    if renameat2_fn is not None:
        try:
            renameat2_fn(-1, staging_name, -1, final_name, RENAME_NOREPLACE)
        except OSError as exc:
            if exc.errno == errno.EEXIST:
                raise PromotionConflictError(
                    f"Final evidence directory already exists: evidence/{final_name}"
                ) from exc
            if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL):
                raise UnsupportedDurabilityPrimitiveError(
                    f"Atomic renameat2(RENAME_NOREPLACE) unavailable: {exc}"
                ) from exc
            raise
    else:
        try:
            # On Windows, os.rename calls MoveFileW without REPLACE_EXISTING, which fails
            # atomically with FileExistsError if final_path already exists (file or dir).
            os.rename(staging_path, final_path)
        except FileExistsError as exc:
            raise PromotionConflictError(
                f"Final evidence directory already exists: evidence/{final_name}"
            ) from exc

    if after_barrier_hook is not None:
        after_barrier_hook("barrier_3")
    if after_barrier_hook is not None:
        after_barrier_hook("barrier_4")

    final_st = _check_windows_non_symlink_dir(final_path)
    _ = ev_st
    return PromotionResult(
        evidence_id=eid,
        staging_relpath=f"evidence/{staging_name}",
        final_relpath=f"evidence/{final_name}",
        synced_segments=tuple(synced),
        final_dev=final_st.st_dev,
        final_ino=final_st.st_ino,
    )


# ---------------------------------------------------------------------------
# No-Overwrite Atomic Marker Publication, Read & Unlink (R2, D5, E1, E2)
# ---------------------------------------------------------------------------


def read_durable_marker_at(
    evidence_dir_fd: int,
    marker_filename: str,
    *,
    marker_type: str,
    expected_evidence_id: str,
) -> dict[str, Any]:
    """Open, validate, and decode a canonical marker relative to `evidence_dir_fd` (POSIX)."""
    eid = validate_evidence_id(expected_evidence_id)
    open_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(marker_filename, open_flags, dir_fd=evidence_dir_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENXIO, errno.EISDIR):
            raise UnsafeEvidencePathError(
                f"Marker file must be a regular non-symlink file: {marker_filename!r}"
            ) from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat_mod.S_ISREG(st.st_mode):
            raise UnsafeEvidencePathError(f"Marker path is not a regular file: {marker_filename!r}")
        if st.st_size > MAX_MARKER_BYTES:
            raise MarkerFormatError(f"Marker file exceeds maximum allowed size ({MAX_MARKER_BYTES} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > MAX_MARKER_BYTES:
                raise MarkerFormatError(f"Marker file exceeds maximum allowed size ({MAX_MARKER_BYTES} bytes)")
            chunks.append(buf)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MarkerFormatError(f"Marker file is not valid UTF-8: {marker_filename!r}") from exc
    parsed = parse_strict_json(raw_text, field_name=marker_filename)
    return validate_marker_payload(parsed, marker_type=marker_type, expected_evidence_id=eid)


def read_durable_marker(
    evidence_dir: Path | str,
    marker_filename: str,
    *,
    marker_type: str,
    expected_evidence_id: str,
) -> dict[str, Any]:
    """Read and strictly validate a canonical marker file inside `evidence_dir`."""
    eid = validate_evidence_id(expected_evidence_id)
    _, _, ev_dir = _anchor_evidence_dir_parts(evidence_dir)
    if os.name == "posix":
        case_dir_fd, ev_fd, _, _ = open_evidence_dir_anchored_posix(ev_dir)
        try:
            return read_durable_marker_at(
                ev_fd,
                marker_filename,
                marker_type=marker_type,
                expected_evidence_id=eid,
            )
        finally:
            os.close(ev_fd)
            os.close(case_dir_fd)

    # Windows developer-host compatibility path.
    _check_windows_non_symlink_dir(ev_dir)
    path = ev_dir / marker_filename
    try:
        l_st = os.lstat(path)
    except FileNotFoundError:
        raise
    if stat_mod.S_ISLNK(l_st.st_mode) or not stat_mod.S_ISREG(l_st.st_mode):
        raise UnsafeEvidencePathError(f"Marker file must be a regular non-symlink file: {path}")
    if l_st.st_size > MAX_MARKER_BYTES:
        raise MarkerFormatError(f"Marker file exceeds maximum allowed size ({MAX_MARKER_BYTES} bytes)")
    raw_bytes = path.read_bytes()
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MarkerFormatError(f"Marker file is not valid UTF-8: {marker_filename!r}") from exc
    parsed = parse_strict_json(raw_text, field_name=marker_filename)
    return validate_marker_payload(parsed, marker_type=marker_type, expected_evidence_id=eid)


def write_atomic_durable_marker(
    evidence_dir: Path | str,
    evidence_id: str,
    marker_type: str,
    payload: dict[str, Any],
    *,
    fsync_fn: Callable[[int], None] | None = None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None = None,
) -> MarkerWriteResult:
    """Publish a canonical marker/intent atomically with `RENAME_NOREPLACE` (`R2`, `D5`).

    - Validates `payload` strictly before creating the temporary file.
    - Opens `.marker.<id>.<32hex>.tmp` with `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC`
      (`0o600`), writes canonical UTF-8 JSON, `fsync(tmp_fd)`, closes, and publishes via
      `renameat2(..., RENAME_NOREPLACE)`.
    - On `EEXIST`: unlinks the unused temp file, validates the existing file via `O_NOFOLLOW`,
      reuses it ONLY if all binding fields match identically, and raises `MarkerConflictError`
      or `MarkerFormatError` preserving the existing file untouched otherwise.
    """
    eid = validate_evidence_id(evidence_id)
    validated = validate_marker_payload(payload, marker_type=marker_type, expected_evidence_id=eid)
    target_filename = marker_filename_for_type(eid, marker_type)
    raw_bytes = canonical_json_bytes(validated)
    _, _, ev_dir = _anchor_evidence_dir_parts(evidence_dir)
    tmp_name = marker_temp_filename(eid)

    if os.name == "posix":
        case_dir_fd, ev_fd, leaf_name, ev_st = open_evidence_dir_anchored_posix(ev_dir)
        tmp_created = False
        try:
            open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            tmp_fd = os.open(tmp_name, open_flags, 0o600, dir_fd=ev_fd)
            tmp_created = True
            try:
                view = memoryview(raw_bytes)
                written = 0
                while written < len(view):
                    written += os.write(tmp_fd, view[written:])
                _do_fsync(tmp_fd, fsync_fn)
            finally:
                os.close(tmp_fd)

            try:
                _posix_renameat2_noreplace(
                    ev_fd,
                    tmp_name,
                    ev_fd,
                    target_filename,
                    renameat2_fn=renameat2_fn,
                )
                tmp_created = False
            except FileExistsError:
                try:
                    os.unlink(tmp_name, dir_fd=ev_fd)
                except OSError:
                    pass
                tmp_created = False
                existing = read_durable_marker_at(
                    ev_fd,
                    target_filename,
                    marker_type=marker_type,
                    expected_evidence_id=eid,
                )
                if canonical_json_bytes(_binding_projection(marker_type, existing)) != canonical_json_bytes(
                    _binding_projection(marker_type, validated)
                ):
                    raise MarkerConflictError(
                        f"Existing marker evidence/{target_filename} conflicts with payload; preserved untouched"
                    )
                return MarkerWriteResult(
                    marker_type=marker_type,
                    marker_relpath=f"evidence/{target_filename}",
                    reused_existing=True,
                    data=existing,
                )

            _do_fsync(ev_fd, fsync_fn)
            verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
            return MarkerWriteResult(
                marker_type=marker_type,
                marker_relpath=f"evidence/{target_filename}",
                reused_existing=False,
                data=validated,
            )
        finally:
            if tmp_created:
                try:
                    os.unlink(tmp_name, dir_fd=ev_fd)
                except OSError:
                    pass
            os.close(ev_fd)
            os.close(case_dir_fd)

    # Windows developer-host compatibility path.
    _check_windows_non_symlink_dir(ev_dir)
    tmp_path = ev_dir / tmp_name
    target_path = ev_dir / target_filename
    tmp_created = False
    try:
        open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        tmp_fd = os.open(str(tmp_path), open_flags, 0o600)
        tmp_created = True
        try:
            view = memoryview(raw_bytes)
            written = 0
            while written < len(view):
                written += os.write(tmp_fd, view[written:])
            _do_fsync(tmp_fd, fsync_fn)
        finally:
            os.close(tmp_fd)

        try:
            if renameat2_fn is not None:
                try:
                    renameat2_fn(-1, tmp_name, -1, target_filename, RENAME_NOREPLACE)
                except OSError as exc:
                    if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL):
                        raise UnsupportedDurabilityPrimitiveError(
                            f"Atomic renameat2(RENAME_NOREPLACE) unavailable: {exc}"
                        ) from exc
                    raise
            else:
                os.rename(tmp_path, target_path)
            tmp_created = False
        except FileExistsError:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            tmp_created = False
            existing = read_durable_marker(
                ev_dir,
                target_filename,
                marker_type=marker_type,
                expected_evidence_id=eid,
            )
            if canonical_json_bytes(_binding_projection(marker_type, existing)) != canonical_json_bytes(
                _binding_projection(marker_type, validated)
            ):
                raise MarkerConflictError(
                    f"Existing marker evidence/{target_filename} conflicts with payload; preserved untouched"
                )
            return MarkerWriteResult(
                marker_type=marker_type,
                marker_relpath=f"evidence/{target_filename}",
                reused_existing=True,
                data=existing,
            )

        return MarkerWriteResult(
            marker_type=marker_type,
            marker_relpath=f"evidence/{target_filename}",
            reused_existing=False,
            data=validated,
        )
    finally:
        if tmp_created:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def unlink_durable_marker(
    evidence_dir: Path | str,
    marker_filename: str,
    *,
    fsync_fn: Callable[[int], None] | None = None,
) -> bool:
    """Unlink a regular canonical marker file relative to `evidence_dir_fd` + dir `fsync` (`D5`).

    Returns `True` if a file was unlinked, `False` if already absent. If `unlink` succeeds
    and the subsequent `fsync_fn` raises, the exception propagates cleanly so crash-recovery
    idempotency tests can exercise post-unlink dir-`fsync` failures.
    """
    _, _, ev_dir = _anchor_evidence_dir_parts(evidence_dir)
    if "/" in marker_filename or "\\" in marker_filename or ".." in marker_filename:
        raise UnsafeEvidencePathError(f"Unsafe marker filename: {marker_filename!r}")

    if os.name == "posix":
        case_dir_fd, ev_fd, leaf_name, ev_st = open_evidence_dir_anchored_posix(ev_dir)
        try:
            try:
                l_st = os.lstat(marker_filename, dir_fd=ev_fd)
            except FileNotFoundError:
                return False
            if not stat_mod.S_ISREG(l_st.st_mode):
                raise UnsafeEvidencePathError(
                    f"Refusing to unlink non-regular marker path: evidence/{marker_filename}"
                )
            try:
                os.unlink(marker_filename, dir_fd=ev_fd)
            except FileNotFoundError:
                return False
            _do_fsync(ev_fd, fsync_fn)
            verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
            return True
        finally:
            os.close(ev_fd)
            os.close(case_dir_fd)

    _check_windows_non_symlink_dir(ev_dir)
    target = ev_dir / marker_filename
    try:
        l_st = os.lstat(target)
    except FileNotFoundError:
        return False
    if stat_mod.S_ISLNK(l_st.st_mode) or not stat_mod.S_ISREG(l_st.st_mode):
        raise UnsafeEvidencePathError(f"Refusing to unlink non-regular marker path: {target}")
    try:
        target.unlink()
    except FileNotFoundError:
        return False
    if fsync_fn is not None:
        fsync_fn(-1)
    return True


# ---------------------------------------------------------------------------
# Lock-Guarded Temp Cleanup & Split-Brain Quarantine (R3, R8, B3)
# ---------------------------------------------------------------------------


def cleanup_stale_marker_temps(
    evidence_dir: Path | str,
    *,
    lock: CaseLifecycleLock,
    fsync_fn: Callable[[int], None] | None = None,
) -> list[str]:
    """Remove stale `.marker.<id>.<32hex>.tmp` files under an actively held `CaseLifecycleLock` (`R3`).

    Zero age heuristics: safety comes strictly from per-case lock serialization.
    """
    case_dir, _, ev_dir = _anchor_evidence_dir_parts(evidence_dir)
    if lock is None:
        raise CaseLockError("cleanup_stale_marker_temps requires an actively held CaseLifecycleLock")
    lock.assert_held_for(case_dir)

    removed: list[str] = []
    if os.name == "posix":
        case_dir_fd, ev_fd, leaf_name, ev_st = open_evidence_dir_anchored_posix(ev_dir)
        try:
            for name in sorted(os.listdir(ev_fd)):
                parsed = parse_evidence_dir_entry(name)
                if parsed is None or parsed[0] != "marker_temp":
                    continue
                try:
                    l_st = os.lstat(name, dir_fd=ev_fd)
                except FileNotFoundError:
                    continue
                if not stat_mod.S_ISREG(l_st.st_mode):
                    raise UnsafeEvidencePathError(
                        f"Refusing to unlink non-regular marker temp entry: evidence/{name}"
                    )
                os.unlink(name, dir_fd=ev_fd)
                removed.append(name)
            if removed:
                _do_fsync(ev_fd, fsync_fn)
                verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
        finally:
            os.close(ev_fd)
            os.close(case_dir_fd)
        return removed

    _check_windows_non_symlink_dir(ev_dir)
    for name in sorted(os.listdir(ev_dir)):
        parsed = parse_evidence_dir_entry(name)
        if parsed is None or parsed[0] != "marker_temp":
            continue
        target = ev_dir / name
        try:
            l_st = os.lstat(target)
        except FileNotFoundError:
            continue
        if stat_mod.S_ISLNK(l_st.st_mode) or not stat_mod.S_ISREG(l_st.st_mode):
            raise UnsafeEvidencePathError(f"Refusing to unlink non-regular marker temp entry: {target}")
        target.unlink()
        removed.append(name)
    if removed and fsync_fn is not None:
        fsync_fn(-1)
    return removed


def quarantine_evidence_directory(
    evidence_dir: Path | str,
    evidence_id: str,
    source_dirname: str,
    *,
    lock: CaseLifecycleLock | None = None,
    fsync_fn: Callable[[int], None] | None = None,
    renameat2_fn: Callable[[int, str, int, str, int], None] | None = None,
    nonce_generator: Callable[[], str] | None = None,
) -> QuarantineResult:
    """Quarantine `.staging.<id>.e01/` or `<id>.e01/` non-destructively (`B3`, `R8`).

    First attempts descriptor-relative `renameat2(..., RENAME_NOREPLACE)` to
    `evidence/<id>.e01.incomplete/`. If `EEXIST` occurs, never overwrites the existing
    directory; instead renames to flat sibling `evidence/<id>.e01.incomplete.<16hex>/`
    (discoverable deterministically without guessing nonces) followed by dir `fsync`.
    """
    eid = validate_evidence_id(evidence_id)
    case_dir, _, ev_dir = _anchor_evidence_dir_parts(evidence_dir)
    if lock is not None:
        lock.assert_held_for(case_dir)

    allowed_sources = {staging_dir_name(eid), final_dir_name(eid)}
    if source_dirname not in allowed_sources:
        raise UnsafeEvidencePathError(
            f"source_dirname ({source_dirname!r}) must be one of {sorted(allowed_sources)}"
        )

    primary_dst = quarantine_dir_name(eid)
    gen_nonce = nonce_generator if nonce_generator is not None else (lambda: secrets.token_hex(8))

    if os.name == "posix":
        case_dir_fd, ev_fd, leaf_name, ev_st = open_evidence_dir_anchored_posix(ev_dir)
        try:
            # Verify source is a real non-symlink directory before renaming.
            src_fd, src_st = _open_subdir_fd_posix(ev_fd, source_dirname)
            os.close(src_fd)
            if src_st.st_dev != ev_st.st_dev:
                raise UnsafeEvidencePathError(
                    f"Quarantine source {source_dirname!r} is on a different device than {ev_dir}"
                )

            used_nonce: str | None = None
            chosen_dst = primary_dst
            try:
                _posix_renameat2_noreplace(
                    ev_fd,
                    source_dirname,
                    ev_fd,
                    primary_dst,
                    renameat2_fn=renameat2_fn,
                )
            except FileExistsError:
                renamed = False
                for _ in range(MAX_QUARANTINE_NONCE_ATTEMPTS):
                    nonce = gen_nonce()
                    chosen_dst = quarantine_dir_name(eid, nonce=nonce)
                    try:
                        _posix_renameat2_noreplace(
                            ev_fd,
                            source_dirname,
                            ev_fd,
                            chosen_dst,
                            renameat2_fn=renameat2_fn,
                        )
                        used_nonce = nonce
                        renamed = True
                        break
                    except FileExistsError:
                        continue
                if not renamed:
                    raise PromotionConflictError(
                        f"Exhausted {MAX_QUARANTINE_NONCE_ATTEMPTS} quarantine nonce attempts for {eid}"
                    )

            _do_fsync(ev_fd, fsync_fn)
            verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
            return QuarantineResult(
                evidence_id=eid,
                source_relpath=f"evidence/{source_dirname}",
                quarantined_relpath=f"evidence/{chosen_dst}",
                used_nonce=used_nonce,
            )
        finally:
            os.close(ev_fd)
            os.close(case_dir_fd)

    # Windows developer-host compatibility path.
    _check_windows_non_symlink_dir(ev_dir)
    src_path = ev_dir / source_dirname
    _check_windows_non_symlink_dir(src_path)

    def _win_rename_noreplace(src_name: str, dst_name: str) -> None:
        if renameat2_fn is not None:
            try:
                renameat2_fn(-1, src_name, -1, dst_name, RENAME_NOREPLACE)
            except OSError as exc:
                if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL):
                    raise UnsupportedDurabilityPrimitiveError(
                        f"Atomic renameat2(RENAME_NOREPLACE) unavailable: {exc}"
                    ) from exc
                raise
        else:
            os.rename(ev_dir / src_name, ev_dir / dst_name)

    used_nonce = None
    chosen_dst = primary_dst
    try:
        _win_rename_noreplace(source_dirname, primary_dst)
    except FileExistsError:
        renamed = False
        for _ in range(MAX_QUARANTINE_NONCE_ATTEMPTS):
            nonce = gen_nonce()
            chosen_dst = quarantine_dir_name(eid, nonce=nonce)
            try:
                _win_rename_noreplace(source_dirname, chosen_dst)
                used_nonce = nonce
                renamed = True
                break
            except FileExistsError:
                continue
        if not renamed:
            raise PromotionConflictError(
                f"Exhausted {MAX_QUARANTINE_NONCE_ATTEMPTS} quarantine nonce attempts for {eid}"
            )

    if fsync_fn is not None:
        fsync_fn(-1)
    return QuarantineResult(
        evidence_id=eid,
        source_relpath=f"evidence/{source_dirname}",
        quarantined_relpath=f"evidence/{chosen_dst}",
        used_nonce=used_nonce,
    )
