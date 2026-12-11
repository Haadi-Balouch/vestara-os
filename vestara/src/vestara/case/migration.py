# SPDX-License-Identifier: GPL-3.0-or-later
"""Transactional Schema v3 migration, descriptor-safe path checks, and legacy raw verification.

Implements Phase 2 (Migration-Only) of VESTARA-ARCH-v0.2.0-E01 Revision 2.4:
- Single-transaction (`BEGIN IMMEDIATE`) Schema v1/v2 -> v3 upgrade with schema version
  advancement strictly on final commit.
- Descriptor-relative, symlink-safe path traversal rooted at an already-open `evidence/`
  directory (`dir_fd` + `O_NOFOLLOW` + `O_DIRECTORY` + `O_CLOEXEC` + `O_NONBLOCK` on POSIX)
  and `fstat()` verification of every opened file.
- Trusted-key Ed25519 custody authentication separating historical authenticated custody
  provenance (`MIGRATED_RAW_CUSTODY_MATCHED`) from database-only digests
  (`MIGRATED_RAW_DB_ONLY_UNVERIFIED`).
- Physical-file verification for migrated raw evidence that preserves original historical
  hashes, custody records, and provenance distinctions (never promoting database-only
  provenance to authenticated custody provenance merely because physical hashes match).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat as stat_mod
import time
from typing import Any, Callable

from vestara.common.ed25519 import TrustedKeyStore
from vestara.common.hashing import DEFAULT_CHUNK_SIZE, FileHashes, hash_fd
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import (
    STATUS_VALID_AND_TRUSTED,
    CustodyChain,
    CustodyVerificationResult,
)

SCHEMA_VERSION_V3 = 3

PROVENANCE_ACQUISITION_SIGNED = "ACQUISITION_CUSTODY_SIGNED"
PROVENANCE_MIGRATED_CUSTODY_MATCHED = "MIGRATED_RAW_CUSTODY_MATCHED"
PROVENANCE_MIGRATED_DB_ONLY = "MIGRATED_RAW_DB_ONLY_UNVERIFIED"

STATUS_MIGRATED_PENDING_PHYSICAL_VERIFY = "MIGRATED_PENDING_PHYSICAL_VERIFY"
STATUS_MISSING_ON_DISK = "MISSING_ON_DISK"
STATUS_VERIFIED_DB_ONLY = "VERIFIED_DB_ONLY"
STATUS_VERIFIED_OK = "VERIFIED_OK"
STATUS_TAMPER_DETECTED = "TAMPER_DETECTED"
STATUS_INCOMPLETE_FAILED = "INCOMPLETE_FAILED"

SUMMARY_PHYSICAL_WITH_CUSTODY = "PHYSICAL_VERIFIED_WITH_AUTHENTICATED_CUSTODY"
SUMMARY_PHYSICAL_WITHOUT_CUSTODY = "PHYSICAL_VERIFIED_WITHOUT_AUTHENTICATED_CUSTODY"
SUMMARY_FAILED_TAMPER = "VERIFICATION_FAILED_TAMPER_DETECTED"
SUMMARY_FAILED_MISSING = "VERIFICATION_FAILED_MISSING_ON_DISK"

ASSURANCE_VERIFIED_ZERO_ERRORS = "VERIFIED_ZERO_ERRORS"
ASSURANCE_DEGRADED_ZERO_FILLED = "DEGRADED_ZERO_FILLED"
ASSURANCE_INCOMPLETE_OR_FAILED = "INCOMPLETE_OR_FAILED"
ASSURANCE_LEGACY_FAIL_STOP_INFERRED = "LEGACY_FAIL_STOP_INFERRED"
ASSURANCE_LEGACY_UNKNOWN = "LEGACY_UNKNOWN_ASSURANCE"

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

V2_EVIDENCE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("started_at", "TEXT"),
    ("completed_at", "TEXT"),
    ("acquisition_tool", "TEXT NOT NULL DEFAULT 'vestara-raw-streamer'"),
    ("kernel_release", "TEXT NOT NULL DEFAULT ''"),
    ("source_metadata_json", "TEXT NOT NULL DEFAULT '{}'"),
)

V3_EVIDENCE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("image_format", "TEXT NOT NULL DEFAULT 'raw' CHECK (image_format IN ('raw', 'e01'))"),
    ("container_relpath", "TEXT NOT NULL DEFAULT ''"),
    ("compression_level", "TEXT NOT NULL DEFAULT 'none'"),
    ("segment_count", "INTEGER NOT NULL DEFAULT 1"),
    ("total_container_bytes", "INTEGER NOT NULL DEFAULT 0"),
    ("acquisition_tool_version", "TEXT NOT NULL DEFAULT ''"),
    ("error_policy", "TEXT NOT NULL DEFAULT ''"),
    ("source_stream_sha256", "TEXT"),
    ("source_stream_blake2b", "TEXT"),
    ("acquired_stream_sha256", "TEXT NOT NULL DEFAULT ''"),
    ("acquired_stream_blake2b", "TEXT NOT NULL DEFAULT ''"),
    ("readable_extents_sha256", "TEXT"),
    (
        "read_error_assurance",
        "TEXT NOT NULL DEFAULT 'LEGACY_UNKNOWN_ASSURANCE' CHECK (read_error_assurance IN ("
        "'VERIFIED_ZERO_ERRORS', 'DEGRADED_ZERO_FILLED', 'INCOMPLETE_OR_FAILED', "
        "'LEGACY_FAIL_STOP_INFERRED', 'LEGACY_UNKNOWN_ASSURANCE'))",
    ),
    ("bad_sector_count", "INTEGER NOT NULL DEFAULT 0"),
    ("bad_sector_ranges_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("e01_metadata_json", "TEXT NOT NULL DEFAULT '{}'"),
)

EVIDENCE_SEGMENTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS evidence_segments (
    evidence_id          TEXT NOT NULL REFERENCES evidence_items(evidence_id) ON DELETE CASCADE,
    segment_index        INTEGER NOT NULL CHECK (segment_index >= 1),
    segment_filename     TEXT NOT NULL,
    segment_relpath      TEXT NOT NULL UNIQUE,
    size_bytes           INTEGER NOT NULL CHECK (size_bytes > 0),
    sha256               TEXT NOT NULL,
    blake2b              TEXT NOT NULL,
    provenance_source    TEXT NOT NULL DEFAULT 'ACQUISITION_CUSTODY_SIGNED'
        CHECK (provenance_source IN (
            'ACQUISITION_CUSTODY_SIGNED',
            'MIGRATED_RAW_CUSTODY_MATCHED',
            'MIGRATED_RAW_DB_ONLY_UNVERIFIED'
        )),
    verification_status  TEXT NOT NULL DEFAULT 'VERIFIED_AT_ACQUISITION',
    PRIMARY KEY (evidence_id, segment_index),
    UNIQUE (evidence_id, segment_filename)
);
"""


# ---- Exception Hierarchy ----------------------------------------------------


class MigrationError(RuntimeError):
    """Base error for Schema v3 migration failures."""


class MigrationSecurityError(MigrationError):
    """Raised when migration encounters a symlink, traversal, non-regular file, or outside path."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class MigrationConflictError(MigrationError):
    """Raised when duplicate filenames or conflicting evidence/segment IDs are detected."""


class MigrationCustodyError(MigrationError):
    """Raised when custody journal cryptographic verification fails during migration."""


# ---- Data Structures --------------------------------------------------------


@dataclass(frozen=True)
class ResolvedLegacyPath:
    rel_parts: tuple[str, ...]
    segment_relpath: str
    segment_filename: str
    rebased_from_absolute: str | None = None


@dataclass(frozen=True)
class MigratedRowOutcome:
    evidence_id: str
    disposition: str
    segment_inserted: bool
    provenance_source: str | None
    verification_status: str
    read_error_assurance: str
    segment_relpath: str | None
    audit_code: str | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "disposition": self.disposition,
            "segment_inserted": self.segment_inserted,
            "provenance_source": self.provenance_source,
            "verification_status": self.verification_status,
            "read_error_assurance": self.read_error_assurance,
            "segment_relpath": self.segment_relpath,
            "audit_code": self.audit_code,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class SchemaMigrationReport:
    already_migrated: bool
    source_schema_version: int
    target_schema_version: int
    custody_status: str | None
    custody_trusted: bool
    verify_files: bool
    rows_processed: int
    segments_inserted: int
    anomalies: list[str] = field(default_factory=list)
    outcomes: list[MigratedRowOutcome] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "already_migrated": self.already_migrated,
            "source_schema_version": self.source_schema_version,
            "target_schema_version": self.target_schema_version,
            "custody_status": self.custody_status,
            "custody_trusted": self.custody_trusted,
            "verify_files": self.verify_files,
            "rows_processed": self.rows_processed,
            "segments_inserted": self.segments_inserted,
            "anomalies": list(self.anomalies),
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


@dataclass(frozen=True)
class PhysicalVerificationItemResult:
    evidence_id: str
    segment_relpath: str
    provenance_source: str
    authenticated_custody: bool
    passed: bool
    verification_status: str
    expected_size_bytes: int
    actual_size_bytes: int | None
    expected_sha256: str
    actual_sha256: str | None
    expected_blake2b: str
    actual_blake2b: str | None
    mismatches: list[str]
    verification_summary: str = ""
    journaled_in_custody: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "segment_relpath": self.segment_relpath,
            "provenance_source": self.provenance_source,
            "authenticated_custody": self.authenticated_custody,
            "journaled_in_custody": self.journaled_in_custody,
            "passed": self.passed,
            "verification_status": self.verification_status,
            "verification_summary": self.verification_summary,
            "expected_size_bytes": self.expected_size_bytes,
            "actual_size_bytes": self.actual_size_bytes,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "expected_blake2b": self.expected_blake2b,
            "actual_blake2b": self.actual_blake2b,
            "mismatches": list(self.mismatches),
        }


# ---- Descriptor-Relative Symlink-Safe Filesystem Helpers --------------------


def _validate_safe_component(component: str, original_path: str) -> None:
    if not component or component in (".", ".."):
        raise MigrationSecurityError(
            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
            f"Unsafe path component {component!r} in {original_path!r}",
        )
    if "\x00" in component or "/" in component or "\\" in component or ":" in component:
        raise MigrationSecurityError(
            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
            f"Illegal character in path component {component!r} in {original_path!r}",
        )


def _normalize_path_for_prefix(path: Path) -> str:
    return path.as_posix().rstrip("/")


def resolve_legacy_evidence_relpath(
    raw_image_path: str,
    case_root: Path,
) -> ResolvedLegacyPath:
    """Validate and normalize a historical `image_path` into a safe `evidence/...` relpath.

    Rules (Revision 2.4 Section 7.2):
    - Rejects NUL bytes, empty paths, `.` and `..` traversal components, and illegal characters.
    - Accepts clean relative paths strictly beneath `evidence/`.
    - Accepts absolute historical paths lexically beneath `<case_root>/evidence/` OR relocated
      historical paths strictly ending in `/evidence/<single_safe_basename>`.
    - Rejects any path outside `evidence/` without opening or touching the filesystem.
    """
    if not isinstance(raw_image_path, str) or not raw_image_path.strip():
        raise MigrationSecurityError(
            "MIGRATION_PATH_OUTSIDE_EVIDENCE",
            "Empty or invalid historical image_path",
        )
    if "\x00" in raw_image_path:
        raise MigrationSecurityError(
            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
            f"NUL byte detected in image_path {raw_image_path!r}",
        )

    normalized = raw_image_path.strip().replace("\\", "/")
    is_drive_abs = bool(_DRIVE_PREFIX_RE.match(normalized))
    is_posix_abs = normalized.startswith("/")
    is_absolute = is_posix_abs or is_drive_abs

    if is_drive_abs:
        # e.g. C:/old/case/evidence/EV-001.raw -> inspect remainder after drive prefix
        drive_prefix = normalized[:2]
        remainder = normalized[2:]
        if not remainder.startswith("/"):
            raise MigrationSecurityError(
                "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                f"Drive-relative path is not permitted: {raw_image_path!r}",
            )
        raw_parts = [p for p in remainder.split("/") if p != ""]
    elif is_posix_abs:
        drive_prefix = ""
        raw_parts = [p for p in normalized.split("/") if p != ""]
    else:
        drive_prefix = ""
        raw_parts = [p for p in normalized.split("/") if p != ""]

    if not raw_parts:
        raise MigrationSecurityError(
            "MIGRATION_PATH_OUTSIDE_EVIDENCE",
            f"Path has no components: {raw_image_path!r}",
        )

    for part in raw_parts:
        if part in (".", ".."):
            raise MigrationSecurityError(
                "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                f"Path traversal component {part!r} rejected in {raw_image_path!r}",
            )

    if not is_absolute:
        if raw_parts[0] != "evidence" or len(raw_parts) < 2:
            raise MigrationSecurityError(
                "MIGRATION_PATH_OUTSIDE_EVIDENCE",
                f"Relative path {raw_image_path!r} is outside evidence/",
            )
        rel_parts = tuple(raw_parts[1:])
        for comp in rel_parts:
            _validate_safe_component(comp, raw_image_path)
        return ResolvedLegacyPath(
            rel_parts=rel_parts,
            segment_relpath="evidence/" + "/".join(rel_parts),
            segment_filename=rel_parts[-1],
            rebased_from_absolute=None,
        )

    # Absolute historical path:
    # 1. Check whether it is lexically inside the current `<case_root>/evidence/`
    candidate_prefixes = {
        _normalize_path_for_prefix(case_root / "evidence"),
        _normalize_path_for_prefix(case_root.resolve() / "evidence"),
    }
    norm_full = (drive_prefix + "/" + "/".join(raw_parts)) if drive_prefix else ("/" + "/".join(raw_parts))
    for ev_prefix in candidate_prefixes:
        if os.name == "nt":
            matched = norm_full.lower().startswith(ev_prefix.lower() + "/")
        else:
            matched = norm_full.startswith(ev_prefix + "/")
        if matched:
            tail = norm_full[len(ev_prefix) + 1 :]
            tail_parts = tuple(p for p in tail.split("/") if p != "")
            if not tail_parts:
                raise MigrationSecurityError(
                    "MIGRATION_PATH_OUTSIDE_EVIDENCE",
                    f"Path points to evidence directory itself: {raw_image_path!r}",
                )
            for comp in tail_parts:
                _validate_safe_component(comp, raw_image_path)
            return ResolvedLegacyPath(
                rel_parts=tail_parts,
                segment_relpath="evidence/" + "/".join(tail_parts),
                segment_filename=tail_parts[-1],
                rebased_from_absolute=raw_image_path,
            )

    # 2. Check whether it is a relocated historical case path ending strictly in `/evidence/<single_safe_basename>`
    if len(raw_parts) >= 2 and raw_parts[-2] == "evidence":
        basename = raw_parts[-1]
        _validate_safe_component(basename, raw_image_path)
        return ResolvedLegacyPath(
            rel_parts=(basename,),
            segment_relpath=f"evidence/{basename}",
            segment_filename=basename,
            rebased_from_absolute=raw_image_path,
        )

    raise MigrationSecurityError(
        "MIGRATION_PATH_OUTSIDE_EVIDENCE",
        f"Absolute historical path {raw_image_path!r} is outside evidence/ and cannot be rebased",
    )


def _supports_posix_dir_fd_open() -> bool:
    return (
        os.open in os.supports_dir_fd
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
    )


def open_evidence_file_safe(
    evidence_dir: Path,
    rel_parts: tuple[str, ...],
) -> tuple[int, os.stat_result]:
    """Open a regular file inside `evidence_dir` using descriptor-relative, symlink-safe traversal.

    On POSIX (Debian 13 / Linux), roots traversal at an already-open `evidence_dir` descriptor
    opened with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, walks every intermediate
    directory with `dir_fd` + `O_NOFOLLOW | O_DIRECTORY`, opens the leaf file with
    `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, and verifies `stat.S_ISREG(fstat(fd).st_mode)`.

    Returns `(fd, fstat_result)`. Caller is responsible for calling `os.close(fd)`.
    Raises:
    - `FileNotFoundError`: if `evidence_dir` or the target file does not exist.
    - `MigrationSecurityError`: if `evidence_dir` or any traversed component is a symlink,
      not a directory/regular file, or escapes `evidence_dir`.

    Concurrent-Modification Limitation (F3):
        Descriptor-relative traversal (`dir_fd` + `O_NOFOLLOW`) and `fstat()` prevent
        path/symlink substitution during open and verify opened file type and size, but
        do NOT make underlying inode bytes immutable against concurrent same-UID or
        privileged writers (documented residual limitation; Revision 2.4 Section 8.2).
    """
    if not rel_parts:
        raise MigrationSecurityError(
            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
            "Empty relative path inside evidence directory",
        )
    joined_desc = "evidence/" + "/".join(rel_parts)
    for comp in rel_parts:
        _validate_safe_component(comp, joined_desc)

    if _supports_posix_dir_fd_open():
        dir_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )

        # Open root evidence directory descriptor first
        try:
            cur_fd = os.open(str(evidence_dir), dir_flags)
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise MigrationSecurityError(
                    "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                    f"Evidence directory {evidence_dir} is a symlink or non-directory: {exc}",
                ) from exc
            raise

        try:
            root_st = os.fstat(cur_fd)
            if not stat_mod.S_ISDIR(root_st.st_mode):
                raise MigrationSecurityError(
                    "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                    f"Evidence root {evidence_dir} is not a directory",
                )

            # Walk intermediate directories relative to cur_fd
            for comp in rel_parts[:-1]:
                try:
                    next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
                except FileNotFoundError:
                    raise
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise MigrationSecurityError(
                            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                            f"Symlink or non-directory component {comp!r} in {joined_desc!r}",
                        ) from exc
                    raise
                os.close(cur_fd)
                cur_fd = next_fd
                mid_st = os.fstat(cur_fd)
                if not stat_mod.S_ISDIR(mid_st.st_mode):
                    raise MigrationSecurityError(
                        "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                        f"Component {comp!r} in {joined_desc!r} is not a directory",
                    )

            # Open final leaf file relative to cur_fd
            leaf = rel_parts[-1]
            try:
                leaf_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                raise
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise MigrationSecurityError(
                        "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                        f"Symlink rejected at leaf {leaf!r} in {joined_desc!r}",
                    ) from exc
                raise
        finally:
            os.close(cur_fd)

        try:
            leaf_st = os.fstat(leaf_fd)
            if not stat_mod.S_ISREG(leaf_st.st_mode):
                raise MigrationSecurityError(
                    "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                    f"Target {joined_desc!r} is not a regular file (mode={oct(leaf_st.st_mode)})",
                )
            return leaf_fd, leaf_st
        except BaseException:
            os.close(leaf_fd)
            raise

    # Non-POSIX fallback (e.g., Windows developer test runner without dir_fd/O_NOFOLLOW):
    # Strictly reject symlinks/reparse points at evidence_dir and every traversed component.
    try:
        root_lstat = os.lstat(evidence_dir)
    except FileNotFoundError:
        raise
    if stat_mod.S_ISLNK(root_lstat.st_mode) or evidence_dir.is_symlink():
        raise MigrationSecurityError(
            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
            f"Evidence directory {evidence_dir} must not be a symlink",
        )
    if not stat_mod.S_ISDIR(root_lstat.st_mode):
        raise MigrationSecurityError(
            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
            f"Evidence directory {evidence_dir} is not a directory",
        )

    evidence_root_resolved = evidence_dir.resolve()
    cur = evidence_dir
    for comp in rel_parts[:-1]:
        cur = cur / comp
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            raise
        if stat_mod.S_ISLNK(st.st_mode) or cur.is_symlink():
            raise MigrationSecurityError(
                "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                f"Intermediate symlink rejected at {comp!r} in {joined_desc!r}",
            )
        if not stat_mod.S_ISDIR(st.st_mode):
            raise MigrationSecurityError(
                "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                f"Intermediate component {comp!r} in {joined_desc!r} is not a directory",
            )

    target = cur / rel_parts[-1]
    try:
        leaf_lstat = os.lstat(target)
    except FileNotFoundError:
        raise
    if stat_mod.S_ISLNK(leaf_lstat.st_mode) or target.is_symlink():
        raise MigrationSecurityError(
            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
            f"Leaf symlink rejected at {rel_parts[-1]!r} in {joined_desc!r}",
        )
    if not stat_mod.S_ISREG(leaf_lstat.st_mode):
        raise MigrationSecurityError(
            "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
            f"Target {joined_desc!r} is not a regular file",
        )

    resolved_target = target.resolve()
    if (
        resolved_target == evidence_root_resolved
        or evidence_root_resolved not in resolved_target.parents
    ):
        raise MigrationSecurityError(
            "MIGRATION_PATH_OUTSIDE_EVIDENCE",
            f"Resolved target {resolved_target} escapes {evidence_root_resolved}",
        )

    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    try:
        leaf_fd = os.open(str(target), open_flags)
    except FileNotFoundError:
        raise
    try:
        leaf_st = os.fstat(leaf_fd)
        if not stat_mod.S_ISREG(leaf_st.st_mode):
            raise MigrationSecurityError(
                "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                f"Opened target {joined_desc!r} is not a regular file",
            )
        post_lstat = os.lstat(target)
        if stat_mod.S_ISLNK(post_lstat.st_mode) or target.is_symlink():
            raise MigrationSecurityError(
                "MIGRATION_SYMLINK_OR_TRAVERSAL_REJECTED",
                f"Target {joined_desc!r} became a symlink during open",
            )
        return leaf_fd, leaf_st
    except BaseException:
        os.close(leaf_fd)
        raise


# ---- Schema Inspection Helpers ----------------------------------------------


def _enable_wal_mode_safely(conn: sqlite3.Connection, retries: int = 10) -> None:
    """Enable WAL mode with bounded retry for concurrent `delete -> wal` header-lock contention."""
    conn.execute("PRAGMA busy_timeout = 30000;")
    for attempt in range(retries):
        try:
            cur_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            if cur_mode != "wal":
                conn.execute("PRAGMA journal_mode = WAL;")
            return
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt == retries - 1:
                raise
            time.sleep(0.02 * (attempt + 1))


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _get_table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    if not _table_exists(conn, table_name):
        return set()
    return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}


def _has_schema_version(conn: sqlite3.Connection, version: int) -> bool:
    if not _table_exists(conn, "schema_migrations"):
        return False
    row = conn.execute(
        "SELECT 1 FROM schema_migrations WHERE version = ?",
        (version,),
    ).fetchone()
    return row is not None


def _detect_source_schema_version(conn: sqlite3.Connection) -> int:
    if _has_schema_version(conn, 3):
        return 3
    if _has_schema_version(conn, 2):
        return 2
    cols = _get_table_columns(conn, "evidence_items")
    if "started_at" in cols:
        return 2
    return 1


def _parse_metadata_json(raw: Any) -> dict[str, Any]:
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {}


def _is_strict_json_int(value: Any) -> bool:
    """Return True iff `value` is a genuine JSON integer (explicitly rejecting bool and float)."""
    return type(value) is int


def _build_custody_index(
    conn: sqlite3.Connection,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    """Index `EVIDENCE_ACQUIRED` and `EVIDENCE_ACQUISITION_STARTED` custody entries by evidence_id."""
    acquired_by_id: dict[str, list[dict[str, Any]]] = {}
    started_by_id: dict[str, list[dict[str, Any]]] = {}
    rows = conn.execute(
        "SELECT seq, action, evidence_id, details_json FROM custody_journal "
        "WHERE evidence_id IS NOT NULL ORDER BY seq ASC"
    ).fetchall()
    for r in rows:
        ev_id = str(r["evidence_id"])
        action = str(r["action"])
        try:
            details: Any = json.loads(r["details_json"])
        except json.JSONDecodeError:
            details = None
        entry = {"seq": int(r["seq"]), "action": action, "details": details}
        if action == "EVIDENCE_ACQUIRED":
            acquired_by_id.setdefault(ev_id, []).append(entry)
        elif action == "EVIDENCE_ACQUISITION_STARTED":
            started_by_id.setdefault(ev_id, []).append(entry)
    return acquired_by_id, started_by_id


def _has_fail_stop_custody_proof(
    acquired_entry: dict[str, Any],
    started_entries: list[dict[str, Any]],
) -> bool:
    """Apply Revision 2.4 / C-MIG-V2 version-gated fail-stop inference rules."""
    details = acquired_entry["details"]
    if not isinstance(details, dict):
        return False
    # Rule 1: Explicit acquisition_tool_version + error_policy == 'abort'
    tool_ver = str(details.get("acquisition_tool_version", "")).strip()
    if tool_ver and details.get("error_policy") == "abort":
        return True

    # Rule 2: v0.1.1 F7 two-event custody signature:
    # Earlier EVIDENCE_ACQUISITION_STARTED with `.raw.part` staging_path followed by
    # EVIDENCE_ACQUIRED with acquisition_tool == 'vestara-raw-streamer'
    if details.get("acquisition_tool") == "vestara-raw-streamer":
        acq_seq = int(acquired_entry["seq"])
        for st_entry in started_entries:
            if int(st_entry["seq"]) < acq_seq:
                st_details = st_entry["details"]
                if not isinstance(st_details, dict):
                    continue
                staging_path = str(st_details.get("staging_path", ""))
                if staging_path.endswith(".raw.part"):
                    return True
    return False


# ---- Transactional Atomic Schema v3 Migration -------------------------------


def migrate_case_database_v3(
    case_root: Path | str,
    *,
    db_path: Path | str | None = None,
    key_store_dir: Path | str | None = None,
    trusted_pubkey: str | Path | None = None,
    trust_store: TrustedKeyStore | None = None,
    verify_files: bool = False,
    quarantine_anomalies: bool = False,
    allow_unauthenticated_custody: bool = False,
    test_post_ddl_hook: Callable[[sqlite3.Connection], None] | None = None,
    test_row_hook: Callable[[sqlite3.Connection, str], None] | None = None,
) -> SchemaMigrationReport:
    """Atomically migrate a VESTARA Schema v1 or v2 case database to Schema v3.

    Executes inside a single `BEGIN IMMEDIATE` transaction (`isolation_level=None`) so both DDL
    and DML roll back atomically on any failure, leaving the original v1/v2 schema and rows
    intact and usable. Advances `schema_migrations` to version 3 only as the final statement
    immediately before `COMMIT`.
    """
    root = Path(case_root).resolve()
    effective_db = Path(db_path).resolve() if db_path is not None else (root / "case.sqlite")
    evidence_dir = root / "evidence"
    effective_trust_store = (
        trust_store
        if trust_store is not None
        else (TrustedKeyStore(key_store_dir) if key_store_dir is not None else TrustedKeyStore())
    )

    if not effective_db.exists():
        raise FileNotFoundError(f"Case database not found at {effective_db}")

    conn = sqlite3.connect(str(effective_db), isolation_level=None, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        _enable_wal_mode_safely(conn)
        conn.execute("PRAGMA synchronous = FULL;")

        conn.execute("BEGIN IMMEDIATE;")
        try:
            # Guard 1: Uninitialized database (no tables yet)
            if not _table_exists(conn, "evidence_items"):
                conn.execute("ROLLBACK;")
                return SchemaMigrationReport(
                    already_migrated=False,
                    source_schema_version=0,
                    target_schema_version=0,
                    custody_status=None,
                    custody_trusted=False,
                    verify_files=verify_files,
                    rows_processed=0,
                    segments_inserted=0,
                )

            # Guard 2: Idempotent no-op if already Schema v3 (re-checked inside BEGIN IMMEDIATE)
            if _has_schema_version(conn, SCHEMA_VERSION_V3):
                conn.execute("ROLLBACK;")
                return SchemaMigrationReport(
                    already_migrated=True,
                    source_schema_version=SCHEMA_VERSION_V3,
                    target_schema_version=SCHEMA_VERSION_V3,
                    custody_status=None,
                    custody_trusted=False,
                    verify_files=verify_files,
                    rows_processed=0,
                    segments_inserted=0,
                )

            source_version = _detect_source_schema_version(conn)
            migrated_at = utc_now_iso()

            # Step 1: Transactional DDL (schema_migrations, missing v2 cols, v3 cols, evidence_segments)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            existing_cols = _get_table_columns(conn, "evidence_items")
            for col_name, col_def in V2_EVIDENCE_COLUMNS:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE evidence_items ADD COLUMN {col_name} {col_def}")
                    existing_cols.add(col_name)
            for col_name, col_def in V3_EVIDENCE_COLUMNS:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE evidence_items ADD COLUMN {col_name} {col_def}")
                    existing_cols.add(col_name)

            conn.execute(EVIDENCE_SEGMENTS_TABLE_SQL)

            if test_post_ddl_hook is not None:
                test_post_ddl_hook(conn)

            # Step 2: Trusted-key & Ed25519 custody chain verification
            custody_res: CustodyVerificationResult = CustodyChain(conn).verify_chain(
                trusted_pubkey=trusted_pubkey,
                trust_store=effective_trust_store,
            )
            if not custody_res.valid and not allow_unauthenticated_custody:
                raise MigrationCustodyError(
                    f"Custody verification failed during Schema v3 migration "
                    f"(status={custody_res.status}): {'; '.join(custody_res.errors)}"
                )

            custody_authenticated = bool(
                custody_res.valid
                and custody_res.trusted_signer
                and custody_res.status == STATUS_VALID_AND_TRUSTED
            )
            acquired_by_id, started_by_id = _build_custody_index(conn)

            # Step 3: Deterministic pre-scan of all legacy raw evidence rows for paths & conflicts
            legacy_rows = conn.execute(
                "SELECT * FROM evidence_items WHERE image_format = 'raw' "
                "ORDER BY acquired_at ASC, evidence_id ASC"
            ).fetchall()

            existing_segments_by_id: dict[str, sqlite3.Row] = {}
            existing_segments_by_relpath: dict[str, sqlite3.Row] = {}
            for seg_row in conn.execute("SELECT * FROM evidence_segments").fetchall():
                if int(seg_row["segment_index"]) == 1:
                    existing_segments_by_id[str(seg_row["evidence_id"])] = seg_row
                existing_segments_by_relpath[str(seg_row["segment_relpath"])] = seg_row

            claimed_relpaths: dict[str, str] = {}
            claimed_filenames: dict[str, str] = {}
            row_plans: list[dict[str, Any]] = []

            for row in legacy_rows:
                ev_id = str(row["evidence_id"])
                hist_status = str(row["verification_status"])
                size_bytes = int(row["size_bytes"])
                sha256 = str(row["sha256"])
                blake2b = str(row["blake2b"])
                raw_image_path = str(row["image_path"])

                # Edge case 1: Incomplete / failed / empty-hash legacy row
                if (
                    hist_status in (STATUS_INCOMPLETE_FAILED, STATUS_TAMPER_DETECTED)
                    or size_bytes <= 0
                    or not sha256.strip()
                    or not blake2b.strip()
                ):
                    row_plans.append(
                        {
                            "row": row,
                            "kind": "incomplete_or_failed",
                            "resolved": None,
                            "security_error": None,
                        }
                    )
                    continue

                # Edge cases 5, 6, 7: Path validation & absolute rebasing
                try:
                    resolved = resolve_legacy_evidence_relpath(raw_image_path, root)
                except MigrationSecurityError as sec_exc:
                    if not quarantine_anomalies:
                        raise
                    row_plans.append(
                        {
                            "row": row,
                            "kind": "quarantined_path_anomaly",
                            "resolved": None,
                            "security_error": sec_exc,
                        }
                    )
                    continue

                # Edge case 8: Duplicate filenames / conflicting segment relpaths or IDs
                if resolved.segment_relpath in claimed_relpaths:
                    other_id = claimed_relpaths[resolved.segment_relpath]
                    raise MigrationConflictError(
                        f"Duplicate segment_relpath {resolved.segment_relpath!r} claimed by "
                        f"both {other_id!r} and {ev_id!r}"
                    )
                if resolved.segment_filename in claimed_filenames:
                    other_id = claimed_filenames[resolved.segment_filename]
                    raise MigrationConflictError(
                        f"Duplicate segment_filename {resolved.segment_filename!r} claimed by "
                        f"both {other_id!r} and {ev_id!r}"
                    )
                claimed_relpaths[resolved.segment_relpath] = ev_id
                claimed_filenames[resolved.segment_filename] = ev_id

                # Check conflicts against any pre-existing evidence_segments rows
                if resolved.segment_relpath in existing_segments_by_relpath:
                    ex_seg = existing_segments_by_relpath[resolved.segment_relpath]
                    if str(ex_seg["evidence_id"]) != ev_id:
                        raise MigrationConflictError(
                            f"Existing evidence_segments row for {resolved.segment_relpath!r} "
                            f"belongs to {ex_seg['evidence_id']!r}, conflicting with {ev_id!r}"
                        )
                if ev_id in existing_segments_by_id:
                    ex_seg = existing_segments_by_id[ev_id]
                    if (
                        str(ex_seg["segment_relpath"]) != resolved.segment_relpath
                        or str(ex_seg["segment_filename"]) != resolved.segment_filename
                        or int(ex_seg["size_bytes"]) != size_bytes
                        or str(ex_seg["sha256"]) != sha256
                        or str(ex_seg["blake2b"]) != blake2b
                    ):
                        raise MigrationConflictError(
                            f"Conflicting pre-existing evidence_segments record for {ev_id!r}"
                        )

                row_plans.append(
                    {
                        "row": row,
                        "kind": "candidate_valid",
                        "resolved": resolved,
                        "security_error": None,
                    }
                )

            # Step 4: Execute per-row inspection, custody provenance check, optional physical verify, & backfill
            outcomes: list[MigratedRowOutcome] = []
            anomalies: list[str] = []
            segments_inserted = 0

            for plan in row_plans:
                row = plan["row"]
                ev_id = str(row["evidence_id"])
                hist_status = str(row["verification_status"])
                size_bytes = int(row["size_bytes"])
                sha256 = str(row["sha256"])
                blake2b = str(row["blake2b"])
                hist_verified_at = row["verified_at"]
                meta_obj = _parse_metadata_json(row["e01_metadata_json"])

                if test_row_hook is not None:
                    test_row_hook(conn, ev_id)

                if plan["kind"] == "incomplete_or_failed":
                    audit = {
                        "migrated_from_schema": source_version,
                        "migrated_at": migrated_at,
                        "custody_status": custody_res.status,
                        "code": "MIGRATION_EXCLUDED_INCOMPLETE_OR_FAILED",
                        "historical_verification_status": hist_status,
                    }
                    meta_obj["migration_audit"] = audit
                    conn.execute(
                        """
                        UPDATE evidence_items
                        SET image_format = 'raw',
                            compression_level = 'none',
                            segment_count = 0,
                            total_container_bytes = ?,
                            source_stream_sha256 = NULL,
                            source_stream_blake2b = NULL,
                            acquired_stream_sha256 = ?,
                            acquired_stream_blake2b = ?,
                            read_error_assurance = ?,
                            e01_metadata_json = ?
                        WHERE evidence_id = ?
                        """,
                        (
                            max(0, size_bytes),
                            sha256,
                            blake2b,
                            ASSURANCE_INCOMPLETE_OR_FAILED,
                            json.dumps(meta_obj, sort_keys=True),
                            ev_id,
                        ),
                    )
                    outcomes.append(
                        MigratedRowOutcome(
                            evidence_id=ev_id,
                            disposition="excluded_incomplete",
                            segment_inserted=False,
                            provenance_source=None,
                            verification_status=hist_status,
                            read_error_assurance=ASSURANCE_INCOMPLETE_OR_FAILED,
                            segment_relpath=None,
                            audit_code="MIGRATION_EXCLUDED_INCOMPLETE_OR_FAILED",
                        )
                    )
                    continue

                if plan["kind"] == "quarantined_path_anomaly":
                    sec_exc: MigrationSecurityError = plan["security_error"]
                    audit = {
                        "migrated_from_schema": source_version,
                        "migrated_at": migrated_at,
                        "custody_status": custody_res.status,
                        "code": sec_exc.code,
                        "detail": str(sec_exc),
                        "historical_image_path": str(row["image_path"]),
                    }
                    meta_obj["migration_audit"] = audit
                    conn.execute(
                        """
                        UPDATE evidence_items
                        SET image_format = 'raw',
                            compression_level = 'none',
                            segment_count = 0,
                            total_container_bytes = ?,
                            source_stream_sha256 = NULL,
                            source_stream_blake2b = NULL,
                            acquired_stream_sha256 = ?,
                            acquired_stream_blake2b = ?,
                            read_error_assurance = ?,
                            verification_status = ?,
                            e01_metadata_json = ?
                        WHERE evidence_id = ?
                        """,
                        (
                            max(0, size_bytes),
                            sha256,
                            blake2b,
                            ASSURANCE_INCOMPLETE_OR_FAILED,
                            STATUS_TAMPER_DETECTED,
                            json.dumps(meta_obj, sort_keys=True),
                            ev_id,
                        ),
                    )
                    anomalies.append(f"{ev_id}: {sec_exc}")
                    outcomes.append(
                        MigratedRowOutcome(
                            evidence_id=ev_id,
                            disposition="quarantined_anomaly",
                            segment_inserted=False,
                            provenance_source=None,
                            verification_status=STATUS_TAMPER_DETECTED,
                            read_error_assurance=ASSURANCE_INCOMPLETE_OR_FAILED,
                            segment_relpath=None,
                            audit_code=sec_exc.code,
                            notes=str(sec_exc),
                        )
                    )
                    continue

                # Candidate valid legacy raw row
                resolved: ResolvedLegacyPath = plan["resolved"]
                acq_entries = acquired_by_id.get(ev_id, [])
                latest_acq = acq_entries[-1] if acq_entries else None
                custody_record_matches = False
                custody_record_conflicts = False

                if latest_acq is not None:
                    d = latest_acq["details"]
                    if isinstance(d, dict):
                        c_sha = d.get("sha256")
                        c_b2b = d.get("blake2b")
                        c_size = d.get("size_bytes")
                        if (
                            isinstance(c_sha, str)
                            and isinstance(c_b2b, str)
                            and _is_strict_json_int(c_size)
                            and c_sha == sha256
                            and c_b2b == blake2b
                            and c_size == size_bytes
                        ):
                            custody_record_matches = True
                        else:
                            custody_record_conflicts = True
                    else:
                        custody_record_conflicts = True

                # Edge case 4a: DB row disagrees with custody EVIDENCE_ACQUIRED record
                if custody_record_conflicts:
                    audit = {
                        "migrated_from_schema": source_version,
                        "migrated_at": migrated_at,
                        "custody_status": custody_res.status,
                        "code": "MIGRATION_DB_CUSTODY_MISMATCH",
                        "historical_verification_status": hist_status,
                        "custody_seq": latest_acq["seq"] if latest_acq else None,
                    }
                    meta_obj["migration_audit"] = audit
                    conn.execute(
                        """
                        UPDATE evidence_items
                        SET image_format = 'raw',
                            container_relpath = ?,
                            compression_level = 'none',
                            segment_count = 0,
                            total_container_bytes = ?,
                            source_stream_sha256 = NULL,
                            source_stream_blake2b = NULL,
                            acquired_stream_sha256 = ?,
                            acquired_stream_blake2b = ?,
                            read_error_assurance = ?,
                            verification_status = ?,
                            e01_metadata_json = ?
                        WHERE evidence_id = ?
                        """,
                        (
                            resolved.segment_relpath,
                            size_bytes,
                            sha256,
                            blake2b,
                            ASSURANCE_INCOMPLETE_OR_FAILED,
                            STATUS_TAMPER_DETECTED,
                            json.dumps(meta_obj, sort_keys=True),
                            ev_id,
                        ),
                    )
                    msg = f"{ev_id}: SQLite evidence_items digests disagree with custody EVIDENCE_ACQUIRED"
                    anomalies.append(msg)
                    outcomes.append(
                        MigratedRowOutcome(
                            evidence_id=ev_id,
                            disposition="db_custody_mismatch",
                            segment_inserted=False,
                            provenance_source=PROVENANCE_MIGRATED_DB_ONLY,
                            verification_status=STATUS_TAMPER_DETECTED,
                            read_error_assurance=ASSURANCE_INCOMPLETE_OR_FAILED,
                            segment_relpath=resolved.segment_relpath,
                            audit_code="MIGRATION_DB_CUSTODY_MISMATCH",
                            notes=msg,
                        )
                    )
                    continue

                # Determine historical provenance (NEVER authenticated unless custody chain is VALID_AND_TRUSTED)
                if custody_authenticated and custody_record_matches:
                    provenance_source = PROVENANCE_MIGRATED_CUSTODY_MATCHED
                else:
                    provenance_source = PROVENANCE_MIGRATED_DB_ONLY

                # Open physical evidence file descriptor safely relative to evidence_dir
                fd: int | None = None
                try:
                    fd, st = open_evidence_file_safe(evidence_dir, resolved.rel_parts)
                except FileNotFoundError:
                    # Edge case 2: Missing evidence file on disk (even if historical custody matched!)
                    audit = {
                        "migrated_from_schema": source_version,
                        "migrated_at": migrated_at,
                        "custody_status": custody_res.status,
                        "custody_matched_historically": bool(
                            custody_authenticated and custody_record_matches
                        ),
                        "code": "MIGRATION_FILE_MISSING",
                        "expected_relpath": resolved.segment_relpath,
                        "historical_verification_status": hist_status,
                    }
                    if resolved.rebased_from_absolute is not None:
                        audit["rebased_from_absolute_path"] = resolved.rebased_from_absolute
                    meta_obj["migration_audit"] = audit
                    conn.execute(
                        """
                        UPDATE evidence_items
                        SET image_format = 'raw',
                            container_relpath = ?,
                            compression_level = 'none',
                            segment_count = 0,
                            total_container_bytes = ?,
                            source_stream_sha256 = NULL,
                            source_stream_blake2b = NULL,
                            acquired_stream_sha256 = ?,
                            acquired_stream_blake2b = ?,
                            read_error_assurance = ?,
                            verification_status = ?,
                            e01_metadata_json = ?
                        WHERE evidence_id = ?
                        """,
                        (
                            resolved.segment_relpath,
                            size_bytes,
                            sha256,
                            blake2b,
                            ASSURANCE_LEGACY_UNKNOWN,
                            STATUS_MISSING_ON_DISK,
                            json.dumps(meta_obj, sort_keys=True),
                            ev_id,
                        ),
                    )
                    msg = f"{ev_id}: Missing evidence file on disk at {resolved.segment_relpath}"
                    anomalies.append(msg)
                    outcomes.append(
                        MigratedRowOutcome(
                            evidence_id=ev_id,
                            disposition="missing_on_disk",
                            segment_inserted=False,
                            provenance_source=provenance_source,
                            verification_status=STATUS_MISSING_ON_DISK,
                            read_error_assurance=ASSURANCE_LEGACY_UNKNOWN,
                            segment_relpath=resolved.segment_relpath,
                            audit_code="MIGRATION_FILE_MISSING",
                            notes=msg,
                        )
                    )
                    continue
                except MigrationSecurityError as sec_exc:
                    if not quarantine_anomalies:
                        raise
                    audit = {
                        "migrated_from_schema": source_version,
                        "migrated_at": migrated_at,
                        "custody_status": custody_res.status,
                        "code": sec_exc.code,
                        "detail": str(sec_exc),
                        "expected_relpath": resolved.segment_relpath,
                    }
                    meta_obj["migration_audit"] = audit
                    conn.execute(
                        """
                        UPDATE evidence_items
                        SET image_format = 'raw',
                            container_relpath = ?,
                            compression_level = 'none',
                            segment_count = 0,
                            total_container_bytes = ?,
                            source_stream_sha256 = NULL,
                            source_stream_blake2b = NULL,
                            acquired_stream_sha256 = ?,
                            acquired_stream_blake2b = ?,
                            read_error_assurance = ?,
                            verification_status = ?,
                            e01_metadata_json = ?
                        WHERE evidence_id = ?
                        """,
                        (
                            resolved.segment_relpath,
                            size_bytes,
                            sha256,
                            blake2b,
                            ASSURANCE_INCOMPLETE_OR_FAILED,
                            STATUS_TAMPER_DETECTED,
                            json.dumps(meta_obj, sort_keys=True),
                            ev_id,
                        ),
                    )
                    anomalies.append(f"{ev_id}: {sec_exc}")
                    outcomes.append(
                        MigratedRowOutcome(
                            evidence_id=ev_id,
                            disposition="quarantined_anomaly",
                            segment_inserted=False,
                            provenance_source=provenance_source,
                            verification_status=STATUS_TAMPER_DETECTED,
                            read_error_assurance=ASSURANCE_INCOMPLETE_OR_FAILED,
                            segment_relpath=resolved.segment_relpath,
                            audit_code=sec_exc.code,
                            notes=str(sec_exc),
                        )
                    )
                    continue

                try:
                    # Edge case 3: Incorrect file size on disk verified via fstat(fd)
                    observed_size = int(st.st_size)
                    if observed_size != size_bytes:
                        audit = {
                            "migrated_from_schema": source_version,
                            "migrated_at": migrated_at,
                            "custody_status": custody_res.status,
                            "code": "MIGRATION_SIZE_MISMATCH",
                            "expected_size_bytes": size_bytes,
                            "observed_size_bytes": observed_size,
                            "expected_relpath": resolved.segment_relpath,
                        }
                        if resolved.rebased_from_absolute is not None:
                            audit["rebased_from_absolute_path"] = resolved.rebased_from_absolute
                        meta_obj["migration_audit"] = audit
                        conn.execute(
                            """
                            UPDATE evidence_items
                            SET image_format = 'raw',
                                container_relpath = ?,
                                compression_level = 'none',
                                segment_count = 0,
                                total_container_bytes = ?,
                                source_stream_sha256 = NULL,
                                source_stream_blake2b = NULL,
                                acquired_stream_sha256 = ?,
                                acquired_stream_blake2b = ?,
                                read_error_assurance = ?,
                                verification_status = ?,
                                e01_metadata_json = ?
                            WHERE evidence_id = ?
                            """,
                            (
                                resolved.segment_relpath,
                                size_bytes,
                                sha256,
                                blake2b,
                                ASSURANCE_LEGACY_UNKNOWN,
                                STATUS_TAMPER_DETECTED,
                                json.dumps(meta_obj, sort_keys=True),
                                ev_id,
                            ),
                        )
                        msg = (
                            f"{ev_id}: size_bytes mismatch on disk "
                            f"(expected {size_bytes}, observed {observed_size})"
                        )
                        anomalies.append(msg)
                        outcomes.append(
                            MigratedRowOutcome(
                                evidence_id=ev_id,
                                disposition="size_mismatch",
                                segment_inserted=False,
                                provenance_source=provenance_source,
                                verification_status=STATUS_TAMPER_DETECTED,
                                read_error_assurance=ASSURANCE_LEGACY_UNKNOWN,
                                segment_relpath=resolved.segment_relpath,
                                audit_code="MIGRATION_SIZE_MISMATCH",
                                notes=msg,
                            )
                        )
                        continue

                    # Compute C-MIG-V2 read_error_assurance
                    if (
                        provenance_source == PROVENANCE_MIGRATED_CUSTODY_MATCHED
                        and hist_status in ("VERIFIED_AT_ACQUISITION", STATUS_VERIFIED_OK)
                        and latest_acq is not None
                        and _has_fail_stop_custody_proof(
                            latest_acq, started_by_id.get(ev_id, [])
                        )
                    ):
                        read_error_assurance = ASSURANCE_LEGACY_FAIL_STOP_INFERRED
                        source_sha256: str | None = sha256
                        source_blake2b: str | None = blake2b
                    else:
                        read_error_assurance = ASSURANCE_LEGACY_UNKNOWN
                        source_sha256 = None
                        source_blake2b = None

                    audit = {
                        "migrated_from_schema": source_version,
                        "migrated_at": migrated_at,
                        "custody_status": custody_res.status,
                        "custody_authenticated": custody_authenticated,
                        "provenance_source": provenance_source,
                        "historical_verification_status": hist_status,
                        "fstat_size_bytes": observed_size,
                        "fstat_ino": int(st.st_ino),
                    }
                    if resolved.rebased_from_absolute is not None:
                        audit["rebased_from_absolute_path"] = resolved.rebased_from_absolute

                    # Optional full physical hash verification from the already-open fd
                    new_verified_at = hist_verified_at
                    if verify_files:
                        actual_hashes: FileHashes = hash_fd(fd)
                        hash_mismatches: list[str] = []
                        if actual_hashes.size_bytes != size_bytes:
                            hash_mismatches.append(
                                f"size_bytes mismatch: expected {size_bytes}, actual {actual_hashes.size_bytes}"
                            )
                        if actual_hashes.sha256 != sha256:
                            hash_mismatches.append(
                                f"sha256 mismatch: expected {sha256}, actual {actual_hashes.sha256}"
                            )
                        if actual_hashes.blake2b != blake2b:
                            hash_mismatches.append(
                                f"blake2b mismatch: expected {blake2b}, actual {actual_hashes.blake2b}"
                            )
                        if hash_mismatches:
                            new_status = STATUS_TAMPER_DETECTED
                            source_sha256 = None
                            source_blake2b = None
                            read_error_assurance = ASSURANCE_LEGACY_UNKNOWN
                            audit["code"] = "MIGRATION_PHYSICAL_HASH_MISMATCH"
                            audit["physical_verified"] = False
                            audit["observed_sha256"] = actual_hashes.sha256
                            audit["observed_blake2b"] = actual_hashes.blake2b
                            audit["observed_size_bytes"] = actual_hashes.size_bytes
                            audit["mismatches"] = hash_mismatches
                            anomalies.append(f"{ev_id}: {'; '.join(hash_mismatches)}")
                            disposition = "physical_hash_mismatch"
                            audit_code: str | None = "MIGRATION_PHYSICAL_HASH_MISMATCH"
                        else:
                            # CRITICAL: Never promote DB-only provenance to custody-authenticated!
                            if provenance_source == PROVENANCE_MIGRATED_CUSTODY_MATCHED:
                                new_status = STATUS_VERIFIED_OK
                            else:
                                new_status = STATUS_VERIFIED_DB_ONLY
                            new_verified_at = migrated_at
                            audit["physical_verified"] = True
                            audit["physical_verified_at"] = migrated_at
                            disposition = "migrated_and_physically_verified"
                            audit_code = None
                    else:
                        # Default migration does not re-hash physical bytes: never claim freshly verified
                        new_status = STATUS_MIGRATED_PENDING_PHYSICAL_VERIFY
                        audit["physical_verified"] = False
                        disposition = "migrated_pending_physical_verify"
                        audit_code = None

                    # Backfill evidence_segments using plain INSERT (NEVER INSERT OR REPLACE)
                    if ev_id not in existing_segments_by_id:
                        conn.execute(
                            """
                            INSERT INTO evidence_segments (
                                evidence_id, segment_index, segment_filename, segment_relpath,
                                size_bytes, sha256, blake2b, provenance_source, verification_status
                            ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                ev_id,
                                resolved.segment_filename,
                                resolved.segment_relpath,
                                size_bytes,
                                sha256,
                                blake2b,
                                provenance_source,
                                new_status,
                            ),
                        )
                        segments_inserted += 1
                        seg_inserted = True
                    else:
                        conn.execute(
                            """
                            UPDATE evidence_segments
                            SET verification_status = ?
                            WHERE evidence_id = ? AND segment_index = 1
                            """,
                            (new_status, ev_id),
                        )
                        seg_inserted = False

                    meta_obj["migration_audit"] = audit
                    # Preserve historical sha256, blake2b, size_bytes, and image_path untouched!
                    conn.execute(
                        """
                        UPDATE evidence_items
                        SET image_format = 'raw',
                            container_relpath = ?,
                            compression_level = 'none',
                            segment_count = 1,
                            total_container_bytes = ?,
                            source_stream_sha256 = ?,
                            source_stream_blake2b = ?,
                            acquired_stream_sha256 = ?,
                            acquired_stream_blake2b = ?,
                            read_error_assurance = ?,
                            verified_at = ?,
                            verification_status = ?,
                            e01_metadata_json = ?
                        WHERE evidence_id = ?
                        """,
                        (
                            resolved.segment_relpath,
                            size_bytes,
                            source_sha256,
                            source_blake2b,
                            sha256,
                            blake2b,
                            read_error_assurance,
                            new_verified_at,
                            new_status,
                            json.dumps(meta_obj, sort_keys=True),
                            ev_id,
                        ),
                    )
                    outcomes.append(
                        MigratedRowOutcome(
                            evidence_id=ev_id,
                            disposition=disposition,
                            segment_inserted=seg_inserted,
                            provenance_source=provenance_source,
                            verification_status=new_status,
                            read_error_assurance=read_error_assurance,
                            segment_relpath=resolved.segment_relpath,
                            audit_code=audit_code,
                        )
                    )
                finally:
                    if fd is not None:
                        os.close(fd)

            # Step 5: Advance schema_migrations ONLY as final statement immediately before COMMIT.
            # Do NOT fabricate a synthetic version 2 row on direct v1 -> v3 migrations:
            # - Fresh v3 DB: [3]
            # - Direct v1 -> v3 DB: [3] (actual source version recorded in migration_audit)
            # - Genuine v2 -> v3 DB: [2, 3] (preserves authentic historical v2 applied_at timestamp)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (SCHEMA_VERSION_V3, migrated_at),
            )
            conn.execute("COMMIT;")

            return SchemaMigrationReport(
                already_migrated=False,
                source_schema_version=source_version,
                target_schema_version=SCHEMA_VERSION_V3,
                custody_status=custody_res.status,
                custody_trusted=custody_authenticated,
                verify_files=verify_files,
                rows_processed=len(legacy_rows),
                segments_inserted=segments_inserted,
                anomalies=anomalies,
                outcomes=outcomes,
            )
        except BaseException:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
    finally:
        conn.close()


def verify_acquired_custody_binding(
    *,
    evidence_id: str,
    item_sha256: str,
    item_blake2b: str,
    item_size_bytes: int,
    segment_sha256: str,
    segment_blake2b: str,
    segment_size_bytes: int,
    custody_res: CustodyVerificationResult,
    acquired_entries: list[dict[str, Any]],
    require_trusted_chain: bool,
) -> tuple[bool, list[str]]:
    """Verify per-evidence binding between `evidence_items`, `evidence_segments`, and `EVIDENCE_ACQUIRED`.

    Returns `(authenticated_custody, mismatches)`:
    - Always requires `evidence_items` and `evidence_segments` to agree on SHA-256, BLAKE2b, and size.
    - Always requires a matching `EVIDENCE_ACQUIRED` custody entry for the exact `evidence_id` whose
      `sha256`, `blake2b`, and `size_bytes` match both `evidence_items` and `evidence_segments`.
    - Sets `authenticated_custody = True` ONLY when the custody chain is `STATUS_VALID_AND_TRUSTED`
      (`valid=True`, `trusted_signer=True`) AND all per-evidence binding checks pass.
    - When `require_trusted_chain` is True (`MIGRATED_RAW_CUSTODY_MATCHED`), any non-trusted chain
      also appends a mismatch. When `require_trusted_chain` is False (`ACQUISITION_CUSTODY_SIGNED`),
      a self-consistent `VALID_UNTRUSTED_KEY` chain leaves `authenticated_custody = False` without
      failing physical-only verification, while an invalid/tampered chain or missing/mismatched
      `EVIDENCE_ACQUIRED` event always appends a mismatch and blocks `authenticated_custody = True`.
    """
    mismatches: list[str] = []

    if (
        item_sha256 != segment_sha256
        or item_blake2b != segment_blake2b
        or item_size_bytes != segment_size_bytes
    ):
        mismatches.append(
            f"evidence_items and evidence_segments metadata disagree for {evidence_id!r}"
        )

    chain_trusted = bool(
        custody_res.valid
        and custody_res.trusted_signer
        and custody_res.status == STATUS_VALID_AND_TRUSTED
    )
    if require_trusted_chain and not chain_trusted:
        mismatches.append(
            f"Custody chain failed trusted authentication (status={custody_res.status})"
        )
    elif not custody_res.valid:
        mismatches.append(
            f"Custody chain failed integrity verification (status={custody_res.status})"
        )

    if not acquired_entries:
        mismatches.append(
            f"Missing signed EVIDENCE_ACQUIRED custody entry for evidence_id {evidence_id!r}"
        )
    else:
        last_entry = acquired_entries[-1]
        if not isinstance(last_entry, dict) or "details" not in last_entry:
            mismatches.append(
                f"Malformed EVIDENCE_ACQUIRED custody entry structure for {evidence_id!r}"
            )
        else:
            details = last_entry["details"]
            if not isinstance(details, dict):
                mismatches.append(
                    f"Malformed EVIDENCE_ACQUIRED details (expected JSON object, "
                    f"got {type(details).__name__}) for {evidence_id!r}"
                )
            else:
                c_sha = details.get("sha256")
                c_b2b = details.get("blake2b")
                c_size = details.get("size_bytes")

                if (
                    not isinstance(c_sha, str)
                    or c_sha != item_sha256
                    or c_sha != segment_sha256
                ):
                    mismatches.append(
                        f"EVIDENCE_ACQUIRED sha256 mismatch or malformed value for {evidence_id!r}"
                    )
                if (
                    not isinstance(c_b2b, str)
                    or c_b2b != item_blake2b
                    or c_b2b != segment_blake2b
                ):
                    mismatches.append(
                        f"EVIDENCE_ACQUIRED blake2b mismatch or malformed value for {evidence_id!r}"
                    )
                if not _is_strict_json_int(c_size):
                    mismatches.append(
                        f"Malformed EVIDENCE_ACQUIRED size_bytes (expected integer, "
                        f"got {type(c_size).__name__}) for {evidence_id!r}"
                    )
                elif c_size != item_size_bytes or c_size != segment_size_bytes:
                    mismatches.append(
                        f"EVIDENCE_ACQUIRED size_bytes mismatch for {evidence_id!r}"
                    )

    authenticated_custody = bool(chain_trusted and len(mismatches) == 0)
    return authenticated_custody, mismatches


# ---- Physical-File Verification for Migrated Raw Evidence -------------------


def verify_migrated_raw_evidence(
    case_root: Path | str,
    *,
    evidence_id: str | None = None,
    db_path: Path | str | None = None,
    key_store_dir: Path | str | None = None,
    trusted_pubkey: str | Path | None = None,
    trust_store: TrustedKeyStore | None = None,
    update_db: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> list[PhysicalVerificationItemResult]:
    """Internal/offline migration-layer physical-file verification utility for raw evidence in Schema v3.

    Auditability Classification (F2):
    - Strictly an **internal/offline migration utility** — NOT a separately journaled examiner
      verification. It never appends to or rewrites `custody_journal` or `custody_checkpoints`
      (`journaled_in_custody=False`, `verification_kind="INTERNAL_MIGRATION_PHYSICAL_CHECK"`).
    - For an auditable examiner operation appended to the signed custody chain with an Ed25519
      checkpoint, use `vestara.evidence.verify.verify_evidence_image()` (`vestara evidence verify`).

    Verification Rules:
    - Opens every evidence file via `open_evidence_file_safe()` (descriptor-relative,
      symlink-safe, `fstat()` verified) and hashes directly through the open descriptor.
      Does not make inode contents immutable against concurrent same-UID/privileged writers (F3).
    - For `MIGRATED_RAW_CUSTODY_MATCHED` and `ACQUISITION_CUSTODY_SIGNED` segments, verifies
      per-evidence binding against a matching `EVIDENCE_ACQUIRED` custody entry (SHA-256,
      BLAKE2b, and size_bytes compared against both `evidence_items` and `evidence_segments`).
    - For `MIGRATED_RAW_DB_ONLY_UNVERIFIED` segments, verifies against the recorded DB
      digests and **never** promotes `provenance_source` to `MIGRATED_RAW_CUSTODY_MATCHED`
      or `verification_status` to `VERIFIED_OK` (uses `VERIFIED_DB_ONLY` on match).
    - Preserves original historical hashes (`sha256`, `blake2b`, `size_bytes`) and custody
      records untouched in all cases.
    """
    root = Path(case_root).resolve()
    effective_db = Path(db_path).resolve() if db_path is not None else (root / "case.sqlite")
    evidence_dir = root / "evidence"
    effective_trust_store = (
        trust_store
        if trust_store is not None
        else (TrustedKeyStore(key_store_dir) if key_store_dir is not None else TrustedKeyStore())
    )

    conn = sqlite3.connect(str(effective_db), isolation_level=None, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        _enable_wal_mode_safely(conn)
        conn.execute("PRAGMA synchronous = FULL;")

        if not _has_schema_version(conn, SCHEMA_VERSION_V3):
            raise MigrationError(
                "Case database must be migrated to Schema v3 before running migrated raw verification"
            )

        custody_res = CustodyChain(conn).verify_chain(
            trusted_pubkey=trusted_pubkey,
            trust_store=effective_trust_store,
        )
        acquired_by_id, _ = _build_custody_index(conn)

        params: tuple[Any, ...]
        if evidence_id is not None:
            query = (
                "SELECT s.*, e.verification_status AS item_status, "
                "e.verified_at AS item_verified_at, e.e01_metadata_json, "
                "e.sha256 AS item_sha256, e.blake2b AS item_blake2b, e.size_bytes AS item_size_bytes "
                "FROM evidence_segments s "
                "JOIN evidence_items e ON e.evidence_id = s.evidence_id "
                "WHERE e.image_format = 'raw' AND s.evidence_id = ? "
                "ORDER BY s.segment_index ASC"
            )
            params = (evidence_id,)
        else:
            query = (
                "SELECT s.*, e.verification_status AS item_status, "
                "e.verified_at AS item_verified_at, e.e01_metadata_json, "
                "e.sha256 AS item_sha256, e.blake2b AS item_blake2b, e.size_bytes AS item_size_bytes "
                "FROM evidence_segments s "
                "JOIN evidence_items e ON e.evidence_id = s.evidence_id "
                "WHERE e.image_format = 'raw' "
                "AND s.provenance_source IN (?, ?) "
                "ORDER BY s.evidence_id ASC, s.segment_index ASC"
            )
            params = (PROVENANCE_MIGRATED_CUSTODY_MATCHED, PROVENANCE_MIGRATED_DB_ONLY)

        rows = conn.execute(query, params).fetchall()
        results: list[PhysicalVerificationItemResult] = []
        verified_at = utc_now_iso()

        if update_db:
            conn.execute("BEGIN IMMEDIATE;")
        try:
            for row in rows:
                ev_id = str(row["evidence_id"])
                relpath = str(row["segment_relpath"])
                provenance = str(row["provenance_source"])
                exp_size = int(row["size_bytes"])
                exp_sha256 = str(row["sha256"])
                exp_blake2b = str(row["blake2b"])
                item_size = int(row["item_size_bytes"])
                item_sha256 = str(row["item_sha256"])
                item_blake2b = str(row["item_blake2b"])
                mismatches: list[str] = []

                # Stage 2 per-evidence custody binding check (F1: applies to BOTH migrated-custody & acquisition-signed)
                auth_custody_for_item = False
                if provenance in (PROVENANCE_MIGRATED_CUSTODY_MATCHED, PROVENANCE_ACQUISITION_SIGNED):
                    auth_custody_for_item, binding_mismatches = verify_acquired_custody_binding(
                        evidence_id=ev_id,
                        item_sha256=item_sha256,
                        item_blake2b=item_blake2b,
                        item_size_bytes=item_size,
                        segment_sha256=exp_sha256,
                        segment_blake2b=exp_blake2b,
                        segment_size_bytes=exp_size,
                        custody_res=custody_res,
                        acquired_entries=acquired_by_id.get(ev_id, []),
                        require_trusted_chain=(provenance == PROVENANCE_MIGRATED_CUSTODY_MATCHED),
                    )
                    mismatches.extend(binding_mismatches)
                elif (
                    item_sha256 != exp_sha256
                    or item_blake2b != exp_blake2b
                    or item_size != exp_size
                ):
                    mismatches.append(
                        f"evidence_items and evidence_segments metadata disagree for {ev_id!r}"
                    )

                # Parse relpath strictly beneath evidence/
                actual_size: int | None = None
                actual_sha256: str | None = None
                actual_blake2b: str | None = None
                missing_file = False
                try:
                    resolved = resolve_legacy_evidence_relpath(relpath, root)
                    fd, st = open_evidence_file_safe(evidence_dir, resolved.rel_parts)
                except FileNotFoundError:
                    missing_file = True
                    mismatches.append(f"Evidence file missing on disk: {relpath}")
                except MigrationSecurityError as sec_exc:
                    mismatches.append(str(sec_exc))
                else:
                    try:
                        fstat_size = int(st.st_size)
                        if fstat_size != exp_size:
                            mismatches.append(
                                f"fstat size_bytes mismatch: expected {exp_size}, actual {fstat_size}"
                            )
                        actual_hashes = hash_fd(fd, chunk_size=chunk_size)
                        actual_size = actual_hashes.size_bytes
                        actual_sha256 = actual_hashes.sha256
                        actual_blake2b = actual_hashes.blake2b
                        if actual_hashes.size_bytes != exp_size:
                            mismatches.append(
                                f"read size_bytes mismatch: expected {exp_size}, actual {actual_hashes.size_bytes}"
                            )
                        if actual_hashes.sha256 != exp_sha256:
                            mismatches.append(
                                f"sha256 mismatch: expected {exp_sha256}, actual {actual_hashes.sha256}"
                            )
                        if actual_hashes.blake2b != exp_blake2b:
                            mismatches.append(
                                f"blake2b mismatch: expected {exp_blake2b}, actual {actual_hashes.blake2b}"
                            )
                    finally:
                        os.close(fd)

                passed = len(mismatches) == 0
                if not passed:
                    new_status = STATUS_MISSING_ON_DISK if missing_file else STATUS_TAMPER_DETECTED
                    ver_summary = SUMMARY_FAILED_MISSING if missing_file else SUMMARY_FAILED_TAMPER
                    auth_custody_for_item = False
                elif provenance == PROVENANCE_MIGRATED_CUSTODY_MATCHED and auth_custody_for_item:
                    new_status = STATUS_VERIFIED_OK
                    ver_summary = SUMMARY_PHYSICAL_WITH_CUSTODY
                elif provenance == PROVENANCE_ACQUISITION_SIGNED:
                    new_status = STATUS_VERIFIED_OK
                    ver_summary = (
                        SUMMARY_PHYSICAL_WITH_CUSTODY
                        if auth_custody_for_item
                        else SUMMARY_PHYSICAL_WITHOUT_CUSTODY
                    )
                else:
                    # CRITICAL: DB-only provenance is NEVER promoted to VERIFIED_OK or CUSTODY_MATCHED
                    new_status = STATUS_VERIFIED_DB_ONLY
                    ver_summary = SUMMARY_PHYSICAL_WITHOUT_CUSTODY

                if update_db:
                    # Update status only; NEVER overwrite historical sha256, blake2b, size_bytes, or provenance_source!
                    conn.execute(
                        """
                        UPDATE evidence_segments
                        SET verification_status = ?
                        WHERE evidence_id = ? AND segment_index = ?
                        """,
                        (new_status, ev_id, int(row["segment_index"])),
                    )
                    meta_obj = _parse_metadata_json(row["e01_metadata_json"])
                    meta_obj["last_physical_verify"] = {
                        "verification_kind": "INTERNAL_MIGRATION_PHYSICAL_CHECK",
                        "journaled_in_custody": False,
                        "verified_at": verified_at,
                        "passed": passed,
                        "verification_status": new_status,
                        "verification_summary": ver_summary,
                        "provenance_source": provenance,
                        "authenticated_custody": auth_custody_for_item,
                        "observed_size_bytes": actual_size,
                        "observed_sha256": actual_sha256,
                        "observed_blake2b": actual_blake2b,
                        "mismatches": mismatches,
                    }
                    conn.execute(
                        """
                        UPDATE evidence_items
                        SET verified_at = ?,
                            verification_status = ?,
                            e01_metadata_json = ?
                        WHERE evidence_id = ?
                        """,
                        (
                            verified_at,
                            new_status,
                            json.dumps(meta_obj, sort_keys=True),
                            ev_id,
                        ),
                    )

                results.append(
                    PhysicalVerificationItemResult(
                        evidence_id=ev_id,
                        segment_relpath=relpath,
                        provenance_source=provenance,
                        authenticated_custody=auth_custody_for_item,
                        passed=passed,
                        verification_status=new_status,
                        expected_size_bytes=exp_size,
                        actual_size_bytes=actual_size,
                        expected_sha256=exp_sha256,
                        actual_sha256=actual_sha256,
                        expected_blake2b=exp_blake2b,
                        actual_blake2b=actual_blake2b,
                        mismatches=mismatches,
                        verification_summary=ver_summary,
                    )
                )

            if update_db:
                conn.execute("COMMIT;")
        except BaseException:
            if update_db:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise

        return results
    finally:
        conn.close()
