# SPDX-License-Identifier: GPL-3.0-or-later
"""Atomic `.part` evidence acquisition and post-acquisition integrity verification (F4/F7 hardened)."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import platform
import re
import secrets
import sqlite3
import stat as stat_mod
from typing import Any, Callable, Iterator

if os.name == "posix":
    import fcntl
else:  # pragma: no cover - Windows host compatibility only
    fcntl = None  # type: ignore[assignment]

from vestara.case.db import CaseWorkspace, EvidenceRecord, _db_needs_v3_migration
from vestara.case.migration import (
    ASSURANCE_INCOMPLETE_OR_FAILED,
    ASSURANCE_VERIFIED_ZERO_ERRORS,
    PROVENANCE_ACQUISITION_SIGNED,
    PROVENANCE_MIGRATED_CUSTODY_MATCHED,
    PROVENANCE_MIGRATED_DB_ONLY,
    STATUS_MISSING_ON_DISK,
    STATUS_TAMPER_DETECTED,
    STATUS_VERIFIED_DB_ONLY,
    STATUS_VERIFIED_OK,
    SUMMARY_FAILED_TAMPER,
    SUMMARY_PHYSICAL_WITH_CUSTODY,
    SUMMARY_PHYSICAL_WITHOUT_CUSTODY,
    open_evidence_file_safe,
    resolve_legacy_evidence_relpath,
    verify_acquired_custody_binding,
)
from vestara.common.ed25519 import TrustedKeyStore
from vestara.common.hashing import DEFAULT_CHUNK_SIZE, FileHashes, hash_fd, hash_file
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import STATUS_VALID_AND_TRUSTED, CustodyChain
from vestara.evidence.durability import (
    CaseLifecycleLock,
    MAX_QUARANTINE_NONCE_ATTEMPTS,
    UnsafeEvidencePathError,
    _check_windows_non_symlink_dir,
    _open_dir_fd_posix,
    _open_subdir_fd_posix,
    _posix_renameat2_noreplace,
    parse_evidence_dir_entry,
    validate_evidence_id,
    verify_evidence_dir_anchor_posix,
)
from vestara.evidence.protection import (
    DeviceProtectionStatus,
    EvidenceProtectionError,
    normalise_block_name,
    require_device_protected,
)


# Exact accepted raw evidence_id grammar:
# - Strict 7-bit ASCII only (A-Z, a-z, 0-9, '.', '_', '-')
# - Length 1..128 characters
# - Must start AND end with ASCII alphanumeric [A-Za-z0-9]
# - Case-sensitive for storage/DB keys; case-insensitive rejection of '.e01' and '.raw'
# - Consecutive dots ('..') rejected
_RAW_EVIDENCE_ID_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$",
    re.ASCII,
)
_RAW_INCOMPLETE_NONCE_SUFFIX_RE = re.compile(r"^[0-9a-f]{16}$", re.ASCII)
_DEFAULT_SQLITE_BUSY_TIMEOUT_MS = 30000
_MIGRATED_PROVENANCE_SOURCES: frozenset[str] = frozenset(
    {
        PROVENANCE_MIGRATED_DB_ONLY,
        PROVENANCE_MIGRATED_CUSTODY_MATCHED,
    }
)


class RawAcquisitionInputError(ValueError):
    """Raised when caller-supplied raw acquisition or verification arguments are invalid."""


class RawAcquisitionStateError(ValueError):
    """Raised when persisted evidence state cannot be verified (e.g., INCOMPLETE_FAILED)."""


def validate_raw_evidence_id(evidence_id: Any) -> str:
    """Validate `evidence_id` against the strict F4 canonical ASCII grammar.

    Enforces:
    - Exact `str` type
    - Strict 7-bit ASCII `[A-Za-z0-9._-]` only (no Unicode, whitespace, NUL, `/` or `\\`)
    - Length 1..128 characters, starting and ending with `[A-Za-z0-9]`
    - No consecutive dots (`..`)
    - Case-insensitive prohibition of `.e01` and `.raw` reserved container suffixes
    """
    eid = validate_evidence_id(evidence_id)
    if not _RAW_EVIDENCE_ID_RE.fullmatch(eid):
        raise UnsafeEvidencePathError(
            f"Invalid evidence_id (must match strict ASCII grammar): {evidence_id!r}"
        )
    if ".e01" in eid.lower():
        raise UnsafeEvidencePathError(
            f"evidence_id must not contain '.e01' (reserved canonical suffix): {evidence_id!r}"
        )
    if ".raw" in eid.lower():
        raise UnsafeEvidencePathError(
            f"evidence_id must not contain '.raw' (reserved canonical suffix): {evidence_id!r}"
        )
    return eid


@contextmanager
def _durable_begin_immediate_tx(
    workspace: CaseWorkspace,
    *,
    busy_timeout_ms: int = _DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
) -> Iterator[sqlite3.Connection]:
    """Open an explicit `BEGIN IMMEDIATE` transaction (`isolation_level=None`, `synchronous=FULL`).

    Ensures `CustodyChain.append_entry()` and `CustodyChain.create_checkpoint()` execute
    atomically within one SQLite transaction and roll back together on any exception.
    """
    if _db_needs_v3_migration(workspace.db_path):
        with workspace.connect(auto_migrate=True):
            pass

    conn = sqlite3.connect(
        str(workspace.db_path),
        timeout=max(1.0, busy_timeout_ms / 1000.0),
        isolation_level=None,
    )
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        sync_row = conn.execute("PRAGMA synchronous;").fetchone()
        if sync_row is None or int(sync_row[0]) != 2:
            raise RuntimeError(
                f"Failed to verify SQLite PRAGMA synchronous = FULL (got {sync_row!r})"
            )
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        conn.execute("BEGIN IMMEDIATE;")
        assert conn.in_transaction, "Expected active SQLite transaction after BEGIN IMMEDIATE"
        try:
            yield conn
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        assert conn.in_transaction, "Transaction ended unexpectedly before COMMIT"
        conn.execute("COMMIT;")
    finally:
        conn.close()


def _clear_nonblock_posix(fd: int) -> None:
    if os.name != "posix" or fcntl is None:
        return
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if flags & os.O_NONBLOCK:
        fcntl.fcntl(fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write all bytes to `fd`, retrying `EINTR` and handling partial writes."""
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        try:
            n = os.write(fd, view[written:])
        except InterruptedError:
            continue
        if n <= 0:
            raise OSError(errno.EIO, "Short zero-byte write to evidence descriptor")
        written += n


def _read_sysfs_dev_attr(dir_path: Path, sysfs_real: Path) -> str:
    """Read `<dir_path>/dev` after verifying it is a regular file strictly inside `sysfs_real`."""
    dev_file = dir_path / "dev"
    try:
        dev_real = dev_file.resolve(strict=True)
    except OSError as exc:
        raise EvidenceProtectionError(
            f"Missing or inaccessible sysfs dev attribute at {dev_file}: {exc}"
        ) from exc
    if not dev_real.is_relative_to(sysfs_real) or not dev_real.is_file():
        raise EvidenceProtectionError(
            f"Sysfs dev attribute is not a regular file inside {sysfs_real}: {dev_file}"
        )
    try:
        return dev_real.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise EvidenceProtectionError(
            f"Failed reading sysfs dev attribute at {dev_file}: {exc}"
        ) from exc


def _verify_block_source_identity_and_protection(
    src_fd: int,
    *,
    sysfs_root: Path,
    allow_standard_ro_fallback: bool,
    expected_rdev: tuple[int, int] | None = None,
    expected_kname: str | None = None,
    expected_parent_disk: str | None = None,
) -> tuple[str, str, int, int, DeviceProtectionStatus]:
    """Verify open block descriptor identity against sysfs and enforce device protection.

    Handles both whole disks (`/sys/block/<kname>`) and nested partitions
    (`/sys/block/<parent>/<kname>`) without modifying `protection.py`, and post-checks
    `DeviceProtectionStatus` to prove `require_device_protected()` evaluated the exact
    opened device (whole disk or partition) and its true parent disk.
    """
    try:
        st = os.fstat(src_fd)
    except OSError as exc:
        raise EvidenceProtectionError(f"Failed to fstat open source descriptor: {exc}") from exc

    if not stat_mod.S_ISBLK(st.st_mode):
        raise EvidenceProtectionError("Open source descriptor is no longer a block device (S_ISBLK)")

    if not hasattr(os, "major") or not hasattr(os, "minor"):
        raise EvidenceProtectionError("Platform lacks os.major/os.minor for block device identity")

    major = int(os.major(st.st_rdev))
    minor = int(os.minor(st.st_rdev))
    expected_dev_str = f"{major}:{minor}"

    if expected_rdev is not None and (major, minor) != expected_rdev:
        raise EvidenceProtectionError(
            f"Block device rdev drifted from {expected_rdev[0]}:{expected_rdev[1]} to {expected_dev_str}"
        )

    try:
        sysfs_real = sysfs_root.resolve(strict=True)
    except OSError as exc:
        raise EvidenceProtectionError(f"Inaccessible sysfs root {sysfs_root}: {exc}") from exc

    dev_link = sysfs_root / "dev" / "block" / expected_dev_str
    try:
        resolved_dir = dev_link.resolve(strict=True)
    except OSError as exc:
        raise EvidenceProtectionError(
            f"Cannot resolve sysfs block identity for {expected_dev_str} via {dev_link}: {exc}"
        ) from exc

    if not resolved_dir.is_dir() or not resolved_dir.is_relative_to(sysfs_real):
        raise EvidenceProtectionError(
            f"Resolved sysfs path for {expected_dev_str} is invalid or escapes {sysfs_real}: {resolved_dir}"
        )

    kname = resolved_dir.name
    if not kname or kname in (".", "..") or "/" in kname or "\\" in kname:
        raise EvidenceProtectionError(f"Malformed canonical sysfs block name: {kname!r}")
    try:
        if normalise_block_name(kname) != kname:
            raise EvidenceProtectionError(f"Non-canonical sysfs block name: {kname!r}")
    except ValueError as exc:
        raise EvidenceProtectionError(f"Unsafe sysfs block name {kname!r}: {exc}") from exc

    resolved_dev_attr = _read_sysfs_dev_attr(resolved_dir, sysfs_real)
    if resolved_dev_attr != expected_dev_str:
        raise EvidenceProtectionError(
            f"Sysfs dev mismatch at {resolved_dir}: expected {expected_dev_str!r}, got {resolved_dev_attr!r}"
        )

    # Establish exact whole-disk vs. nested-partition hierarchy under sysfs_root/block.
    is_partition_attr = (resolved_dir / "partition").is_file()
    direct_block_entry = sysfs_root / "block" / kname
    direct_block_exists = direct_block_entry.exists() or direct_block_entry.is_symlink()

    def _validate_partition_hierarchy() -> tuple[str, Path]:
        if direct_block_exists:
            raise EvidenceProtectionError(
                f"Contradictory sysfs layout: partition {kname!r} also exists directly under {sysfs_root / 'block'}"
            )
        parent_dir = resolved_dir.parent
        if not parent_dir.is_dir() or not parent_dir.is_relative_to(sysfs_real):
            raise EvidenceProtectionError(
                f"Partition {kname!r} has invalid parent sysfs directory: {parent_dir}"
            )
        parent_name = parent_dir.name
        if (
            not parent_name
            or parent_name == kname
            or parent_name in (".", "..")
            or "/" in parent_name
            or "\\" in parent_name
        ):
            raise EvidenceProtectionError(
                f"Malformed parent block name {parent_name!r} for partition {kname!r}"
            )
        try:
            if normalise_block_name(parent_name) != parent_name:
                raise EvidenceProtectionError(
                    f"Non-canonical parent block name {parent_name!r} for partition {kname!r}"
                )
        except ValueError as exc:
            raise EvidenceProtectionError(
                f"Unsafe parent block name {parent_name!r} for partition {kname!r}: {exc}"
            ) from exc

        # Confirm parent directory itself represents a real block device in sysfs.
        _read_sysfs_dev_attr(parent_dir, sysfs_real)

        block_parent = sysfs_root / "block" / parent_name
        try:
            block_parent_real = block_parent.resolve(strict=True)
        except OSError as exc:
            raise EvidenceProtectionError(
                f"Parent block entry {block_parent} missing for partition {kname!r}: {exc}"
            ) from exc
        if not block_parent_real.is_relative_to(sysfs_real) or block_parent_real != parent_dir:
            raise EvidenceProtectionError(
                f"Sysfs block parent {block_parent} does not resolve to true parent {parent_dir}"
            )

        block_dev = block_parent / kname
        try:
            block_dev_real = block_dev.resolve(strict=True)
        except OSError as exc:
            raise EvidenceProtectionError(
                f"Nested partition entry {block_dev} missing in sysfs block hierarchy: {exc}"
            ) from exc
        if not block_dev_real.is_relative_to(sysfs_real) or block_dev_real != resolved_dir:
            raise EvidenceProtectionError(
                f"Nested partition entry {block_dev} does not resolve to {resolved_dir}"
            )
        nested_dev_attr = _read_sysfs_dev_attr(block_dev, sysfs_real)
        if nested_dev_attr != expected_dev_str:
            raise EvidenceProtectionError(
                f"Nested partition dev mismatch at {block_dev}: expected {expected_dev_str!r}, got {nested_dev_attr!r}"
            )
        return parent_name, parent_dir

    if is_partition_attr:
        expected_parent, resolved_parent_dir = _validate_partition_hierarchy()
    elif direct_block_entry.is_dir():
        try:
            direct_real = direct_block_entry.resolve(strict=True)
        except OSError as exc:
            raise EvidenceProtectionError(
                f"Failed resolving sysfs block entry {direct_block_entry}: {exc}"
            ) from exc
        if not direct_real.is_relative_to(sysfs_real) or direct_real != resolved_dir:
            raise EvidenceProtectionError(
                f"Sysfs block entry {direct_block_entry} does not resolve to {resolved_dir}"
            )
        direct_dev_attr = _read_sysfs_dev_attr(direct_block_entry, sysfs_real)
        if direct_dev_attr != expected_dev_str:
            raise EvidenceProtectionError(
                f"Whole-disk dev mismatch at {direct_block_entry}: expected {expected_dev_str!r}, got {direct_dev_attr!r}"
            )
        expected_parent = kname
        resolved_parent_dir = resolved_dir
    else:
        # Handle nested partition directories even when optional `partition` file is absent,
        # failing closed if parent/nested hierarchy cannot be proven.
        expected_parent, resolved_parent_dir = _validate_partition_hierarchy()

    if expected_kname is not None and kname != expected_kname:
        raise EvidenceProtectionError(
            f"Block device kname drifted from {expected_kname!r} to {kname!r}"
        )
    if expected_parent_disk is not None and expected_parent != expected_parent_disk:
        raise EvidenceProtectionError(
            f"Block parent disk drifted from {expected_parent_disk!r} to {expected_parent!r}"
        )

    status = require_device_protected(
        f"/dev/{kname}",
        sysfs_root=sysfs_root,
        allow_standard_ro_fallback=allow_standard_ro_fallback,
    )

    # Post-check DeviceProtectionStatus to prove require_device_protected() evaluated
    # the exact opened device (whole disk OR partition) and its true parent disk.
    if status.device_name != kname or status.parent_disk != expected_parent:
        raise EvidenceProtectionError(
            f"Protection check target mismatch: expected ({kname!r}, parent={expected_parent!r}), "
            f"got ({status.device_name!r}, parent={status.parent_disk!r})"
        )
    try:
        status_sysfs_real = Path(status.sysfs_path).resolve(strict=True)
        status_parent_real = (sysfs_root / "block" / status.parent_disk).resolve(strict=True)
    except OSError as exc:
        raise EvidenceProtectionError(
            f"Unable to verify protection status sysfs paths: {exc}"
        ) from exc

    if status_sysfs_real != resolved_dir:
        raise EvidenceProtectionError(
            f"Protection check evaluated {status_sysfs_real}, which does not match opened device {resolved_dir}"
        )
    if status_parent_real != resolved_parent_dir:
        raise EvidenceProtectionError(
            f"Protection check parent {status_parent_real} does not match true parent {resolved_parent_dir}"
        )
    status_dev_attr = _read_sysfs_dev_attr(status_sysfs_real, sysfs_real)
    if status_dev_attr != expected_dev_str:
        raise EvidenceProtectionError(
            f"Protection status dev attribute {status_dev_attr!r} disagrees with open fd {expected_dev_str!r}"
        )
    if not (status.device_ro and status.disk_ro):
        raise EvidenceProtectionError(
            f"Protection check did not establish device_ro and disk_ro for {kname!r}"
        )
    if not allow_standard_ro_fallback and not status.kernel_evidence_locked:
        raise EvidenceProtectionError(
            f"Protection check did not establish kernel_evidence_locked for {kname!r}"
        )

    return kname, expected_parent, major, minor, status


def _open_and_validate_source(
    source_path: Path | str,
    *,
    require_block_protection: bool,
    sysfs_root: Path,
    allow_standard_ro_fallback: bool,
) -> tuple[int, bool, str, str, tuple[int, int] | None, str | None, str | None]:
    """Open `source_path` once, verify type via `fstat`, and enforce block protection.

    Returns `(src_fd, is_blk, canonical_source_path, protection_state, rdev, kname, parent_disk)`.
    Caller owns `src_fd` and must close it.
    """
    src_str = str(source_path)
    src = Path(source_path)
    if os.name == "posix":
        open_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    else:  # pragma: no cover - Windows developer-host compatibility only
        open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)

    src_fd = os.open(src_str, open_flags)
    try:
        src_st = os.fstat(src_fd)
        is_reg = stat_mod.S_ISREG(src_st.st_mode)
        is_blk = stat_mod.S_ISBLK(src_st.st_mode)
        if not is_reg and not is_blk:
            raise UnsafeEvidencePathError(
                f"Unsupported source file type (must be regular file or block device): {src_str!r}"
            )
        _clear_nonblock_posix(src_fd)

        is_dev_prefix = src_str.replace("\\", "/").startswith("/dev/")
        if is_dev_prefix and not is_blk:
            raise EvidenceProtectionError(
                f"Refusing non-block-device source under /dev/: {src_str!r}"
            )
        if require_block_protection and not is_blk:
            raise EvidenceProtectionError(
                f"require_block_protection=True requires a block device (S_ISBLK), got regular file: {src_str!r}"
            )

        if is_blk:
            kname, parent_disk, major, minor, status = _verify_block_source_identity_and_protection(
                src_fd,
                sysfs_root=sysfs_root,
                allow_standard_ro_fallback=allow_standard_ro_fallback,
            )
            return (
                src_fd,
                True,
                f"/dev/{kname}",
                status.protection_state_label,
                (major, minor),
                kname,
                parent_disk,
            )

        return src_fd, False, str(src), "FILE_IMAGE_SOURCE", None, None, None
    except BaseException:
        os.close(src_fd)
        raise


def _open_or_create_evidence_dir_posix(
    root_dir: Path,
    evidence_dir: Path,
) -> tuple[int, int, str, os.stat_result]:
    """Open `root_dir` and literal child `evidence` with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`."""
    leaf_name = evidence_dir.name
    if not leaf_name or leaf_name in (".", "..") or "/" in leaf_name or "\\" in leaf_name:
        raise UnsafeEvidencePathError(f"Invalid evidence directory path: {evidence_dir!r}")
    case_dir_fd, _ = _open_dir_fd_posix(root_dir)
    try:
        try:
            ev_fd, ev_st = _open_subdir_fd_posix(case_dir_fd, leaf_name)
        except FileNotFoundError:
            try:
                os.mkdir(leaf_name, 0o755, dir_fd=case_dir_fd)
            except FileExistsError:
                pass
            os.fsync(case_dir_fd)
            ev_fd, ev_st = _open_subdir_fd_posix(case_dir_fd, leaf_name)
        return case_dir_fd, ev_fd, leaf_name, ev_st
    except BaseException:
        os.close(case_dir_fd)
        raise


def _has_raw_or_e01_collision_name(name: str, eid: str) -> bool:
    if name in (
        f"{eid}.raw",
        f"{eid}.raw.part",
        f"{eid}.raw.incomplete",
        f"{eid}.e01",
        f".staging.{eid}.e01",
    ):
        return True
    nonce_prefix = f"{eid}.raw.incomplete."
    if name.startswith(nonce_prefix):
        suffix = name[len(nonce_prefix) :]
        if _RAW_INCOMPLETE_NONCE_SUFFIX_RE.fullmatch(suffix):
            return True
    parsed = parse_evidence_dir_entry(name)
    if parsed is not None and parsed[1] == eid and parsed[0] != "marker_temp":
        return True
    return False


def _check_destination_collisions_posix(ev_fd: int, eid: str, evidence_dir: Path) -> None:
    """Reject any pre-existing raw or E01 artifact/symlink for `eid` via `dir_fd`."""
    for fixed_name in (
        f"{eid}.raw",
        f"{eid}.raw.part",
        f"{eid}.raw.incomplete",
        f"{eid}.e01",
        f".staging.{eid}.e01",
    ):
        try:
            os.lstat(fixed_name, dir_fd=ev_fd)
        except FileNotFoundError:
            continue
        raise FileExistsError(
            f"Destination evidence artifact already exists: {evidence_dir / fixed_name}"
        )
    for entry_name in os.listdir(ev_fd):
        if _has_raw_or_e01_collision_name(entry_name, eid):
            raise FileExistsError(
                f"Destination evidence artifact already exists: {evidence_dir / entry_name}"
            )


def _check_destination_collisions_windows(evidence_dir: Path, eid: str) -> None:
    """Windows developer-host collision check (non-production)."""
    for entry_name in os.listdir(evidence_dir):
        if _has_raw_or_e01_collision_name(entry_name, eid):
            raise FileExistsError(
                f"Destination evidence artifact already exists: {evidence_dir / entry_name}"
            )


def _quarantine_part_posix(
    *,
    case_dir_fd: int,
    ev_fd: int,
    leaf_name: str,
    ev_st: os.stat_result,
    eid: str,
    part_name: str,
    part_id: tuple[int, int],
    chunk_size: int,
) -> tuple[str, FileHashes]:
    """Non-destructively move `part_name` -> `<eid>.raw.incomplete[.<16hex>]` and hash via open fd."""
    verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
    primary_name = f"{eid}.raw.incomplete"
    retained_name: str | None = None
    try:
        _posix_renameat2_noreplace(ev_fd, part_name, ev_fd, primary_name)
        retained_name = primary_name
    except FileExistsError:
        for _ in range(MAX_QUARANTINE_NONCE_ATTEMPTS):
            candidate = f"{eid}.raw.incomplete.{secrets.token_hex(8)}"
            try:
                _posix_renameat2_noreplace(ev_fd, part_name, ev_fd, candidate)
                retained_name = candidate
                break
            except FileExistsError:
                continue
        if retained_name is None:
            raise FileExistsError(
                f"Failed to allocate unique quarantine filename for {eid!r} after "
                f"{MAX_QUARANTINE_NONCE_ATTEMPTS} attempts"
            )

    os.fsync(ev_fd)
    verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)

    r_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        r_fd = os.open(retained_name, r_flags, dir_fd=ev_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafeEvidencePathError(
                f"Quarantined evidence file replaced by symlink: {retained_name!r}"
            ) from exc
        raise
    try:
        r_st = os.fstat(r_fd)
        if not stat_mod.S_ISREG(r_st.st_mode) or (r_st.st_dev, r_st.st_ino) != part_id:
            raise UnsafeEvidencePathError(
                f"Quarantined evidence inode changed during quarantine: {retained_name!r}"
            )
        _clear_nonblock_posix(r_fd)
        p_hashes = hash_fd(r_fd, chunk_size=chunk_size)
    finally:
        os.close(r_fd)

    return retained_name, p_hashes


def _quarantine_part_windows(
    *,
    evidence_dir: Path,
    eid: str,
    part_path: Path,
    chunk_size: int,
) -> tuple[str, FileHashes]:
    """Windows developer-host non-destructive quarantine (non-production)."""
    _check_windows_non_symlink_dir(evidence_dir)
    primary_name = f"{eid}.raw.incomplete"
    retained_name: str | None = None
    try:
        os.rename(part_path, evidence_dir / primary_name)
        retained_name = primary_name
    except FileExistsError:
        for _ in range(MAX_QUARANTINE_NONCE_ATTEMPTS):
            candidate = f"{eid}.raw.incomplete.{secrets.token_hex(8)}"
            try:
                os.rename(part_path, evidence_dir / candidate)
                retained_name = candidate
                break
            except FileExistsError:
                continue
        if retained_name is None:
            raise FileExistsError(
                f"Failed to allocate unique quarantine filename for {eid!r} after "
                f"{MAX_QUARANTINE_NONCE_ATTEMPTS} attempts"
            )
    retained_path = evidence_dir / retained_name
    r_st = os.lstat(retained_path)
    if stat_mod.S_ISLNK(r_st.st_mode) or not stat_mod.S_ISREG(r_st.st_mode):
        raise UnsafeEvidencePathError(f"Quarantined file is not a regular file: {retained_path}")
    r_fd = os.open(retained_path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        p_hashes = hash_fd(r_fd, chunk_size=chunk_size)
    finally:
        os.close(r_fd)
    return retained_name, p_hashes


STATUS_CUSTODY_TRUST_FAILURE = "CUSTODY_TRUST_FAILURE"
SUMMARY_FAILED_CUSTODY_TRUST = "VERIFICATION_FAILED_CUSTODY_TRUST"


@dataclass(frozen=True)
class EvidenceVerificationReport:
    evidence_id: str
    image_path: str
    passed: bool
    expected_size_bytes: int
    actual_size_bytes: int | None
    expected_sha256: str
    actual_sha256: str | None
    expected_blake2b: str
    actual_blake2b: str | None
    verified_at: str
    custody_seq: int | None
    mismatches: list[str]
    verification_status: str = STATUS_VERIFIED_OK
    provenance_source: str | None = None
    authenticated_custody: bool = False
    verification_summary: str = ""
    custody_mutated: bool = True
    audit_persistence: str = "COMMITTED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "image_path": self.image_path,
            "passed": self.passed,
            "verification_status": self.verification_status,
            "provenance_source": self.provenance_source,
            "authenticated_custody": self.authenticated_custody,
            "verification_summary": self.verification_summary,
            "custody_mutated": self.custody_mutated,
            "audit_persistence": self.audit_persistence,
            "expected_size_bytes": self.expected_size_bytes,
            "actual_size_bytes": self.actual_size_bytes,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "expected_blake2b": self.expected_blake2b,
            "actual_blake2b": self.actual_blake2b,
            "verified_at": self.verified_at,
            "custody_seq": self.custody_seq,
            "mismatches": self.mismatches,
        }


def acquire_into_case(
    workspace: CaseWorkspace,
    source_path: Path | str,
    evidence_id: str,
    label: str,
    actor: str,
    acquisition_mode: str = "offline",
    require_block_protection: bool = False,
    sysfs_root: Path = Path("/sys"),
    allow_standard_ro_fallback: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    write_chunk_hook: Callable[[bytes, int], None] | None = None,
    *,
    blocking_lock: bool = False,
) -> EvidenceRecord:
    """Acquire a source image or block device into the case evidence store using the F4/F7 atomic protocol.

    Raw acquisition is strictly fail-stop: any source read error, write error, or verification
    mismatch aborts acquisition and never emits `EVIDENCE_ACQUIRED_WITH_READ_ERRORS`.

    1. Validate `evidence_id` and caller inputs; open `source_path` once and verify type/protection
       via `os.fstat(src_fd)` + canonical sysfs `(major, minor)` identity (whole disk or partition).
    2. Acquire per-case `CaseLifecycleLock`, revalidate block source identity/protection, anchor-open
       `evidence/` (`O_NOFOLLOW`), check disk/DB collisions, and atomically commit checkpointed
       `EVIDENCE_ACQUISITION_STARTED` inside `BEGIN IMMEDIATE`.
    3. Revalidate block source immediately before streaming; stream `src_fd` -> `<id>.raw.part`
       opened with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`.
    4. Calculate SHA-256 and BLAKE2b during that single source read pass.
    5. `os.fsync()` and close the temporary `.part` file.
    6. Independently re-open `.part` via `dir_fd` (`O_NOFOLLOW`), verify inode identity, and hash.
    7. Compare both SHA-256 and BLAKE2b digests and byte size.
    8. Atomically promote `.part` -> `<id>.raw` via `renameat2(RENAME_NOREPLACE)` + `os.fsync(ev_fd)`.
    9. Record `VERIFIED_AT_ACQUISITION`, `EVIDENCE_ACQUIRED`, and Ed25519 checkpoint in `BEGIN IMMEDIATE`.
    10. On pre-promotion failure, non-destructively quarantine partial data into `<id>.raw.incomplete`
        (or `<id>.raw.incomplete.<16hex>` if primary exists), record `INCOMPLETE_FAILED` via plain
        `INSERT` (never `INSERT OR REPLACE`), append `EVIDENCE_ACQUISITION_FAILED`, and checkpoint
        atomically under `CaseLifecycleLock`.
    """
    eid = validate_raw_evidence_id(evidence_id)
    if type(actor) is not str or not actor.strip():
        raise RawAcquisitionInputError("actor must be a non-empty string")
    if type(label) is not str:
        raise RawAcquisitionInputError("label must be a string")
    if acquisition_mode not in ("offline", "live"):
        raise RawAcquisitionInputError(
            f"Unsupported acquisition_mode (expected 'offline' or 'live'): {acquisition_mode!r}"
        )
    if type(chunk_size) is not int or chunk_size <= 0:
        raise RawAcquisitionInputError(f"chunk_size must be a positive integer: {chunk_size!r}")
    if type(blocking_lock) is not bool:
        raise RawAcquisitionInputError(f"blocking_lock must be a bool: {blocking_lock!r}")

    requested_src_str = str(source_path)
    (
        src_fd,
        is_blk,
        canonical_source_path,
        protection_state,
        src_rdev,
        src_kname,
        src_parent_disk,
    ) = _open_and_validate_source(
        source_path,
        require_block_protection=require_block_protection,
        sysfs_root=sysfs_root,
        allow_standard_ro_fallback=allow_standard_ro_fallback,
    )

    dest_name = f"{eid}.raw"
    part_name = f"{eid}.raw.part"
    dest_path = workspace.evidence_dir / dest_name
    part_path = workspace.evidence_dir / part_name
    dest_relpath = f"evidence/{dest_name}"
    part_relpath = f"evidence/{part_name}"

    case_dir_fd: int | None = None
    ev_fd: int | None = None
    leaf_name = workspace.evidence_dir.name
    ev_st: os.stat_result | None = None
    lock = CaseLifecycleLock(workspace.root_dir)
    lock_acquired = False

    try:
        lock.acquire(blocking=blocking_lock)
        lock_acquired = True

        # Revalidate block source identity & protection under lock before touching case state.
        if is_blk:
            assert src_rdev is not None and src_kname is not None and src_parent_disk is not None
            _, _, _, _, blk_status = _verify_block_source_identity_and_protection(
                src_fd,
                sysfs_root=sysfs_root,
                allow_standard_ro_fallback=allow_standard_ro_fallback,
                expected_rdev=src_rdev,
                expected_kname=src_kname,
                expected_parent_disk=src_parent_disk,
            )
            protection_state = blk_status.protection_state_label

        if os.name == "posix":
            case_dir_fd, ev_fd, leaf_name, ev_st = _open_or_create_evidence_dir_posix(
                workspace.root_dir, workspace.evidence_dir
            )
            _check_destination_collisions_posix(ev_fd, eid, workspace.evidence_dir)
        else:  # pragma: no cover - Windows developer-host compatibility only
            _check_windows_non_symlink_dir(workspace.root_dir)
            if not workspace.evidence_dir.exists() and not workspace.evidence_dir.is_symlink():
                os.mkdir(workspace.evidence_dir)
            _check_windows_non_symlink_dir(workspace.evidence_dir)
            _check_destination_collisions_windows(workspace.evidence_dir, eid)

        # Load signing keypair BEFORE Step 2 so missing keys fail with zero DB/custody mutation.
        kp = workspace.load_signing_keypair()
        started_at = utc_now_iso()
        kernel_rel = platform.release()

        start_details: dict[str, Any] = {
            "image_format": "raw",
            "label": label,
            "source_path": canonical_source_path,
            "staging_path": str(part_path),
            "staging_relpath": part_relpath,
            "final_relpath": dest_relpath,
            "acquisition_mode": acquisition_mode,
            "protection_state": protection_state,
            "kernel_release": kernel_rel,
        }
        if is_blk and src_rdev is not None:
            start_details["requested_source_path"] = requested_src_str
            start_details["source_rdev"] = f"{src_rdev[0]}:{src_rdev[1]}"

        # Step 2: Check DB/custody non-reuse + commit EVIDENCE_ACQUISITION_STARTED & checkpoint atomically
        with _durable_begin_immediate_tx(workspace) as conn:
            existing_item = conn.execute(
                "SELECT evidence_id FROM evidence_items WHERE evidence_id = ?",
                (eid,),
            ).fetchone()
            if existing_item is not None:
                raise FileExistsError(
                    f"Evidence ID {eid!r} already exists in case database"
                )
            existing_custody = conn.execute(
                "SELECT seq FROM custody_journal WHERE evidence_id = ? LIMIT 1",
                (eid,),
            ).fetchone()
            if existing_custody is not None:
                raise FileExistsError(
                    f"Evidence ID {eid!r} already exists in custody journal history"
                )
            chain = CustodyChain(conn)
            chain.append_entry(
                actor=actor,
                action="EVIDENCE_ACQUISITION_STARTED",
                evidence_id=eid,
                details=start_details,
                timestamp=started_at,
            )
            chain.create_checkpoint(kp, timestamp=started_at)

        bytes_written = 0
        part_fd: int | None = None
        part_id: tuple[int, int] | None = None
        promoted = False

        try:
            # Final pre-stream revalidation of block device identity and protection state.
            if is_blk:
                assert src_rdev is not None and src_kname is not None and src_parent_disk is not None
                _, _, _, _, blk_status = _verify_block_source_identity_and_protection(
                    src_fd,
                    sysfs_root=sysfs_root,
                    allow_standard_ro_fallback=allow_standard_ro_fallback,
                    expected_rdev=src_rdev,
                    expected_kname=src_kname,
                    expected_parent_disk=src_parent_disk,
                )
                protection_state = blk_status.protection_state_label

            # Steps 3, 4 & 5: Exclusively create .part, stream from src_fd while hashing, fsync & close
            if os.name == "posix":
                assert case_dir_fd is not None and ev_fd is not None and ev_st is not None
                verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
                create_flags = (
                    os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                )
                part_fd = os.open(part_name, create_flags, 0o644, dir_fd=ev_fd)
            else:  # pragma: no cover - Windows developer-host compatibility only
                create_flags = (
                    os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
                )
                part_fd = os.open(part_path, create_flags, 0o644)

            p_st = os.fstat(part_fd)
            if not stat_mod.S_ISREG(p_st.st_mode):
                raise UnsafeEvidencePathError(f"Staging path is not a regular file: {part_path}")
            part_id = (p_st.st_dev, p_st.st_ino)

            sha = hashlib.sha256()
            b2b = hashlib.blake2b(digest_size=32)
            while True:
                try:
                    chunk = os.read(src_fd, chunk_size)
                except InterruptedError:
                    continue
                if not chunk:
                    break
                sha.update(chunk)
                b2b.update(chunk)
                if write_chunk_hook is not None:
                    write_chunk_hook(chunk, bytes_written)
                _write_all_fd(part_fd, chunk)
                bytes_written += len(chunk)

            os.fsync(part_fd)
            os.close(part_fd)
            part_fd = None

            source_hashes = FileHashes(
                sha256=sha.hexdigest(),
                blake2b=b2b.hexdigest(),
                size_bytes=bytes_written,
            )

            # Step 6: Independently re-open .part without following symlinks and verify inode identity
            if os.name == "posix":
                assert case_dir_fd is not None and ev_fd is not None and ev_st is not None
                verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
                v_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                try:
                    v_fd = os.open(part_name, v_flags, dir_fd=ev_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise UnsafeEvidencePathError(
                            f"Staging file replaced by symlink before readback: {part_name!r}"
                        ) from exc
                    raise
                try:
                    v_st = os.fstat(v_fd)
                    if not stat_mod.S_ISREG(v_st.st_mode) or (v_st.st_dev, v_st.st_ino) != part_id:
                        raise UnsafeEvidencePathError(
                            f"Staging file inode changed before readback: {part_name!r}"
                        )
                    _clear_nonblock_posix(v_fd)
                    image_hashes: FileHashes = hash_fd(v_fd, chunk_size=chunk_size)
                finally:
                    os.close(v_fd)
            else:  # pragma: no cover - Windows developer-host compatibility only
                _check_windows_non_symlink_dir(workspace.evidence_dir)
                v_lst = os.lstat(part_path)
                if stat_mod.S_ISLNK(v_lst.st_mode) or not stat_mod.S_ISREG(v_lst.st_mode):
                    raise UnsafeEvidencePathError(
                        f"Staging file is not a regular file before readback: {part_path}"
                    )
                v_fd = os.open(part_path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
                try:
                    image_hashes = hash_fd(v_fd, chunk_size=chunk_size)
                finally:
                    os.close(v_fd)

            # Step 7: Compare both digests and size
            if source_hashes != image_hashes:
                raise RuntimeError(
                    f"Acquisition hash mismatch between source ({source_hashes.sha256}) "
                    f"and staged image ({image_hashes.sha256})"
                )

            # Step 8: Atomically promote .part -> final .raw (no overwrite) + fsync directory
            if os.name == "posix":
                assert case_dir_fd is not None and ev_fd is not None and ev_st is not None
                verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
                _posix_renameat2_noreplace(ev_fd, part_name, ev_fd, dest_name)
                promoted = True
                os.fsync(ev_fd)
                verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
            else:  # pragma: no cover - Windows developer-host compatibility only
                _check_windows_non_symlink_dir(workspace.evidence_dir)
                os.rename(part_path, dest_path)
                promoted = True

        except BaseException as exc:
            if promoted:
                # Step 8 already promoted `<eid>.raw`; never delete or quarantine promoted file.
                raise

            # Step 10: Failure handling — non-destructively retain .incomplete* if partial bytes exist
            failed_at = utc_now_iso()
            retained_file: str | None = None
            retained_relpath: str | None = None
            partial_sha: str | None = None
            partial_b2b: str | None = None
            partial_size = 0

            st_size = 0
            part_exists_verified = False
            if part_fd is not None:
                try:
                    os.fsync(part_fd)
                except OSError:
                    pass
                try:
                    f_st = os.fstat(part_fd)
                    st_size = int(f_st.st_size)
                    part_exists_verified = stat_mod.S_ISREG(f_st.st_mode)
                except OSError:
                    st_size = 0
                finally:
                    try:
                        os.close(part_fd)
                    finally:
                        part_fd = None
            elif part_id is not None:
                if os.name == "posix":
                    assert ev_fd is not None
                    try:
                        l_st = os.lstat(part_name, dir_fd=ev_fd)
                        if stat_mod.S_ISREG(l_st.st_mode) and (l_st.st_dev, l_st.st_ino) == part_id:
                            st_size = int(l_st.st_size)
                            part_exists_verified = True
                    except OSError:
                        st_size = 0
                else:  # pragma: no cover - Windows developer-host compatibility only
                    try:
                        l_st = os.lstat(part_path)
                        if not stat_mod.S_ISLNK(l_st.st_mode) and stat_mod.S_ISREG(l_st.st_mode):
                            st_size = int(l_st.st_size)
                            part_exists_verified = True
                    except OSError:
                        st_size = 0

            if part_exists_verified and part_id is not None:
                if st_size > 0:
                    if os.name == "posix":
                        assert case_dir_fd is not None and ev_fd is not None and ev_st is not None
                        retained_name, p_hashes = _quarantine_part_posix(
                            case_dir_fd=case_dir_fd,
                            ev_fd=ev_fd,
                            leaf_name=leaf_name,
                            ev_st=ev_st,
                            eid=eid,
                            part_name=part_name,
                            part_id=part_id,
                            chunk_size=chunk_size,
                        )
                    else:  # pragma: no cover - Windows developer-host compatibility only
                        retained_name, p_hashes = _quarantine_part_windows(
                            evidence_dir=workspace.evidence_dir,
                            eid=eid,
                            part_path=part_path,
                            chunk_size=chunk_size,
                        )
                    retained_relpath = f"evidence/{retained_name}"
                    retained_file = str(workspace.evidence_dir / retained_name)
                    partial_sha = p_hashes.sha256
                    partial_b2b = p_hashes.blake2b
                    partial_size = p_hashes.size_bytes
                else:
                    if os.name == "posix":
                        assert case_dir_fd is not None and ev_fd is not None and ev_st is not None
                        verify_evidence_dir_anchor_posix(case_dir_fd, leaf_name, ev_st)
                        l_st = os.lstat(part_name, dir_fd=ev_fd)
                        if stat_mod.S_ISREG(l_st.st_mode) and (l_st.st_dev, l_st.st_ino) == part_id:
                            os.unlink(part_name, dir_fd=ev_fd)
                            os.fsync(ev_fd)
                    else:  # pragma: no cover - Windows developer-host compatibility only
                        l_st = os.lstat(part_path)
                        if not stat_mod.S_ISLNK(l_st.st_mode) and stat_mod.S_ISREG(l_st.st_mode):
                            os.unlink(part_path)

            with _durable_begin_immediate_tx(workspace) as conn:
                if retained_file is not None:
                    assert (
                        retained_relpath is not None
                        and partial_sha is not None
                        and partial_b2b is not None
                    )
                    conn.execute(
                        """
                        INSERT INTO evidence_items (
                            evidence_id, label, source_path, image_path, size_bytes,
                            sha256, blake2b, acquisition_mode, protection_state,
                            acquired_at, started_at, completed_at, acquisition_tool,
                            kernel_release, verified_at, verification_status,
                            image_format, container_relpath, compression_level,
                            segment_count, total_container_bytes,
                            source_stream_sha256, source_stream_blake2b,
                            acquired_stream_sha256, acquired_stream_blake2b,
                            read_error_assurance
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            eid,
                            label,
                            canonical_source_path,
                            retained_file,
                            partial_size,
                            partial_sha,
                            partial_b2b,
                            acquisition_mode,
                            protection_state,
                            failed_at,
                            started_at,
                            failed_at,
                            "vestara-raw-streamer",
                            kernel_rel,
                            None,
                            "INCOMPLETE_FAILED",
                            "raw",
                            retained_relpath,
                            "none",
                            0,
                            partial_size,
                            None,
                            None,
                            partial_sha,
                            partial_b2b,
                            ASSURANCE_INCOMPLETE_OR_FAILED,
                        ),
                    )
                chain = CustodyChain(conn)
                chain.append_entry(
                    actor=actor,
                    action="EVIDENCE_ACQUISITION_FAILED",
                    evidence_id=eid,
                    details={
                        "image_format": "raw",
                        "label": label,
                        "source_path": canonical_source_path,
                        "bytes_written_before_failure": bytes_written,
                        "retained_incomplete_path": retained_file,
                        "retained_incomplete_relpath": retained_relpath,
                        "retained_size_bytes": partial_size,
                        "retained_sha256": partial_sha,
                        "retained_blake2b": partial_b2b,
                        "error": f"{type(exc).__name__}: {exc}",
                        "started_at": started_at,
                        "failed_at": failed_at,
                    },
                    timestamp=failed_at,
                )
                chain.create_checkpoint(kp, timestamp=failed_at)
            raise

        # Step 9: Record successful completion and checkpoint the custody journal atomically
        completed_at = utc_now_iso()
        acquired_details: dict[str, Any] = {
            "image_format": "raw",
            "label": label,
            "source_path": canonical_source_path,
            "image_path": str(dest_path),
            "size_bytes": image_hashes.size_bytes,
            "sha256": image_hashes.sha256,
            "blake2b": image_hashes.blake2b,
            "acquisition_mode": acquisition_mode,
            "protection_state": protection_state,
            "started_at": started_at,
            "completed_at": completed_at,
            "acquisition_tool": "vestara-raw-streamer",
            "kernel_release": kernel_rel,
        }
        if is_blk and src_rdev is not None:
            acquired_details["requested_source_path"] = requested_src_str
            acquired_details["source_rdev"] = f"{src_rdev[0]}:{src_rdev[1]}"

        with _durable_begin_immediate_tx(workspace) as conn:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state,
                    acquired_at, started_at, completed_at, acquisition_tool,
                    kernel_release, verified_at, verification_status,
                    image_format, container_relpath, compression_level,
                    segment_count, total_container_bytes,
                    source_stream_sha256, source_stream_blake2b,
                    acquired_stream_sha256, acquired_stream_blake2b,
                    read_error_assurance
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    label,
                    canonical_source_path,
                    str(dest_path),
                    image_hashes.size_bytes,
                    image_hashes.sha256,
                    image_hashes.blake2b,
                    acquisition_mode,
                    protection_state,
                    completed_at,
                    started_at,
                    completed_at,
                    "vestara-raw-streamer",
                    kernel_rel,
                    completed_at,
                    "VERIFIED_AT_ACQUISITION",
                    "raw",
                    dest_relpath,
                    "none",
                    1,
                    image_hashes.size_bytes,
                    image_hashes.sha256,
                    image_hashes.blake2b,
                    image_hashes.sha256,
                    image_hashes.blake2b,
                    ASSURANCE_VERIFIED_ZERO_ERRORS,
                ),
            )
            if image_hashes.size_bytes > 0:
                conn.execute(
                    """
                    INSERT INTO evidence_segments (
                        evidence_id, segment_index, segment_filename, segment_relpath,
                        size_bytes, sha256, blake2b, provenance_source, verification_status
                    ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        eid,
                        dest_name,
                        dest_relpath,
                        image_hashes.size_bytes,
                        image_hashes.sha256,
                        image_hashes.blake2b,
                        PROVENANCE_ACQUISITION_SIGNED,
                        "VERIFIED_AT_ACQUISITION",
                    ),
                )
            chain = CustodyChain(conn)
            chain.append_entry(
                actor=actor,
                action="EVIDENCE_ACQUIRED",
                evidence_id=eid,
                details=acquired_details,
                timestamp=completed_at,
            )
            chain.create_checkpoint(kp, timestamp=completed_at)

        return workspace.get_evidence(eid)
    finally:
        if ev_fd is not None:
            try:
                os.close(ev_fd)
            except OSError:
                pass
        if case_dir_fd is not None:
            try:
                os.close(case_dir_fd)
            except OSError:
                pass
        if lock_acquired:
            lock.release()
        try:
            os.close(src_fd)
        except OSError:
            pass


def _is_migrated_legacy_raw_record(
    workspace: CaseWorkspace,
    evidence_id: Any,
    *,
    read_only: bool = True,
) -> bool:
    """Read-only compatibility check permitting pre-v0.2.0 migrated raw DB IDs only."""
    if type(evidence_id) is not str or not evidence_id or "\x00" in evidence_id:
        return False
    try:
        rec = workspace.get_evidence(evidence_id, read_only=read_only)
    except Exception:
        return False
    if rec.image_format != "raw":
        return False
    try:
        segments = workspace.list_evidence_segments(evidence_id, read_only=read_only)
    except Exception:
        return False
    return bool(segments) and all(
        seg.provenance_source in _MIGRATED_PROVENANCE_SOURCES for seg in segments
    )


def verify_evidence_image(
    workspace: CaseWorkspace,
    evidence_id: str,
    actor: str,
    image_path_override: Path | str | None = None,
    trusted_pubkey: str | Path | None = None,
    trust_store: TrustedKeyStore | None = None,
    *,
    launcher_path: str | os.PathLike[str] | None = None,
    shim_path: str | os.PathLike[str] | None = None,
    expected_launcher_sha256: str | None = None,
    expected_shim_sha256: str | None = None,
    verify_scratch_dir: str | os.PathLike[str] | None = None,
    blocking_lock: bool = True,
    read_only: bool = False,
    allow_untrusted_key: bool = False,
    _allow_unprivileged_userns_test_mode: bool = False,
    _python_src_override: str | os.PathLike[str] | None = None,
) -> Any:
    """Re-hash an evidence image (or a candidate copy), compare against case DB, and log in custody.

    Automatically dispatches segmented E01 evidence (`image_format == 'e01'`) to the Phase 4c
    Stages 0–5 isolated verification orchestrator (`verify_e01_evidence()`).

    For workspace-managed raw evidence (`image_path_override is None`), serializes under
    `CaseLifecycleLock` (unless `read_only=True`), re-reads the evidence record under the lock
    (releasing the raw lock before any E01 re-dispatch to prevent self-deadlock), verifies
    custody chain signer trust (failing closed with non-mutating `CUSTODY_TRUST_FAILURE` unless
    `allow_untrusted_key=True`), opens the file using descriptor-relative, symlink-safe traversal
    rooted at `workspace.evidence_dir` (never interpolating `evidence_id` into a path), and
    verifies `fstat()` before hashing through the open descriptor. When `read_only=True`,
    performs full cryptographic and image verification strictly read-only without requiring the
    private Ed25519 signing key or mutating SQLite/custody.
    """
    if type(blocking_lock) is not bool:
        raise RawAcquisitionInputError(f"blocking_lock must be a bool: {blocking_lock!r}")
    if type(read_only) is not bool:
        raise RawAcquisitionInputError(f"read_only must be a bool: {read_only!r}")
    if type(allow_untrusted_key) is not bool:
        raise RawAcquisitionInputError(f"allow_untrusted_key must be a bool: {allow_untrusted_key!r}")
    if type(actor) is not str or not actor.strip():
        raise RawAcquisitionInputError("actor must be a non-empty string")
    if type(evidence_id) is not str or not evidence_id or "\x00" in evidence_id:
        raise UnsafeEvidencePathError(f"Invalid evidence_id: {evidence_id!r}")

    def _dispatch_e01() -> Any:
        if image_path_override is not None:
            raise RawAcquisitionInputError(
                "image_path_override is not supported for segmented E01 evidence"
            )
        from vestara.evidence.e01_verify import (
            DEFAULT_SYSTEM_LAUNCHER_PATH,
            DEFAULT_SYSTEM_SHIM_PATH,
            verify_e01_evidence,
        )

        return verify_e01_evidence(
            workspace=workspace,
            evidence_id=evidence_id,
            actor=actor,
            trusted_pubkey=trusted_pubkey,
            trust_store=trust_store,
            launcher_path=launcher_path or DEFAULT_SYSTEM_LAUNCHER_PATH,
            shim_path=shim_path or DEFAULT_SYSTEM_SHIM_PATH,
            expected_launcher_sha256=expected_launcher_sha256,
            expected_shim_sha256=expected_shim_sha256,
            verify_scratch_dir=verify_scratch_dir,
            read_only=read_only,
            _allow_unprivileged_userns_test_mode=_allow_unprivileged_userns_test_mode,
            _python_src_override=_python_src_override,
        )

    # Retrieve existing record FIRST so E01 dispatch preserves existing E01 ID grammar
    # without applying the raw-specific `validate_raw_evidence_id()` check.
    try:
        rec = workspace.get_evidence(evidence_id, read_only=read_only)
    except KeyError:
        from vestara.evidence.durability import list_evidence_dir_safe

        entries = list_evidence_dir_safe(workspace.evidence_dir) or []
        has_e01_artifact = any(
            (parsed := parse_evidence_dir_entry(name)) is not None and parsed[1] == evidence_id
            for name in entries
        )
        if has_e01_artifact:
            return _dispatch_e01()
        # No DB record and no E01 artifact: reject invalid/traversal IDs with UnsafeEvidencePathError.
        validate_raw_evidence_id(evidence_id)
        raise

    if rec.image_format == "e01":
        return _dispatch_e01()

    dispatch_to_e01 = False
    lock: CaseLifecycleLock | None = None
    if not read_only:
        lock = CaseLifecycleLock(workspace.root_dir)
        lock.acquire(blocking=blocking_lock)
    try:
        # Re-read under CaseLifecycleLock to eliminate pre-lock TOCTOU races.
        rec = workspace.get_evidence(evidence_id, read_only=read_only)
        if rec.image_format == "e01":
            dispatch_to_e01 = True
        else:
            # Enforce strict raw evidence_id grammar on raw records only, preserving the
            # read-only migrated-legacy-raw exception (never interpolating evidence_id into paths).
            try:
                validate_raw_evidence_id(evidence_id)
            except UnsafeEvidencePathError:
                if not _is_migrated_legacy_raw_record(workspace, evidence_id, read_only=True):
                    raise
            if rec.image_format != "raw":
                raise RawAcquisitionStateError(
                    f"Unsupported persisted image_format {rec.image_format!r} for evidence {evidence_id!r}"
                )
            if (
                rec.verification_status in ("INCOMPLETE_FAILED", STATUS_MISSING_ON_DISK)
                and image_path_override is None
            ):
                raise RawAcquisitionStateError(
                    f"Refusing to verify evidence {evidence_id!r}: status is {rec.verification_status}"
                )

            segments = workspace.list_evidence_segments(evidence_id, read_only=read_only)
            segment = segments[0] if segments else None
            provenance_source = segment.provenance_source if segment is not None else None
            mismatches: list[str] = []

            # Stage 1 (F5 parity with E01): Authenticate per-evidence custody binding &
            # TrustedKeyStore signer trust BEFORE reading image bytes or mutating DB/custody!
            custody_authenticated = False
            if image_path_override is None and provenance_source in (
                PROVENANCE_MIGRATED_CUSTODY_MATCHED,
                PROVENANCE_ACQUISITION_SIGNED,
            ):
                assert segment is not None
                effective_store = trust_store or TrustedKeyStore(workspace.private_key_store_dir)
                with workspace.connect_readonly() as ro_conn:
                    chain = CustodyChain(ro_conn)
                    c_res = chain.verify_chain(
                        trusted_pubkey=trusted_pubkey,
                        trust_store=effective_store,
                    )
                    acq_entries = [
                        {"seq": e.seq, "action": e.action, "details": e.details}
                        for e in chain.list_entries()
                        if e.action == "EVIDENCE_ACQUIRED" and e.evidence_id == evidence_id
                    ]

                if not allow_untrusted_key and (
                    not c_res.valid
                    or not c_res.trusted_signer
                    or c_res.status != STATUS_VALID_AND_TRUSTED
                ):
                    trust_errors = [
                        f"Custody signer trust verification failed (status={c_res.status}, "
                        f"trusted_signer={c_res.trusted_signer})"
                    ]
                    trust_errors.extend(c_res.errors)
                    return EvidenceVerificationReport(
                        evidence_id=evidence_id,
                        image_path=str(
                            workspace.root_dir
                            / (segment.segment_relpath or rec.container_relpath or rec.image_path)
                        ),
                        passed=False,
                        expected_size_bytes=rec.size_bytes,
                        actual_size_bytes=None,
                        expected_sha256=rec.sha256,
                        actual_sha256=None,
                        expected_blake2b=rec.blake2b,
                        actual_blake2b=None,
                        verified_at=utc_now_iso(),
                        custody_seq=None,
                        mismatches=trust_errors,
                        verification_status=STATUS_CUSTODY_TRUST_FAILURE,
                        provenance_source=provenance_source,
                        authenticated_custody=False,
                        verification_summary=SUMMARY_FAILED_CUSTODY_TRUST,
                        custody_mutated=False,
                        audit_persistence="NOT_APPLICABLE",
                    )

                custody_authenticated, binding_mismatches = verify_acquired_custody_binding(
                    evidence_id=evidence_id,
                    item_sha256=rec.sha256,
                    item_blake2b=rec.blake2b,
                    item_size_bytes=rec.size_bytes,
                    segment_sha256=segment.sha256,
                    segment_blake2b=segment.blake2b,
                    segment_size_bytes=segment.size_bytes,
                    custody_res=c_res,
                    acquired_entries=acq_entries,
                    require_trusted_chain=(not allow_untrusted_key),
                )
                mismatches.extend(binding_mismatches)
            elif image_path_override is None and segment is not None:
                if (
                    segment.sha256 != rec.sha256
                    or segment.blake2b != rec.blake2b
                    or segment.size_bytes != rec.size_bytes
                ):
                    mismatches.append(
                        f"evidence_items and evidence_segments metadata disagree for {evidence_id!r}"
                    )

            if image_path_override is not None:
                target_path = Path(image_path_override)
                if not target_path.is_file():
                    raise FileNotFoundError(f"Evidence image file not found: {target_path}")
                actual = hash_file(target_path)
            else:
                rel_candidate = (
                    segment.segment_relpath
                    if segment is not None
                    else (rec.container_relpath or rec.image_path)
                )
                resolved = resolve_legacy_evidence_relpath(rel_candidate, workspace.root_dir)
                target_path = workspace.root_dir / resolved.segment_relpath
                fd, st = open_evidence_file_safe(workspace.evidence_dir, resolved.rel_parts)
                try:
                    if int(st.st_size) != rec.size_bytes:
                        mismatches.append(
                            f"fstat size_bytes mismatch: expected {rec.size_bytes}, actual {int(st.st_size)}"
                        )
                    actual = hash_fd(fd)
                finally:
                    os.close(fd)

            if actual.size_bytes != rec.size_bytes:
                mismatches.append(
                    f"size_bytes mismatch: expected {rec.size_bytes}, actual {actual.size_bytes}"
                )
            if actual.sha256 != rec.sha256:
                mismatches.append(
                    f"sha256 mismatch: expected {rec.sha256}, actual {actual.sha256}"
                )
            if actual.blake2b != rec.blake2b:
                mismatches.append(
                    f"blake2b mismatch: expected {rec.blake2b}, actual {actual.blake2b}"
                )

            passed = len(mismatches) == 0
            if not passed:
                custody_authenticated = False
            verified_at = utc_now_iso()
            if not passed:
                new_status = STATUS_TAMPER_DETECTED
                verification_summary = SUMMARY_FAILED_TAMPER
                action = "EVIDENCE_VERIFY_TAMPER_DETECTED"
            elif provenance_source == PROVENANCE_MIGRATED_DB_ONLY and image_path_override is None:
                # CRITICAL: Never promote DB-only provenance to VERIFIED_OK or authenticated custody
                new_status = STATUS_VERIFIED_DB_ONLY
                verification_summary = SUMMARY_PHYSICAL_WITHOUT_CUSTODY
                action = "EVIDENCE_VERIFY_DB_ONLY_PASS"
            else:
                new_status = STATUS_VERIFIED_OK
                verification_summary = (
                    SUMMARY_PHYSICAL_WITH_CUSTODY
                    if custody_authenticated
                    else SUMMARY_PHYSICAL_WITHOUT_CUSTODY
                )
                action = "EVIDENCE_VERIFY_PASS"

            if read_only:
                return EvidenceVerificationReport(
                    evidence_id=evidence_id,
                    image_path=str(target_path),
                    passed=passed,
                    expected_size_bytes=rec.size_bytes,
                    actual_size_bytes=actual.size_bytes,
                    expected_sha256=rec.sha256,
                    actual_sha256=actual.sha256,
                    expected_blake2b=rec.blake2b,
                    actual_blake2b=actual.blake2b,
                    verified_at=verified_at,
                    custody_seq=None,
                    mismatches=mismatches,
                    verification_status=new_status,
                    provenance_source=provenance_source,
                    authenticated_custody=custody_authenticated,
                    verification_summary=verification_summary,
                    custody_mutated=False,
                    audit_persistence="READ_ONLY_SKIPPED",
                )

            kp = workspace.load_signing_keypair()

            with _durable_begin_immediate_tx(workspace) as conn:
                if image_path_override is None:
                    # Update status only; NEVER alter historical sha256, blake2b, size_bytes, or provenance_source
                    conn.execute(
                        """
                        UPDATE evidence_items
                        SET verified_at = ?, verification_status = ?
                        WHERE evidence_id = ?
                        """,
                        (verified_at, new_status, evidence_id),
                    )
                    if segment is not None:
                        conn.execute(
                            """
                            UPDATE evidence_segments
                            SET verification_status = ?
                            WHERE evidence_id = ? AND segment_index = ?
                            """,
                            (new_status, evidence_id, segment.segment_index),
                        )
                chain = CustodyChain(conn)
                entry = chain.append_entry(
                    actor=actor,
                    action=action,
                    evidence_id=evidence_id,
                    details={
                        "checked_path": str(target_path),
                        "passed": passed,
                        "verification_status": new_status,
                        "verification_summary": verification_summary,
                        "provenance_source": provenance_source,
                        "authenticated_custody": custody_authenticated,
                        "expected_sha256": rec.sha256,
                        "actual_sha256": actual.sha256,
                        "expected_blake2b": rec.blake2b,
                        "actual_blake2b": actual.blake2b,
                        "expected_size_bytes": rec.size_bytes,
                        "actual_size_bytes": actual.size_bytes,
                        "mismatches": mismatches,
                    },
                    timestamp=verified_at,
                )
                chain.create_checkpoint(kp, timestamp=verified_at)

            return EvidenceVerificationReport(
                evidence_id=evidence_id,
                image_path=str(target_path),
                passed=passed,
                expected_size_bytes=rec.size_bytes,
                actual_size_bytes=actual.size_bytes,
                expected_sha256=rec.sha256,
                actual_sha256=actual.sha256,
                expected_blake2b=rec.blake2b,
                actual_blake2b=actual.blake2b,
                verified_at=verified_at,
                custody_seq=entry.seq,
                mismatches=mismatches,
                verification_status=new_status,
                provenance_source=provenance_source,
                authenticated_custody=custody_authenticated,
                verification_summary=verification_summary,
                custody_mutated=True,
                audit_persistence="COMMITTED",
            )
    finally:
        if lock is not None:
            lock.release()

    if dispatch_to_e01:
        return _dispatch_e01()
    raise AssertionError("Unreachable verify_evidence_image exit")
