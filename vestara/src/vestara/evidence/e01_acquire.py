# SPDX-License-Identifier: GPL-3.0-or-later
"""Production 13-step E01 forensic acquisition orchestrator (Phase 4c, Revision 6).

Integrates the independently verified VESTARA OS v0.2.0 security layers into the
end-to-end E01 acquisition pipeline (`docs/architecture/E01_ACQUISITION_DESIGN.md`
Revision 2.4):
- Phase 3b (`source_safety.py`, `capacity.py`, `protection.py`): 4-gate source
  protection, stable block identity (`st_rdev`, `BLKGETDISKSEQ`), recursive holder
  mount/swap rejection, source-destination collision checks, and same-FS vs.
  separate-FS destination + verification-scratch capacity accounting.
- Phase 4a (`ewf_shim.py`, `ewf_hashing.py`): hardened C11 `libewf` writer
  (`LIBEWF_FORMAT_ENCASE6`, `DT_NEEDED == {libewf.so.2, libc.so.6}`), Pass-1
  four-way hashing, coalesced `error2` bad-sector ranges, and `--max-error-ranges`
  / 32-bit EWF1 sector-index enforcement.
- Phase 4b (`ewf_verify_snapshot.py`): Step 11 isolated reconstructed-stream &
  canonical `VESTARA-READABLE-EXTENTS-V1` verification (`Mechanism B`).
- Phase 3c (`durability.py`, `commit_recovery.py`): `CaseLifecycleLock` held across
  Steps 4–13, Step 4 durable `EVIDENCE_ACQUISITION_STARTED` Ed25519 checkpoint,
  strict pre-delegation `F-CP2` quarantine/failure handling, and **exclusive**
  Phase 3c ownership of Steps 12–13 once `commit_evidence_durable()` is invoked.
"""

from __future__ import annotations

from dataclasses import dataclass
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import stat as stat_mod
import sys
from typing import Any, Callable, Sequence

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows host
    fcntl = None  # type: ignore[assignment]

from vestara import __version__ as VESTARA_VERSION
from vestara.case.db import CaseWorkspace, EvidenceRecord
from vestara.common.ed25519 import SigningKeyPair, TrustedKeyStore
from vestara.common.time import utc_now_iso
from vestara.evidence.capacity import (
    DEFAULT_MAX_ERROR_RANGES,
    DEFAULT_SEGMENT_BYTES,
    MIN_SEGMENT_BYTES,
    CapacityEstimateRequest,
    DestinationCapacityCheckResult,
    InsufficientCapacityError,
    UnsupportedDestinationError,
    VOLATILE_FS_TYPES,
    check_destination_capacity,
    estimate_e01_capacity,
)
from vestara.evidence.commit_recovery import (
    ACTION_FAILED,
    CommitOutcome,
    CommitResult,
    EvidenceCommitPayload,
    SegmentCommitSpec,
    commit_evidence_durable,
    record_acquisition_started,
)
from vestara.evidence.custody import CustodyChain
from vestara.evidence.durability import (
    MARKER_TYPE_PENDING_DB_RECORD,
    PROVENANCE_ACQUISITION_SIGNED,
    CaseLifecycleLock,
    DurabilityError,
    UnsafeEvidencePathError,
    list_evidence_dir_safe,
    open_evidence_dir_anchored_posix,
    parse_evidence_dir_entry,
    quarantine_evidence_directory,
    staging_dir_name,
    validate_evidence_id,
    write_atomic_durable_marker,
)
from vestara.evidence.e01_verify import (
    DEFAULT_SYSTEM_LAUNCHER_PATH,
    DEFAULT_SYSTEM_SHIM_PATH,
    EPISTEMIC_CONTAINER_VERIFY_NOTE,
    _open_durable_wal_rw_sqlite,
)
from vestara.evidence.ewf_hashing import (
    AcquisitionHashResult,
    AcquisitionStreamHasher,
    VALID_SECTOR_SIZES,
)
from vestara.evidence.ewf_shim import (
    EWF_COMPRESS_FLAG_EMPTY_BLOCK,
    EWF_COMPRESS_FLAG_NONE,
    EWF_COMPRESSION_BEST,
    EWF_COMPRESSION_FAST,
    EWF_COMPRESSION_NONE,
    EWF_FORMAT_ENCASE6,
    EwfFinalizeResult,
    EwfWriter,
    EwfWriterConfig,
    REQUIRED_SECTORS_PER_CHUNK,
    load_ewf_shim,
)
from vestara.evidence.ewf_verify_snapshot import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_STDERR_BYTES,
    DEFAULT_RLIMIT_AS_BYTES,
    DEFAULT_RLIMIT_CPU_SECONDS,
    DEFAULT_SCRATCH_MARGIN_BYTES,
    DEFAULT_WALL_TIMEOUT_SECONDS,
    DEFAULT_WORKER_GID,
    DEFAULT_WORKER_UID,
    InsufficientScratchSpaceError,
    IsolatedVerificationResult,
    SegmentManifestEntry,
    resolve_isolation_mode,
    verify_e01_snapshot_isolated,
)
from vestara.evidence.protection import (
    DeviceProtectionStatus,
    EvidenceProtectionError,
    require_device_protected,
)
from vestara.evidence.source_safety import (
    SourceIdentitySnapshot,
    SourceIdentityVerificationResult,
    capture_source_identity,
    inspect_anchored_destination_dir,
    require_no_active_mounts_or_swap,
    require_no_source_destination_collision,
    require_source_identity_unchanged,
    require_source_path_identity_unchanged,
)


ACQUISITION_ENGINE_NAME = "vestara-e01-shim"
DEFAULT_READ_BLOCK_BYTES = 1024 * 1024  # 1 MiB aligned read window
DEFAULT_IN_FLIGHT_CHECK_INTERVAL_BYTES = 64 * 1024 * 1024  # 64 MiB periodic Gate 3 check

ASSURANCE_KERNEL_LATCHED_RO = "KERNEL_LATCHED_RO"
ASSURANCE_DEGRADED_STANDARD_RO_FALLBACK = "DEGRADED_STANDARD_RO_FALLBACK"
ASSURANCE_FILE_IMAGE_NO_LOCK = "FILE_IMAGE_SOURCE_NO_BLOCK_LOCK"

# Errnos indicating the kernel/block driver/filesystem does not support O_DIRECT
# (genuine I/O failures such as EIO/ENODEV MUST NOT appear here).
_O_DIRECT_UNSUPPORTED_ERRNOS: frozenset[int] = frozenset(
    {errno.EINVAL, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP)}
)

DEGRADED_FALLBACK_WARNING = (
    "DEGRADED_SOURCE_PROTECTION: --allow-standard-ro-fallback enabled; stock Linux "
    "BD_READ_ONLY is non-latching and periodic in-flight checks cannot prove the source "
    "device remained unwritable or unmodified between checks."
)

COMPRESSION_NAME_TO_CODE: dict[str, int] = {
    "none": EWF_COMPRESSION_NONE,
    "fast": EWF_COMPRESSION_FAST,
    "best": EWF_COMPRESSION_BEST,
}


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class E01AcquisitionError(RuntimeError):
    """Base error for Phase 4c production E01 acquisition orchestration."""


class SourceReadError(E01AcquisitionError):
    """Raised on `EIO` under `abort`, unexpected EOF, or non-`EIO` source read failure."""


class SegmentInventoryError(E01AcquisitionError):
    """Raised when `.staging.<id>.e01/` fails contiguous EWF1 segment inventory validation."""


class AcquisitionQuarantineError(E01AcquisitionError):
    """Raised when `F-CP2` quarantine and failure DB recording both fail (staging preserved)."""


class AcquisitionFailureRecordPendingError(E01AcquisitionError):
    """Raised when `F-CP2` quarantined partial data but failed to persist DB/pending record."""


class AcquisitionNotCommittedError(E01AcquisitionError):
    """Raised when Phase 3c `commit_evidence_durable()` returns `CommitOutcome.NOT_COMMITTED`."""

    def __init__(self, commit_result: CommitResult, message: str = "") -> None:
        self.commit_result = commit_result
        super().__init__(
            message or f"Acquisition did not commit (Phase 3c NOT_COMMITTED): {commit_result.reason}"
        )


class IndeterminateAcquisitionCommitError(E01AcquisitionError):
    """Raised when Phase 3c `commit_evidence_durable()` returns `CommitOutcome.INDETERMINATE`."""

    def __init__(self, commit_result: CommitResult, message: str = "") -> None:
        self.commit_result = commit_result
        super().__init__(
            message
            or (
                f"Acquisition commit state is INDETERMINATE (evidence preserved untouched; "
                f"run 'vestara case recover'): {commit_result.reason}"
            )
        )


# ---------------------------------------------------------------------------
# Config & Result Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class E01AcquisitionConfig:
    """Validated parameters for `acquire_e01_into_case()`."""

    evidence_id: str
    label: str
    actor: str
    acquisition_mode: str = "offline"
    compression_level: str = "fast"
    empty_block_compression: bool = False
    max_segment_bytes: int = DEFAULT_SEGMENT_BYTES
    error_policy: str = "abort"
    max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES
    read_block_bytes: int = DEFAULT_READ_BLOCK_BYTES
    in_flight_check_interval_bytes: int = DEFAULT_IN_FLIGHT_CHECK_INTERVAL_BYTES
    require_block_protection: bool = False
    allow_standard_ro_fallback: bool = False
    allow_degraded_no_diskseq: bool = False
    allow_volatile_destination: bool = False
    blocking_lock: bool = False
    verify_scratch_dir: Path | None = None
    scratch_margin_bytes: int = DEFAULT_SCRATCH_MARGIN_BYTES
    shim_path: str = DEFAULT_SYSTEM_SHIM_PATH
    launcher_path: str = DEFAULT_SYSTEM_LAUNCHER_PATH
    expected_shim_sha256: str | None = None
    expected_launcher_sha256: str | None = None
    sysfs_root: Path = Path("/sys")
    proc_mountinfo_path: Path = Path("/proc/self/mountinfo")
    proc_swaps_path: Path = Path("/proc/swaps")
    rlimit_as_bytes: int = DEFAULT_RLIMIT_AS_BYTES
    rlimit_cpu_seconds: int = DEFAULT_RLIMIT_CPU_SECONDS
    verify_timeout_seconds: float = DEFAULT_WALL_TIMEOUT_SECONDS
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    worker_uid: int = DEFAULT_WORKER_UID
    worker_gid: int = DEFAULT_WORKER_GID
    rehash_snapshot_post_parse: bool = True
    notes: str = ""

    def __post_init__(self) -> None:
        validate_evidence_id(self.evidence_id)
        if type(self.label) is not str or not self.label.strip():
            raise ValueError("label must be a non-empty string")
        if type(self.actor) is not str or not self.actor.strip():
            raise ValueError("actor must be a non-empty string")
        if self.acquisition_mode not in ("offline", "live"):
            raise ValueError(f"acquisition_mode must be 'offline' or 'live', got {self.acquisition_mode!r}")
        if self.compression_level not in COMPRESSION_NAME_TO_CODE:
            raise ValueError(
                f"compression_level must be one of {sorted(COMPRESSION_NAME_TO_CODE)}, "
                f"got {self.compression_level!r}"
            )
        if type(self.empty_block_compression) is not bool:
            raise ValueError("empty_block_compression must be a strict bool")
        if type(self.max_segment_bytes) is not int or self.max_segment_bytes < MIN_SEGMENT_BYTES:
            raise ValueError(
                f"max_segment_bytes ({self.max_segment_bytes!r}) must be an int >= {MIN_SEGMENT_BYTES}"
            )
        if self.error_policy not in ("abort", "zero-continue"):
            raise ValueError(
                f"error_policy must be 'abort' or 'zero-continue', got {self.error_policy!r}"
            )
        if type(self.max_error_ranges) is not int or self.max_error_ranges < 0:
            raise ValueError(f"max_error_ranges must be a non-negative int, got {self.max_error_ranges!r}")
        if type(self.read_block_bytes) is not int or self.read_block_bytes < 4096 or (self.read_block_bytes % 4096) != 0:
            raise ValueError(
                f"read_block_bytes ({self.read_block_bytes!r}) must be an int multiple of 4096 >= 4096"
            )
        if type(self.in_flight_check_interval_bytes) is not int or self.in_flight_check_interval_bytes < 4096:
            raise ValueError(
                f"in_flight_check_interval_bytes must be an int >= 4096, "
                f"got {self.in_flight_check_interval_bytes!r}"
            )
        if type(self.scratch_margin_bytes) is not int or self.scratch_margin_bytes < DEFAULT_SCRATCH_MARGIN_BYTES:
            raise ValueError(
                f"scratch_margin_bytes ({self.scratch_margin_bytes!r}) must be >= {DEFAULT_SCRATCH_MARGIN_BYTES}"
            )


@dataclass(frozen=True)
class E01AcquisitionResult:
    """Structured result returned on `CommitOutcome.COMMITTED`."""

    evidence_record: EvidenceRecord
    commit_result: CommitResult
    step11_verification: IsolatedVerificationResult
    source_identity_verification: SourceIdentityVerificationResult
    capacity_check: DestinationCapacityCheckResult
    source_protection_assurance: str
    standard_ro_fallback_used: bool
    continuous_kernel_write_block_guaranteed: bool
    assurance_warnings: tuple[str, ...]
    epistemic_scope_note: str = EPISTEMIC_CONTAINER_VERIFY_NOTE

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence": self.evidence_record.to_dict(),
            "commit_outcome": self.commit_result.outcome.value,
            "commit_intent_relpath": self.commit_result.commit_intent_relpath,
            "wal_checkpoint_warnings": (
                [self.commit_result.wal_checkpoint_warning]
                if self.commit_result.wal_checkpoint_warning
                else []
            ),
            "source_protection_assurance": self.source_protection_assurance,
            "standard_ro_fallback_used": self.standard_ro_fallback_used,
            "continuous_kernel_write_block_guaranteed": self.continuous_kernel_write_block_guaranteed,
            "assurance_warnings": list(self.assurance_warnings),
            "isolation_mode": self.step11_verification.isolation_mode,
            "production_grade_immutability": self.step11_verification.production_grade_immutability,
            "readable_extents_sha256": (
                self.step11_verification.readable_extents_v1.readable_extents_sha256
                if self.step11_verification.readable_extents_v1 is not None
                else None
            ),
            "epistemic_scope_note": self.epistemic_scope_note,
        }


# ---------------------------------------------------------------------------
# EWF1 Segment Naming & Contiguous Inventory Validation (Pure Cross-Platform)
# ---------------------------------------------------------------------------


def expected_ewf1_segment_name(evidence_id: str, segment_index: int) -> str:
    """Return exact libewf2 EWF1 (`encase6`) segment filename for 1-based `segment_index`.

    1..99   -> `<id>.E01` .. `<id>.E99`
    100..775 -> `<id>.EAA` .. `<id>.EZZ`
    776..   -> `<id>.FAA` .. `<id>.ZZZ`
    """
    eid = validate_evidence_id(evidence_id)
    if type(segment_index) is not int or segment_index < 1:
        raise SegmentInventoryError(f"segment_index must be a positive int, got {segment_index!r}")
    if segment_index <= 99:
        return f"{eid}.E{segment_index:02d}"
    k = segment_index - 100
    first_off = k // 676
    first_ord = ord("E") + first_off
    if first_ord > ord("Z"):
        raise SegmentInventoryError(
            f"segment_index {segment_index} exceeds EWF1 .ZZZ extension capacity"
        )
    second_ord = ord("A") + ((k // 26) % 26)
    third_ord = ord("A") + (k % 26)
    return f"{eid}.{chr(first_ord)}{chr(second_ord)}{chr(third_ord)}"


def validate_contiguous_ewf1_segment_names(
    evidence_id: str,
    observed_names: Sequence[str],
) -> tuple[str, ...]:
    """Validate that `observed_names` is non-empty and forms an exact contiguous `1..N` EWF1 set."""
    eid = validate_evidence_id(evidence_id)
    if not observed_names:
        raise SegmentInventoryError(
            f"Staging directory for {eid!r} contains zero segment files"
        )
    obs_list = list(observed_names)
    obs_set = set(obs_list)
    if len(obs_set) != len(obs_list):
        raise SegmentInventoryError(f"Duplicate entries observed in staging directory for {eid!r}")
    expected = tuple(expected_ewf1_segment_name(eid, idx) for idx in range(1, len(obs_list) + 1))
    exp_set = set(expected)
    if obs_set != exp_set:
        unexpected = sorted(obs_set - exp_set)
        missing = sorted(exp_set - obs_set)
        raise SegmentInventoryError(
            f"Non-contiguous or unexpected EWF1 segment inventory for {eid!r}: "
            f"missing={missing}, unexpected={unexpected}"
        )
    return expected


# ---------------------------------------------------------------------------
# Sector-Exact Binary-Subdivision Reader (Revision 6 Section 3.3)
# ---------------------------------------------------------------------------


def _pread_exact_with_eintr(
    read_fn: Callable[[int, int], bytes],
    offset: int,
    length: int,
) -> tuple[bytes, OSError | None]:
    """Read up to `length` bytes starting at `offset` retrying `EINTR`.

    Returns `(collected_bytes, eio_err)` where:
    - `(full_bytes, None)` on complete read (`len == length`)
    - `(partial_bytes, eio_exc)` if `EIO` or `ENODATA` occurs (with `0 <= len(partial_bytes) < length`)
    Raises `SourceReadError` immediately on unexpected EOF (`b""`) or any non-`EIO`/`ENODATA` `OSError`.
    """
    buf = bytearray()
    while len(buf) < length:
        rem = length - len(buf)
        cur_off = offset + len(buf)
        try:
            chunk = read_fn(cur_off, rem)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            eio_errnos = {errno.EIO}
            if hasattr(errno, "ENODATA"):
                eio_errnos.add(errno.ENODATA)
            if exc.errno in eio_errnos:
                return bytes(buf), exc
            raise SourceReadError(
                f"Fatal non-EIO source read error at offset {cur_off} (len={rem}): "
                f"errno={exc.errno} ({exc})"
            ) from exc
        if not chunk:
            raise SourceReadError(
                f"Unexpected source EOF at offset {cur_off} (expected {rem} more bytes)"
            )
        if len(chunk) > rem:
            raise SourceReadError(
                f"Source read over-returned bytes at offset {cur_off}: got {len(chunk)} > {rem}"
            )
        buf.extend(chunk)
    return bytes(buf), None


def stream_source_with_error_policy(
    *,
    read_fn: Callable[[int, int], bytes],
    write_fn: Callable[[bytes], None],
    hasher: AcquisitionStreamHasher,
    media_size_bytes: int,
    sector_size: int,
    read_block_bytes: int = DEFAULT_READ_BLOCK_BYTES,
    error_policy: str = "abort",
    in_flight_check_interval_bytes: int = DEFAULT_IN_FLIGHT_CHECK_INTERVAL_BYTES,
    in_flight_check_fn: Callable[[int], None] | None = None,
) -> tuple[AcquisitionHashResult, int]:
    """Stream `[0, media_size_bytes)` in strictly ascending order with exact sector-level `EIO` isolation.

    Maintains the inductive LIFO stack partition invariant:
      `stack` (top-to-bottom) partitions `[cursor, win_end)` into contiguous,
      non-overlapping, sector-aligned intervals with `stack[-1][0] == cursor`
      and `cursor == hasher.logical_bytes_consumed == total_written`.

    Returns `(finalized_hash_result, total_bytes_written)`.
    """
    if sector_size not in VALID_SECTOR_SIZES:
        raise ValueError(f"Unsupported sector_size: {sector_size}")
    if media_size_bytes <= 0 or (media_size_bytes % sector_size) != 0:
        raise ValueError(f"media_size_bytes ({media_size_bytes}) must be a positive multiple of {sector_size}")
    if read_block_bytes < sector_size or (read_block_bytes % sector_size) != 0:
        raise ValueError(f"read_block_bytes ({read_block_bytes}) must be a positive multiple of {sector_size}")
    if error_policy not in ("abort", "zero-continue"):
        raise ValueError(f"Invalid error_policy: {error_policy!r}")

    zero_sector = bytes(sector_size)
    cursor = 0
    total_written = 0
    last_check_cursor = 0
    effective_window_bytes = read_block_bytes
    if (
        in_flight_check_fn is not None
        and in_flight_check_interval_bytes >= sector_size
        and in_flight_check_interval_bytes < read_block_bytes
    ):
        aligned_interval = (in_flight_check_interval_bytes // sector_size) * sector_size
        if aligned_interval >= sector_size:
            effective_window_bytes = aligned_interval

    while cursor < media_size_bytes:
        win_len = min(effective_window_bytes, media_size_bytes - cursor)
        win_end = cursor + win_len
        stack: list[tuple[int, int]] = [(cursor, win_len)]

        while stack:
            sub_off, sub_len = stack.pop()
            if sub_off != cursor or sub_len <= 0 or (sub_len % sector_size) != 0:
                raise AssertionError(
                    f"Binary-subdivision partition invariant violated: "
                    f"cursor={cursor}, popped=({sub_off}, {sub_len})"
                )

            data, eio_err = _pread_exact_with_eintr(read_fn, sub_off, sub_len)
            if eio_err is None:
                hasher.update_readable(data)
                write_fn(data)
                cursor += sub_len
                total_written += sub_len
                continue

            # EIO/ENODATA occurred!
            got = len(data)
            aligned_good = (got // sector_size) * sector_size
            if aligned_good > 0:
                # Emit ONLY sector-aligned healthy prefix; discard any unaligned sub-sector
                # tail (got % sector_size) so it is cleanly re-read on a sector boundary.
                prefix = data[:aligned_good]
                hasher.update_readable(prefix)
                write_fn(prefix)
                cursor += aligned_good
                total_written += aligned_good

            rem_off = sub_off + aligned_good
            rem_len = sub_len - aligned_good
            if rem_off != cursor or rem_len <= 0 or (rem_len % sector_size) != 0:
                raise AssertionError(
                    f"Post-partial-EIO partition invariant violated: "
                    f"cursor={cursor}, rem=({rem_off}, {rem_len})"
                )

            if error_policy == "abort":
                raise SourceReadError(
                    f"Source EIO at offset {rem_off} (sector {rem_off // sector_size}) "
                    f"under --error-policy abort: {eio_err}"
                ) from eio_err

            # error_policy == "zero-continue"
            if rem_len == sector_size:
                if aligned_good > 0:
                    # We only hit EIO during a larger read that already made partial progress;
                    # push this single remaining sector so it gets its own direct sector-level
                    # read attempt before declaring it unreadable!
                    stack.append((rem_off, sector_size))
                else:
                    # Direct single-sector read failed with EIO: isolate exact bad sector.
                    bad_sector = rem_off // sector_size
                    hasher.record_bad_sectors(bad_sector, 1)
                    write_fn(zero_sector)
                    cursor += sector_size
                    total_written += sector_size
            else:
                # Inductive split into two strictly positive sector-aligned halves;
                # push right half first, left half second so stack top == cursor!
                left_sectors = (rem_len // sector_size) // 2
                left_len = left_sectors * sector_size
                right_len = rem_len - left_len
                stack.append((rem_off + left_len, right_len))
                stack.append((rem_off, left_len))

        if cursor != win_end:
            raise AssertionError(f"Window post-condition failed: cursor={cursor} != win_end={win_end}")

        if in_flight_check_fn is not None and (
            cursor - last_check_cursor >= in_flight_check_interval_bytes
        ):
            in_flight_check_fn(cursor)
            last_check_cursor = cursor

    if cursor != media_size_bytes or total_written != media_size_bytes or hasher.logical_bytes_consumed != media_size_bytes:
        raise AssertionError(
            f"Stream termination invariant failed: cursor={cursor}, written={total_written}, "
            f"hasher={hasher.logical_bytes_consumed}, expected={media_size_bytes}"
        )

    return hasher.finalize(), total_written


# ---------------------------------------------------------------------------
# Destination + Scratch Capacity Accounting (Section 2.2)
# ---------------------------------------------------------------------------


def check_acquisition_and_scratch_capacity(
    *,
    evidence_dir: Path,
    verify_scratch_dir: Path | None,
    media_size_bytes: int,
    max_segment_bytes: int,
    bytes_per_sector: int,
    error_policy: str,
    max_error_ranges: int,
    allow_volatile_destination: bool,
    scratch_margin_bytes: int = DEFAULT_SCRATCH_MARGIN_BYTES,
    proc_mountinfo_path: Path = Path("/proc/self/mountinfo"),
    open_dir_fn: Callable[[str, int], int] | None = None,
    close_dir_fn: Callable[[int], None] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    path_stat_fn: Callable[[str], Any] | None = None,
    fstatvfs_fn: Callable[[int], Any] | None = None,
    mount_id_fn: Callable[[int], int | tuple[int, int, int, int]] | None = None,
    fd_path_fn: Callable[[int], str] | None = None,
    realpath_fn: Callable[[str], str] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> tuple[DestinationCapacityCheckResult, bool]:
    """Enforce Step 3 destination AND Step 11 verification-scratch capacity checks.

    Returns `(dest_cap_result, scratch_is_same_fs)`.
    """
    cap_res = check_destination_capacity(
        evidence_dir,
        media_size_bytes=media_size_bytes,
        max_segment_bytes=max_segment_bytes,
        bytes_per_sector=bytes_per_sector,
        sectors_per_chunk=REQUIRED_SECTORS_PER_CHUNK,
        error_policy=error_policy,
        max_error_ranges=max_error_ranges,
        allow_volatile_destination=allow_volatile_destination,
        reject_symlink_destination=True,
        proc_mountinfo_path=proc_mountinfo_path,
        open_dir_fn=open_dir_fn,
        close_dir_fn=close_dir_fn,
        fstat_fn=fstat_fn,
        path_stat_fn=path_stat_fn,
        fstatvfs_fn=fstatvfs_fn,
        mount_id_fn=mount_id_fn,
        fd_path_fn=fd_path_fn,
        realpath_fn=realpath_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )

    est = cap_res.estimate
    e_container = est.required_free_bytes - est.db_wal_reserve_bytes

    scratch_path = verify_scratch_dir if verify_scratch_dir is not None else evidence_dir
    if verify_scratch_dir is None or scratch_path.resolve() == evidence_dir.resolve():
        same_fs = True
        required_same_fs = est.required_free_bytes + e_container + scratch_margin_bytes
        if cap_res.available_bytes < required_same_fs:
            raise InsufficientScratchSpaceError(
                f"Insufficient same-filesystem free space for E01 staging + Step 11 isolated "
                f"verification snapshot: available={cap_res.available_bytes} bytes, "
                f"required={required_same_fs} bytes (R_free={est.required_free_bytes} + "
                f"E_container={e_container} + margin={scratch_margin_bytes}). "
                f"Free space or specify a separate volume via --verify-scratch-dir."
            )
        return cap_res, same_fs

    ev_anchored = cap_res.anchored_destination
    sc_anchored = inspect_anchored_destination_dir(
        scratch_path,
        proc_mountinfo_path=proc_mountinfo_path,
        reject_symlink_destination=True,
        capture_statvfs=True,
        open_dir_fn=open_dir_fn,
        close_dir_fn=close_dir_fn,
        fstat_fn=fstat_fn,
        path_stat_fn=path_stat_fn,
        fstatvfs_fn=fstatvfs_fn,
        mount_id_fn=mount_id_fn,
        fd_path_fn=fd_path_fn,
        realpath_fn=realpath_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )

    sc_fs_type = sc_anchored.mount.fs_type.strip().lower()
    st_rdonly = getattr(os, "ST_RDONLY", 1)
    sc_vfs = sc_anchored.statvfs_result
    sc_f_flag = getattr(sc_vfs, "f_flag", 0)
    sc_is_ro = bool(sc_f_flag & st_rdonly) or sc_anchored.mount.is_read_only_for_destination
    if sc_is_ro:
        raise UnsupportedDestinationError(
            f"Verification scratch directory {str(scratch_path)!r} is mounted read-only"
        )
    if sc_fs_type in VOLATILE_FS_TYPES and not allow_volatile_destination:
        raise UnsupportedDestinationError(
            f"Verification scratch directory {str(scratch_path)!r} resides on volatile filesystem "
            f"{sc_fs_type!r}; volatile scratch directories are rejected by default"
        )
    sc_avail = int(sc_vfs.f_bavail) * int(sc_vfs.f_frsize)

    same_fs = (
        sc_anchored.mount_id == ev_anchored.mount_id
        or sc_anchored.st_dev == ev_anchored.st_dev
    )
    if same_fs:
        required_same_fs = est.required_free_bytes + e_container + scratch_margin_bytes
        if min(cap_res.available_bytes, sc_avail) < required_same_fs:
            raise InsufficientScratchSpaceError(
                f"Verification scratch directory {str(scratch_path)!r} shares filesystem with "
                f"evidence_dir and lacks combined capacity: available={min(cap_res.available_bytes, sc_avail)}, "
                f"required={required_same_fs}. Specify --verify-scratch-dir on a separate volume."
            )
    else:
        sc_est = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=media_size_bytes,
                max_segment_bytes=max_segment_bytes,
                bytes_per_sector=bytes_per_sector,
                sectors_per_chunk=REQUIRED_SECTORS_PER_CHUNK,
                error_policy=error_policy,
                max_error_ranges=max_error_ranges,
                fs_block_size_bytes=max(4096, int(sc_vfs.f_bsize)),
                destination_fs_type=sc_fs_type,
            )
        )
        sc_container = sc_est.required_free_bytes - sc_est.db_wal_reserve_bytes
        required_sep = sc_container + scratch_margin_bytes
        if sc_avail < required_sep:
            raise InsufficientScratchSpaceError(
                f"Insufficient free space on --verify-scratch-dir {str(scratch_path)!r}: "
                f"available={sc_avail} bytes, required={required_sep} bytes "
                f"(E_container={sc_container} + margin={scratch_margin_bytes})"
            )

    return cap_res, same_fs


# ---------------------------------------------------------------------------
# Block-Device Kernel Name Resolution, Step 10 Inventory & F-CP2 Handler
# ---------------------------------------------------------------------------


def _resolve_block_kname_from_major_minor(
    major: int,
    minor: int,
    fallback_path: str,
    *,
    sysfs_root: Path,
) -> str:
    """Resolve canonical kernel block name (e.g. `loop0`, `dm-0`, `sdb1`) from `(major, minor)`."""
    dev_link = sysfs_root / "dev" / "block" / f"{major}:{minor}"
    if dev_link.exists():
        try:
            kname = dev_link.resolve().name
            if kname and "/" not in kname and kname not in (".", ".."):
                return kname
        except OSError:
            pass
    # Fallback to leaf of resolved source_path when sysfs /dev/block isn't populated (unit tests)
    leaf = Path(fallback_path).resolve().name
    if not leaf or leaf in (".", ".."):
        raise EvidenceProtectionError(
            f"Unable to resolve kernel block device name for {fallback_path!r} "
            f"({major}:{minor})"
        )
    return leaf


def _inventory_fsync_and_hash_staging_segments(
    evidence_dir: Path,
    evidence_id: str,
    *,
    verification_status: str,
    fsync_fn: Callable[[int], None] | None = None,
) -> tuple[tuple[SegmentCommitSpec, ...], tuple[SegmentManifestEntry, ...], int]:
    """Step 10: Validate contiguous EWF1 segments, execute Barriers 1–2, and hash each segment fd."""
    do_fsync = fsync_fn or os.fsync
    stg_name = staging_dir_name(evidence_id)
    final_dir_rel = f"evidence/{evidence_id}.e01"

    if os.name == "posix":
        case_dir_fd, ev_fd, _, _ = open_evidence_dir_anchored_posix(evidence_dir)
        stg_fd = -1
        try:
            dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            stg_fd = os.open(stg_name, dir_flags, dir_fd=ev_fd)
            entries = [n for n in os.listdir(stg_fd) if n not in (".", "..")]
            ordered_names = validate_contiguous_ewf1_segment_names(evidence_id, entries)

            commit_specs: list[SegmentCommitSpec] = []
            manifest_entries: list[SegmentManifestEntry] = []
            total_container_bytes = 0

            for idx, fname in enumerate(ordered_names, start=1):
                try:
                    seg_fd = os.open(
                        fname,
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                        dir_fd=stg_fd,
                    )
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise UnsafeEvidencePathError(
                            f"Symlink segment rejected in staging dir: {fname!r}"
                        ) from exc
                    raise SegmentInventoryError(f"Failed opening staged segment {fname!r}: {exc}") from exc
                try:
                    st = os.fstat(seg_fd)
                    if not stat_mod.S_ISREG(st.st_mode):
                        raise UnsafeEvidencePathError(
                            f"Staged segment {fname!r} is not a regular file"
                        )
                    if st.st_size <= 0:
                        raise SegmentInventoryError(
                            f"Staged segment {fname!r} has non-positive size ({st.st_size})"
                        )
                    # Barrier 1: fsync every segment file descriptor
                    do_fsync(seg_fd)

                    sha_h = hashlib.sha256()
                    b2b_h = hashlib.blake2b(digest_size=32)
                    read_total = 0
                    while True:
                        blk = os.read(seg_fd, 262144)
                        if not blk:
                            break
                        read_total += len(blk)
                        sha_h.update(blk)
                        b2b_h.update(blk)
                    if read_total != st.st_size:
                        raise SegmentInventoryError(
                            f"Staged segment {fname!r} size changed during hashing "
                            f"(fstat={st.st_size}, read={read_total})"
                        )
                    s256 = sha_h.hexdigest()
                    b2b = b2b_h.hexdigest()
                    total_container_bytes += read_total
                    commit_specs.append(
                        SegmentCommitSpec(
                            evidence_id=evidence_id,
                            segment_index=idx,
                            segment_filename=fname,
                            segment_relpath=f"{final_dir_rel}/{fname}",
                            size_bytes=read_total,
                            sha256=s256,
                            blake2b=b2b,
                            provenance_source=PROVENANCE_ACQUISITION_SIGNED,
                            verification_status=verification_status,
                        )
                    )
                    manifest_entries.append(
                        SegmentManifestEntry(
                            segment_filename=fname,
                            expected_size_bytes=read_total,
                            expected_sha256=s256,
                            expected_blake2b=b2b,
                        )
                    )
                finally:
                    os.close(seg_fd)

            # Barrier 2: fsync staging directory descriptor
            do_fsync(stg_fd)
            return tuple(commit_specs), tuple(manifest_entries), total_container_bytes
        finally:
            if stg_fd >= 0:
                os.close(stg_fd)
            os.close(ev_fd)
            os.close(case_dir_fd)
    else:  # pragma: no cover - Windows developer host fallback for unit tests
        stg_path = evidence_dir / stg_name
        entries = [p.name for p in stg_path.iterdir()]
        ordered_names = validate_contiguous_ewf1_segment_names(evidence_id, entries)
        commit_specs = []
        manifest_entries = []
        total_container_bytes = 0
        for idx, fname in enumerate(ordered_names, start=1):
            p = stg_path / fname
            if p.is_symlink() or not p.is_file():
                raise UnsafeEvidencePathError(f"Staged segment {fname!r} is not a regular file")
            raw = p.read_bytes()
            if len(raw) <= 0:
                raise SegmentInventoryError(f"Staged segment {fname!r} is empty")
            s256 = hashlib.sha256(raw).hexdigest()
            b2b = hashlib.blake2b(raw, digest_size=32).hexdigest()
            total_container_bytes += len(raw)
            commit_specs.append(
                SegmentCommitSpec(
                    evidence_id=evidence_id,
                    segment_index=idx,
                    segment_filename=fname,
                    segment_relpath=f"{final_dir_rel}/{fname}",
                    size_bytes=len(raw),
                    sha256=s256,
                    blake2b=b2b,
                    provenance_source=PROVENANCE_ACQUISITION_SIGNED,
                    verification_status=verification_status,
                )
            )
            manifest_entries.append(
                SegmentManifestEntry(
                    segment_filename=fname,
                    expected_size_bytes=len(raw),
                    expected_sha256=s256,
                    expected_blake2b=b2b,
                )
            )
        return tuple(commit_specs), tuple(manifest_entries), total_container_bytes


def _emit_fcp2_stderr(tag: str, payload: dict[str, Any]) -> None:
    try:
        sys.stderr.write(
            f"[VESTARA-FCP2:{tag}] "
            + json.dumps(payload, sort_keys=True, ensure_ascii=True)
            + "\n"
        )
        sys.stderr.flush()
    except Exception:
        pass


def _handle_fcp2_pre_delegation_failure(
    *,
    workspace: CaseWorkspace,
    config: E01AcquisitionConfig,
    source_path: str,
    started_at: str,
    protection_state: str,
    source_metadata_json: str,
    keypair: SigningKeyPair,
    lock: CaseLifecycleLock,
    originating_exc: BaseException,
    quarantine_fn: Callable[..., Any] | None = None,
    failure_db_write_fn: Callable[..., Any] | None = None,
    pending_marker_write_fn: Callable[..., Any] | None = None,
    fsync_fn: Callable[[int], None] | None = None,
) -> None:
    """Execute strict pre-delegation `F-CP2` cleanup, quarantine, and failure recording.

    NEVER deletes non-empty partial staging data when quarantine or DB recording fails.
    """
    eid = config.evidence_id
    ev_dir = workspace.evidence_dir
    stg_name = staging_dir_name(eid)
    stg_path = ev_dir / stg_name
    failed_at = utc_now_iso()
    do_fsync = fsync_fn or os.fsync

    quarantined_relpath: str | None = None
    quarantine_succeeded = True
    quarantine_error: str | None = None
    retained_staging_relpath: str | None = None

    # 1. Inspect `.staging.<id>.e01/`: remove if empty, quarantine if non-empty (NEVER delete data!)
    stg_exists = False
    stg_is_empty = False
    if os.name == "posix":
        case_dir_fd = -1
        ev_fd = -1
        stg_fd = -1
        try:
            case_dir_fd, ev_fd, _, _ = open_evidence_dir_anchored_posix(ev_dir)
            try:
                stg_fd = os.open(
                    stg_name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=ev_fd,
                )
                stg_exists = True
                stg_is_empty = len([n for n in os.listdir(stg_fd) if n not in (".", "..")]) == 0
            except FileNotFoundError:
                stg_exists = False
            finally:
                if stg_fd >= 0:
                    os.close(stg_fd)
            if stg_exists and stg_is_empty:
                try:
                    os.rmdir(stg_name, dir_fd=ev_fd)
                    do_fsync(ev_fd)
                except OSError as rm_exc:
                    quarantine_succeeded = False
                    quarantine_error = f"{type(rm_exc).__name__}: {rm_exc}"
                    retained_staging_relpath = f"evidence/{stg_name}"
        except Exception as insp_exc:
            quarantine_succeeded = False
            quarantine_error = f"{type(insp_exc).__name__}: {insp_exc}"
            retained_staging_relpath = f"evidence/{stg_name}"
        finally:
            if ev_fd >= 0:
                os.close(ev_fd)
            if case_dir_fd >= 0:
                os.close(case_dir_fd)
    else:
        if stg_path.exists():
            stg_exists = True
            stg_is_empty = not any(stg_path.iterdir())
            if stg_is_empty:
                try:
                    stg_path.rmdir()
                except OSError as rm_exc:
                    quarantine_succeeded = False
                    quarantine_error = f"{type(rm_exc).__name__}: {rm_exc}"
                    retained_staging_relpath = f"evidence/{stg_name}"

    if stg_exists and not stg_is_empty:
        q_fn = quarantine_fn or quarantine_evidence_directory
        try:
            q_res = q_fn(
                ev_dir,
                eid,
                source_dirname=stg_name,
                lock=lock,
                fsync_fn=fsync_fn,
            )
            quarantined_relpath = (
                q_res.quarantined_relpath if hasattr(q_res, "quarantined_relpath") else str(q_res)
            )
        except Exception as q_exc:
            # NEVER delete non-empty `.staging.<id>.e01/`!
            quarantine_succeeded = False
            quarantine_error = f"{type(q_exc).__name__}: {q_exc}"
            retained_staging_relpath = f"evidence/{stg_name}"

    # 2. Record INCOMPLETE_FAILED + signed EVIDENCE_ACQUISITION_FAILED + Ed25519 checkpoint
    failure_reason = f"{type(originating_exc).__name__}: {originating_exc}"
    failure_details: dict[str, Any] = {
        "evidence_id": eid,
        "label": config.label,
        "source_path": source_path,
        "error_policy": config.error_policy,
        "protection_state": protection_state,
        "started_at": started_at,
        "failed_at": failed_at,
        "quarantine_succeeded": quarantine_succeeded,
        "quarantined_relpath": quarantined_relpath,
        "retained_staging_relpath": retained_staging_relpath,
        "quarantine_error": quarantine_error,
        "error": failure_reason,
    }

    def _default_db_failure_write() -> None:
        conn = _open_durable_wal_rw_sqlite(workspace.db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            container_rel = quarantined_relpath or retained_staging_relpath or ""
            image_path_val = container_rel
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state,
                    acquired_at, started_at, completed_at, acquisition_tool,
                    kernel_release, source_metadata_json, verified_at, verification_status,
                    image_format, container_relpath, compression_level,
                    segment_count, total_container_bytes, acquisition_tool_version,
                    error_policy, source_stream_sha256, source_stream_blake2b,
                    acquired_stream_sha256, acquired_stream_blake2b,
                    readable_extents_sha256, read_error_assurance,
                    bad_sector_count, bad_sector_ranges_json, e01_metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    config.label,
                    source_path,
                    image_path_val,
                    0,
                    "",
                    "",
                    config.acquisition_mode,
                    protection_state,
                    failed_at,
                    started_at,
                    failed_at,
                    ACQUISITION_ENGINE_NAME,
                    platform.release(),
                    source_metadata_json,
                    None,
                    "INCOMPLETE_FAILED",
                    "e01",
                    container_rel,
                    config.compression_level,
                    0,
                    0,
                    VESTARA_VERSION,
                    config.error_policy,
                    None,
                    None,
                    "",
                    "",
                    None,
                    "INCOMPLETE_OR_FAILED",
                    0,
                    "[]",
                    "{}",
                ),
            )
            chain = CustodyChain(conn)
            chain.append_entry(
                actor=config.actor,
                action=ACTION_FAILED,
                evidence_id=eid,
                details=failure_details,
                timestamp=failed_at,
            )
            chain.create_checkpoint(keypair, timestamp=failed_at)
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()

    try:
        if failure_db_write_fn is not None:
            failure_db_write_fn(failure_details)
        else:
            _default_db_failure_write()
    except Exception as db_exc:
        db_err_str = f"{type(db_exc).__name__}: {db_exc}"
        if not quarantine_succeeded:
            # Quarantine failed AND DB failed: NEVER delete staging dir; Source 4 + Source 7 recovers it.
            _emit_fcp2_stderr(
                "QUARANTINE_AND_DB_FAILED",
                {
                    "evidence_id": eid,
                    "retained_staging_relpath": retained_staging_relpath,
                    "originating_error": failure_reason,
                    "quarantine_error": quarantine_error,
                    "db_error": db_err_str,
                },
            )
            raise AcquisitionQuarantineError(
                f"F-CP2 quarantine failed ({quarantine_error}) AND failure DB write failed "
                f"({db_err_str}); non-empty staging directory preserved untouched at "
                f"{retained_staging_relpath!r} for 'vestara case recover'"
            ) from originating_exc

        # Quarantine succeeded (or staging was empty), DB failed -> NEVER undo quarantine!
        if quarantined_relpath is not None:
            pending_payload: dict[str, Any] = {
                "schema_version": 1,
                "marker_type": MARKER_TYPE_PENDING_DB_RECORD,
                "evidence_id": eid,
                "created_at_utc": failed_at,
                "state": "NOT_COMMITTED",
                "quarantined_relpath": quarantined_relpath,
                "quarantined_relpaths": [quarantined_relpath],
                "failure_action": ACTION_FAILED,
                "failure_reason": failure_reason,
                "db_error": db_err_str,
            }
            m_fn = pending_marker_write_fn or write_atomic_durable_marker
            try:
                m_fn(
                    ev_dir,
                    eid,
                    MARKER_TYPE_PENDING_DB_RECORD,
                    pending_payload,
                    fsync_fn=fsync_fn,
                )
            except Exception as marker_exc:
                # Dual failure (DB + pending marker): still NEVER undo quarantine!
                _emit_fcp2_stderr(
                    "DB_AND_PENDING_MARKER_FAILED",
                    {
                        "evidence_id": eid,
                        "quarantined_relpath": quarantined_relpath,
                        "originating_error": failure_reason,
                        "db_error": db_err_str,
                        "marker_error": f"{type(marker_exc).__name__}: {marker_exc}",
                    },
                )
                raise AcquisitionFailureRecordPendingError(
                    f"F-CP2 quarantined data to {quarantined_relpath!r} (preserved untouched), "
                    f"but both SQLite failure recording ({db_err_str}) and PENDING_DB_RECORD "
                    f"marker creation ({marker_exc}) failed; run 'vestara case recover'"
                ) from originating_exc

        raise AcquisitionFailureRecordPendingError(
            f"F-CP2 failure DB recording failed ({db_err_str}); partial evidence quarantined at "
            f"{quarantined_relpath!r} with durable PENDING_DB_RECORD marker for 'vestara case recover'"
        ) from originating_exc


# ---------------------------------------------------------------------------
# Main Production 13-Step E01 Acquisition Entrypoint
# ---------------------------------------------------------------------------


def acquire_e01_into_case(
    workspace: CaseWorkspace,
    source_path: str | os.PathLike[str],
    config: E01AcquisitionConfig,
    *,
    trust_store: TrustedKeyStore | None = None,
    _allow_unprivileged_userns_test_mode: bool = False,
    _python_src_override: str | os.PathLike[str] | None = None,
    _after_lock_before_gate2a_hook: Callable[[], None] | None = None,
    _after_step4_before_gate2b_hook: Callable[[Path], None] | None = None,
    _after_read_before_gate4_hook: Callable[[], None] | None = None,
    _after_step10_before_step11_hook: Callable[[Path], None] | None = None,
    _before_commit_delegation_hook: Callable[[Path], None] | None = None,
    _fcp2_quarantine_fn: Callable[..., Any] | None = None,
    _fcp2_failure_db_write_fn: Callable[..., Any] | None = None,
    _fcp2_pending_marker_write_fn: Callable[..., Any] | None = None,
    _commit_evidence_fn: Callable[..., CommitResult] | None = None,
    _verify_snapshot_fn: Callable[..., IsolatedVerificationResult] | None = None,
    _step11_during_worker_hook: Callable[[Path, Path, int], None] | None = None,
) -> E01AcquisitionResult:
    """Execute the complete 13-step production E01 forensic acquisition pipeline."""
    eid = validate_evidence_id(config.evidence_id)
    src_str = os.fspath(source_path)
    if not src_str or "\x00" in src_str:
        raise ValueError(f"Invalid source_path: {source_path!r}")

    # ------------------------------------------------------------------
    # Pre-Flight: Validate isolation policy & load hardened EWF C shim BEFORE Step 4
    # ------------------------------------------------------------------
    euid = os.geteuid() if hasattr(os, "geteuid") else -1
    resolve_isolation_mode(
        platform_name=sys.platform,
        euid=euid,
        allow_unprivileged_userns_test_mode=_allow_unprivileged_userns_test_mode,
    )
    allow_test_owner = _allow_unprivileged_userns_test_mode and (euid != 0)

    shim = load_ewf_shim(
        config.shim_path,
        expected_sha256=config.expected_shim_sha256,
        _allow_unprivileged_test_owner=allow_test_owner,
    )
    if not Path(config.launcher_path).is_file():
        raise FileNotFoundError(f"Sandbox launcher binary not found: {config.launcher_path}")

    kp = workspace.load_signing_keypair()
    case_meta = workspace.load_metadata()
    effective_trust_store = trust_store or TrustedKeyStore(workspace.private_key_store_dir)
    workspace.evidence_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Gate 1 (Pre-Lock, Steps 1–3): Open source fd once & run full preflight
    # ------------------------------------------------------------------
    is_dev_prefix = src_str.replace("\\", "/").startswith("/dev/")
    open_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    if not is_dev_prefix and hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW

    # On Linux block devices, prefer O_DIRECT so bad-sector subdivision operates at exact
    # logical-sector granularity (512B/4096B) instead of losing sibling healthy sectors in
    # a 4 KiB page-cache read fault. Falls back cleanly to buffered I/O if EINVAL/EOPNOTSUPP.
    direct_io_enabled = False
    o_direct = getattr(os, "O_DIRECT", 0)
    if is_dev_prefix and o_direct and hasattr(os, "preadv"):
        try:
            src_fd = os.open(src_str, open_flags | o_direct)
            direct_io_enabled = True
        except OSError as open_exc:
            if open_exc.errno in _O_DIRECT_UNSUPPORTED_ERRNOS:
                src_fd = os.open(src_str, open_flags)
            else:
                raise
    else:
        src_fd = os.open(src_str, open_flags)
    try:
        st0 = os.fstat(src_fd)
        is_blk_fd = stat_mod.S_ISBLK(st0.st_mode)
        block_kname: str | None = None
        canonical_src_path = src_str
        if is_blk_fd:
            maj0 = os.major(st0.st_rdev) if hasattr(os, "major") else 0
            min0 = os.minor(st0.st_rdev) if hasattr(os, "minor") else 0
            block_kname = _resolve_block_kname_from_major_minor(
                maj0, min0, src_str, sysfs_root=config.sysfs_root
            )
            canonical_src_path = f"/dev/{block_kname}"

        src_identity = capture_source_identity(
            src_fd,
            canonical_src_path,
            require_block_device=(is_dev_prefix or config.require_block_protection),
            allow_missing_diskseq=config.allow_degraded_no_diskseq,
        )
        is_block_source = (
            src_identity.is_block_device or is_dev_prefix or config.require_block_protection
        )
        if is_dev_prefix and not src_identity.is_block_device:
            raise ValueError(
                f"Refusing non-block-device source under /dev/: {src_str!r}"
            )

        sector_size = src_identity.logical_sector_size or 512
        if sector_size not in VALID_SECTOR_SIZES:
            raise ValueError(f"Unsupported logical_sector_size: {sector_size}")
        media_size_bytes = src_identity.size_bytes
        if media_size_bytes <= 0 or (media_size_bytes % sector_size) != 0:
            raise ValueError(
                f"Source media_size_bytes ({media_size_bytes}) must be a positive multiple of "
                f"sector_size ({sector_size})"
            )

        protection_status: DeviceProtectionStatus | None = None
        assurance_warnings: list[str] = []

        def _verify_source_protection_and_mounts() -> tuple[DeviceProtectionStatus | None, Any]:
            if not is_block_source:
                return None, None
            assert block_kname is not None
            prot = require_device_protected(
                f"/dev/{block_kname}",
                sysfs_root=config.sysfs_root,
                allow_standard_ro_fallback=config.allow_standard_ro_fallback,
            )
            holder_report = require_no_active_mounts_or_swap(
                f"/dev/{block_kname}",
                sysfs_root=config.sysfs_root,
                proc_mountinfo_path=config.proc_mountinfo_path,
                proc_swaps_path=config.proc_swaps_path,
            )
            return prot, holder_report

        def _verify_source_dest_collisions(holder_report: Any) -> None:
            if not is_block_source or holder_report is None:
                return
            require_no_source_destination_collision(
                holder_report,
                workspace.evidence_dir,
                sysfs_root=config.sysfs_root,
                proc_mountinfo_path=config.proc_mountinfo_path,
            )
            if (
                config.verify_scratch_dir is not None
                and config.verify_scratch_dir.resolve() != workspace.evidence_dir.resolve()
            ):
                require_no_source_destination_collision(
                    holder_report,
                    config.verify_scratch_dir,
                    sysfs_root=config.sysfs_root,
                    proc_mountinfo_path=config.proc_mountinfo_path,
                )

        if is_block_source:
            if block_kname is None:
                block_kname = _resolve_block_kname_from_major_minor(
                    src_identity.major,
                    src_identity.minor,
                    src_str,
                    sysfs_root=config.sysfs_root,
                )
            protection_status, holder_report_g1 = _verify_source_protection_and_mounts()
            _verify_source_dest_collisions(holder_report_g1)
            assert protection_status is not None
            protection_state = protection_status.protection_state_label
            if protection_status.is_fully_protected:
                source_protection_assurance = ASSURANCE_KERNEL_LATCHED_RO
                standard_ro_fallback_used = False
                continuous_kernel_write_block = True
            else:
                source_protection_assurance = ASSURANCE_DEGRADED_STANDARD_RO_FALLBACK
                standard_ro_fallback_used = True
                continuous_kernel_write_block = False
                assurance_warnings.append(DEGRADED_FALLBACK_WARNING)
                sys.stderr.write(f"[VESTARA-WARNING] {DEGRADED_FALLBACK_WARNING}\n")
                sys.stderr.flush()
        else:
            protection_state = "FILE_IMAGE_SOURCE"
            source_protection_assurance = ASSURANCE_FILE_IMAGE_NO_LOCK
            standard_ro_fallback_used = False
            continuous_kernel_write_block = False

        # Step 3: Destination + verification-scratch capacity accounting
        cap_res, scratch_same_fs = check_acquisition_and_scratch_capacity(
            evidence_dir=workspace.evidence_dir,
            verify_scratch_dir=config.verify_scratch_dir,
            media_size_bytes=media_size_bytes,
            max_segment_bytes=config.max_segment_bytes,
            bytes_per_sector=sector_size,
            error_policy=config.error_policy,
            max_error_ranges=config.max_error_ranges,
            allow_volatile_destination=config.allow_volatile_destination,
            scratch_margin_bytes=config.scratch_margin_bytes,
            proc_mountinfo_path=config.proc_mountinfo_path,
        )

        # ------------------------------------------------------------------
        # Acquire CaseLifecycleLock (held across Steps 4–13)
        # ------------------------------------------------------------------
        lock = CaseLifecycleLock(workspace.root_dir)
        lock.acquire(blocking=config.blocking_lock)
        try:
            if _after_lock_before_gate2a_hook is not None:
                _after_lock_before_gate2a_hook()

            # Gate 2a (Post-Lock, Pre-Step-4): Re-verify ALL source safety invariants
            # BEFORE writing Step 4 -> clean abort with zero DB/staging side effects!
            require_source_identity_unchanged(
                src_identity,
                src_fd,
                allow_missing_diskseq=config.allow_degraded_no_diskseq,
            )
            require_source_path_identity_unchanged(
                src_identity,
                allow_missing_diskseq=config.allow_degraded_no_diskseq,
            )
            _, holder_report_g2a = _verify_source_protection_and_mounts()
            _verify_source_dest_collisions(holder_report_g2a)

            # Reject any pre-existing disk artifacts for this evidence_id before Step 4
            existing_entries = list_evidence_dir_safe(workspace.evidence_dir) or []
            for entry_name in existing_entries:
                parsed = parse_evidence_dir_entry(entry_name)
                if parsed is not None and parsed[1] == eid:
                    raise FileExistsError(
                        f"Refusing acquisition for {eid!r}: pre-existing artifact "
                        f"'evidence/{entry_name}' already exists"
                    )

            started_at = utc_now_iso()
            stg_name = staging_dir_name(eid)
            stg_path = workspace.evidence_dir / stg_name

            pre_source_meta = {
                "source_identity_before": src_identity.to_dict(),
                "protection_status": protection_status.to_dict() if protection_status else None,
                "source_protection_assurance": source_protection_assurance,
                "standard_ro_fallback_used": standard_ro_fallback_used,
                "continuous_kernel_write_block_guaranteed": continuous_kernel_write_block,
                "assurance_warnings": list(assurance_warnings),
                "scratch_same_filesystem": scratch_same_fs,
            }
            pre_source_meta_json = json.dumps(pre_source_meta, sort_keys=True, separators=(",", ":"))

            # Step 4: Durable EVIDENCE_ACQUISITION_STARTED + Ed25519 checkpoint under lock
            record_acquisition_started(
                workspace.root_dir,
                eid,
                actor=config.actor,
                keypair=kp,
                details={
                    "label": config.label,
                    "source_path": src_str,
                    "staging_relpath": f"evidence/{stg_name}",
                    "image_format": "e01",
                    "acquisition_mode": config.acquisition_mode,
                    "protection_state": protection_state,
                    "source_protection_assurance": source_protection_assurance,
                    "standard_ro_fallback_used": standard_ro_fallback_used,
                    "continuous_kernel_write_block_guaranteed": continuous_kernel_write_block,
                    "error_policy": config.error_policy,
                    "compression_level": config.compression_level,
                    "max_segment_bytes": config.max_segment_bytes,
                    "kernel_release": platform.release(),
                },
                timestamp=started_at,
                lock=lock,
            )

            # ==================================================================
            # PRE-DELEGATION SCOPE: `e01_acquire.py` EXCLUSIVELY OWNS `F-CP2`
            # (Staging Creation + Steps 5–11 + Payload Assembly;
            #  EXITS COMPLETELY before Step 12 `commit_evidence_durable()`!)
            # ==================================================================
            writer: EwfWriter | None = None
            try:
                # Create 0o700 `.staging.<id>.e01/` atomically & fsync `evidence/`
                # strictly INSIDE the F-CP2-protected pre-delegation region.
                if os.name == "posix":
                    case_dir_fd, ev_fd, _, _ = open_evidence_dir_anchored_posix(
                        workspace.evidence_dir
                    )
                    try:
                        os.mkdir(stg_name, 0o700, dir_fd=ev_fd)
                        os.fsync(ev_fd)
                    finally:
                        os.close(ev_fd)
                        os.close(case_dir_fd)
                else:
                    os.mkdir(stg_path, 0o700)

                if _after_step4_before_gate2b_hook is not None:
                    _after_step4_before_gate2b_hook(stg_path)

                # Gate 2b (Pre-First-Read): Re-verify ALL source safety invariants
                # (identity, protection, mounts/swap, and source/destination collision)
                # immediately before reading sector 0.
                require_source_identity_unchanged(
                    src_identity,
                    src_fd,
                    allow_missing_diskseq=config.allow_degraded_no_diskseq,
                )
                _, holder_report_g2b = _verify_source_protection_and_mounts()
                _verify_source_dest_collisions(holder_report_g2b)

                comp_code = COMPRESSION_NAME_TO_CODE[config.compression_level]
                comp_flags = (
                    EWF_COMPRESS_FLAG_EMPTY_BLOCK
                    if config.empty_block_compression
                    else EWF_COMPRESS_FLAG_NONE
                )
                writer_cfg = EwfWriterConfig(
                    base_path=str(stg_path / eid),
                    media_size_bytes=media_size_bytes,
                    bytes_per_sector=sector_size,
                    sectors_per_chunk=REQUIRED_SECTORS_PER_CHUNK,
                    max_segment_bytes=config.max_segment_bytes,
                    compression_level=comp_code,
                    compression_flags=comp_flags,
                    ewf_format=EWF_FORMAT_ENCASE6,
                    max_error_ranges=config.max_error_ranges,
                    case_number=case_meta.case_id,
                    description=config.label,
                    examiner_name=config.actor,
                    evidence_number=eid,
                    notes=config.notes or None,
                    acquiry_date=started_at,
                    system_date=started_at,
                    acquiry_operating_system=f"Linux {platform.release()}",
                    acquiry_software_version=f"VESTARA {VESTARA_VERSION}",
                )
                writer = EwfWriter(shim, writer_cfg)
                hasher = AcquisitionStreamHasher(
                    media_size_bytes,
                    sector_size=sector_size,
                    max_error_ranges=config.max_error_ranges,
                )

                # Gate 3 (Periodic In-Flight Safety Checkpoints — identity, protection,
                # mounts/swap, AND source/destination collision at every checkpoint)
                def _gate3_in_flight_check(_cursor: int) -> None:
                    require_source_identity_unchanged(
                        src_identity,
                        src_fd,
                        allow_missing_diskseq=config.allow_degraded_no_diskseq,
                    )
                    _, holder_report_g3 = _verify_source_protection_and_mounts()
                    _verify_source_dest_collisions(holder_report_g3)

                direct_aligned_mv: memoryview | None = None
                if direct_io_enabled and is_block_source:
                    # Allocate a 4096-byte page-aligned bytearray slice (avoids mmap MAP_SHARED
                    # '/dev/zero (deleted)' entries in /proc/self/maps and mmap close BufferErrors).
                    _raw_dio_ba = bytearray(config.read_block_bytes + 4096)
                    _tmp_c = ctypes.c_char.from_buffer(_raw_dio_ba)
                    _dio_pad = (4096 - (ctypes.addressof(_tmp_c) % 4096)) % 4096
                    del _tmp_c
                    direct_aligned_mv = memoryview(_raw_dio_ba)[
                        _dio_pad : _dio_pad + config.read_block_bytes
                    ]

                def _pread_src(offset: int, length: int) -> bytes:
                    nonlocal direct_io_enabled
                    if direct_io_enabled and direct_aligned_mv is not None:
                        try:
                            n = os.preadv(src_fd, (direct_aligned_mv[:length],), offset)
                            return bytes(direct_aligned_mv[:n])
                        except OSError as dio_exc:
                            if (
                                dio_exc.errno in _O_DIRECT_UNSUPPORTED_ERRNOS
                                and fcntl is not None
                                and o_direct
                            ):
                                cur_fl = fcntl.fcntl(src_fd, fcntl.F_GETFL)
                                fcntl.fcntl(src_fd, fcntl.F_SETFL, cur_fl & ~o_direct)
                                direct_io_enabled = False
                            else:
                                raise
                    if hasattr(os, "pread"):
                        return os.pread(src_fd, length, offset)
                    os.lseek(src_fd, offset, os.SEEK_SET)
                    return os.read(src_fd, length)

                # Steps 5–8: Stream source -> EwfWriter + Pass-1 Four-Way Hasher
                hash_res, _written_bytes = stream_source_with_error_policy(
                    read_fn=_pread_src,
                    write_fn=writer.write_chunk,
                    hasher=hasher,
                    media_size_bytes=media_size_bytes,
                    sector_size=sector_size,
                    read_block_bytes=config.read_block_bytes,
                    error_policy=config.error_policy,
                    in_flight_check_interval_bytes=config.in_flight_check_interval_bytes,
                    in_flight_check_fn=_gate3_in_flight_check,
                )

                if _after_read_before_gate4_hook is not None:
                    _after_read_before_gate4_hook()

                # Gate 4 (Step 9 Post-Read Final Gate, BEFORE container finalization)
                id_ver_fd = require_source_identity_unchanged(
                    src_identity,
                    src_fd,
                    allow_missing_diskseq=config.allow_degraded_no_diskseq,
                )
                require_source_path_identity_unchanged(
                    src_identity,
                    allow_missing_diskseq=config.allow_degraded_no_diskseq,
                )
                _, holder_report_g4 = _verify_source_protection_and_mounts()
                _verify_source_dest_collisions(holder_report_g4)

                # Append coalesced error2 bad-sector ranges & finalize E01 container
                for bad_rng in hash_res.bad_sector_ranges:
                    writer.add_acquiry_error(bad_rng.start_sector, bad_rng.sector_count)
                fin_res: EwfFinalizeResult = writer.finalize_and_close(
                    hash_res.md5_hex,
                    hash_res.sha1_hex,
                )
                writer = None

                # Step 10: Contiguous EWF1 Segment Inventory + Barriers 1 & 2 + Physical Hashing
                seg_specs, seg_manifest, total_container_bytes = (
                    _inventory_fsync_and_hash_staging_segments(
                        workspace.evidence_dir,
                        eid,
                        verification_status=hash_res.verification_status,
                    )
                )

                if _after_step10_before_step11_hook is not None:
                    _after_step10_before_step11_hook(stg_path)

                # Step 11: Phase 4b Mechanism B Isolated Reconstructed-Stream + V1 Verification
                run_verify = _verify_snapshot_fn or verify_e01_snapshot_isolated
                step11_res = run_verify(
                    evidence_id=eid,
                    evidence_dir=stg_path,
                    segments=seg_manifest,
                    launcher_path=config.launcher_path,
                    shim_path=config.shim_path,
                    expected_launcher_sha256=config.expected_launcher_sha256,
                    expected_shim_sha256=config.expected_shim_sha256,
                    scratch_parent_dir=config.verify_scratch_dir or workspace.evidence_dir,
                    expected_media_size_bytes=media_size_bytes,
                    expected_acquired_sha256=hash_res.acquired_stream_sha256,
                    expected_acquired_blake2b=hash_res.acquired_stream_blake2b,
                    expected_md5_hex=hash_res.md5_hex,
                    expected_sha1_hex=hash_res.sha1_hex,
                    expected_bad_sector_ranges=hash_res.bad_sector_ranges,
                    compute_readable_extents_v1=True,
                    max_error_ranges=config.max_error_ranges,
                    rlimit_as_bytes=config.rlimit_as_bytes,
                    rlimit_cpu_seconds=config.rlimit_cpu_seconds,
                    timeout_seconds=config.verify_timeout_seconds,
                    max_stderr_bytes=config.max_stderr_bytes,
                    max_response_bytes=config.max_response_bytes,
                    scratch_margin_bytes=config.scratch_margin_bytes,
                    worker_uid=config.worker_uid,
                    worker_gid=config.worker_gid,
                    rehash_snapshot_post_parse=config.rehash_snapshot_post_parse,
                    _allow_unprivileged_userns_test_mode=_allow_unprivileged_userns_test_mode,
                    _python_src_override=_python_src_override,
                    _during_worker_hook=_step11_during_worker_hook,
                )

                if step11_res.concurrent_evidence_mutation_detected:
                    raise E01AcquisitionError(
                        f"Step 11 detected concurrent mutation on staging directory: "
                        f"{step11_res.concurrent_mutation_details}"
                    )
                if (
                    step11_res.media_size_bytes != media_size_bytes
                    or step11_res.total_bytes_read != media_size_bytes
                    or step11_res.computed_acquired_sha256 != hash_res.acquired_stream_sha256
                    or step11_res.computed_acquired_blake2b != hash_res.acquired_stream_blake2b
                    or step11_res.computed_md5_hex != hash_res.md5_hex
                    or step11_res.computed_sha1_hex != hash_res.sha1_hex
                    or tuple(step11_res.bad_sector_ranges) != hash_res.bad_sector_ranges
                    or step11_res.readable_extents_v1 is None
                ):
                    raise E01AcquisitionError(
                        "Step 11 isolated verification disagreed with Pass-1 acquisition stream"
                    )

                v1_digest = step11_res.readable_extents_v1.readable_extents_sha256
                completed_at = utc_now_iso()
                final_rel = f"evidence/{eid}.e01"

                # AC-9 persistent writer-only metadata
                e01_metadata_obj: dict[str, Any] = {
                    "acquisition_engine": ACQUISITION_ENGINE_NAME,
                    "acquisition_tool_version": VESTARA_VERSION,
                    "compression_flags": comp_flags,
                    "compression_flags_names": (
                        ["USE_EMPTY_BLOCK_COMPRESSION"] if config.empty_block_compression else []
                    ),
                    "compression_level": config.compression_level,
                    "compression_level_code": comp_code,
                    "configured_max_segment_bytes": config.max_segment_bytes,
                    "effective_libewf_max_segment_bytes": fin_res.effective_max_segment_bytes,
                    "error_policy": config.error_policy,
                    "ewf_format_code": EWF_FORMAT_ENCASE6,
                    "ewf_format_name": "encase6",
                    "libewf_version": shim.libewf_version,
                    "max_error_ranges_cap": config.max_error_ranges,
                    "stored_md5_hex": fin_res.stored_md5_hex,
                    "stored_sha1_hex": fin_res.stored_sha1_hex,
                    "step11_isolation_mode": step11_res.isolation_mode,
                    "step11_production_grade_immutability": step11_res.production_grade_immutability,
                }
                full_source_meta_obj = {
                    "source_identity_verification": id_ver_fd.to_dict(),
                    "protection_status": protection_status.to_dict() if protection_status else None,
                    "source_protection_assurance": source_protection_assurance,
                    "standard_ro_fallback_used": standard_ro_fallback_used,
                    "continuous_kernel_write_block_guaranteed": continuous_kernel_write_block,
                    "assurance_warnings": list(assurance_warnings),
                    "scratch_same_filesystem": scratch_same_fs,
                    "source_direct_io_used": direct_io_enabled,
                }
                bad_ranges_json = json.dumps(
                    [r.to_dict() for r in hash_res.bad_sector_ranges],
                    sort_keys=True,
                    separators=(",", ":"),
                )
                e01_meta_json = json.dumps(e01_metadata_obj, sort_keys=True, separators=(",", ":"))
                source_meta_json = json.dumps(
                    full_source_meta_obj, sort_keys=True, separators=(",", ":")
                )

                payload = EvidenceCommitPayload(
                    evidence_id=eid,
                    label=config.label,
                    source_path=src_str,
                    image_path=final_rel,
                    size_bytes=media_size_bytes,
                    sha256=hash_res.acquired_stream_sha256,
                    blake2b=hash_res.acquired_stream_blake2b,
                    acquisition_mode=config.acquisition_mode,
                    protection_state=protection_state,
                    acquired_at=completed_at,
                    started_at=started_at,
                    completed_at=completed_at,
                    acquisition_tool=ACQUISITION_ENGINE_NAME,
                    kernel_release=platform.release(),
                    source_metadata_json=source_meta_json,
                    verified_at=completed_at,
                    verification_status=hash_res.verification_status,
                    image_format="e01",
                    container_relpath=final_rel,
                    compression_level=config.compression_level,
                    segment_count=len(seg_specs),
                    total_container_bytes=total_container_bytes,
                    acquisition_tool_version=VESTARA_VERSION,
                    error_policy=config.error_policy,
                    source_stream_sha256=hash_res.source_stream_sha256,
                    source_stream_blake2b=hash_res.source_stream_blake2b,
                    acquired_stream_sha256=hash_res.acquired_stream_sha256,
                    acquired_stream_blake2b=hash_res.acquired_stream_blake2b,
                    readable_extents_sha256=v1_digest,
                    read_error_assurance=hash_res.read_error_assurance,
                    bad_sector_count=hash_res.bad_sector_count,
                    bad_sector_ranges_json=bad_ranges_json,
                    e01_metadata_json=e01_meta_json,
                    segments=seg_specs,
                    actor=config.actor,
                    custody_timestamp=completed_at,
                    extra_custody_details={
                        "label": config.label,
                        "source_path": src_str,
                        "acquisition_mode": config.acquisition_mode,
                        "protection_state": protection_state,
                        "source_protection_assurance": source_protection_assurance,
                        "standard_ro_fallback_used": standard_ro_fallback_used,
                        "continuous_kernel_write_block_guaranteed": continuous_kernel_write_block,
                        "assurance_warnings": list(assurance_warnings),
                        "e01_metadata": e01_metadata_obj,
                        "epistemic_scope_note": EPISTEMIC_CONTAINER_VERIFY_NOTE,
                    },
                )
            except BaseException as pre_del_exc:
                # Strict pre-delegation F-CP2 handler (NEVER invoked after commit_evidence_durable)
                if writer is not None:
                    try:
                        writer.abort_and_free()
                    except Exception:
                        pass
                _handle_fcp2_pre_delegation_failure(
                    workspace=workspace,
                    config=config,
                    source_path=src_str,
                    started_at=started_at,
                    protection_state=protection_state,
                    source_metadata_json=pre_source_meta_json,
                    keypair=kp,
                    lock=lock,
                    originating_exc=pre_del_exc,
                    quarantine_fn=_fcp2_quarantine_fn,
                    failure_db_write_fn=_fcp2_failure_db_write_fn,
                    pending_marker_write_fn=_fcp2_pending_marker_write_fn,
                )
                raise

            # ==================================================================
            # OWNERSHIP HANDOFF: `F-CP2` EXITED.
            # Phase 3c `commit_evidence_durable()` EXCLUSIVELY OWNS Steps 12–13!
            # Phase 4c MUST NOT touch staging/final/quarantine dirs or markers
            # from this point onward.
            # ==================================================================
            if _before_commit_delegation_hook is not None:
                _before_commit_delegation_hook(stg_path)

            run_commit = _commit_evidence_fn or commit_evidence_durable
            commit_res = run_commit(
                workspace.root_dir,
                payload,
                keypair=kp,
                trusted_key_store=effective_trust_store,
                lock=lock,
            )

            if commit_res.outcome == CommitOutcome.COMMITTED:
                ev_rec = workspace.get_evidence(eid)
                return E01AcquisitionResult(
                    evidence_record=ev_rec,
                    commit_result=commit_res,
                    step11_verification=step11_res,
                    source_identity_verification=id_ver_fd,
                    capacity_check=cap_res,
                    source_protection_assurance=source_protection_assurance,
                    standard_ro_fallback_used=standard_ro_fallback_used,
                    continuous_kernel_write_block_guaranteed=continuous_kernel_write_block,
                    assurance_warnings=tuple(assurance_warnings),
                )
            if commit_res.outcome == CommitOutcome.NOT_COMMITTED:
                raise AcquisitionNotCommittedError(commit_res)
            raise IndeterminateAcquisitionCommitError(commit_res)
        finally:
            lock.release()
    finally:
        try:
            os.close(src_fd)
        except OSError:
            pass
