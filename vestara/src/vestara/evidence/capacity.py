# SPDX-License-Identifier: GPL-3.0-or-later
"""Pre-acquisition E01 Conservative Capacity Estimate planner & descriptor-anchored
destination validation.

Implements Revision 2.4 Section 9.2 and Phase 3b Revision 4 contracts (R5, R6, R8,
R11, R12, R14) as a standalone pre-acquisition capacity layer.

Read-only imports (one-way acyclic DAG):
    - `AnchoredDestinationDir`, `MountInfoEntry`, `SourceDestinationCollisionError`,
      `SysfsInspectionError`, `find_mount_for_path`, `inspect_anchored_destination_dir`,
      `parse_mountinfo` from `vestara.evidence.source_safety`

Important non-claim:
    `R_free` is a Conservative Capacity Estimate for preflight planning, NOT a
    universal mathematical upper bound. `estimated_segment_count` (`N_seg_est`) is
    a conservative estimate, NOT an exact prediction of `libewf`'s runtime segment
    count. Runtime `ENOSPC` / `EROFS` detection and clean failure quarantine remain
    mandatory during actual acquisition.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Any, Callable

from vestara.evidence.source_safety import (
    AnchoredDestinationDir,
    MountInfoEntry,
    SourceDestinationCollisionError,
    SysfsInspectionError,
    find_mount_for_path,
    inspect_anchored_destination_dir,
    parse_mountinfo,
)

# ---------------------------------------------------------------------------
# Revision 2.4 Section 9.2 Constants & EWF1 error2 32-bit Boundary Constants
# ---------------------------------------------------------------------------

MIN_SEGMENT_BYTES = 1_048_576               # 1 MiB enforced minimum (Regime 2)
DEFAULT_SEGMENT_BYTES = 1_572_864_000       # 1,500 MiB default
VFAT_MAX_SEGMENT_BYTES = 4_294_967_295      # 4 GiB - 1 FAT32 file-size ceiling

DEFAULT_BYTES_PER_SECTOR = 512
DEFAULT_SECTORS_PER_CHUNK = 64              # 32,768 B calibrated chunk size
CALIBRATED_CHUNK_BYTES = DEFAULT_BYTES_PER_SECTOR * DEFAULT_SECTORS_PER_CHUNK
DEFAULT_MAX_ERROR_RANGES = 65_536

# Exact EWF1 32-bit error2 sector-index vs addressable-sector-count boundary (R5 & R11)
EWF1_ERROR2_MAX_SECTOR_INDEX = (1 << 32) - 1         # 4,294,967,295 (0xFFFFFFFF)
EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS = 1 << 32        # 4,294,967,296 (indices 0 .. 2^32 - 1)

# Six-term Conservative Capacity Estimate constants (Revision 2.4 Section 9.2)
CHUNK_OVERHEAD_BYTES = 64
SEGMENT_OVERHEAD_BYTES = 65_536
MIN_CHUNK_STRIDE_BYTES = 32_832             # 32,768 + 64 for calibrated chunk geometry
ERROR2_HEADER_BYTES = 4_096
ERROR2_PER_RANGE_BYTES = 16
MIN_FS_BLOCK_BYTES = 4_096
MAX_FS_BLOCK_BYTES = 1 << 30                # 1 GiB upper sanity bound for f_bsize
DB_BASE_RESERVE_BYTES = 134_217_728         # 128 MiB SQLite/WAL/checkpoint reserve
DB_PER_ERROR_RANGE_BYTES = 256
UINT64_MAX = (1 << 64) - 1

SUPPORTED_ERROR_POLICIES = frozenset({"abort", "zero-continue"})
VOLATILE_FS_TYPES = frozenset({"tmpfs", "ramfs", "overlay"})
COW_FS_TYPES = frozenset({"btrfs", "zfs"})
FAT32_FS_TYPES = frozenset({"vfat", "msdos", "fat"})
CALIBRATED_FS_TYPES = frozenset({"ext4"})

CAPACITY_CLASSIFICATION = "CONSERVATIVE_CAPACITY_ESTIMATE"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class CapacityPlanningError(ValueError):
    """Base error for invalid capacity planning inputs, statvfs anomalies, or boundary failures."""


class Ewf1Error2BoundaryError(CapacityPlanningError):
    """Raised when an error range or zero-continue medium exceeds EWF1 32-bit error2 indexing (R11)."""


class UnsupportedDestinationError(CapacityPlanningError):
    """Raised when destination is read-only, volatile (without opt-in), FAT32-incompatible, or unanchored."""


class InsufficientCapacityError(CapacityPlanningError):
    """Raised when available destination bytes are strictly less than `estimate.required_free_bytes`."""

    def __init__(
        self,
        message: str,
        *,
        estimate: CapacityEstimate,
        available_bytes: int,
    ) -> None:
        super().__init__(message)
        self.estimate = estimate
        self.available_bytes = available_bytes
        self.shortfall_bytes = estimate.required_free_bytes - available_bytes


# ---------------------------------------------------------------------------
# Strict Integer & Arithmetic Helpers
# ---------------------------------------------------------------------------


def _require_strict_int(value: Any, name: str) -> int:
    if type(value) is not int:
        raise CapacityPlanningError(
            f"{name} must be a strict integer (got {type(value).__name__}: {value!r})"
        )
    return value


def _ceil_div(numerator: int, denominator: int) -> int:
    return (numerator + denominator - 1) // denominator


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CapacityEstimateRequest:
    media_size_bytes: int
    max_segment_bytes: int = DEFAULT_SEGMENT_BYTES
    bytes_per_sector: int = DEFAULT_BYTES_PER_SECTOR
    sectors_per_chunk: int | None = None
    error_policy: str = "abort"
    max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES
    fs_block_size_bytes: int = MIN_FS_BLOCK_BYTES
    destination_fs_type: str | None = None


@dataclass(frozen=True)
class CapacityEstimate:
    classification: str
    media_size_bytes: int
    max_segment_bytes: int
    bytes_per_sector: int
    sectors_per_chunk: int
    chunk_size_bytes: int
    total_media_sectors: int
    error_policy: str
    max_error_ranges_cap: int
    fs_block_size_bytes: int
    destination_fs_type: str | None
    estimated_chunk_count: int
    min_chunks_per_segment: int
    estimated_segment_count: int
    bounded_error_ranges: int
    payload_bytes: int
    chunk_overhead_bytes: int
    segment_overhead_bytes: int
    error2_overhead_bytes: int
    fs_rounding_overhead_bytes: int
    db_wal_reserve_bytes: int
    required_free_bytes: int
    within_calibrated_envelope: bool
    envelope_warnings: tuple[str, ...]
    preflight_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "classification": self.classification,
            "media_size_bytes": self.media_size_bytes,
            "max_segment_bytes": self.max_segment_bytes,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_chunk": self.sectors_per_chunk,
            "chunk_size_bytes": self.chunk_size_bytes,
            "total_media_sectors": self.total_media_sectors,
            "error_policy": self.error_policy,
            "max_error_ranges_cap": self.max_error_ranges_cap,
            "fs_block_size_bytes": self.fs_block_size_bytes,
            "destination_fs_type": self.destination_fs_type,
            "estimated_chunk_count": self.estimated_chunk_count,
            "min_chunks_per_segment": self.min_chunks_per_segment,
            "estimated_segment_count": self.estimated_segment_count,
            "bounded_error_ranges": self.bounded_error_ranges,
            "payload_bytes": self.payload_bytes,
            "chunk_overhead_bytes": self.chunk_overhead_bytes,
            "segment_overhead_bytes": self.segment_overhead_bytes,
            "error2_overhead_bytes": self.error2_overhead_bytes,
            "fs_rounding_overhead_bytes": self.fs_rounding_overhead_bytes,
            "db_wal_reserve_bytes": self.db_wal_reserve_bytes,
            "required_free_bytes": self.required_free_bytes,
            "within_calibrated_envelope": self.within_calibrated_envelope,
            "envelope_warnings": list(self.envelope_warnings),
            "preflight_only": self.preflight_only,
        }


@dataclass(frozen=True)
class DestinationCapacityCheckResult:
    destination_path: str
    resolved_path: str
    fd_derived_path: str
    fs_type: str
    mount_id: int
    fs_block_size_bytes: int
    fs_fragment_size_bytes: int
    available_blocks: int
    total_blocks: int | None
    available_bytes: int
    is_read_only_mount: bool
    is_volatile_fs: bool
    estimate: CapacityEstimate
    sufficient_space: bool
    headroom_bytes: int
    anchored_destination: AnchoredDestinationDir
    preflight_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "destination_path": self.destination_path,
            "resolved_path": self.resolved_path,
            "fd_derived_path": self.fd_derived_path,
            "fs_type": self.fs_type,
            "mount_id": self.mount_id,
            "fs_block_size_bytes": self.fs_block_size_bytes,
            "fs_fragment_size_bytes": self.fs_fragment_size_bytes,
            "available_blocks": self.available_blocks,
            "total_blocks": self.total_blocks,
            "available_bytes": self.available_bytes,
            "is_read_only_mount": self.is_read_only_mount,
            "is_volatile_fs": self.is_volatile_fs,
            "estimate": self.estimate.to_dict(),
            "sufficient_space": self.sufficient_space,
            "headroom_bytes": self.headroom_bytes,
            "anchored_destination": self.anchored_destination.to_dict(),
            "preflight_only": self.preflight_only,
        }


# ---------------------------------------------------------------------------
# R5 & R11 — Exact EWF1 32-Bit error2 Sector-Index Boundary Enforcement
# ---------------------------------------------------------------------------


def validate_ewf1_error2_range(
    start_sector: int,
    sector_count: int,
    *,
    total_media_sectors: int | None = None,
) -> int:
    """Validate an EWF1 `error2` range using the inclusive final sector index (R5 & R11).

    Computes `last_sector = start_sector + sector_count - 1` and enforces:
        - `start_sector >= 0`, `sector_count >= 1` (strict `int`)
        - `total_media_sectors >= 1` (strict `int`) when supplied
        - `last_sector <= EWF1_ERROR2_MAX_SECTOR_INDEX` (`2^32 - 1`)
        - `last_sector < total_media_sectors` when `total_media_sectors` is supplied

    Returns the validated inclusive `last_sector` index.
    """
    start = _require_strict_int(start_sector, "start_sector")
    count = _require_strict_int(sector_count, "sector_count")
    if start < 0:
        raise CapacityPlanningError(f"start_sector must be >= 0 (got {start})")
    if count < 1:
        raise CapacityPlanningError(f"sector_count must be >= 1 (got {count})")

    total_sectors: int | None = None
    if total_media_sectors is not None:
        total_sectors = _require_strict_int(total_media_sectors, "total_media_sectors")
        if total_sectors < 1:
            raise CapacityPlanningError(
                f"total_media_sectors must be >= 1 when supplied (got {total_sectors})"
            )

    last_sector = start + count - 1
    if last_sector > EWF1_ERROR2_MAX_SECTOR_INDEX:
        raise Ewf1Error2BoundaryError(
            f"EWF1 error2 range [{start}..{last_sector}] (count={count}) exceeds "
            f"32-bit maximum representable sector index {EWF1_ERROR2_MAX_SECTOR_INDEX} (2^32 - 1)"
        )
    if total_sectors is not None and last_sector >= total_sectors:
        raise CapacityPlanningError(
            f"EWF1 error2 range [{start}..{last_sector}] exceeds media bounds "
            f"(total_media_sectors={total_sectors}, max valid index={total_sectors - 1})"
        )
    return last_sector


# ---------------------------------------------------------------------------
# R6 & R11 — Verbatim Revision 2.4 Six-Term Conservative Capacity Estimate
# ---------------------------------------------------------------------------


def estimate_e01_capacity(request: CapacityEstimateRequest) -> CapacityEstimate:
    """Compute the Revision 2.4 Section 9.2 six-term Conservative Capacity Estimate (R5, R6, R11)."""
    media_size = _require_strict_int(request.media_size_bytes, "media_size_bytes")
    max_segment = _require_strict_int(request.max_segment_bytes, "max_segment_bytes")
    bytes_per_sector = _require_strict_int(request.bytes_per_sector, "bytes_per_sector")
    max_error_ranges = _require_strict_int(request.max_error_ranges, "max_error_ranges")
    fs_block_size = _require_strict_int(request.fs_block_size_bytes, "fs_block_size_bytes")

    if media_size <= 0:
        raise CapacityPlanningError(f"media_size_bytes must be > 0 (got {media_size})")
    if max_segment < MIN_SEGMENT_BYTES:
        raise CapacityPlanningError(
            f"max_segment_bytes ({max_segment}) is below enforced minimum "
            f"{MIN_SEGMENT_BYTES} (1 MiB)"
        )
    if bytes_per_sector < 512 or not _is_power_of_two(bytes_per_sector):
        raise CapacityPlanningError(
            f"bytes_per_sector must be a power of two >= 512 (got {bytes_per_sector})"
        )
    if bytes_per_sector > CALIBRATED_CHUNK_BYTES or (CALIBRATED_CHUNK_BYTES % bytes_per_sector) != 0:
        raise CapacityPlanningError(
            f"bytes_per_sector ({bytes_per_sector}) is incompatible with the Revision 2.4 "
            f"32,768-byte chunk capacity model"
        )
    if request.sectors_per_chunk is None:
        sectors_per_chunk = CALIBRATED_CHUNK_BYTES // bytes_per_sector
    else:
        sectors_per_chunk = _require_strict_int(request.sectors_per_chunk, "sectors_per_chunk")
        if sectors_per_chunk < 1:
            raise CapacityPlanningError(
                f"sectors_per_chunk must be >= 1 (got {sectors_per_chunk})"
            )
    chunk_size_bytes = bytes_per_sector * sectors_per_chunk
    if chunk_size_bytes != CALIBRATED_CHUNK_BYTES:
        raise CapacityPlanningError(
            f"Unsupported chunk geometry: bytes_per_sector ({bytes_per_sector}) * "
            f"sectors_per_chunk ({sectors_per_chunk}) = {chunk_size_bytes} bytes; "
            f"the authorized Revision 2.4 capacity formula requires {CALIBRATED_CHUNK_BYTES}-byte "
            f"chunks (e.g. 512 B x 64 or 4,096 B x 8)."
        )
    if not isinstance(request.error_policy, str) or request.error_policy not in SUPPORTED_ERROR_POLICIES:
        raise CapacityPlanningError(
            f"Unsupported error_policy {request.error_policy!r}; "
            f"choose from {sorted(SUPPORTED_ERROR_POLICIES)}"
        )
    if max_error_ranges < 0:
        raise CapacityPlanningError(f"max_error_ranges must be >= 0 (got {max_error_ranges})")
    if fs_block_size <= 0 or fs_block_size > MAX_FS_BLOCK_BYTES:
        raise CapacityPlanningError(
            f"fs_block_size_bytes must be in [1, {MAX_FS_BLOCK_BYTES}] (got {fs_block_size})"
        )

    fs_type_norm: str | None = None
    if request.destination_fs_type is not None:
        if not isinstance(request.destination_fs_type, str) or not request.destination_fs_type.strip():
            raise CapacityPlanningError(
                f"Invalid destination_fs_type: {request.destination_fs_type!r}"
            )
        fs_type_norm = request.destination_fs_type.strip().lower()
        if fs_type_norm in FAT32_FS_TYPES and max_segment > VFAT_MAX_SEGMENT_BYTES:
            raise UnsupportedDestinationError(
                f"max_segment_bytes ({max_segment}) exceeds {fs_type_norm} file-size limit "
                f"{VFAT_MAX_SEGMENT_BYTES} (4 GiB - 1)"
            )

    total_sectors = _ceil_div(media_size, bytes_per_sector)
    last_media_sector = total_sectors - 1

    # R11 Hard Enforcement: reject zero-continue when final media sector index exceeds 2^32 - 1
    if (
        request.error_policy == "zero-continue"
        and last_media_sector > EWF1_ERROR2_MAX_SECTOR_INDEX
    ):
        raise Ewf1Error2BoundaryError(
            f"Cannot plan EWF1 zero-continue acquisition: media has {total_sectors} sectors "
            f"(bytes_per_sector={bytes_per_sector}, last_sector_index={last_media_sector}), "
            f"which exceeds the 32-bit EWF1 error2 maximum representable sector index "
            f"{EWF1_ERROR2_MAX_SECTOR_INDEX} (max {EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS} "
            f"addressable sectors = {EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS * bytes_per_sector} bytes "
            f"at {bytes_per_sector}-byte sectors)"
        )

    # Exact authorized Revision 2.4 Section 9.2 equations (32,768-byte chunks, 32,832-byte stride):
    # C = max(1, ceil(S / 32,768))
    estimated_chunk_count = max(1, _ceil_div(media_size, CALIBRATED_CHUNK_BYTES))
    # N_chunks_min(M) = max(1, floor((M - 65,536) / 32,832))
    min_chunks_per_segment = max(
        1, (max_segment - SEGMENT_OVERHEAD_BYTES) // MIN_CHUNK_STRIDE_BYTES
    )
    # N_seg_est = ceil(C / N_chunks_min(M)) + 1  (conservative estimate, NOT exact libewf count)
    estimated_segment_count = _ceil_div(estimated_chunk_count, min_chunks_per_segment) + 1

    # E_bound
    if request.error_policy == "abort":
        bounded_error_ranges = 0
    else:
        checkerboard_max = _ceil_div(total_sectors, 2)
        bounded_error_ranges = min(max_error_ranges, checkerboard_max)

    # Six-term Conservative Capacity Estimate (Revision 2.4 Section 9.2)
    payload_bytes = media_size
    chunk_overhead_bytes = estimated_chunk_count * CHUNK_OVERHEAD_BYTES
    segment_overhead_bytes = estimated_segment_count * SEGMENT_OVERHEAD_BYTES
    error2_overhead_bytes = (
        0
        if bounded_error_ranges == 0
        else ERROR2_HEADER_BYTES + (bounded_error_ranges * ERROR2_PER_RANGE_BYTES)
    )
    fs_rounding_overhead_bytes = (
        estimated_segment_count * max(fs_block_size, MIN_FS_BLOCK_BYTES) * 2
    )
    db_wal_reserve_bytes = DB_BASE_RESERVE_BYTES + (
        bounded_error_ranges * DB_PER_ERROR_RANGE_BYTES
    )

    required_free_bytes = (
        payload_bytes
        + chunk_overhead_bytes
        + segment_overhead_bytes
        + error2_overhead_bytes
        + fs_rounding_overhead_bytes
        + db_wal_reserve_bytes
    )

    # Operating-envelope classification & explicit warnings
    warnings: list[str] = []
    if bytes_per_sector != DEFAULT_BYTES_PER_SECTOR or sectors_per_chunk != DEFAULT_SECTORS_PER_CHUNK:
        warnings.append(
            f"NON_CALIBRATED_GEOMETRY: bytes_per_sector={bytes_per_sector}, "
            f"sectors_per_chunk={sectors_per_chunk} (calibrated envelope is 512 B x 64 = 32,768 B)"
        )
    if fs_type_norm is not None:
        if fs_type_norm in VOLATILE_FS_TYPES:
            warnings.append(
                f"VOLATILE_DESTINATION_OUT_OF_ENVELOPE: destination filesystem {fs_type_norm!r} "
                "is volatile (non-durable) and outside the calibrated operating envelope"
            )
        elif fs_type_norm in COW_FS_TYPES:
            warnings.append(
                f"COW_FILESYSTEM_OUT_OF_ENVELOPE: copy-on-write filesystem {fs_type_norm!r} "
                "may exhibit metadata amplification outside the calibrated ext4 envelope"
            )
        elif fs_type_norm not in CALIBRATED_FS_TYPES:
            warnings.append(
                f"NON_EXT4_UNCALIBRATED_FILESYSTEM: destination filesystem {fs_type_norm!r} "
                "relies on statvfs.f_bsize scaling and has not been empirically calibrated"
            )

    within_envelope = len(warnings) == 0

    return CapacityEstimate(
        classification=CAPACITY_CLASSIFICATION,
        media_size_bytes=media_size,
        max_segment_bytes=max_segment,
        bytes_per_sector=bytes_per_sector,
        sectors_per_chunk=sectors_per_chunk,
        chunk_size_bytes=chunk_size_bytes,
        total_media_sectors=total_sectors,
        error_policy=request.error_policy,
        max_error_ranges_cap=max_error_ranges,
        fs_block_size_bytes=fs_block_size,
        destination_fs_type=fs_type_norm,
        estimated_chunk_count=estimated_chunk_count,
        min_chunks_per_segment=min_chunks_per_segment,
        estimated_segment_count=estimated_segment_count,
        bounded_error_ranges=bounded_error_ranges,
        payload_bytes=payload_bytes,
        chunk_overhead_bytes=chunk_overhead_bytes,
        segment_overhead_bytes=segment_overhead_bytes,
        error2_overhead_bytes=error2_overhead_bytes,
        fs_rounding_overhead_bytes=fs_rounding_overhead_bytes,
        db_wal_reserve_bytes=db_wal_reserve_bytes,
        required_free_bytes=required_free_bytes,
        within_calibrated_envelope=within_envelope,
        envelope_warnings=tuple(warnings),
        preflight_only=True,
    )


# ---------------------------------------------------------------------------
# R8, R12 & R14 — Descriptor-Anchored Destination Capacity Validation
# ---------------------------------------------------------------------------


def _validate_statvfs(st: Any) -> tuple[int, int, int, int | None, int, bool]:
    """Strictly validate `statvfs` fields before any arithmetic (R8 + f_blocks clarification).

    Returns `(f_bsize, f_frsize, f_bavail, f_blocks, available_bytes, is_st_rdonly)`.
    """
    for attr in ("f_bsize", "f_frsize", "f_bavail"):
        if not hasattr(st, attr):
            raise CapacityPlanningError(f"statvfs object missing required attribute {attr!r}")

    f_bsize = _require_strict_int(st.f_bsize, "statvfs.f_bsize")
    f_frsize = _require_strict_int(st.f_frsize, "statvfs.f_frsize")
    f_bavail = _require_strict_int(st.f_bavail, "statvfs.f_bavail")

    if f_bsize <= 0 or f_bsize > MAX_FS_BLOCK_BYTES:
        raise CapacityPlanningError(
            f"Invalid statvfs.f_bsize={f_bsize} (must be in [1, {MAX_FS_BLOCK_BYTES}])"
        )
    if f_frsize <= 0 or f_frsize > MAX_FS_BLOCK_BYTES:
        raise CapacityPlanningError(
            f"Invalid statvfs.f_frsize={f_frsize} (must be in [1, {MAX_FS_BLOCK_BYTES}])"
        )
    if f_bavail < 0:
        raise CapacityPlanningError(f"Invalid negative statvfs.f_bavail={f_bavail}")

    f_blocks: int | None = None
    if hasattr(st, "f_blocks"):
        f_blocks = _require_strict_int(st.f_blocks, "statvfs.f_blocks")
        if f_blocks < 0:
            raise CapacityPlanningError(f"Invalid negative statvfs.f_blocks={f_blocks}")
        if f_bavail > f_blocks:
            raise CapacityPlanningError(
                f"Inconsistent statvfs values: f_bavail ({f_bavail}) > f_blocks ({f_blocks})"
            )

    available_bytes = f_bavail * f_frsize
    if available_bytes > UINT64_MAX:
        raise CapacityPlanningError(
            f"Available-space calculation overflow: f_bavail ({f_bavail}) * f_frsize ({f_frsize}) "
            f"= {available_bytes} exceeds UINT64_MAX ({UINT64_MAX})"
        )

    f_flag = getattr(st, "f_flag", 0)
    if not _is_strict_int_or_zero(f_flag):
        raise CapacityPlanningError(
            f"Invalid statvfs.f_flag: expected strict int, got {type(f_flag).__name__}"
        )
    st_rdonly = getattr(os, "ST_RDONLY", 1)
    is_st_rdonly = bool(f_flag & st_rdonly)
    return f_bsize, f_frsize, f_bavail, f_blocks, available_bytes, is_st_rdonly


def _is_strict_int_or_zero(val: Any) -> bool:
    return type(val) is int and val >= 0


def check_destination_capacity(
    destination_dir: str | Path,
    *,
    media_size_bytes: int,
    max_segment_bytes: int = DEFAULT_SEGMENT_BYTES,
    bytes_per_sector: int = DEFAULT_BYTES_PER_SECTOR,
    sectors_per_chunk: int | None = None,
    error_policy: str = "abort",
    max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES,
    allow_volatile_destination: bool = False,
    reject_symlink_destination: bool = True,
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
) -> DestinationCapacityCheckResult:
    """Anchor `destination_dir` to its opened descriptor (`STATX_MNT_ID`), validate mount &
    `statvfs`, and enforce the Revision 2.4 Conservative Capacity Estimate (R5, R6, R8, R11, R12, R14).

    Preflight observation only: does not guarantee against concurrent writes, quota
    exhaustion, or remounts occurring after this function returns.
    """
    try:
        anchored = inspect_anchored_destination_dir(
            destination_dir,
            proc_mountinfo_path=proc_mountinfo_path,
            reject_symlink_destination=reject_symlink_destination,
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
    except SourceDestinationCollisionError as exc:
        raise UnsupportedDestinationError(str(exc)) from exc

    f_bsize, f_frsize, f_bavail, f_blocks, available_bytes, is_st_rdonly = _validate_statvfs(
        anchored.statvfs_result
    )

    mount = anchored.mount
    fs_type = mount.fs_type.strip().lower()
    is_ro = is_st_rdonly or mount.is_read_only_for_destination
    if is_ro:
        raise UnsupportedDestinationError(
            f"Destination {str(destination_dir)!r} (mount_id={anchored.mount_id}, "
            f"mount_point={mount.mount_point!r}) is mounted read-only "
            f"(ST_RDONLY={is_st_rdonly}, vfs_ro={mount.is_vfs_ro}, super_ro={mount.is_super_ro})"
        )

    is_volatile = fs_type in VOLATILE_FS_TYPES
    if is_volatile and not allow_volatile_destination:
        raise UnsupportedDestinationError(
            f"Destination {str(destination_dir)!r} resides on volatile filesystem {fs_type!r} "
            f"(mount_id={anchored.mount_id}, mount_point={mount.mount_point!r}); "
            "volatile destinations are rejected by default."
        )

    estimate = estimate_e01_capacity(
        CapacityEstimateRequest(
            media_size_bytes=media_size_bytes,
            max_segment_bytes=max_segment_bytes,
            bytes_per_sector=bytes_per_sector,
            sectors_per_chunk=sectors_per_chunk,
            error_policy=error_policy,
            max_error_ranges=max_error_ranges,
            fs_block_size_bytes=f_bsize,
            destination_fs_type=fs_type,
        )
    )

    headroom = available_bytes - estimate.required_free_bytes
    if available_bytes < estimate.required_free_bytes:
        raise InsufficientCapacityError(
            f"Insufficient capacity on {str(destination_dir)!r} ({fs_type}, "
            f"mount_id={anchored.mount_id}): available={available_bytes} bytes < "
            f"conservative_required={estimate.required_free_bytes} bytes "
            f"(shortfall={estimate.required_free_bytes - available_bytes} bytes)",
            estimate=estimate,
            available_bytes=available_bytes,
        )

    return DestinationCapacityCheckResult(
        destination_path=anchored.requested_path,
        resolved_path=anchored.resolved_path,
        fd_derived_path=anchored.fd_derived_path,
        fs_type=fs_type,
        mount_id=anchored.mount_id,
        fs_block_size_bytes=f_bsize,
        fs_fragment_size_bytes=f_frsize,
        available_blocks=f_bavail,
        total_blocks=f_blocks,
        available_bytes=available_bytes,
        is_read_only_mount=False,
        is_volatile_fs=is_volatile,
        estimate=estimate,
        sufficient_space=True,
        headroom_bytes=headroom,
        anchored_destination=anchored,
        preflight_only=True,
    )


__all__ = [
    "CAPACITY_CLASSIFICATION",
    "CALIBRATED_CHUNK_BYTES",
    "CALIBRATED_FS_TYPES",
    "CHUNK_OVERHEAD_BYTES",
    "COW_FS_TYPES",
    "DB_BASE_RESERVE_BYTES",
    "DB_PER_ERROR_RANGE_BYTES",
    "DEFAULT_BYTES_PER_SECTOR",
    "DEFAULT_MAX_ERROR_RANGES",
    "DEFAULT_SECTORS_PER_CHUNK",
    "DEFAULT_SEGMENT_BYTES",
    "ERROR2_HEADER_BYTES",
    "ERROR2_PER_RANGE_BYTES",
    "EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS",
    "EWF1_ERROR2_MAX_SECTOR_INDEX",
    "FAT32_FS_TYPES",
    "MAX_FS_BLOCK_BYTES",
    "MIN_CHUNK_STRIDE_BYTES",
    "MIN_FS_BLOCK_BYTES",
    "MIN_SEGMENT_BYTES",
    "SEGMENT_OVERHEAD_BYTES",
    "SUPPORTED_ERROR_POLICIES",
    "UINT64_MAX",
    "VFAT_MAX_SEGMENT_BYTES",
    "VOLATILE_FS_TYPES",
    "AnchoredDestinationDir",
    "CapacityEstimate",
    "CapacityEstimateRequest",
    "CapacityPlanningError",
    "DestinationCapacityCheckResult",
    "Ewf1Error2BoundaryError",
    "InsufficientCapacityError",
    "MountInfoEntry",
    "SysfsInspectionError",
    "UnsupportedDestinationError",
    "check_destination_capacity",
    "estimate_e01_capacity",
    "find_mount_for_path",
    "parse_mountinfo",
    "validate_ewf1_error2_range",
]
