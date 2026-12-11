# SPDX-License-Identifier: GPL-3.0-or-later
"""Pre-acquisition source safety, device topology closure, mount/swap rejection,
descriptor-anchored destination verification, and source/destination collision checks.

Implements Revision 2.4 (Steps 1-3) and Phase 3b Revision 4 contracts (R1-R4, R7,
R10, R12-R15) as a standalone pre-acquisition safety layer with zero production
acquisition workflow coupling.

Read-only imports from existing modules:
    - `infer_parent_disk_name`, `normalise_block_name` from `vestara.evidence.protection`
"""

from __future__ import annotations

from collections import deque
import ctypes
from dataclasses import dataclass
import errno as errno_mod
from enum import Enum
import os
from pathlib import Path, PurePosixPath
import re
import stat as stat_mod
import struct
import sys
from typing import Any, Callable

from vestara.evidence.protection import infer_parent_disk_name, normalise_block_name

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows
    _fcntl = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Linux x86_64 block-device ioctl & statx constants
# ---------------------------------------------------------------------------

BLKGETSIZE64_IOCTL = 0x80081272  # _IOR(0x12, 114, uint64_t)
BLKSSZGET_IOCTL = 0x00001268     # _IO(0x12, 104) -> int (logical sector size)
BLKPBSZGET_IOCTL = 0x0000127B    # _IO(0x12, 123) -> unsigned int (physical sector size)
BLKGETDISKSEQ_IOCTL = 0x80081280  # _IOR(0x12, 128, uint64_t)

AT_EMPTY_PATH = 0x1000
STATX_BASIC_STATS = 0x000007FF
STATX_MNT_ID = 0x00001000

MAX_TOPOLOGY_TRAVERSAL_DEPTH = 32
MIN_LOGICAL_SECTOR_SIZE = 512
MAX_SECTOR_SIZE = 1024 * 1024  # 1 MiB upper sanity bound

_UNSUPPORTED_IOCTL_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno_mod, "ENOTTY", None),
        getattr(errno_mod, "EINVAL", None),
        getattr(errno_mod, "EOPNOTSUPP", None),
        getattr(errno_mod, "ENOSYS", None),
    )
    if code is not None
)

PSEUDO_FS_TYPES = frozenset(
    {
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "nsfs",
        "proc",
        "pstore",
        "ramfs",
        "rpc_pipefs",
        "securityfs",
        "sysfs",
        "tmpfs",
        "tracefs",
    }
)

SINGLE_DEVICE_BLOCK_FS_TYPES = frozenset(
    {
        "exfat",
        "ext2",
        "ext3",
        "ext4",
        "f2fs",
        "fat",
        "iso9660",
        "jfs",
        "minix",
        "msdos",
        "ntfs",
        "ntfs3",
        "reiserfs",
        "squashfs",
        "udf",
        "vfat",
        "xfs",
    }
)

_EXTERNAL_DEV_MOUNT_OPTION_KEYS = frozenset(
    {"logdev", "rtdev", "journal_path", "journal_dev"}
)

_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
_DEV_MAJOR_MINOR_RE = re.compile(r"^(\d+):(\d+)$")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SourceSafetyError(RuntimeError):
    """Base fail-closed exception for all pre-acquisition source safety violations."""


class SourceIdentityError(SourceSafetyError):
    """Raised on invalid source type, malformed/failed geometry, missing diskseq, or mismatch."""


class ActiveMountOrSwapError(SourceSafetyError):
    """Raised when an active mount or swap (partition/device or swapfile) conflicts with source."""


class SourceDestinationCollisionError(SourceSafetyError):
    """Raised when destination collides with source topology or cannot be reliably resolved."""


class SysfsInspectionError(SourceSafetyError):
    """Raised on corrupt/cyclic/escaping sysfs, depth overflow, or unreadable/malformed procfs."""


# ---------------------------------------------------------------------------
# Enums & Data Structures
# ---------------------------------------------------------------------------


class DiskSeqStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    UNSUPPORTED = "UNSUPPORTED"
    UNAVAILABLE = "UNAVAILABLE"


class GeometryStatus(str, Enum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    REGULAR_FILE = "REGULAR_FILE"
    UNAVAILABLE = "UNAVAILABLE"


class IdentityAssuranceLevel(str, Enum):
    FULL_BLOCK_IDENTITY = "FULL_BLOCK_IDENTITY"
    DEGRADED_NO_DISKSEQ = "DEGRADED_NO_DISKSEQ"
    REGULAR_FILE_IDENTITY = "REGULAR_FILE_IDENTITY"


class CollisionStatus(str, Enum):
    NO_COLLISION = "NO_COLLISION"
    COLLISION = "COLLISION"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class SourceIdentitySnapshot:
    source_path: str
    is_block_device: bool
    st_dev: int
    st_ino: int
    st_rdev: int
    major: int
    minor: int
    size_bytes: int
    logical_sector_size: int | None
    physical_sector_size: int | None
    geometry_status: GeometryStatus
    size_query_errno: int | None
    logical_sector_errno: int | None
    physical_sector_errno: int | None
    geometry_error: str | None
    diskseq: int | None
    diskseq_status: DiskSeqStatus
    diskseq_errno: int | None
    diskseq_error: str | None
    assurance_level: IdentityAssuranceLevel

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "is_block_device": self.is_block_device,
            "st_dev": self.st_dev,
            "st_ino": self.st_ino,
            "st_rdev": self.st_rdev,
            "major": self.major,
            "minor": self.minor,
            "size_bytes": self.size_bytes,
            "logical_sector_size": self.logical_sector_size,
            "physical_sector_size": self.physical_sector_size,
            "geometry_status": self.geometry_status.value,
            "size_query_errno": self.size_query_errno,
            "logical_sector_errno": self.logical_sector_errno,
            "physical_sector_errno": self.physical_sector_errno,
            "geometry_error": self.geometry_error,
            "diskseq": self.diskseq,
            "diskseq_status": self.diskseq_status.value,
            "diskseq_errno": self.diskseq_errno,
            "diskseq_error": self.diskseq_error,
            "assurance_level": self.assurance_level.value,
        }


@dataclass(frozen=True)
class SourceIdentityVerificationResult:
    matched: bool
    diskseq_verified: bool
    assurance_level: IdentityAssuranceLevel
    before: SourceIdentitySnapshot
    after: SourceIdentitySnapshot
    mismatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "diskseq_verified": self.diskseq_verified,
            "assurance_level": self.assurance_level.value,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class MountInfoEntry:
    mount_id: int
    parent_id: int
    major: int
    minor: int
    root: str
    mount_point: str
    vfs_options: tuple[str, ...]
    optional_fields: tuple[str, ...]
    fs_type: str
    mount_source: str
    super_options: tuple[str, ...]

    @property
    def is_vfs_ro(self) -> bool:
        return "ro" in self.vfs_options

    @property
    def is_super_ro(self) -> bool:
        return "ro" in self.super_options

    @property
    def is_read_write_for_source_safety(self) -> bool:
        return "rw" in self.vfs_options or "rw" in self.super_options

    @property
    def is_read_only_for_destination(self) -> bool:
        return self.is_vfs_ro or self.is_super_ro

    def to_dict(self) -> dict[str, Any]:
        return {
            "mount_id": self.mount_id,
            "parent_id": self.parent_id,
            "major": self.major,
            "minor": self.minor,
            "root": self.root,
            "mount_point": self.mount_point,
            "vfs_options": list(self.vfs_options),
            "optional_fields": list(self.optional_fields),
            "fs_type": self.fs_type,
            "mount_source": self.mount_source,
            "super_options": list(self.super_options),
            "is_vfs_ro": self.is_vfs_ro,
            "is_super_ro": self.is_super_ro,
            "is_read_write_for_source_safety": self.is_read_write_for_source_safety,
            "is_read_only_for_destination": self.is_read_only_for_destination,
        }


@dataclass(frozen=True)
class SwapEntry:
    raw_filename: str
    filename: str
    swap_type: str
    size_kb: int
    used_kb: int
    priority: int
    is_deleted: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_filename": self.raw_filename,
            "filename": self.filename,
            "swap_type": self.swap_type,
            "size_kb": self.size_kb,
            "used_kb": self.used_kb,
            "priority": self.priority,
            "is_deleted": self.is_deleted,
        }


@dataclass(frozen=True)
class TopologyNode:
    kname: str
    major: int
    minor: int
    relation: str
    hop_depth: int
    is_partition: bool

    @property
    def dev_key(self) -> tuple[int, int]:
        return (self.major, self.minor)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kname": self.kname,
            "major": self.major,
            "minor": self.minor,
            "relation": self.relation,
            "hop_depth": self.hop_depth,
            "is_partition": self.is_partition,
        }


@dataclass(frozen=True)
class MountConflict:
    device_kname: str
    major: int
    minor: int
    mount_id: int
    mount_source: str
    mount_point: str
    fs_type: str
    is_read_write: bool
    vfs_options: tuple[str, ...]
    super_options: tuple[str, ...]
    relation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_kname": self.device_kname,
            "major": self.major,
            "minor": self.minor,
            "mount_id": self.mount_id,
            "mount_source": self.mount_source,
            "mount_point": self.mount_point,
            "fs_type": self.fs_type,
            "is_read_write": self.is_read_write,
            "vfs_options": list(self.vfs_options),
            "super_options": list(self.super_options),
            "relation": self.relation,
        }


@dataclass(frozen=True)
class SwapConflict:
    device_kname: str
    major: int
    minor: int
    swap_filename: str
    swap_type: str
    relation: str
    backing_mount_point: str | None = None
    is_deleted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_kname": self.device_kname,
            "major": self.major,
            "minor": self.minor,
            "swap_filename": self.swap_filename,
            "swap_type": self.swap_type,
            "relation": self.relation,
            "backing_mount_point": self.backing_mount_point,
            "is_deleted": self.is_deleted,
        }


@dataclass(frozen=True)
class HolderGraphReport:
    target_kname: str
    target_major: int
    target_minor: int
    parent_disk: str
    closure_nodes: tuple[TopologyNode, ...]
    parent_physical_disks: tuple[tuple[str, int, int], ...]
    mount_and_swap_scope_nodes: tuple[tuple[str, int, int], ...]
    collision_scope_nodes: tuple[tuple[str, int, int], ...]
    holder_edges: tuple[tuple[str, str], ...]
    slave_edges: tuple[tuple[str, str], ...]
    parent_disk_edges: tuple[tuple[str, str], ...]
    mount_conflicts: tuple[MountConflict, ...]
    swap_conflicts: tuple[SwapConflict, ...]
    is_safe_for_acquisition: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_kname": self.target_kname,
            "target_major": self.target_major,
            "target_minor": self.target_minor,
            "parent_disk": self.parent_disk,
            "closure_nodes": [n.to_dict() for n in self.closure_nodes],
            "parent_physical_disks": [
                {"kname": k, "major": maj, "minor": mn}
                for k, maj, mn in self.parent_physical_disks
            ],
            "mount_and_swap_scope_nodes": [
                {"kname": k, "major": maj, "minor": mn}
                for k, maj, mn in self.mount_and_swap_scope_nodes
            ],
            "collision_scope_nodes": [
                {"kname": k, "major": maj, "minor": mn}
                for k, maj, mn in self.collision_scope_nodes
            ],
            "holder_edges": [list(e) for e in self.holder_edges],
            "slave_edges": [list(e) for e in self.slave_edges],
            "parent_disk_edges": [list(e) for e in self.parent_disk_edges],
            "mount_conflicts": [c.to_dict() for c in self.mount_conflicts],
            "swap_conflicts": [c.to_dict() for c in self.swap_conflicts],
            "is_safe_for_acquisition": self.is_safe_for_acquisition,
        }


@dataclass(frozen=True)
class AnchoredDestinationDir:
    """Result of descriptor-anchored destination inspection (R12 & R14).

    Explicitly separates:
        - Filesystem identity (`st_dev`: `dev_major`, `dev_minor`)
        - File/directory identity (`st_ino`)
        - Mount identity (`mount_id`, obtained via `STATX_MNT_ID` on the opened fd)

    Preflight observation only: detects directory/mount changes during validation,
    but cannot prevent concurrent writes, mount-namespace mutations, or remounts
    occurring after validation returns.
    """

    requested_path: str
    resolved_path: str
    fd_derived_path: str
    st_dev: int
    dev_major: int
    dev_minor: int
    st_ino: int
    mount_id: int
    mount: MountInfoEntry
    statvfs_result: Any | None = None
    preflight_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested_path": self.requested_path,
            "resolved_path": self.resolved_path,
            "fd_derived_path": self.fd_derived_path,
            "st_dev": self.st_dev,
            "dev_major": self.dev_major,
            "dev_minor": self.dev_minor,
            "st_ino": self.st_ino,
            "mount_id": self.mount_id,
            "mount": self.mount.to_dict(),
            "preflight_only": self.preflight_only,
        }


@dataclass(frozen=True)
class SourceDestinationCollisionReport:
    status: CollisionStatus
    complete_backing_enumeration: bool
    anchored_destination: AnchoredDestinationDir
    destination_backing_devices: tuple[tuple[str, int, int], ...]
    overlapping_devices: tuple[tuple[str, int, int], ...]
    inconclusive_reason: str | None = None

    @property
    def collision_detected(self) -> bool:
        return self.status == CollisionStatus.COLLISION

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "collision_detected": self.collision_detected,
            "complete_backing_enumeration": self.complete_backing_enumeration,
            "anchored_destination": self.anchored_destination.to_dict(),
            "destination_backing_devices": [
                {"kname": k, "major": maj, "minor": mn}
                for k, maj, mn in self.destination_backing_devices
            ],
            "overlapping_devices": [
                {"kname": k, "major": maj, "minor": mn}
                for k, maj, mn in self.overlapping_devices
            ],
            "inconclusive_reason": self.inconclusive_reason,
        }


# ---------------------------------------------------------------------------
# Internal helpers: dev_t, ioctl, statx(STATX_MNT_ID), octal unescaping
# ---------------------------------------------------------------------------


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def _default_dev_to_major_minor(dev: int) -> tuple[int, int]:
    if hasattr(os, "major") and hasattr(os, "minor"):
        return int(os.major(dev)), int(os.minor(dev))
    # Linux/POSIX fallback encoding for portable synthetic tests on Windows
    major = ((dev >> 8) & 0xFFF) | ((dev >> 32) & ~0xFFF)
    minor = (dev & 0xFF) | ((dev >> 12) & ~0xFF)
    return int(major), int(minor)


def encode_dev_major_minor(major: int, minor: int) -> int:
    """Encode `(major, minor)` into a Linux `dev_t` (using `os.makedev` when available)."""
    if hasattr(os, "makedev"):
        return int(os.makedev(major, minor))
    return (
        ((major & 0xFFF) << 8)
        | ((major & ~0xFFF) << 32)
        | (minor & 0xFF)
        | ((minor & ~0xFF) << 12)
    )


def unescape_proc_field(raw: str) -> str:
    """Decode Linux kernel `seq_path`/`show_mountinfo` octal escapes (e.g. `\\040`)."""

    def _repl(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 8))

    return _OCTAL_ESCAPE_RE.sub(_repl, raw)


def _default_ioctl_u64(fd: int, request: int) -> int:
    if _fcntl is None or sys.platform != "linux":
        raise OSError(errno_mod.ENOTTY, "Block ioctl not supported on this platform")
    buf = bytearray(8)
    _fcntl.ioctl(fd, request, buf, True)
    return int(struct.unpack("=Q", buf)[0])


def _default_ioctl_u32(fd: int, request: int) -> int:
    if _fcntl is None or sys.platform != "linux":
        raise OSError(errno_mod.ENOTTY, "Block ioctl not supported on this platform")
    buf = bytearray(4)
    _fcntl.ioctl(fd, request, buf, True)
    return int(struct.unpack("=I", buf)[0])


def _default_ioctl_dispatch(fd: int, request: int) -> int:
    if request in (BLKGETSIZE64_IOCTL, BLKGETDISKSEQ_IOCTL):
        return _default_ioctl_u64(fd, request)
    if request in (BLKSSZGET_IOCTL, BLKPBSZGET_IOCTL):
        return _default_ioctl_u32(fd, request)
    raise OSError(errno_mod.EINVAL, f"Unsupported ioctl request: {request:#x}")


class _StatxTimestamp(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_nsec", ctypes.c_uint32),
        ("__reserved", ctypes.c_int32),
    ]


class _Statx(ctypes.Structure):
    _fields_ = [
        ("stx_mask", ctypes.c_uint32),
        ("stx_blksize", ctypes.c_uint32),
        ("stx_attributes", ctypes.c_uint64),
        ("stx_nlink", ctypes.c_uint32),
        ("stx_uid", ctypes.c_uint32),
        ("stx_gid", ctypes.c_uint32),
        ("stx_mode", ctypes.c_uint16),
        ("__spare0", ctypes.c_uint16),
        ("stx_ino", ctypes.c_uint64),
        ("stx_size", ctypes.c_uint64),
        ("stx_blocks", ctypes.c_uint64),
        ("stx_attributes_mask", ctypes.c_uint64),
        ("stx_atime", _StatxTimestamp),
        ("stx_btime", _StatxTimestamp),
        ("stx_ctime", _StatxTimestamp),
        ("stx_mtime", _StatxTimestamp),
        ("stx_rdev_major", ctypes.c_uint32),
        ("stx_rdev_minor", ctypes.c_uint32),
        ("stx_dev_major", ctypes.c_uint32),
        ("stx_dev_minor", ctypes.c_uint32),
        ("stx_mnt_id", ctypes.c_uint64),
        ("stx_dio_mem_align", ctypes.c_uint32),
        ("stx_dio_offset_align", ctypes.c_uint32),
        ("stx_subvol", ctypes.c_uint64),
        ("stx_atomic_write_unit_min", ctypes.c_uint32),
        ("stx_atomic_write_unit_max", ctypes.c_uint32),
        ("stx_atomic_write_unit_max_opt", ctypes.c_uint32),
        ("__spare2", ctypes.c_uint32),
        ("__spare3", ctypes.c_uint64 * 9),
    ]


assert ctypes.sizeof(_Statx) == 256, f"Unexpected struct statx size: {ctypes.sizeof(_Statx)}"

_LIBC_STATX: Any = None


def query_fd_mount_id_linux(dir_fd: int) -> tuple[int, int, int, int]:
    """Query `(mount_id, dev_major, dev_minor, st_ino)` directly from `dir_fd` via Linux `statx(STATX_MNT_ID)`.

    Raises `OSError` if `statx` fails or if the kernel does not populate `STATX_MNT_ID`.
    """
    global _LIBC_STATX
    if sys.platform != "linux":
        raise OSError(errno_mod.ENOSYS, "statx(STATX_MNT_ID) is only available on Linux")
    if _LIBC_STATX is None:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.statx.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_uint,
            ctypes.POINTER(_Statx),
        ]
        libc.statx.restype = ctypes.c_int
        _LIBC_STATX = libc.statx

    stx = _Statx()
    rc = _LIBC_STATX(
        int(dir_fd),
        b"",
        AT_EMPTY_PATH,
        STATX_BASIC_STATS | STATX_MNT_ID,
        ctypes.byref(stx),
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"statx(STATX_MNT_ID) failed on fd {dir_fd}: {os.strerror(err)}")
    if (stx.stx_mask & STATX_MNT_ID) == 0:
        raise OSError(
            errno_mod.EOPNOTSUPP,
            f"Kernel did not populate STATX_MNT_ID for fd {dir_fd} (stx_mask={stx.stx_mask:#x})",
        )
    return (
        int(stx.stx_mnt_id),
        int(stx.stx_dev_major),
        int(stx.stx_dev_minor),
        int(stx.stx_ino),
    )


def _normalize_posix_path(path_str: str) -> str:
    if not path_str:
        return ""
    if not path_str.startswith("/"):
        return path_str
    parts: list[str] = []
    for part in path_str.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/" + "/".join(parts)


def _is_path_within_mount(target_path: str, mount_point: str) -> bool:
    """Return True iff `target_path` lies at or beneath `mount_point` on a component boundary."""
    t_norm = _normalize_posix_path(target_path)
    m_norm = _normalize_posix_path(mount_point)
    if not t_norm.startswith("/") or not m_norm.startswith("/"):
        return False
    if m_norm == "/":
        return True
    return t_norm == m_norm or t_norm.startswith(m_norm + "/")


# ---------------------------------------------------------------------------
# R1 — Descriptor-Bound Source Identity, Geometry & Reopen Path Verification
# ---------------------------------------------------------------------------


def _validate_sector_size(value: Any, *, name: str, min_value: int) -> int:
    if not _is_strict_int(value):
        raise SourceIdentityError(f"Malformed {name}: expected strict int, got {type(value).__name__}")
    if value < min_value or value > MAX_SECTOR_SIZE or not _is_power_of_two(value):
        raise SourceIdentityError(
            f"Malformed {name}: {value!r} (must be a power of two in [{min_value}, {MAX_SECTOR_SIZE}])"
        )
    return value


def capture_source_identity(
    fd: int,
    source_path: str | Path,
    *,
    require_block_device: bool = True,
    allow_missing_diskseq: bool = False,
    ioctl_fn: Callable[[int, int], int] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> SourceIdentitySnapshot:
    """Capture descriptor-bound identity and geometry for an open source descriptor (R1)."""
    if not _is_strict_int(fd) or fd < 0:
        raise SourceIdentityError(f"Invalid file descriptor: {fd!r}")

    stat_call = fstat_fn or os.fstat
    try:
        st = stat_call(fd)
    except OSError as exc:
        raise SourceIdentityError(f"fstat() failed on source descriptor {fd}: {exc}") from exc

    mode = int(st.st_mode)
    is_blk = stat_mod.S_ISBLK(mode)
    is_reg = stat_mod.S_ISREG(mode)
    if not is_blk and not is_reg:
        raise SourceIdentityError(
            f"Unsupported source file type for {str(source_path)!r} (mode={oct(mode)}); "
            "expected block device or regular file."
        )
    if require_block_device and not is_blk:
        raise SourceIdentityError(
            f"Source {str(source_path)!r} is not a block device (require_block_device=True)."
        )

    dev_mapper = dev_to_major_minor_fn or _default_dev_to_major_minor
    st_rdev = int(getattr(st, "st_rdev", 0))
    major, minor = dev_mapper(st_rdev) if is_blk else (0, 0)
    ioctl_call = ioctl_fn or _default_ioctl_dispatch

    if not is_blk:
        # Regular file path (only allowed when require_block_device=False)
        size_bytes = int(st.st_size)
        if size_bytes < 0:
            raise SourceIdentityError(f"Invalid regular-file size: {size_bytes}")
        diskseq_status = DiskSeqStatus.UNSUPPORTED
        diskseq_errno: int | None = getattr(errno_mod, "ENOTTY", 25)
        diskseq_error: str | None = "BLKGETDISKSEQ is unsupported on regular files"
        # Exercise real ioctl_fn when explicitly provided or on Linux to record actual errno
        if ioctl_fn is not None or sys.platform == "linux":
            try:
                _ = ioctl_call(fd, BLKGETDISKSEQ_IOCTL)
                # Regular file unexpectedly returned a diskseq: refuse silently trusting it
                diskseq_status = DiskSeqStatus.UNSUPPORTED
            except OSError as exc:
                code = exc.errno if exc.errno is not None else getattr(errno_mod, "ENOTTY", 25)
                diskseq_errno = int(code)
                diskseq_error = str(exc)
                diskseq_status = (
                    DiskSeqStatus.UNSUPPORTED
                    if code in _UNSUPPORTED_IOCTL_ERRNOS
                    else DiskSeqStatus.UNAVAILABLE
                )
        return SourceIdentitySnapshot(
            source_path=str(source_path),
            is_block_device=False,
            st_dev=int(st.st_dev),
            st_ino=int(st.st_ino),
            st_rdev=st_rdev,
            major=0,
            minor=0,
            size_bytes=size_bytes,
            logical_sector_size=None,
            physical_sector_size=None,
            geometry_status=GeometryStatus.REGULAR_FILE,
            size_query_errno=None,
            logical_sector_errno=None,
            physical_sector_errno=None,
            geometry_error=None,
            diskseq=None,
            diskseq_status=diskseq_status,
            diskseq_errno=diskseq_errno,
            diskseq_error=diskseq_error,
            assurance_level=IdentityAssuranceLevel.REGULAR_FILE_IDENTITY,
        )

    # Block device mandatory geometry: BLKGETSIZE64 & BLKSSZGET
    try:
        raw_size = ioctl_call(fd, BLKGETSIZE64_IOCTL)
    except OSError as exc:
        raise SourceIdentityError(
            f"BLKGETSIZE64 failed on {str(source_path)!r} (errno={exc.errno}): {exc}"
        ) from exc
    if not _is_strict_int(raw_size) or raw_size <= 0:
        raise SourceIdentityError(
            f"BLKGETSIZE64 returned invalid media size {raw_size!r} on {str(source_path)!r}"
        )

    try:
        raw_lss = ioctl_call(fd, BLKSSZGET_IOCTL)
    except OSError as exc:
        raise SourceIdentityError(
            f"BLKSSZGET failed on {str(source_path)!r} (errno={exc.errno}): {exc}"
        ) from exc
    logical_sector_size = _validate_sector_size(
        raw_lss, name="logical_sector_size (BLKSSZGET)", min_value=MIN_LOGICAL_SECTOR_SIZE
    )

    # Optional physical sector size: BLKPBSZGET
    # Unsupported/unavailable OSError -> PARTIAL; succeeded-but-malformed -> SourceIdentityError!
    physical_sector_size: int | None = None
    physical_sector_errno: int | None = None
    geometry_error: str | None = None
    geometry_status = GeometryStatus.COMPLETE
    try:
        raw_pss = ioctl_call(fd, BLKPBSZGET_IOCTL)
    except OSError as exc:
        physical_sector_errno = int(exc.errno) if exc.errno is not None else 0
        geometry_error = f"BLKPBSZGET failed (errno={physical_sector_errno}): {exc}"
        geometry_status = GeometryStatus.PARTIAL
    else:
        physical_sector_size = _validate_sector_size(
            raw_pss,
            name="physical_sector_size (BLKPBSZGET)",
            min_value=logical_sector_size,
        )

    # Disk sequence number: BLKGETDISKSEQ
    diskseq: int | None = None
    diskseq_errno = None
    diskseq_error = None
    try:
        raw_seq = ioctl_call(fd, BLKGETDISKSEQ_IOCTL)
    except OSError as exc:
        code = int(exc.errno) if exc.errno is not None else 0
        diskseq_errno = code
        diskseq_error = str(exc)
        diskseq_status = (
            DiskSeqStatus.UNSUPPORTED
            if code in _UNSUPPORTED_IOCTL_ERRNOS
            else DiskSeqStatus.UNAVAILABLE
        )
    else:
        if not _is_strict_int(raw_seq) or raw_seq < 1:
            raise SourceIdentityError(
                f"BLKGETDISKSEQ returned malformed diskseq value {raw_seq!r} on {str(source_path)!r}"
            )
        diskseq = raw_seq
        diskseq_status = DiskSeqStatus.AVAILABLE

    if diskseq_status != DiskSeqStatus.AVAILABLE:
        if not allow_missing_diskseq:
            raise SourceIdentityError(
                f"BLKGETDISKSEQ failed closed on block device {str(source_path)!r}: "
                f"status={diskseq_status.value}, errno={diskseq_errno}, error={diskseq_error}"
            )
        assurance = IdentityAssuranceLevel.DEGRADED_NO_DISKSEQ
    else:
        assurance = IdentityAssuranceLevel.FULL_BLOCK_IDENTITY

    return SourceIdentitySnapshot(
        source_path=str(source_path),
        is_block_device=True,
        st_dev=int(st.st_dev),
        st_ino=int(st.st_ino),
        st_rdev=st_rdev,
        major=major,
        minor=minor,
        size_bytes=raw_size,
        logical_sector_size=logical_sector_size,
        physical_sector_size=physical_sector_size,
        geometry_status=geometry_status,
        size_query_errno=None,
        logical_sector_errno=None,
        physical_sector_errno=physical_sector_errno,
        geometry_error=geometry_error,
        diskseq=diskseq,
        diskseq_status=diskseq_status,
        diskseq_errno=diskseq_errno,
        diskseq_error=diskseq_error,
        assurance_level=assurance,
    )


def _compare_identity_snapshots(
    before: SourceIdentitySnapshot,
    after: SourceIdentitySnapshot,
) -> SourceIdentityVerificationResult:
    mismatches: list[str] = []

    if before.is_block_device != after.is_block_device:
        mismatches.append(
            f"is_block_device changed: {before.is_block_device} -> {after.is_block_device}"
        )

    if before.is_block_device:
        if before.st_rdev != after.st_rdev:
            mismatches.append(
                f"st_rdev changed: {before.st_rdev} ({before.major}:{before.minor}) -> "
                f"{after.st_rdev} ({after.major}:{after.minor})"
            )
    else:
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            mismatches.append(
                f"regular-file (st_dev, st_ino) changed: "
                f"({before.st_dev}, {before.st_ino}) -> ({after.st_dev}, {after.st_ino})"
            )

    if before.size_bytes != after.size_bytes:
        mismatches.append(f"size_bytes changed: {before.size_bytes} -> {after.size_bytes}")
    if before.logical_sector_size != after.logical_sector_size:
        mismatches.append(
            f"logical_sector_size changed: {before.logical_sector_size} -> {after.logical_sector_size}"
        )
    if before.physical_sector_size != after.physical_sector_size:
        mismatches.append(
            f"physical_sector_size changed: {before.physical_sector_size} -> {after.physical_sector_size}"
        )

    diskseq_verified = False
    if before.diskseq_status == DiskSeqStatus.AVAILABLE:
        if after.diskseq_status != DiskSeqStatus.AVAILABLE:
            mismatches.append(
                f"diskseq_status downgraded: AVAILABLE (diskseq={before.diskseq}) -> "
                f"{after.diskseq_status.value}"
            )
        elif before.diskseq != after.diskseq:
            mismatches.append(f"diskseq changed: {before.diskseq} -> {after.diskseq}")
        else:
            diskseq_verified = True
    # When before.diskseq_status is UNSUPPORTED/UNAVAILABLE (only reachable via explicit
    # allow_missing_diskseq=True), there is no baseline diskseq to verify against:
    # diskseq_verified remains False and assurance_level remains DEGRADED_NO_DISKSEQ
    # even if after.diskseq_status becomes AVAILABLE, while `matched` reflects whether
    # all checkable fields remained consistent.

    if not before.is_block_device and not after.is_block_device:
        assurance = IdentityAssuranceLevel.REGULAR_FILE_IDENTITY
    elif diskseq_verified and not mismatches:
        assurance = IdentityAssuranceLevel.FULL_BLOCK_IDENTITY
    else:
        assurance = IdentityAssuranceLevel.DEGRADED_NO_DISKSEQ

    return SourceIdentityVerificationResult(
        matched=(len(mismatches) == 0),
        diskseq_verified=diskseq_verified,
        assurance_level=assurance,
        before=before,
        after=after,
        mismatches=tuple(mismatches),
    )


def verify_source_identity_unchanged(
    before: SourceIdentitySnapshot,
    fd: int,
    *,
    allow_missing_diskseq: bool = False,
    ioctl_fn: Callable[[int, int], int] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> SourceIdentityVerificationResult:
    """Re-capture source identity on an open descriptor `fd` and compare against `before`."""
    after = capture_source_identity(
        fd,
        before.source_path,
        require_block_device=before.is_block_device,
        allow_missing_diskseq=allow_missing_diskseq or (
            before.diskseq_status != DiskSeqStatus.AVAILABLE
        ),
        ioctl_fn=ioctl_fn,
        fstat_fn=fstat_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )
    return _compare_identity_snapshots(before, after)


def require_source_identity_unchanged(
    before: SourceIdentitySnapshot,
    fd: int,
    *,
    allow_missing_diskseq: bool = False,
    ioctl_fn: Callable[[int, int], int] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> SourceIdentityVerificationResult:
    """Verify descriptor identity unchanged, raising `SourceIdentityError` on mismatch or missing diskseq."""
    result = verify_source_identity_unchanged(
        before,
        fd,
        allow_missing_diskseq=allow_missing_diskseq,
        ioctl_fn=ioctl_fn,
        fstat_fn=fstat_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )
    if not result.matched:
        raise SourceIdentityError(
            f"Source identity changed for {before.source_path!r}: {'; '.join(result.mismatches)}"
        )
    if before.is_block_device and not allow_missing_diskseq and not result.diskseq_verified:
        raise SourceIdentityError(
            f"Block-device diskseq verification was not achieved for {before.source_path!r} "
            f"(assurance_level={result.assurance_level.value})"
        )
    return result


def verify_source_path_identity_unchanged(
    before: SourceIdentitySnapshot,
    source_path: str | Path | None = None,
    *,
    allow_missing_diskseq: bool = False,
    open_fn: Callable[[str, int], int] | None = None,
    close_fn: Callable[[int], None] | None = None,
    ioctl_fn: Callable[[int, int], int] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> SourceIdentityVerificationResult:
    """Reopen `source_path` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`) and compare full identity against `before`.

    Detects `/dev/<name>` node replacement, hot-unplug/replug, or geometry change even while
    the original descriptor remains open (R1 clarification).
    """
    target_path = str(source_path if source_path is not None else before.source_path)
    flags = os.O_RDONLY
    for flag_name in ("O_NOFOLLOW", "O_CLOEXEC"):
        flags |= getattr(os, flag_name, 0)

    opener = open_fn or os.open
    closer = close_fn or os.close
    try:
        reopened_fd = opener(target_path, flags)
    except OSError as exc:
        raise SourceIdentityError(
            f"Failed to reopen source path {target_path!r} for identity verification: {exc}"
        ) from exc

    try:
        after = capture_source_identity(
            reopened_fd,
            target_path,
            require_block_device=before.is_block_device,
            allow_missing_diskseq=allow_missing_diskseq or (
                before.diskseq_status != DiskSeqStatus.AVAILABLE
            ),
            ioctl_fn=ioctl_fn,
            fstat_fn=fstat_fn,
            dev_to_major_minor_fn=dev_to_major_minor_fn,
        )
    finally:
        closer(reopened_fd)

    return _compare_identity_snapshots(before, after)


def require_source_path_identity_unchanged(
    before: SourceIdentitySnapshot,
    source_path: str | Path | None = None,
    *,
    allow_missing_diskseq: bool = False,
    open_fn: Callable[[str, int], int] | None = None,
    close_fn: Callable[[int], None] | None = None,
    ioctl_fn: Callable[[int, int], int] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> SourceIdentityVerificationResult:
    """Reopen `source_path` and fail closed (`SourceIdentityError`) on any replacement or mismatch."""
    result = verify_source_path_identity_unchanged(
        before,
        source_path=source_path,
        allow_missing_diskseq=allow_missing_diskseq,
        open_fn=open_fn,
        close_fn=close_fn,
        ioctl_fn=ioctl_fn,
        fstat_fn=fstat_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )
    if not result.matched:
        raise SourceIdentityError(
            f"Reopened source path {before.source_path!r} identity mismatch: "
            f"{'; '.join(result.mismatches)}"
        )
    if before.is_block_device and not allow_missing_diskseq and not result.diskseq_verified:
        raise SourceIdentityError(
            f"Reopened block-device diskseq verification not achieved for {before.source_path!r} "
            f"(assurance_level={result.assurance_level.value})"
        )
    return result


# ---------------------------------------------------------------------------
# R3 — MountInfo Parsing, Octal Unescaping & Component-Boundary Matching
# ---------------------------------------------------------------------------


def parse_mountinfo(
    proc_mountinfo_path: Path = Path("/proc/self/mountinfo"),
) -> list[MountInfoEntry]:
    """Parse `/proc/self/mountinfo` strictly; fail closed on unreadable or malformed entries (R3)."""
    try:
        raw_text = Path(proc_mountinfo_path).read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise SysfsInspectionError(
            f"Failed to read mountinfo table {str(proc_mountinfo_path)!r}: {exc}"
        ) from exc

    entries: list[MountInfoEntry] = []
    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        fields = line.split(" ")
        try:
            sep_idx = fields.index("-")
        except ValueError as exc:
            raise SysfsInspectionError(
                f"Malformed mountinfo line {line_no} in {str(proc_mountinfo_path)!r}: missing '-' separator"
            ) from exc

        # Linux format:
        # [0]mount_id [1]parent_id [2]major:minor [3]root [4]mount_point [5]vfs_opts [6..sep-1]optional '-' [sep+1]fs_type [sep+2]mount_source [sep+3]super_opts
        if sep_idx < 6 or len(fields) != sep_idx + 4:
            raise SysfsInspectionError(
                f"Malformed mountinfo line {line_no} in {str(proc_mountinfo_path)!r}: "
                f"unexpected field count ({len(fields)}, sep_idx={sep_idx})"
            )

        try:
            mount_id = int(fields[0])
            parent_id = int(fields[1])
        except ValueError as exc:
            raise SysfsInspectionError(
                f"Malformed mountinfo line {line_no}: non-integer mount/parent ID"
            ) from exc

        m_dev = _DEV_MAJOR_MINOR_RE.fullmatch(fields[2])
        if not m_dev:
            raise SysfsInspectionError(
                f"Malformed mountinfo line {line_no}: invalid major:minor {fields[2]!r}"
            )
        major = int(m_dev.group(1))
        minor = int(m_dev.group(2))

        root = unescape_proc_field(fields[3])
        mount_point = unescape_proc_field(fields[4])
        vfs_opts_raw = fields[5]
        vfs_options = tuple(o for o in vfs_opts_raw.split(",") if o)
        optional_fields = tuple(fields[6:sep_idx])
        fs_type = unescape_proc_field(fields[sep_idx + 1])
        mount_source = unescape_proc_field(fields[sep_idx + 2])
        super_opts_raw = fields[sep_idx + 3]
        super_options = tuple(o for o in super_opts_raw.split(",") if o)

        if not mount_point.startswith("/") or not fs_type:
            raise SysfsInspectionError(
                f"Malformed mountinfo line {line_no}: invalid mount_point={mount_point!r} or fs_type={fs_type!r}"
            )

        entries.append(
            MountInfoEntry(
                mount_id=mount_id,
                parent_id=parent_id,
                major=major,
                minor=minor,
                root=root,
                mount_point=mount_point,
                vfs_options=vfs_options,
                optional_fields=optional_fields,
                fs_type=fs_type,
                mount_source=mount_source,
                super_options=super_options,
            )
        )

    if not entries:
        raise SysfsInspectionError(
            f"Mountinfo table {str(proc_mountinfo_path)!r} contained zero valid mount entries"
        )
    return entries


def find_mount_for_path(
    target_path: str | Path,
    entries: list[MountInfoEntry],
) -> MountInfoEntry | None:
    """Find the deepest mountpoint matching `target_path` on path-component boundaries (R3).

    Preserves literal POSIX backslashes verbatim (never replacing `\\` with `/`), since
    backslash is a valid POSIX filename character and mountinfo/swaps explicitly decode
    `\\134` into literal `\\`.

    On equal deepest mountpoint (overmounts), returns the LAST matching entry in `entries`,
    matching Linux VFS top-of-stack mount semantics.
    """
    raw_target = target_path.as_posix() if isinstance(target_path, PurePosixPath) else str(target_path)
    norm_target = _normalize_posix_path(raw_target)
    if not norm_target.startswith("/"):
        return None

    best_entry: MountInfoEntry | None = None
    best_depth = -1
    for entry in entries:
        if not _is_path_within_mount(norm_target, entry.mount_point):
            continue
        norm_mnt = _normalize_posix_path(entry.mount_point)
        depth = 0 if norm_mnt == "/" else len(PurePosixPath(norm_mnt).parts) - 1
        # '>=' ensures the LAST entry wins for overmounts at identical mount_point
        if depth >= best_depth:
            best_depth = depth
            best_entry = entry
    return best_entry


# ---------------------------------------------------------------------------
# R4 — `/proc/swaps` Parsing
# ---------------------------------------------------------------------------


def parse_proc_swaps(
    proc_swaps_path: Path = Path("/proc/swaps"),
) -> list[SwapEntry]:
    """Parse `/proc/swaps` strictly; fail closed on unreadable or malformed entries (R4)."""
    try:
        raw_text = Path(proc_swaps_path).read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise SysfsInspectionError(
            f"Failed to read swap table {str(proc_swaps_path)!r}: {exc}"
        ) from exc

    lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    if not lines:
        raise SysfsInspectionError(f"Swap table {str(proc_swaps_path)!r} is empty (missing header)")
    header = lines[0].split()
    if not header or header[0] != "Filename":
        raise SysfsInspectionError(
            f"Malformed swap table header in {str(proc_swaps_path)!r}: {lines[0]!r}"
        )

    entries: list[SwapEntry] = []
    for line_no, raw_line in enumerate(lines[1:], start=2):
        # Kernel prints: <filename> [\040(deleted) or " (deleted)"] <type> <size> <used> <priority>
        # Parse from the right so literal " (deleted)" suffix on filename is preserved cleanly.
        parts = raw_line.split()
        if len(parts) < 5:
            raise SysfsInspectionError(
                f"Malformed swap entry on line {line_no} in {str(proc_swaps_path)!r}: {raw_line!r}"
            )
        swap_type, size_s, used_s, prio_s = parts[-4], parts[-3], parts[-2], parts[-1]
        raw_filename_joined = " ".join(parts[:-4])
        try:
            size_kb = int(size_s)
            used_kb = int(used_s)
            priority = int(prio_s)
        except ValueError as exc:
            raise SysfsInspectionError(
                f"Malformed numeric fields in swap entry line {line_no}: {raw_line!r}"
            ) from exc

        unescaped = unescape_proc_field(raw_filename_joined)
        is_deleted = False
        cleaned = unescaped
        if cleaned.endswith(" (deleted)"):
            is_deleted = True
            cleaned = cleaned[: -len(" (deleted)")]
        if not cleaned or swap_type not in {"partition", "file"}:
            raise SysfsInspectionError(
                f"Unsupported or malformed swap entry line {line_no}: "
                f"filename={cleaned!r}, type={swap_type!r}"
            )
        entries.append(
            SwapEntry(
                raw_filename=raw_filename_joined,
                filename=cleaned,
                swap_type=swap_type,
                size_kb=size_kb,
                used_kb=used_kb,
                priority=priority,
                is_deleted=is_deleted,
            )
        )
    return entries


# ---------------------------------------------------------------------------
# R2, R10 & R13 — Complete Bidirectional Sysfs Topology Closure Engine
# ---------------------------------------------------------------------------


def _assert_safe_sysfs_name(name: str, context: str) -> str:
    if not name or "/" in name or "\\" in name or name in {".", ".."}:
        raise SysfsInspectionError(f"Unsafe sysfs entry name {name!r} in {context}")
    return name


def _assert_path_within_sysfs(path: Path, sysfs_root: Path, context: str) -> Path:
    """Resolve `path` and assert it stays inside `sysfs_root` (rejecting escaping symlinks)."""
    try:
        resolved_root = sysfs_root.resolve(strict=True)
        resolved_path = path.resolve(strict=True)
    except PermissionError as exc:
        # On Windows (sandboxed %TEMP%), ntpath.realpath(strict=True) can fail with WinError 5
        # on regular non-symlink directories; keep strict resolution unconditional on POSIX/Linux.
        if os.name == "nt" and not path.is_symlink() and not sysfs_root.is_symlink() and path.exists() and sysfs_root.exists():
            resolved_root = Path(os.path.abspath(str(sysfs_root)))
            resolved_path = Path(os.path.abspath(str(path)))
        else:
            raise SysfsInspectionError(
                f"Failed to resolve sysfs path {str(path)!r} ({context}): {exc}"
            ) from exc
    except OSError as exc:
        raise SysfsInspectionError(
            f"Failed to resolve sysfs path {str(path)!r} ({context}): {exc}"
        ) from exc

    try:
        resolved_path.relative_to(resolved_root)
    except ValueError as exc:
        raise SysfsInspectionError(
            f"Sysfs path {str(path)!r} resolves outside sysfs_root {str(sysfs_root)!r} "
            f"({str(resolved_path)!r}) in {context}"
        ) from exc
    return resolved_path


def _read_sysfs_dev_major_minor(node_dir: Path, context: str) -> tuple[int, int]:
    dev_file = node_dir / "dev"
    try:
        raw = dev_file.read_text(encoding="utf-8", errors="strict").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise SysfsInspectionError(
            f"Missing or unreadable sysfs dev file {str(dev_file)!r} ({context}): {exc}"
        ) from exc
    m = _DEV_MAJOR_MINOR_RE.fullmatch(raw)
    if not m:
        raise SysfsInspectionError(
            f"Malformed sysfs dev attribute {raw!r} in {str(dev_file)!r} ({context})"
        )
    return int(m.group(1)), int(m.group(2))


def _locate_sysfs_node_dir(
    sysfs_root: Path,
    *,
    kname: str | None = None,
    major_minor: tuple[int, int] | None = None,
) -> tuple[str, Path, tuple[int, int]]:
    """Resolve canonical `(kname, node_dir, (major, minor))` strictly inside `sysfs_root`."""
    candidates: list[Path] = []
    if major_minor is not None:
        maj, mn = major_minor
        dev_block_link = sysfs_root / "dev" / "block" / f"{maj}:{mn}"
        if dev_block_link.exists() or dev_block_link.is_symlink():
            candidates.append(dev_block_link)

    if kname is not None:
        safe_k = _assert_safe_sysfs_name(kname, "device lookup")
        class_node = sysfs_root / "class" / "block" / safe_k
        if class_node.exists() or class_node.is_symlink():
            candidates.append(class_node)
        block_node = sysfs_root / "block" / safe_k
        if block_node.exists() or block_node.is_symlink():
            candidates.append(block_node)
        # Partition nested under /sys/block/<parent>/<kname>
        block_root = sysfs_root / "block"
        if block_root.is_dir():
            for disk_dir in sorted(block_root.iterdir(), key=lambda p: p.name):
                if disk_dir.is_dir():
                    part_dir = disk_dir / safe_k
                    if part_dir.exists() or part_dir.is_symlink():
                        candidates.append(part_dir)
                        break

    # Fallback scan of sysfs_root/class/block & sysfs_root/block when only major:minor is known
    if not candidates and major_minor is not None:
        for base in (sysfs_root / "class" / "block", sysfs_root / "block"):
            if not base.is_dir():
                continue
            for entry in sorted(base.iterdir(), key=lambda p: p.name):
                if not entry.is_dir():
                    continue
                if (entry / "dev").is_file():
                    if _read_sysfs_dev_major_minor(entry, f"scan {entry}") == major_minor:
                        candidates.append(entry)
                        break
                # Also scan partition subdirs under /sys/block/<disk>
                if base.name == "block":
                    for sub in sorted(entry.iterdir(), key=lambda p: p.name):
                        if sub.is_dir() and (sub / "partition").is_file() and (sub / "dev").is_file():
                            if _read_sysfs_dev_major_minor(sub, f"scan {sub}") == major_minor:
                                candidates.append(sub)
                                break
                    if candidates:
                        break
            if candidates:
                break

    if not candidates:
        raise SysfsInspectionError(
            f"Block device kname={kname!r} major_minor={major_minor!r} not found under {str(sysfs_root)!r}"
        )

    chosen = candidates[0]
    resolved_dir = _assert_path_within_sysfs(chosen, sysfs_root, f"resolve {chosen}")
    if not resolved_dir.is_dir():
        raise SysfsInspectionError(f"Resolved sysfs node {str(resolved_dir)!r} is not a directory")

    actual_dev = _read_sysfs_dev_major_minor(resolved_dir, f"node {resolved_dir}")
    if major_minor is not None and actual_dev != major_minor:
        raise SysfsInspectionError(
            f"Sysfs major:minor mismatch for {str(resolved_dir)!r}: "
            f"expected {major_minor[0]}:{major_minor[1]}, found {actual_dev[0]}:{actual_dev[1]}"
        )
    actual_kname = _assert_safe_sysfs_name(resolved_dir.name, f"resolved node {resolved_dir}")
    return actual_kname, resolved_dir, actual_dev


def _find_parent_disk_for_partition(
    part_kname: str,
    part_dir: Path,
    sysfs_root: Path,
) -> tuple[str, Path, tuple[int, int]]:
    """Resolve the parent whole disk of a sysfs partition node."""
    # Standard sysfs layout: partition dir sits directly inside whole disk dir
    parent_candidate = part_dir.parent
    if (
        parent_candidate != sysfs_root
        and (parent_candidate / "dev").is_file()
        and not (parent_candidate / "partition").is_file()
    ):
        resolved_parent = _assert_path_within_sysfs(
            parent_candidate, sysfs_root, f"parent of {part_kname}"
        )
        parent_kname = _assert_safe_sysfs_name(resolved_parent.name, f"parent of {part_kname}")
        parent_dev = _read_sysfs_dev_major_minor(resolved_parent, f"parent {parent_kname}")
        return parent_kname, resolved_parent, parent_dev

    inferred = infer_parent_disk_name(part_kname, sysfs_root=sysfs_root)
    if inferred == part_kname:
        raise SysfsInspectionError(
            f"Unable to determine parent disk for partition {part_kname!r} under {str(sysfs_root)!r}"
        )
    return _locate_sysfs_node_dir(sysfs_root, kname=inferred)


def _iter_sysfs_relation_entries(
    node_kname: str,
    node_dir: Path,
    relation_dir_name: str,
    sysfs_root: Path,
    *,
    require_present: bool = True,
) -> list[tuple[str, Path, tuple[int, int]]]:
    """Read direct `holders/*` or `slaves/*` children of a sysfs node with fail-closed validation.

    When `require_present=True` (all nodes for `holders`, and all non-partition/whole-disk
    nodes for `slaves`), a missing, non-directory, dangling, or escaping relation directory
    raises `SysfsInspectionError`. When `require_present=False` (Linux partition nodes,
    which legitimately omit `slaves/` in kernel sysfs), a present but malformed/dangling/
    escaping entry still raises `SysfsInspectionError`.
    """
    rel_dirs: list[Path] = []
    seen_rel_dirs: set[Path] = set()
    candidates = (
        node_dir / relation_dir_name,
        sysfs_root / "class" / "block" / node_kname / relation_dir_name,
        sysfs_root / "block" / node_kname / relation_dir_name,
    )
    for candidate in candidates:
        # Use os.lstat() explicitly so PermissionError/EIO/ENOTDIR/etc. are never
        # mistaken for genuine ENOENT absence (unlike Path.exists()/Path.is_symlink()).
        try:
            os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise SysfsInspectionError(
                f"Failed to inspect sysfs relation path {str(candidate)!r} "
                f"({node_kname}/{relation_dir_name}, errno={exc.errno}): {exc}"
            ) from exc

        resolved_cand = _assert_path_within_sysfs(
            candidate, sysfs_root, f"{node_kname}/{relation_dir_name}"
        )
        try:
            resolved_st = os.stat(resolved_cand)
        except OSError as exc:
            raise SysfsInspectionError(
                f"Failed to stat resolved sysfs relation path {str(resolved_cand)!r}: {exc}"
            ) from exc
        if not stat_mod.S_ISDIR(int(resolved_st.st_mode)):
            raise SysfsInspectionError(
                f"Malformed sysfs relation entry {str(candidate)!r}: expected directory"
            )
        if resolved_cand not in seen_rel_dirs:
            seen_rel_dirs.add(resolved_cand)
            rel_dirs.append(resolved_cand)

    if require_present and not rel_dirs:
        raise SysfsInspectionError(
            f"Missing required sysfs {relation_dir_name!r} directory for block device "
            f"{node_kname!r} under {str(node_dir)!r}"
        )

    results: list[tuple[str, Path, tuple[int, int]]] = []
    seen_targets: set[tuple[int, int]] = set()
    for rel_dir in rel_dirs:
        try:
            children = sorted(rel_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise SysfsInspectionError(
                f"Failed to list {str(rel_dir)!r}: {exc}"
            ) from exc
        for child in children:
            child_name = _assert_safe_sysfs_name(child.name, str(rel_dir))
            if child.is_symlink():
                target_dir = _assert_path_within_sysfs(
                    child, sysfs_root, f"symlink {str(child)!r}"
                )
                if not target_dir.is_dir():
                    raise SysfsInspectionError(
                        f"Sysfs symlink {str(child)!r} does not target a directory"
                    )
                if (target_dir / "dev").is_file():
                    dev_mm = _read_sysfs_dev_major_minor(target_dir, str(child))
                    actual_kname = _assert_safe_sysfs_name(target_dir.name, str(child))
                else:
                    actual_kname, target_dir, dev_mm = _locate_sysfs_node_dir(
                        sysfs_root, kname=child_name
                    )
            else:
                # Synthetic sysfs fixture without symlink (regular directory or marker file)
                actual_kname, target_dir, dev_mm = _locate_sysfs_node_dir(
                    sysfs_root, kname=child_name
                )
            if dev_mm not in seen_targets:
                seen_targets.add(dev_mm)
                results.append((actual_kname, target_dir, dev_mm))
    return results


def _verify_directed_acyclic_and_depth(
    adjacency: dict[tuple[int, int], list[tuple[int, int]]],
    knames: dict[tuple[int, int], str],
    relation_label: str,
) -> None:
    """Verify directed `holders/` or `slaves/` graph is acyclic (active-path DFS) and <= depth 32."""
    completed: set[tuple[int, int]] = set()
    active_set: set[tuple[int, int]] = set()
    active_path: list[tuple[int, int]] = []

    def _dfs(node: tuple[int, int], depth: int) -> None:
        if depth > MAX_TOPOLOGY_TRAVERSAL_DEPTH:
            raise SysfsInspectionError(
                f"Sysfs {relation_label} traversal exceeded maximum depth "
                f"({MAX_TOPOLOGY_TRAVERSAL_DEPTH}) at {knames.get(node, node)!r}"
            )
        if node in active_set:
            cycle_names = " -> ".join(knames.get(n, str(n)) for n in (*active_path, node))
            raise SysfsInspectionError(
                f"Cycle detected in sysfs {relation_label} topology: {cycle_names}"
            )
        if node in completed:
            return
        active_set.add(node)
        active_path.append(node)
        try:
            for nxt in adjacency.get(node, ()):
                _dfs(nxt, depth + 1)
        finally:
            active_path.pop()
            active_set.remove(node)
        completed.add(node)

    for start_node in sorted(adjacency.keys()):
        if start_node not in completed:
            _dfs(start_node, 0)


def _compute_downward_slaves_and_parent_disks(
    start_kname: str | None,
    start_major_minor: tuple[int, int] | None,
    *,
    sysfs_root: Path,
) -> tuple[dict[tuple[int, int], str], list[tuple[str, int, int]]]:
    """Resolve downward `slaves/` + `parent_disk` closure for a destination backing block device."""
    kname, node_dir, dev_mm = _locate_sysfs_node_dir(
        sysfs_root, kname=start_kname, major_minor=start_major_minor
    )
    discovered_knames: dict[tuple[int, int], str] = {dev_mm: kname}
    discovered_dirs: dict[tuple[int, int], Path] = {dev_mm: node_dir}
    min_depth: dict[tuple[int, int], int] = {dev_mm: 0}
    expanded: set[tuple[int, int]] = set()
    slave_adj: dict[tuple[int, int], list[tuple[int, int]]] = {dev_mm: []}
    parent_disks: dict[tuple[int, int], str] = {}
    queue: deque[tuple[tuple[int, int], int]] = deque([(dev_mm, 0)])

    def _register(n_kname: str, n_dir: Path, n_mm: tuple[int, int], depth: int) -> None:
        if depth > MAX_TOPOLOGY_TRAVERSAL_DEPTH:
            raise SysfsInspectionError(
                f"Destination backing traversal exceeded maximum depth "
                f"({MAX_TOPOLOGY_TRAVERSAL_DEPTH}) at {n_kname!r}"
            )
        if n_mm in discovered_knames:
            if discovered_knames[n_mm] != n_kname:
                raise SysfsInspectionError(
                    f"Conflicting sysfs kname for {n_mm[0]}:{n_mm[1]}: "
                    f"{discovered_knames[n_mm]!r} vs {n_kname!r}"
                )
            if depth < min_depth[n_mm]:
                min_depth[n_mm] = depth
            return
        discovered_knames[n_mm] = n_kname
        discovered_dirs[n_mm] = n_dir
        min_depth[n_mm] = depth
        slave_adj.setdefault(n_mm, [])
        queue.append((n_mm, depth))

    while queue:
        cur_mm, cur_depth = queue.popleft()
        if cur_mm in expanded:
            continue
        expanded.add(cur_mm)
        cur_kname = discovered_knames[cur_mm]
        cur_dir = discovered_dirs[cur_mm]

        cur_is_partition = (cur_dir / "partition").is_file()
        if cur_is_partition:
            p_kname, p_dir, p_mm = _find_parent_disk_for_partition(cur_kname, cur_dir, sysfs_root)
            parent_disks[p_mm] = p_kname
            _register(p_kname, p_dir, p_mm, cur_depth + 1)

        for s_kname, s_dir, s_mm in _iter_sysfs_relation_entries(
            cur_kname,
            cur_dir,
            "slaves",
            sysfs_root,
            require_present=not cur_is_partition,
        ):
            slave_adj.setdefault(cur_mm, []).append(s_mm)
            _register(s_kname, s_dir, s_mm, cur_depth + 1)

    _verify_directed_acyclic_and_depth(slave_adj, discovered_knames, "destination slaves")
    parent_list = sorted(
        ((pk, maj, mn) for (maj, mn), pk in parent_disks.items()), key=lambda t: t[0]
    )
    return discovered_knames, parent_list


def _resolve_device_input_to_sysfs(
    device: str | Path,
    *,
    sysfs_root: Path,
    stat_fn: Callable[[str], Any] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> tuple[str, Path, tuple[int, int]]:
    """Resolve user-provided device path (`/dev/sda`, `/dev/mapper/vg-lv`, `dm-1`) to canonical sysfs node."""
    raw = str(device).strip()
    dev_mapper = dev_to_major_minor_fn or _default_dev_to_major_minor

    if raw.startswith("/dev/"):
        st_fn = stat_fn or os.stat
        try:
            st = st_fn(raw)
        except OSError:
            st = None
        if st is not None:
            if not stat_mod.S_ISBLK(int(st.st_mode)):
                raise SysfsInspectionError(f"Path {raw!r} is not a block device")
            maj, mn = dev_mapper(int(st.st_rdev))
            return _locate_sysfs_node_dir(sysfs_root, major_minor=(maj, mn))

    try:
        kname = normalise_block_name(raw)
    except ValueError as exc:
        raise SysfsInspectionError(str(exc)) from exc
    return _locate_sysfs_node_dir(sysfs_root, kname=kname)


def _compute_source_topology_closure(
    device: str | Path,
    *,
    sysfs_root: Path,
    stat_fn: Callable[[str], Any] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Compute complete bidirectional BFS topology closure with parent-disk expansion (R2, R10, R13)."""
    target_kname, target_dir, target_mm = _resolve_device_input_to_sysfs(
        device,
        sysfs_root=sysfs_root,
        stat_fn=stat_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )
    target_is_partition = (target_dir / "partition").is_file()

    discovered_nodes: dict[tuple[int, int], TopologyNode] = {
        target_mm: TopologyNode(
            kname=target_kname,
            major=target_mm[0],
            minor=target_mm[1],
            relation="self",
            hop_depth=0,
            is_partition=target_is_partition,
        )
    }
    discovered_dirs: dict[tuple[int, int], Path] = {target_mm: target_dir}
    knames_by_mm: dict[tuple[int, int], str] = {target_mm: target_kname}
    min_depth: dict[tuple[int, int], int] = {target_mm: 0}
    expanded: set[tuple[int, int]] = set()
    parent_physical_disks: dict[tuple[int, int], str] = {}

    holder_adj: dict[tuple[int, int], list[tuple[int, int]]] = {target_mm: []}
    slave_adj: dict[tuple[int, int], list[tuple[int, int]]] = {target_mm: []}
    holder_edges: set[tuple[str, str]] = set()
    slave_edges: set[tuple[str, str]] = set()
    parent_disk_edges: set[tuple[str, str]] = set()

    queue: deque[tuple[tuple[int, int], int]] = deque([(target_mm, 0)])

    def _enqueue(
        n_kname: str,
        n_dir: Path,
        n_mm: tuple[int, int],
        relation: str,
        depth: int,
    ) -> None:
        if depth > MAX_TOPOLOGY_TRAVERSAL_DEPTH:
            raise SysfsInspectionError(
                f"Sysfs topology closure exceeded maximum depth "
                f"({MAX_TOPOLOGY_TRAVERSAL_DEPTH}) reaching {n_kname!r}"
            )
        if n_mm in discovered_nodes:
            if discovered_nodes[n_mm].kname != n_kname:
                raise SysfsInspectionError(
                    f"Conflicting sysfs kname for {n_mm[0]}:{n_mm[1]}: "
                    f"{discovered_nodes[n_mm].kname!r} vs {n_kname!r}"
                )
            if depth < min_depth[n_mm]:
                min_depth[n_mm] = depth
            return
        is_part = (n_dir / "partition").is_file()
        discovered_nodes[n_mm] = TopologyNode(
            kname=n_kname,
            major=n_mm[0],
            minor=n_mm[1],
            relation=relation,
            hop_depth=depth,
            is_partition=is_part,
        )
        discovered_dirs[n_mm] = n_dir
        knames_by_mm[n_mm] = n_kname
        min_depth[n_mm] = depth
        holder_adj.setdefault(n_mm, [])
        slave_adj.setdefault(n_mm, [])
        queue.append((n_mm, depth))

    while queue:
        cur_mm, cur_depth = queue.popleft()
        if cur_mm in expanded:
            continue
        expanded.add(cur_mm)
        cur_node = discovered_nodes[cur_mm]
        cur_dir = discovered_dirs[cur_mm]

        # 1. Whole-disk child partition expansion ONLY for the requested whole-disk target (R13 #2)
        if cur_mm == target_mm and not cur_node.is_partition:
            disk_block_dir = sysfs_root / "block" / cur_node.kname
            scan_dir = disk_block_dir if disk_block_dir.is_dir() else cur_dir
            if scan_dir.is_dir():
                for sub in sorted(scan_dir.iterdir(), key=lambda p: p.name):
                    if sub.is_dir() and (sub / "partition").is_file():
                        sub_resolved = _assert_path_within_sysfs(
                            sub, sysfs_root, f"partition {sub.name}"
                        )
                        sub_kname = _assert_safe_sysfs_name(sub_resolved.name, f"partition {sub}")
                        sub_mm = _read_sysfs_dev_major_minor(sub_resolved, f"partition {sub_kname}")
                        parent_disk_edges.add((sub_kname, cur_node.kname))
                        _enqueue(sub_kname, sub_resolved, sub_mm, "partition", cur_depth + 1)

        # 2. Parent physical disk discovery AND enqueueing for every discovered partition (R13 #1)
        if cur_node.is_partition:
            p_kname, p_dir, p_mm = _find_parent_disk_for_partition(
                cur_node.kname, cur_dir, sysfs_root
            )
            parent_physical_disks[p_mm] = p_kname
            parent_disk_edges.add((cur_node.kname, p_kname))
            rel_label = "parent_disk" if cur_mm == target_mm else "underlying_disk"
            _enqueue(p_kname, p_dir, p_mm, rel_label, cur_depth + 1)

        # 3. Direct holders/* inspection on every discovered node (R10 + R13: always required)
        for h_kname, h_dir, h_mm in _iter_sysfs_relation_entries(
            cur_node.kname, cur_dir, "holders", sysfs_root, require_present=True
        ):
            holder_adj.setdefault(cur_mm, []).append(h_mm)
            holder_edges.add((cur_node.kname, h_kname))
            _enqueue(h_kname, h_dir, h_mm, "holder", cur_depth + 1)

        # 4. Direct slaves/* inspection on every discovered node (required on all non-partition nodes;
        #    Linux partitions legitimately omit slaves/ in kernel sysfs, but malformed entries fail closed)
        slaves = _iter_sysfs_relation_entries(
            cur_node.kname,
            cur_dir,
            "slaves",
            sysfs_root,
            require_present=not cur_node.is_partition,
        )
        if not cur_node.is_partition and not slaves:
            parent_physical_disks[cur_mm] = cur_node.kname
        for s_kname, s_dir, s_mm in slaves:
            slave_adj.setdefault(cur_mm, []).append(s_mm)
            slave_edges.add((cur_node.kname, s_kname))
            _enqueue(s_kname, s_dir, s_mm, "slave", cur_depth + 1)

    # Directed per-relation active-path cycle & depth-32 verification (R2, R10, R13)
    _verify_directed_acyclic_and_depth(holder_adj, knames_by_mm, "holders")
    _verify_directed_acyclic_and_depth(slave_adj, knames_by_mm, "slaves")

    # Determine top-level parent_disk label for the target
    if target_is_partition:
        p_kname, _, _ = _find_parent_disk_for_partition(target_kname, target_dir, sysfs_root)
        target_parent_disk = p_kname
    else:
        target_parent_disk = target_kname

    return {
        "target_kname": target_kname,
        "target_mm": target_mm,
        "target_parent_disk": target_parent_disk,
        "discovered_nodes": discovered_nodes,
        "parent_physical_disks": parent_physical_disks,
        "holder_edges": tuple(sorted(holder_edges)),
        "slave_edges": tuple(sorted(slave_edges)),
        "parent_disk_edges": tuple(sorted(parent_disk_edges)),
    }


# ---------------------------------------------------------------------------
# R15 — Complete Multi-Device & Single-Device Destination Backing Resolution
# ---------------------------------------------------------------------------


def _resolve_btrfs_backing_devices(
    mount: MountInfoEntry,
    *,
    sysfs_root: Path,
    stat_fn: Callable[[str], Any] | None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]],
) -> tuple[dict[tuple[int, int], str], bool, str | None]:
    """Enumerate all member devices of a mounted `btrfs` filesystem via `/sys/fs/btrfs/<uuid>/devices/*`."""
    backing: dict[tuple[int, int], str] = {}
    if not mount.mount_source.startswith("/dev/"):
        return backing, False, f"btrfs mount_source {mount.mount_source!r} is not a /dev block path"

    st_fn = stat_fn or os.stat
    try:
        src_st = st_fn(mount.mount_source)
    except OSError as exc:
        return (
            backing,
            False,
            f"Unable to stat btrfs mount_source {mount.mount_source!r}: {exc}",
        )
    if not stat_mod.S_ISBLK(int(src_st.st_mode)):
        return (
            backing,
            False,
            f"btrfs mount_source {mount.mount_source!r} is not a block device",
        )
    src_mm = dev_to_major_minor_fn(int(src_st.st_rdev))
    # Attempt to resolve the primary member even if sysfs btrfs scan fails, so known overlap still detects COLLISION
    try:
        prim_nodes, _ = _compute_downward_slaves_and_parent_disks(
            None, src_mm, sysfs_root=sysfs_root
        )
        backing.update(prim_nodes)
    except SysfsInspectionError:
        pass

    btrfs_sysfs = sysfs_root / "fs" / "btrfs"
    if not btrfs_sysfs.is_dir():
        return (
            backing,
            False,
            f"Multi-device btrfs enumeration unavailable: {str(btrfs_sysfs)!r} not present",
        )

    matching_uuids: list[Path] = []
    unresolved_candidates: list[str] = []
    try:
        uuid_dirs = sorted(btrfs_sysfs.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        return backing, False, f"Failed to list {str(btrfs_sysfs)!r}: {exc}"

    for uuid_dir in uuid_dirs:
        if uuid_dir.name == "features":
            continue
        if uuid_dir.is_symlink():
            try:
                resolved_uuid = _assert_path_within_sysfs(
                    uuid_dir, sysfs_root, f"btrfs uuid {uuid_dir}"
                )
            except SysfsInspectionError as exc:
                unresolved_candidates.append(f"{uuid_dir.name}: {exc}")
                continue
            if not resolved_uuid.is_dir():
                unresolved_candidates.append(f"{uuid_dir.name}: symlink does not target directory")
                continue
            uuid_dir = resolved_uuid
        elif not uuid_dir.is_dir():
            unresolved_candidates.append(f"{uuid_dir.name}: non-directory entry under /sys/fs/btrfs")
            continue

        dev_dir = uuid_dir / "devices"
        if dev_dir.is_symlink():
            try:
                dev_dir = _assert_path_within_sysfs(dev_dir, sysfs_root, f"btrfs devices {dev_dir}")
            except SysfsInspectionError as exc:
                unresolved_candidates.append(f"{uuid_dir.name}/devices: {exc}")
                continue
        if not dev_dir.is_dir():
            unresolved_candidates.append(f"{uuid_dir.name}/devices: missing or non-directory")
            continue
        try:
            members = sorted(dev_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            unresolved_candidates.append(f"{uuid_dir.name}/devices: {exc}")
            continue
        if not members:
            unresolved_candidates.append(f"{uuid_dir.name}/devices: empty devices directory")
            continue

        uuid_matched = False
        for member in members:
            try:
                _assert_safe_sysfs_name(member.name, str(dev_dir))
                if member.is_symlink():
                    m_target = _assert_path_within_sysfs(member, sysfs_root, f"btrfs member {member}")
                    m_mm = _read_sysfs_dev_major_minor(m_target, str(member))
                else:
                    _, _, m_mm = _locate_sysfs_node_dir(sysfs_root, kname=member.name)
            except SysfsInspectionError as exc:
                unresolved_candidates.append(f"{uuid_dir.name}/devices/{member.name}: {exc}")
                continue
            if m_mm == src_mm:
                uuid_matched = True
        if uuid_matched:
            matching_uuids.append(uuid_dir)

    # Resolve all accessible members of EVERY matching UUID so any established source overlap
    # STILL produces COLLISION even when uniqueness or completeness is inconclusive (R15).
    member_errors: list[str] = []
    for match_uuid in matching_uuids:
        dev_dir = match_uuid / "devices"
        try:
            members = sorted(dev_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            member_errors.append(f"Failed to read btrfs devices dir {str(dev_dir)!r}: {exc}")
            continue
        if not members:
            member_errors.append(f"btrfs devices dir {str(dev_dir)!r} is empty")
            continue
        for member in members:
            try:
                _assert_safe_sysfs_name(member.name, str(dev_dir))
                if member.is_symlink():
                    m_target = _assert_path_within_sysfs(member, sysfs_root, f"btrfs member {member}")
                    m_mm = _read_sysfs_dev_major_minor(m_target, str(member))
                    m_nodes, _ = _compute_downward_slaves_and_parent_disks(
                        None, m_mm, sysfs_root=sysfs_root
                    )
                else:
                    m_nodes, _ = _compute_downward_slaves_and_parent_disks(
                        member.name, None, sysfs_root=sysfs_root
                    )
                backing.update(m_nodes)
            except SysfsInspectionError as exc:
                member_errors.append(
                    f"Incomplete btrfs backing enumeration for member {member.name!r}: {exc}"
                )

    if len(matching_uuids) != 1:
        detail = (
            f"Multi-device btrfs UUID lookup for {mount.mount_source!r} ({src_mm[0]}:{src_mm[1]}) "
            f"matched {len(matching_uuids)} filesystems (expected exactly 1)"
        )
        if unresolved_candidates:
            detail += f"; unresolved candidates: {'; '.join(unresolved_candidates)}"
        return backing, False, detail

    if unresolved_candidates:
        return (
            backing,
            False,
            f"Multi-device btrfs UUID uniqueness could not be established due to unresolved "
            f"candidate(s): {'; '.join(unresolved_candidates)}",
        )

    if member_errors:
        return backing, False, "; ".join(member_errors)

    return backing, True, None


def _resolve_mount_backing_devices(
    mount: MountInfoEntry,
    *,
    sysfs_root: Path,
    stat_fn: Callable[[str], Any] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> tuple[dict[tuple[int, int], str], bool, str | None]:
    """Resolve complete backing block-device closure for `mount` (R15: zero partial acceptance).

    Returns `(backing_by_mm, complete_backing_enumeration, inconclusive_reason)`.
    """
    dev_mapper = dev_to_major_minor_fn or _default_dev_to_major_minor
    st_fn = stat_fn or os.stat

    if mount.fs_type == "btrfs":
        return _resolve_btrfs_backing_devices(
            mount, sysfs_root=sysfs_root, stat_fn=st_fn, dev_to_major_minor_fn=dev_mapper
        )

    if mount.fs_type not in SINGLE_DEVICE_BLOCK_FS_TYPES:
        backing: dict[tuple[int, int], str] = {}
        # Even for opaque/multi-device FSes (zfs/overlay/fuse/etc.), probe /dev/... mount_source
        # so an obvious direct overlap is still reported as COLLISION instead of only INCONCLUSIVE.
        if mount.mount_source.startswith("/dev/"):
            try:
                src_st = st_fn(mount.mount_source)
                if stat_mod.S_ISBLK(int(src_st.st_mode)):
                    mm = dev_mapper(int(src_st.st_rdev))
                    nodes, _ = _compute_downward_slaves_and_parent_disks(
                        None, mm, sysfs_root=sysfs_root
                    )
                    backing.update(nodes)
            except (OSError, SysfsInspectionError):
                pass
        return (
            backing,
            False,
            f"Cannot establish complete backing-device coverage for filesystem type {mount.fs_type!r}",
        )

    backing = {}
    complete = True
    inconclusive_reason: str | None = None

    # Primary block device from mount.major:minor (required non-zero for single-device block FS)
    if mount.major == 0:
        return (
            backing,
            False,
            f"Single-device block filesystem {mount.fs_type!r} at {mount.mount_point!r} "
            f"reported anonymous major=0 ({mount.major}:{mount.minor})",
        )

    primary_mm = (mount.major, mount.minor)
    if mount.mount_source.startswith("/dev/"):
        try:
            src_st = st_fn(mount.mount_source)
        except OSError as exc:
            complete = False
            inconclusive_reason = (
                f"Failed to stat mount_source {mount.mount_source!r} for {mount.mount_point!r}: {exc}"
            )
        else:
            if not stat_mod.S_ISBLK(int(src_st.st_mode)):
                complete = False
                inconclusive_reason = (
                    f"mount_source {mount.mount_source!r} is not a block device"
                )
            else:
                src_mm = dev_mapper(int(src_st.st_rdev))
                if src_mm != primary_mm:
                    complete = False
                    inconclusive_reason = (
                        f"mount_source {mount.mount_source!r} resolved to {src_mm[0]}:{src_mm[1]}, "
                        f"disagreeing with mountinfo {primary_mm[0]}:{primary_mm[1]}"
                    )

    try:
        prim_nodes, _ = _compute_downward_slaves_and_parent_disks(
            None, primary_mm, sysfs_root=sysfs_root
        )
        backing.update(prim_nodes)
    except SysfsInspectionError as exc:
        complete = False
        inconclusive_reason = (
            f"Failed to resolve backing block topology for {primary_mm[0]}:{primary_mm[1]}: {exc}"
        )

    # Check external journal/log/rt devices in super_options (e.g., XFS logdev=/rtdev=, ext4 journal_dev=)
    for opt in mount.super_options:
        if "=" not in opt:
            continue
        key, val = opt.split("=", 1)
        if key not in _EXTERNAL_DEV_MOUNT_OPTION_KEYS:
            continue
        if key == "journal_dev":
            # Numeric dev_t in mount options; attempt hex/int parse -> resolve in sysfs
            try:
                jdev = int(val, 0)
                jmm = dev_mapper(jdev)
                jnodes, _ = _compute_downward_slaves_and_parent_disks(
                    None, jmm, sysfs_root=sysfs_root
                )
                backing.update(jnodes)
            except (ValueError, SysfsInspectionError) as exc:
                complete = False
                inconclusive_reason = f"Unable to resolve external mount option {opt!r}: {exc}"
        else:
            try:
                ext_st = st_fn(val)
                if not stat_mod.S_ISBLK(int(ext_st.st_mode)):
                    raise OSError(f"{val!r} is not a block device")
                ext_mm = dev_mapper(int(ext_st.st_rdev))
                enodes, _ = _compute_downward_slaves_and_parent_disks(
                    None, ext_mm, sysfs_root=sysfs_root
                )
                backing.update(enodes)
            except (OSError, SysfsInspectionError) as exc:
                complete = False
                inconclusive_reason = f"Unable to resolve external mount option {opt!r}: {exc}"

    return backing, complete, inconclusive_reason


# ---------------------------------------------------------------------------
# R3 & R4 — Active Mount & Swap Inspection Against Topology Closure
# ---------------------------------------------------------------------------


def _resolve_mount_source_if_block(
    entry: MountInfoEntry,
    *,
    scope_mm: set[tuple[int, int]],
    scope_knames: dict[str, tuple[int, int]],
    stat_fn: Callable[[str], Any] | None,
    dev_mapper: Callable[[int], tuple[int, int]],
) -> tuple[int, int] | None:
    """Resolve `entry.mount_source` for union mount correlation (R3 + unresolvable `/dev/...` rule)."""
    if entry.fs_type in PSEUDO_FS_TYPES:
        return None
    if not entry.mount_source.startswith("/dev/"):
        return None

    st_fn = stat_fn or os.stat
    try:
        st = st_fn(entry.mount_source)
    except OSError as exc:
        # Check direct /dev/<kname> match first; if not matched, fail closed (R3 clarification)
        try:
            kname = normalise_block_name(entry.mount_source)
        except ValueError:
            kname = ""
        if kname and kname in scope_knames:
            return scope_knames[kname]
        raise SysfsInspectionError(
            f"Unresolvable block-like mount source {entry.mount_source!r} at "
            f"{entry.mount_point!r} (mountinfo {entry.major}:{entry.minor}): {exc}"
        ) from exc

    if not stat_mod.S_ISBLK(int(st.st_mode)):
        raise SysfsInspectionError(
            f"Mount source {entry.mount_source!r} at {entry.mount_point!r} is not a block device "
            f"(mode={oct(int(st.st_mode))})"
        )
    return dev_mapper(int(st.st_rdev))


def inspect_device_holders_and_mounts(
    device: str | Path,
    *,
    sysfs_root: Path = Path("/sys"),
    proc_mountinfo_path: Path = Path("/proc/self/mountinfo"),
    proc_swaps_path: Path = Path("/proc/swaps"),
    allow_readonly_mounts: bool = False,
    stat_fn: Callable[[str], Any] | None = None,
    lstat_fn: Callable[[str], Any] | None = None,
    realpath_fn: Callable[[str], str] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> HolderGraphReport:
    """Compute complete topology closure and detect all active mount & swap conflicts (R2-R4, R10, R13)."""
    dev_mapper = dev_to_major_minor_fn or _default_dev_to_major_minor
    st_fn = stat_fn or os.stat
    lst_fn = lstat_fn or os.lstat
    rp_fn = realpath_fn or os.path.realpath

    topo = _compute_source_topology_closure(
        device,
        sysfs_root=sysfs_root,
        stat_fn=st_fn,
        dev_to_major_minor_fn=dev_mapper,
    )
    discovered_nodes: dict[tuple[int, int], TopologyNode] = topo["discovered_nodes"]
    parent_physical_disks: dict[tuple[int, int], str] = topo["parent_physical_disks"]

    scope_mm: set[tuple[int, int]] = set(discovered_nodes.keys())
    scope_knames: dict[str, tuple[int, int]] = {
        node.kname: mm for mm, node in discovered_nodes.items()
    }

    # Parse mountinfo & swaps strictly (fail-closed)
    mount_entries = parse_mountinfo(proc_mountinfo_path)
    swap_entries = parse_proc_swaps(proc_swaps_path)

    # 1. Union mount correlation (major:minor OR resolved mount_source) across ALL mounts & bind mounts
    mount_conflicts: list[MountConflict] = []
    for entry in mount_entries:
        matched_mm: tuple[int, int] | None = None
        if (entry.major, entry.minor) in scope_mm:
            matched_mm = (entry.major, entry.minor)
        else:
            resolved_mm = _resolve_mount_source_if_block(
                entry,
                scope_mm=scope_mm,
                scope_knames=scope_knames,
                stat_fn=st_fn,
                dev_mapper=dev_mapper,
            )
            if resolved_mm is not None and resolved_mm in scope_mm:
                matched_mm = resolved_mm
            elif entry.mount_source.startswith("/dev/"):
                try:
                    k = normalise_block_name(entry.mount_source)
                except ValueError:
                    k = ""
                if k and k in scope_knames:
                    matched_mm = scope_knames[k]

        if matched_mm is not None:
            node = discovered_nodes[matched_mm]
            mount_conflicts.append(
                MountConflict(
                    device_kname=node.kname,
                    major=node.major,
                    minor=node.minor,
                    mount_id=entry.mount_id,
                    mount_source=entry.mount_source,
                    mount_point=entry.mount_point,
                    fs_type=entry.fs_type,
                    is_read_write=entry.is_read_write_for_source_safety,
                    vfs_options=entry.vfs_options,
                    super_options=entry.super_options,
                    relation=node.relation,
                )
            )

    # 2. Swap correlation: BOTH swap partitions/devices AND swapfiles (deleted, symlinked, inaccessible)
    swap_conflicts: list[SwapConflict] = []
    for sw in swap_entries:
        if sw.swap_type == "partition" or sw.filename.startswith("/dev/"):
            matched_mm = None
            try:
                sw_st = st_fn(sw.filename)
            except OSError as exc:
                try:
                    k = normalise_block_name(sw.filename)
                except ValueError:
                    k = ""
                if k and k in scope_knames:
                    matched_mm = scope_knames[k]
                else:
                    raise SysfsInspectionError(
                        f"Unresolvable swap device {sw.filename!r}: {exc}"
                    ) from exc
            else:
                if not stat_mod.S_ISBLK(int(sw_st.st_mode)):
                    raise SysfsInspectionError(
                        f"Swap partition path {sw.filename!r} is not a block device"
                    )
                sw_mm = dev_mapper(int(sw_st.st_rdev))
                if sw_mm in scope_mm:
                    matched_mm = sw_mm

            if matched_mm is not None:
                node = discovered_nodes[matched_mm]
                swap_conflicts.append(
                    SwapConflict(
                        device_kname=node.kname,
                        major=node.major,
                        minor=node.minor,
                        swap_filename=sw.raw_filename,
                        swap_type=sw.swap_type,
                        relation=node.relation,
                        backing_mount_point=None,
                        is_deleted=sw.is_deleted,
                    )
                )
        else:
            # Swapfile path: inspect original path + symlink target (if symlinked), handling deleted & inaccessible
            paths_to_check: list[str] = [sw.filename]
            stat_succeeded = False
            swapfile_st_dev_mm: tuple[int, int] | None = None

            if not sw.is_deleted:
                try:
                    lst = lst_fn(sw.filename)
                except OSError:
                    lst = None
                if lst is not None and stat_mod.S_ISLNK(int(lst.st_mode)):
                    try:
                        resolved_target = rp_fn(sw.filename)
                    except OSError as exc:
                        raise SysfsInspectionError(
                            f"Failed to resolve symlinked swapfile {sw.filename!r}: {exc}"
                        ) from exc
                    if not resolved_target or resolved_target == sw.filename:
                        raise SysfsInspectionError(
                            f"Symlinked swapfile {sw.filename!r} could not be resolved reliably"
                        )
                    paths_to_check.append(resolved_target)

                try:
                    sf_st = st_fn(sw.filename)
                    stat_succeeded = True
                    swapfile_st_dev_mm = dev_mapper(int(sf_st.st_dev))
                except OSError:
                    stat_succeeded = False

            matched_conflict_for_sw = False
            for candidate_path in paths_to_check:
                mnt = find_mount_for_path(candidate_path, mount_entries)
                if mnt is None:
                    raise SysfsInspectionError(
                        f"Unable to locate containing mount for swapfile {sw.raw_filename!r} "
                        f"(path={candidate_path!r})"
                    )
                backing_map, complete, reason = _resolve_mount_backing_devices(
                    mnt,
                    sysfs_root=sysfs_root,
                    stat_fn=st_fn,
                    dev_to_major_minor_fn=dev_mapper,
                )
                # Also consider direct st_dev match if swapfile statted cleanly
                candidate_backing_mms = set(backing_map.keys())
                if swapfile_st_dev_mm is not None and swapfile_st_dev_mm[0] != 0:
                    candidate_backing_mms.add(swapfile_st_dev_mm)

                overlap = sorted(candidate_backing_mms & scope_mm)
                if overlap:
                    hit_mm = overlap[0]
                    node = discovered_nodes[hit_mm]
                    swap_conflicts.append(
                        SwapConflict(
                            device_kname=node.kname,
                            major=node.major,
                            minor=node.minor,
                            swap_filename=sw.raw_filename,
                            swap_type=sw.swap_type,
                            relation=node.relation,
                            backing_mount_point=mnt.mount_point,
                            is_deleted=sw.is_deleted,
                        )
                    )
                    matched_conflict_for_sw = True
                    break

                if not complete or not backing_map:
                    raise SysfsInspectionError(
                        f"Inconclusive backing filesystem for swapfile {sw.raw_filename!r} "
                        f"on mount {mnt.mount_point!r} (fs_type={mnt.fs_type!r}, "
                        f"stat_ok={stat_succeeded}): {reason}"
                    )
            if matched_conflict_for_sw:
                continue

    blocking_mounts = [
        mc for mc in mount_conflicts if mc.is_read_write or not allow_readonly_mounts
    ]
    is_safe = len(blocking_mounts) == 0 and len(swap_conflicts) == 0

    closure_nodes_sorted = tuple(
        sorted(discovered_nodes.values(), key=lambda n: (n.hop_depth, n.kname))
    )
    parent_disks_sorted = tuple(
        sorted(((k, maj, mn) for (maj, mn), k in parent_physical_disks.items()), key=lambda t: t[0])
    )
    mount_scope_sorted = tuple(
        sorted(((n.kname, n.major, n.minor) for n in closure_nodes_sorted), key=lambda t: t[0])
    )
    collision_set: dict[tuple[int, int], str] = {
        (n.major, n.minor): n.kname for n in closure_nodes_sorted
    }
    collision_set.update(parent_physical_disks)
    collision_scope_sorted = tuple(
        sorted(((k, maj, mn) for (maj, mn), k in collision_set.items()), key=lambda t: t[0])
    )

    return HolderGraphReport(
        target_kname=topo["target_kname"],
        target_major=topo["target_mm"][0],
        target_minor=topo["target_mm"][1],
        parent_disk=topo["target_parent_disk"],
        closure_nodes=closure_nodes_sorted,
        parent_physical_disks=parent_disks_sorted,
        mount_and_swap_scope_nodes=mount_scope_sorted,
        collision_scope_nodes=collision_scope_sorted,
        holder_edges=topo["holder_edges"],
        slave_edges=topo["slave_edges"],
        parent_disk_edges=topo["parent_disk_edges"],
        mount_conflicts=tuple(mount_conflicts),
        swap_conflicts=tuple(swap_conflicts),
        is_safe_for_acquisition=is_safe,
    )


def require_no_active_mounts_or_swap(
    device: str | Path,
    *,
    sysfs_root: Path = Path("/sys"),
    proc_mountinfo_path: Path = Path("/proc/self/mountinfo"),
    proc_swaps_path: Path = Path("/proc/swaps"),
    allow_readonly_mounts: bool = False,
    stat_fn: Callable[[str], Any] | None = None,
    lstat_fn: Callable[[str], Any] | None = None,
    realpath_fn: Callable[[str], str] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> HolderGraphReport:
    """Inspect source topology closure and raise `ActiveMountOrSwapError` on any conflict."""
    report = inspect_device_holders_and_mounts(
        device,
        sysfs_root=sysfs_root,
        proc_mountinfo_path=proc_mountinfo_path,
        proc_swaps_path=proc_swaps_path,
        allow_readonly_mounts=allow_readonly_mounts,
        stat_fn=stat_fn,
        lstat_fn=lstat_fn,
        realpath_fn=realpath_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )
    if not report.is_safe_for_acquisition:
        reasons: list[str] = []
        for mc in report.mount_conflicts:
            if mc.is_read_write or not allow_readonly_mounts:
                rw_tag = "rw" if mc.is_read_write else "ro"
                reasons.append(
                    f"mount({mc.device_kname} [{mc.major}:{mc.minor}, {mc.relation}] -> "
                    f"{mc.mount_point} [{mc.fs_type}, {rw_tag}])"
                )
        for sc in report.swap_conflicts:
            reasons.append(
                f"swap({sc.device_kname} [{sc.major}:{sc.minor}, {sc.relation}] -> "
                f"{sc.swap_filename} [{sc.swap_type}])"
            )
        raise ActiveMountOrSwapError(
            f"ABORTING ACQUISITION: Active mount or swap detected on source topology "
            f"for {report.target_kname!r}: {'; '.join(reasons)}"
        )
    return report


# ---------------------------------------------------------------------------
# R12 & R14 — Descriptor-Bound Mount-Identity Destination Anchoring
# ---------------------------------------------------------------------------


def _default_fd_path_linux(dir_fd: int) -> str:
    return os.readlink(f"/proc/self/fd/{dir_fd}")


def inspect_anchored_destination_dir(
    destination_dir: str | Path,
    *,
    proc_mountinfo_path: Path = Path("/proc/self/mountinfo"),
    reject_symlink_destination: bool = True,
    capture_statvfs: bool = False,
    open_dir_fn: Callable[[str, int], int] | None = None,
    close_dir_fn: Callable[[int], None] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    path_stat_fn: Callable[[str], Any] | None = None,
    fstatvfs_fn: Callable[[int], Any] | None = None,
    mount_id_fn: Callable[[int], int | tuple[int, int, int, int]] | None = None,
    fd_path_fn: Callable[[int], str] | None = None,
    realpath_fn: Callable[[str], str] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> AnchoredDestinationDir:
    """Open `destination_dir` and anchor filesystem, file, and mount identity to `dir_fd` (R12 & R14).

    Distinguishes:
        - Filesystem identity: `st_dev` (`dev_major`, `dev_minor`)
        - Directory identity: `st_ino`
        - Mount identity: `mount_id` (queried directly on `dir_fd` via Linux `statx(STATX_MNT_ID)`)

    Fails closed (`SourceDestinationCollisionError` or `SysfsInspectionError`) on any
    unavailability, mount-id mismatch, bind-mount/overmount discrepancy, or mid-check change.
    """
    req_path = str(destination_dir)
    if not req_path.strip():
        raise SourceDestinationCollisionError("Destination directory path must not be empty")

    dev_mapper = dev_to_major_minor_fn or _default_dev_to_major_minor
    rp_fn = realpath_fn or os.path.realpath
    pstat_fn = path_stat_fn or (os.lstat if reject_symlink_destination else os.stat)

    # Open directory descriptor (on Windows without O_DIRECTORY, allow injectable open_dir_fn or reject cleanly)
    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    if reject_symlink_destination:
        open_flags |= getattr(os, "O_NOFOLLOW", 0)

    opener = open_dir_fn or os.open
    closer = close_dir_fn or os.close
    fstat_call = fstat_fn or os.fstat

    if open_dir_fn is None and sys.platform != "linux":
        # Non-Linux platforms (e.g. Windows) cannot open directories with O_DIRECTORY or call statx(STATX_MNT_ID)
        raise SourceDestinationCollisionError(
            "Descriptor-anchored destination mount-identity verification requires Linux "
            "(O_DIRECTORY + statx STATX_MNT_ID) or injected platform hooks for unit testing."
        )

    try:
        dir_fd = opener(req_path, open_flags)
    except OSError as exc:
        raise SourceDestinationCollisionError(
            f"Failed to open destination directory {req_path!r}: {exc}"
        ) from exc

    def _query_mount_id(fd: int, expected_dev_mm: tuple[int, int], expected_ino: int) -> int:
        if mount_id_fn is not None:
            try:
                res = mount_id_fn(fd)
            except OSError as exc:
                raise SourceDestinationCollisionError(
                    f"Inconclusive destination mount identity on fd {fd}: {exc}"
                ) from exc
            if isinstance(res, tuple):
                if len(res) != 4:
                    raise SourceDestinationCollisionError(
                        f"Malformed mount_id tuple returned for fd {fd}: {res!r}"
                    )
                mid, smaj, smn, sino = res
                if not all(_is_strict_int(v) for v in (mid, smaj, smn, sino)):
                    raise SourceDestinationCollisionError(
                        f"Non-integer mount_id metadata returned for fd {fd}: {res!r}"
                    )
                if (smaj, smn) != expected_dev_mm or sino != expected_ino:
                    raise SourceDestinationCollisionError(
                        f"statx identity disagreed with fstat on fd {fd}: "
                        f"statx=({smaj}:{smn}, ino={sino}) vs fstat=({expected_dev_mm[0]}:{expected_dev_mm[1]}, ino={expected_ino})"
                    )
                if mid < 0:
                    raise SourceDestinationCollisionError(f"Invalid negative mount_id: {mid}")
                return mid
            if not _is_strict_int(res) or res < 0:
                raise SourceDestinationCollisionError(
                    f"Invalid mount_id returned for fd {fd}: {res!r}"
                )
            return res

        try:
            mid, smaj, smn, sino = query_fd_mount_id_linux(fd)
        except OSError as exc:
            raise SourceDestinationCollisionError(
                f"Inconclusive destination mount identity (statx STATX_MNT_ID failed): {exc}"
            ) from exc
        if (smaj, smn) != expected_dev_mm or sino != expected_ino:
            raise SourceDestinationCollisionError(
                f"statx identity disagreed with fstat on fd {fd}: "
                f"statx=({smaj}:{smn}, ino={sino}) vs fstat=({expected_dev_mm[0]}:{expected_dev_mm[1]}, ino={expected_ino})"
            )
        return mid

    try:
        # 1. Capture initial descriptor identity: (st_dev, st_ino) + mount_id
        try:
            initial_st = fstat_call(dir_fd)
        except OSError as exc:
            raise SourceDestinationCollisionError(
                f"fstat() failed on destination descriptor {dir_fd}: {exc}"
            ) from exc
        if not stat_mod.S_ISDIR(int(initial_st.st_mode)):
            raise SourceDestinationCollisionError(
                f"Destination {req_path!r} is not a directory (mode={oct(int(initial_st.st_mode))})"
            )
        initial_dev = int(initial_st.st_dev)
        initial_ino = int(initial_st.st_ino)
        initial_dev_mm = dev_mapper(initial_dev)
        initial_mount_id = _query_mount_id(dir_fd, initial_dev_mm, initial_ino)

        # 2. Capture fstatvfs on the exact opened descriptor (when requested by capacity.py)
        statvfs_res: Any = None
        if capture_statvfs:
            vfs_call = fstatvfs_fn or getattr(os, "fstatvfs", None)
            if vfs_call is None:
                raise SourceDestinationCollisionError(
                    "os.fstatvfs() is unavailable on this platform"
                )
            try:
                statvfs_res = vfs_call(dir_fd)
            except OSError as exc:
                raise SourceDestinationCollisionError(
                    f"fstatvfs() failed on destination descriptor {dir_fd}: {exc}"
                ) from exc

        # 3. Resolve descriptor-derived path (/proc/self/fd/<dir_fd>)
        fd_path_call = fd_path_fn or _default_fd_path_linux
        try:
            fd_derived_path = fd_path_call(dir_fd)
        except OSError as exc:
            raise SourceDestinationCollisionError(
                f"Failed to resolve descriptor-derived path for fd {dir_fd}: {exc}"
            ) from exc
        if not fd_derived_path or fd_derived_path.endswith(" (deleted)") or not fd_derived_path.startswith("/"):
            raise SourceDestinationCollisionError(
                f"Destination directory descriptor resolved to invalid or deleted path: {fd_derived_path!r}"
            )

        # 4. Select exact mountinfo entry by descriptor mount_id (distinguishes bind mounts & overmounts!)
        entries_initial = parse_mountinfo(proc_mountinfo_path)
        id_matches = [e for e in entries_initial if e.mount_id == initial_mount_id]
        if len(id_matches) != 1:
            raise SourceDestinationCollisionError(
                f"Inconclusive mount identity: mount_id={initial_mount_id} matched "
                f"{len(id_matches)} entries in {str(proc_mountinfo_path)!r} (expected exactly 1)"
            )
        mount_entry = id_matches[0]

        # Cross-check filesystem identity (mount.major:minor == descriptor st_dev major:minor)
        if (mount_entry.major, mount_entry.minor) != initial_dev_mm:
            raise SourceDestinationCollisionError(
                f"Mount filesystem identity mismatch for mount_id={initial_mount_id}: "
                f"mountinfo={mount_entry.major}:{mount_entry.minor} vs "
                f"descriptor st_dev={initial_dev_mm[0]}:{initial_dev_mm[1]}"
            )

        if not _is_path_within_mount(fd_derived_path, mount_entry.mount_point):
            raise SourceDestinationCollisionError(
                f"Descriptor path {fd_derived_path!r} is not within mount_id={initial_mount_id} "
                f"mount_point {mount_entry.mount_point!r}"
            )

        # Cross-check requested pathname against opened descriptor & mount_id (detects overmount / redirection!)
        try:
            path_st = pstat_fn(req_path)
            resolved_req_path = rp_fn(req_path)
        except OSError as exc:
            raise SourceDestinationCollisionError(
                f"Destination pathname {req_path!r} disappeared or became inaccessible during check: {exc}"
            ) from exc
        if reject_symlink_destination and stat_mod.S_ISLNK(int(path_st.st_mode)):
            raise SourceDestinationCollisionError(
                f"Destination pathname {req_path!r} is a symlink (rejected)"
            )
        if (int(path_st.st_dev), int(path_st.st_ino)) != (initial_dev, initial_ino):
            raise SourceDestinationCollisionError(
                f"Destination pathname {req_path!r} changed after open: "
                f"path=({path_st.st_dev}, {path_st.st_ino}) vs fd=({initial_dev}, {initial_ino})"
            )
        path_mount = find_mount_for_path(resolved_req_path, entries_initial)
        if path_mount is None or path_mount.mount_id != initial_mount_id:
            found_id = path_mount.mount_id if path_mount is not None else None
            raise SourceDestinationCollisionError(
                f"Destination pathname {resolved_req_path!r} resolves to mount_id={found_id}, "
                f"disagreeing with opened descriptor mount_id={initial_mount_id} "
                "(possible bind-mount redirection or overmount)"
            )

        # 5. Final pre-return descriptor, mount_id, fd_path, and pathname recheck (R12 & R14)
        try:
            final_st = fstat_call(dir_fd)
        except OSError as exc:
            raise SourceDestinationCollisionError(
                f"Final fstat() failed on destination descriptor {dir_fd}: {exc}"
            ) from exc
        final_dev = int(final_st.st_dev)
        final_ino = int(final_st.st_ino)
        final_dev_mm = dev_mapper(final_dev)
        if (final_dev, final_ino) != (initial_dev, initial_ino):
            raise SourceDestinationCollisionError(
                f"Destination descriptor identity changed during validation: "
                f"({initial_dev}, {initial_ino}) -> ({final_dev}, {final_ino})"
            )
        final_mount_id = _query_mount_id(dir_fd, final_dev_mm, final_ino)
        if final_mount_id != initial_mount_id:
            raise SourceDestinationCollisionError(
                f"Destination descriptor mount_id changed during validation: "
                f"{initial_mount_id} -> {final_mount_id}"
            )

        try:
            fd_path_after = fd_path_call(dir_fd)
            path_st_after = pstat_fn(req_path)
            resolved_req_after = rp_fn(req_path)
        except OSError as exc:
            raise SourceDestinationCollisionError(
                f"Destination pathname recheck failed for {req_path!r}: {exc}"
            ) from exc

        if fd_path_after != fd_derived_path or fd_path_after.endswith(" (deleted)"):
            raise SourceDestinationCollisionError(
                f"Destination descriptor path changed during validation: "
                f"{fd_derived_path!r} -> {fd_path_after!r}"
            )
        if (int(path_st_after.st_dev), int(path_st_after.st_ino)) != (initial_dev, initial_ino):
            raise SourceDestinationCollisionError(
                f"Destination pathname {req_path!r} was replaced before final recheck"
            )
        entries_final = parse_mountinfo(proc_mountinfo_path)
        final_id_matches = [e for e in entries_final if e.mount_id == initial_mount_id]
        if len(final_id_matches) != 1 or final_id_matches[0] != mount_entry:
            raise SourceDestinationCollisionError(
                f"Mount entry for mount_id={initial_mount_id} changed or disappeared during validation"
            )
        path_mount_after = find_mount_for_path(resolved_req_after, entries_final)
        if path_mount_after is None or path_mount_after.mount_id != initial_mount_id:
            found_after = path_mount_after.mount_id if path_mount_after is not None else None
            raise SourceDestinationCollisionError(
                f"Destination pathname mount changed during validation: "
                f"expected mount_id={initial_mount_id}, got mount_id={found_after}"
            )

        return AnchoredDestinationDir(
            requested_path=req_path,
            resolved_path=resolved_req_path,
            fd_derived_path=fd_derived_path,
            st_dev=initial_dev,
            dev_major=initial_dev_mm[0],
            dev_minor=initial_dev_mm[1],
            st_ino=initial_ino,
            mount_id=initial_mount_id,
            mount=mount_entry,
            statvfs_result=statvfs_res,
            preflight_only=True,
        )
    finally:
        closer(dir_fd)


# ---------------------------------------------------------------------------
# R7 & R15 — Source / Destination Collision Protection
# ---------------------------------------------------------------------------


def check_source_destination_collision(
    source_report: HolderGraphReport,
    destination_dir: str | Path,
    *,
    sysfs_root: Path = Path("/sys"),
    proc_mountinfo_path: Path = Path("/proc/self/mountinfo"),
    reject_symlink_destination: bool = True,
    stat_fn: Callable[[str], Any] | None = None,
    open_dir_fn: Callable[[str, int], int] | None = None,
    close_dir_fn: Callable[[int], None] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    path_stat_fn: Callable[[str], Any] | None = None,
    mount_id_fn: Callable[[int], int | tuple[int, int, int, int]] | None = None,
    fd_path_fn: Callable[[int], str] | None = None,
    realpath_fn: Callable[[str], str] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> SourceDestinationCollisionReport:
    """Check whether `destination_dir` collides with `source_report.collision_scope_nodes` (R7, R15).

    Zero partial acceptance: `NO_COLLISION` is returned ONLY when complete backing-device
    enumeration succeeds, at least one backing block device is resolved, and zero devices
    overlap `source_report.collision_scope_nodes`.
    """
    anchored = inspect_anchored_destination_dir(
        destination_dir,
        proc_mountinfo_path=proc_mountinfo_path,
        reject_symlink_destination=reject_symlink_destination,
        capture_statvfs=False,
        open_dir_fn=open_dir_fn,
        close_dir_fn=close_dir_fn,
        fstat_fn=fstat_fn,
        path_stat_fn=path_stat_fn,
        mount_id_fn=mount_id_fn,
        fd_path_fn=fd_path_fn,
        realpath_fn=realpath_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )

    backing_map, complete, inconclusive_reason = _resolve_mount_backing_devices(
        anchored.mount,
        sysfs_root=sysfs_root,
        stat_fn=stat_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )

    source_collision_mm: dict[tuple[int, int], str] = {
        (maj, mn): k for k, maj, mn in source_report.collision_scope_nodes
    }
    overlap_mms = sorted(set(backing_map.keys()) & set(source_collision_mm.keys()))
    overlapping_devices = tuple(
        sorted(
            ((backing_map[mm], mm[0], mm[1]) for mm in overlap_mms),
            key=lambda t: t[0],
        )
    )
    backing_devices = tuple(
        sorted(((k, maj, mn) for (maj, mn), k in backing_map.items()), key=lambda t: t[0])
    )

    if overlapping_devices:
        status = CollisionStatus.COLLISION
    elif not complete or not backing_devices:
        status = CollisionStatus.INCONCLUSIVE
        if not inconclusive_reason:
            inconclusive_reason = "Backing device enumeration was empty or incomplete"
    else:
        status = CollisionStatus.NO_COLLISION

    return SourceDestinationCollisionReport(
        status=status,
        complete_backing_enumeration=complete,
        anchored_destination=anchored,
        destination_backing_devices=backing_devices,
        overlapping_devices=overlapping_devices,
        inconclusive_reason=inconclusive_reason,
    )


def require_no_source_destination_collision(
    source_report: HolderGraphReport,
    destination_dir: str | Path,
    *,
    sysfs_root: Path = Path("/sys"),
    proc_mountinfo_path: Path = Path("/proc/self/mountinfo"),
    reject_symlink_destination: bool = True,
    stat_fn: Callable[[str], Any] | None = None,
    open_dir_fn: Callable[[str, int], int] | None = None,
    close_dir_fn: Callable[[int], None] | None = None,
    fstat_fn: Callable[[int], Any] | None = None,
    path_stat_fn: Callable[[str], Any] | None = None,
    mount_id_fn: Callable[[int], int | tuple[int, int, int, int]] | None = None,
    fd_path_fn: Callable[[int], str] | None = None,
    realpath_fn: Callable[[str], str] | None = None,
    dev_to_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> SourceDestinationCollisionReport:
    """Enforce zero source/destination collision; fails closed on COLLISION or INCONCLUSIVE (R7, R15)."""
    report = check_source_destination_collision(
        source_report,
        destination_dir,
        sysfs_root=sysfs_root,
        proc_mountinfo_path=proc_mountinfo_path,
        reject_symlink_destination=reject_symlink_destination,
        stat_fn=stat_fn,
        open_dir_fn=open_dir_fn,
        close_dir_fn=close_dir_fn,
        fstat_fn=fstat_fn,
        path_stat_fn=path_stat_fn,
        mount_id_fn=mount_id_fn,
        fd_path_fn=fd_path_fn,
        realpath_fn=realpath_fn,
        dev_to_major_minor_fn=dev_to_major_minor_fn,
    )
    if report.status == CollisionStatus.COLLISION:
        ov = ", ".join(f"{k}({maj}:{mn})" for k, maj, mn in report.overlapping_devices)
        raise SourceDestinationCollisionError(
            f"ABORTING ACQUISITION: Destination {str(destination_dir)!r} collides with source "
            f"device topology {source_report.target_kname!r} on backing device(s): {ov}"
        )
    if report.status == CollisionStatus.INCONCLUSIVE:
        raise SourceDestinationCollisionError(
            f"ABORTING ACQUISITION (INCONCLUSIVE): Cannot establish complete backing-device "
            f"coverage for destination {str(destination_dir)!r}: {report.inconclusive_reason}"
        )
    return report
