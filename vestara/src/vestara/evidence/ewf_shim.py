# SPDX-License-Identifier: GPL-3.0-or-later
"""Descriptor-bound C11 `libewf` shim loader, isolation guard, and bindings (Phase 4a).

Implements the Phase 4a Revision 4/5 security and E01 primitive contracts:

1. **Component-by-component `dir_fd` + `O_NOFOLLOW` traversal from `/`:**
   Never calls `Path.resolve()` and never opens a multi-component parent path
   in one shot. Every directory from `/` through `parent_dir` is opened
   step-by-step with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
2. **Trusted-ownership & write-bit policy:**
   - Production default (`_allow_unprivileged_test_owner=False`): every
     traversed directory and `so_fd` MUST be owned by root (`st_uid == 0`),
     every directory MUST satisfy `(st_mode & 0o022) == 0`, and `so_fd` MUST
     satisfy `(st_mode & 0o222) == 0` (zero write bits).
   - Programmatic test-only mode (`_allow_unprivileged_test_owner=True`):
     underscore-prefixed kwarg ONLY (no CLI flag, config key, environment
     variable, or injectable UID override), unconditionally refused whenever
     `os.geteuid() == 0`.
3. **Descriptor-bound loading (`/proc/self/fd/<so_fd>`):**
   `so_fd` remains open across `fstat()`, ELF64 `PT_DYNAMIC` inspection,
   optional `expected_sha256` verification, `ctypes.CDLL(f"/proc/self/fd/{so_fd}",
   mode=os.RTLD_NOW | os.RTLD_LOCAL)`, and post-load `/proc/self/maps`
   `(major(st_dev), minor(st_dev), st_ino)` verification, with zero fallback
   to pathname-based `dlopen`.
4. **Fail-closed initial EWF-role entry & runtime library isolation (`UI-3`):**
   - Inspects actual ELF64 `PT_DYNAMIC` (`DT_SONAME` and `DT_NEEDED`, working
     even on stripped ELFs without section headers) over verified file
     identities rather than relying on pathnames alone.
   - Before initial shim load, rejects pre-existing `libtsk.so*`, `libvmdk.so*`,
     `libvhdi.so*`, `libafflib.so*`, `libbfio.so*`, or `libewf.so*` mappings
     by either pathname or `DT_SONAME`.
   - After initial shim load, determines `libewf_declares_libbfio` from the
     mapped `libewf` binary's `PT_DYNAMIC` `DT_NEEDED` entries.
   - Locks the process permanently into the EWF role, installs a Python
     `sys.addaudithook` guard inspecting both pathname and ELF `DT_SONAME`,
     and re-scans `/proc/self/maps` before writer create/finalize and reader
     open/stream.

Threat-boundary honesty:
- Component-by-component `O_NOFOLLOW` traversal, root-ownership checks,
  zero-write-bit checks, and `/proc/self/fd` loading prevent intermediate-symlink,
  untrusted-owner, and post-open pathname-swap attacks, but cannot defeat a
  privileged (`T4`) actor capable of `chmod`ding files or modifying process memory.
- `sys.addaudithook` is a Python-level guard only and does not intercept direct
  native C `dlopen()` calls.
- `/proc/self/maps` runtime checks detect conflicting mappings before EWF
  operations, but do not prevent ELF constructors of a conflicting native
  library from executing prior to detection.
- Phase 4a provides the native shim and hashing primitives only; isolated
  privilege-separated E01 parsing (`Mechanism B`) belongs to Phase 4b.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import errno
import hashlib
import hmac
import os
import posixpath
import re
import stat as stat_mod
import struct
import sys
import threading
from typing import Any, Callable, Mapping, Sequence

from vestara.evidence.durability import UnsafeEvidencePathError
from vestara.evidence.ewf_hashing import (
    BadSectorRange,
    DEFAULT_MAX_ERROR_RANGES,
    ReadableExtentsV1Hasher,
    ReadableExtentsV1Result,
    coalesce_bad_sector_ranges,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1

MAX_SHIM_BYTES = 16 * 1024 * 1024
MAX_ELF_INSPECT_BYTES = 64 * 1024 * 1024
DEFAULT_READ_CHUNK_BYTES = 1024 * 1024
MIN_SEGMENT_BYTES = 1_048_576
DEFAULT_MAX_SEGMENT_BYTES = 1_572_864_000  # 1,500 MiB

# libewf 20140816-1+b1 definitions verified from /usr/include/libewf/definitions.h
EWF_FORMAT_ENCASE6 = 0x06

EWF_COMPRESSION_NONE = 0
EWF_COMPRESSION_FAST = 1
EWF_COMPRESSION_BEST = 2

EWF_COMPRESS_FLAG_NONE = 0x00
EWF_COMPRESS_FLAG_EMPTY_BLOCK = 0x01

EWF_MEDIA_TYPE_REMOVABLE = 0x00
EWF_MEDIA_TYPE_FIXED = 0x01
EWF_MEDIA_TYPE_OPTICAL = 0x03
EWF_MEDIA_TYPE_MEMORY = 0x10

EWF_MEDIA_FLAG_NONE = 0x00
EWF_MEDIA_FLAG_PHYSICAL = 0x02

VALID_SECTOR_SIZES: frozenset[int] = frozenset({512, 4096})
REQUIRED_SECTORS_PER_CHUNK = 64

# Typed reader return codes exported by `_ewf_shim.c::vestara_ewf_reader_stream_logical()`.
VESTARA_EWF_RC_OK = 0
VESTARA_EWF_RC_ERR_GENERIC = -1
VESTARA_EWF_RC_ERR_INVALID_ARG = -2
VESTARA_EWF_RC_ERR_OOM = -3
VESTARA_EWF_RC_ERR_PARSER_INIT = -4
VESTARA_EWF_RC_ERR_IO_OR_OS = -5
VESTARA_EWF_RC_ERR_CALLBACK = -6
VESTARA_EWF_RC_ERR_CAPACITY = -7
VESTARA_EWF_RC_ERR_LIBEWF_UNCLASSIFIED = -8
VESTARA_EWF_RC_ERR_INTERNAL_BOOKKEEPING = -9
VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH = -11

ALWAYS_FORBIDDEN_LIB_PREFIXES: tuple[str, ...] = (
    "libtsk.so",
    "libvmdk.so",
    "libvhdi.so",
    "libafflib.so",
)

LIBEWF_PREFIX = "libewf.so"
LIBBFIO_PREFIX = "libbfio.so"

_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_ERR_BUF_SIZE = 1024


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class EwfShimError(RuntimeError):
    """Base error for Phase 4a `libewf` shim loading, isolation, and I/O."""


class EwfShimLoadError(EwfShimError):
    """Raised when `libvestara_ewf_shim.so` fails validation or loading."""


class EwfIsolationError(EwfShimError):
    """Raised when EWF process-role library isolation (`UI-3`) is violated."""


class EwfWriteError(EwfShimError):
    """Raised when an E01 write, error2 append, or finalization fails."""


class EwfReadError(EwfShimError):
    """Raised when E01 streaming readback or integrity verification fails."""


# ---------------------------------------------------------------------------
# Pure-Python ELF64 PT_DYNAMIC Parser (Works on Stripped ELFs, No Section Headers)
# ---------------------------------------------------------------------------

_ELF_MAGIC = b"\x7fELF"
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_ET_DYN = 3
_PT_LOAD = 1
_PT_DYNAMIC = 2
_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_STRSZ = 10
_DT_SONAME = 14


@dataclass(frozen=True)
class Elf64DynamicInfo:
    """`DT_SONAME` and `DT_NEEDED` entries parsed from an ELF64 `PT_DYNAMIC` segment."""

    soname: str | None
    dt_needed: tuple[str, ...]


def _pread_exact(fd: int, offset: int, size: int) -> bytes:
    """Read exactly `size` bytes at `offset` via `os.pread` without moving fd offset."""
    if offset < 0 or size < 0:
        raise EwfIsolationError(f"Invalid ELF read bounds: offset={offset}, size={size}")
    chunks: list[bytes] = []
    remaining = size
    pos = offset
    while remaining > 0:
        piece = os.pread(fd, remaining, pos)
        if not piece:
            raise EwfIsolationError(
                f"Unexpected EOF reading ELF at offset={pos} (remaining={remaining})"
            )
        chunks.append(piece)
        pos += len(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def _extract_dynstr_cstr(dynstr: bytes, offset: int, *, field_name: str) -> str:
    if offset < 0 or offset >= len(dynstr):
        raise EwfIsolationError(
            f"ELF64 {field_name} string offset ({offset}) out of DT_STRTAB bounds ({len(dynstr)})"
        )
    nul = dynstr.find(b"\x00", offset)
    if nul < 0:
        raise EwfIsolationError(f"Unterminated ELF64 {field_name} string in DT_STRTAB")
    try:
        return dynstr[offset:nul].decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise EwfIsolationError(f"Invalid UTF-8 in ELF64 {field_name} string: {exc}") from exc


def _resolve_vaddr_to_file_offset(
    load_segments: Sequence[tuple[int, int, int, int]],
    *,
    vaddr: int,
    size: int,
    file_size: int,
    label: str,
) -> int:
    """Resolve `[vaddr, vaddr + size)` unambiguously through `PT_LOAD` segments to a file offset.

    Each `load_segments` entry is `(p_vaddr, p_offset, p_filesz, p_memsz)`. Fails closed
    (`EwfIsolationError`) if zero or multiple `PT_LOAD` segments cover the requested range.
    """
    matches: list[int] = []
    for p_vaddr, p_offset, p_filesz, _p_memsz in load_segments:
        if vaddr >= p_vaddr:
            delta = vaddr - p_vaddr
            if delta <= p_filesz and size <= (p_filesz - delta):
                candidate_off = p_offset + delta
                if candidate_off <= file_size and size <= (file_size - candidate_off):
                    matches.append(candidate_off)
    if not matches:
        raise EwfIsolationError(
            f"ELF64 {label} [vaddr={vaddr:#x}, size={size}] does not map inside any "
            f"PT_LOAD file-backed range"
        )
    if len(matches) > 1:
        raise EwfIsolationError(
            f"ELF64 {label} [vaddr={vaddr:#x}, size={size}] maps ambiguously across "
            f"multiple PT_LOAD segments"
        )
    return matches[0]


def _parse_elf64_dynamic_core(
    file_size: int,
    read_at: Callable[[int, int], bytes],
) -> Elf64DynamicInfo:
    """Parse ELF64 `PT_DYNAMIC` (`DT_SONAME`, `DT_NEEDED`) using program headers only.

    Fails closed (`EwfIsolationError`) on missing/malformed program headers,
    overlapping `PT_LOAD` virtual ranges, missing/malformed `PT_DYNAMIC`,
    disagreement between `PT_DYNAMIC.p_offset` and its `PT_LOAD`-mapped `p_vaddr`,
    missing/unmapped `DT_STRTAB`/`DT_STRSZ`, or invalid string-table offsets.
    Does not consult section headers, so stripped shared libraries with
    `e_shoff == 0` / `e_shnum == 0` are parsed accurately.
    """
    if file_size < 64 or file_size > MAX_ELF_INSPECT_BYTES:
        raise EwfIsolationError(
            f"ELF64 file size ({file_size}) out of safe inspection bounds (64..{MAX_ELF_INSPECT_BYTES})"
        )

    ehdr = read_at(0, 64)
    if len(ehdr) != 64 or ehdr[:4] != _ELF_MAGIC:
        raise EwfIsolationError("Binary is not a valid ELF file")
    if ehdr[4] != _ELFCLASS64 or ehdr[5] != _ELFDATA2LSB:
        raise EwfIsolationError(
            f"Unsupported ELF format (class={ehdr[4]}, endian={ehdr[5]}; expected ELF64 LSB)"
        )

    e_phoff = struct.unpack_from("<Q", ehdr, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", ehdr, 54)
    if e_phoff == 0 or e_phnum == 0 or e_phentsize < 56:
        raise EwfIsolationError(
            f"ELF64 missing valid program header table "
            f"(e_phoff={e_phoff}, e_phentsize={e_phentsize}, e_phnum={e_phnum})"
        )
    ph_table_size = e_phentsize * e_phnum
    if e_phoff > file_size or ph_table_size > (file_size - e_phoff):
        raise EwfIsolationError("ELF64 program header table exceeds file bounds")

    ph_table = read_at(e_phoff, ph_table_size)
    # (p_vaddr, p_offset, p_filesz, p_memsz)
    load_segments: list[tuple[int, int, int, int]] = []
    # (p_offset, p_vaddr, p_filesz, p_memsz)
    dynamic_segment: tuple[int, int, int, int] | None = None

    for idx in range(e_phnum):
        off = idx * e_phentsize
        # Elf64_Phdr: p_type(I), p_flags(I), p_offset(Q), p_vaddr(Q),
        # p_paddr(Q), p_filesz(Q), p_memsz(Q), p_align(Q)
        p_type, _, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", ph_table, off
        )
        if p_type == _PT_LOAD:
            if (
                p_memsz == 0
                or p_filesz > p_memsz
                or p_offset > file_size
                or p_filesz > (file_size - p_offset)
                or p_vaddr > (UINT64_MAX - p_memsz)
            ):
                raise EwfIsolationError(
                    f"Malformed ELF64 PT_LOAD segment {idx}: "
                    f"vaddr={p_vaddr:#x}, offset={p_offset}, filesz={p_filesz}, "
                    f"memsz={p_memsz}, file_size={file_size}"
                )
            load_segments.append((p_vaddr, p_offset, p_filesz, p_memsz))
        elif p_type == _PT_DYNAMIC:
            if dynamic_segment is not None:
                raise EwfIsolationError("ELF64 contains multiple PT_DYNAMIC segments")
            if (
                p_filesz == 0
                or (p_filesz % 16) != 0
                or p_filesz != p_memsz
                or p_offset > file_size
                or p_filesz > (file_size - p_offset)
                or p_vaddr > (UINT64_MAX - p_memsz)
            ):
                raise EwfIsolationError(
                    f"Malformed ELF64 PT_DYNAMIC segment: "
                    f"vaddr={p_vaddr:#x}, offset={p_offset}, filesz={p_filesz}, memsz={p_memsz}"
                )
            dynamic_segment = (p_offset, p_vaddr, p_filesz, p_memsz)

    if dynamic_segment is None:
        raise EwfIsolationError("ELF64 missing required PT_DYNAMIC segment")
    if not load_segments:
        raise EwfIsolationError("ELF64 missing required PT_LOAD segments")

    # Reject overlapping PT_LOAD virtual-address ranges so vaddr resolution is unambiguous.
    sorted_loads = sorted(load_segments, key=lambda seg: seg[0])
    for i in range(1, len(sorted_loads)):
        prev_vaddr, _, _, prev_memsz = sorted_loads[i - 1]
        cur_vaddr, _, _, _ = sorted_loads[i]
        if cur_vaddr < (prev_vaddr + prev_memsz):
            raise EwfIsolationError(
                f"ELF64 contains overlapping PT_LOAD virtual-address ranges: "
                f"[{prev_vaddr:#x}, {prev_vaddr + prev_memsz:#x}) overlaps {cur_vaddr:#x}"
            )

    dyn_off, dyn_vaddr, dyn_filesz, _dyn_memsz = dynamic_segment
    resolved_dyn_off = _resolve_vaddr_to_file_offset(
        sorted_loads,
        vaddr=dyn_vaddr,
        size=dyn_filesz,
        file_size=file_size,
        label="PT_DYNAMIC",
    )
    if resolved_dyn_off != dyn_off:
        raise EwfIsolationError(
            f"ELF64 PT_DYNAMIC file/virtual mapping mismatch: "
            f"p_offset={dyn_off:#x}, PT_LOAD-resolved(p_vaddr={dyn_vaddr:#x})={resolved_dyn_off:#x}"
        )

    dyn_bytes = read_at(resolved_dyn_off, dyn_filesz)

    needed_offsets: list[int] = []
    soname_offset: int | None = None
    strtab_vaddr: int | None = None
    strtab_size: int | None = None

    pos = 0
    saw_dt_null = False
    while pos + 16 <= len(dyn_bytes):
        d_tag, d_val = struct.unpack_from("<qQ", dyn_bytes, pos)
        pos += 16
        if d_tag == _DT_NULL:
            saw_dt_null = True
            break
        if d_tag == _DT_NEEDED:
            needed_offsets.append(d_val)
        elif d_tag == _DT_SONAME:
            if soname_offset is not None and soname_offset != d_val:
                raise EwfIsolationError("ELF64 contains multiple conflicting DT_SONAME entries")
            soname_offset = d_val
        elif d_tag == _DT_STRTAB:
            if strtab_vaddr is not None and strtab_vaddr != d_val:
                raise EwfIsolationError("ELF64 contains multiple conflicting DT_STRTAB entries")
            strtab_vaddr = d_val
        elif d_tag == _DT_STRSZ:
            if strtab_size is not None and strtab_size != d_val:
                raise EwfIsolationError("ELF64 contains multiple conflicting DT_STRSZ entries")
            strtab_size = d_val

    if not saw_dt_null:
        raise EwfIsolationError("ELF64 PT_DYNAMIC missing DT_NULL terminator")
    if strtab_vaddr is None or strtab_size is None:
        raise EwfIsolationError("ELF64 PT_DYNAMIC missing required DT_STRTAB or DT_STRSZ")
    if strtab_size == 0 or strtab_size > MAX_ELF_INSPECT_BYTES:
        raise EwfIsolationError(f"ELF64 DT_STRSZ ({strtab_size}) out of valid bounds")

    strtab_file_off = _resolve_vaddr_to_file_offset(
        sorted_loads,
        vaddr=strtab_vaddr,
        size=strtab_size,
        file_size=file_size,
        label="DT_STRTAB",
    )

    dynstr = read_at(strtab_file_off, strtab_size)
    soname = (
        _extract_dynstr_cstr(dynstr, soname_offset, field_name="DT_SONAME")
        if soname_offset is not None
        else None
    )
    needed = tuple(
        _extract_dynstr_cstr(dynstr, off, field_name="DT_NEEDED") for off in needed_offsets
    )
    return Elf64DynamicInfo(soname=soname, dt_needed=needed)


def parse_elf64_dynamic_info_bytes(data: bytes) -> Elf64DynamicInfo:
    """Parse `DT_SONAME` and `DT_NEEDED` from ELF64 bytes via `PT_DYNAMIC`."""
    mv = memoryview(data)

    def _read_at(offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > len(mv):
            raise EwfIsolationError(
                f"ELF64 read out of bounds: offset={offset}, size={size}, len={len(mv)}"
            )
        return bytes(mv[offset : offset + size])

    return _parse_elf64_dynamic_core(len(mv), _read_at)


def parse_elf64_dynamic_info_from_fd(fd: int) -> Elf64DynamicInfo:
    """Parse `DT_SONAME` and `DT_NEEDED` from an open read-only ELF64 fd via `PT_DYNAMIC`."""
    st = os.fstat(fd)
    if not stat_mod.S_ISREG(st.st_mode):
        raise EwfIsolationError("Mapped ELF target is not a regular file")
    return _parse_elf64_dynamic_core(
        st.st_size,
        lambda offset, size: _pread_exact(fd, offset, size),
    )


def parse_elf64_dt_needed_bytes(data: bytes) -> tuple[str, ...]:
    """Parse `DT_NEEDED` soname entries from ELF64 bytes via `PT_DYNAMIC`."""
    return parse_elf64_dynamic_info_bytes(data).dt_needed


def parse_elf64_dt_needed_from_fd(fd: int) -> tuple[str, ...]:
    """Parse `DT_NEEDED` entries directly from an open read-only ELF64 fd via `PT_DYNAMIC`."""
    return parse_elf64_dynamic_info_from_fd(fd).dt_needed


# ---------------------------------------------------------------------------
# /proc/self/maps Parsing & DT_SONAME-Aware Library Isolation (Section 3.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MappedFileEntry:
    """One file-backed mapping parsed from `/proc/self/maps`."""

    dev_major: int
    dev_minor: int
    inode: int
    pathname: str
    perms: str = ""

    @property
    def identity(self) -> tuple[int, int, int]:
        return (self.dev_major, self.dev_minor, self.inode)

    @property
    def is_executable(self) -> bool:
        return "x" in self.perms


def _clean_mapped_basename(pathname: str) -> str:
    cleaned = pathname.strip()
    if cleaned.endswith(" (deleted)"):
        cleaned = cleaned[: -len(" (deleted)")]
    return posixpath.basename(cleaned)


def _matches_soname_prefix(name_or_path: str, prefix: str) -> bool:
    base = _clean_mapped_basename(name_or_path)
    return base == prefix or base.startswith(prefix + ".")


def is_forbidden_sleuthkit_path(pathname: str) -> bool:
    return any(_matches_soname_prefix(pathname, p) for p in ALWAYS_FORBIDDEN_LIB_PREFIXES)


def is_libewf_path(pathname: str) -> bool:
    return _matches_soname_prefix(pathname, LIBEWF_PREFIX)


def is_libbfio_path(pathname: str) -> bool:
    return _matches_soname_prefix(pathname, LIBBFIO_PREFIX)


def _is_candidate_mapped_elf(entry: MappedFileEntry) -> bool:
    """Return True if a `/proc/self/maps` entry may be an ELF binary or shared object.

    All `/memfd:...` and deleted mappings are always selected as candidates
    regardless of permissions or filename so `_inspect_mapped_elf_dynamic_info()`
    fails closed unless their exact `(dev, ino)` matches `known_elf_info`.
    """
    path = entry.pathname
    if not path or not path.startswith("/"):
        return False
    if path in ("/dev/zero", "/dev/null"):
        return False
    if path.startswith("/memfd:") or path.endswith(" (deleted)"):
        return True
    if entry.is_executable:
        return True
    base = _clean_mapped_basename(path)
    return ".so" in base


def parse_proc_maps(maps_text: str) -> tuple[MappedFileEntry, ...]:
    """Parse Linux `/proc/self/maps` text into file-backed `MappedFileEntry` records."""
    entries: list[MappedFileEntry] = []
    for raw_line in maps_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Format: start-end perms offset dev_maj:dev_min inode [pathname]
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        perms = parts[1]
        dev_str = parts[3]
        if ":" not in dev_str:
            continue
        maj_s, min_s = dev_str.split(":", 1)
        try:
            dev_major = int(maj_s, 16)
            dev_minor = int(min_s, 16)
            inode = int(parts[4], 10)
        except ValueError:
            continue
        pathname = parts[5].strip() if len(parts) >= 6 else ""
        if inode == 0 and not pathname:
            continue
        entries.append(
            MappedFileEntry(
                dev_major=dev_major,
                dev_minor=dev_minor,
                inode=inode,
                pathname=pathname,
                perms=perms,
            )
        )
    return tuple(entries)


_AT_EMPTY_PATH = 0x1000
_STATX_INO = 0x00000100
_STATX_BASIC_STATS = 0x000007FF
_STATX_MNT_ID = 0x00001000
_MOUNTINFO_UINT_RE = re.compile(r"^[0-9]+$")
_MOUNTINFO_DEV_RE = re.compile(r"^([0-9]+):([0-9]+)$")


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


def _get_libc_statx() -> Any:
    """Bind `libc.statx` once on Linux (safe to call before seccomp installation)."""
    global _LIBC_STATX
    if _LIBC_STATX is None:
        if sys.platform != "linux":
            raise OSError(errno.ENOSYS, "statx(STATX_MNT_ID) is only available on Linux")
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
    return _LIBC_STATX


def _query_fd_statx_identity(fd: int) -> tuple[int, int, int, int]:
    """Query `(mnt_id, dev_major, dev_minor, st_ino)` for open `fd` via Linux `statx`."""
    statx_fn = _get_libc_statx()
    stx = _Statx()
    rc = statx_fn(
        int(fd),
        b"",
        _AT_EMPTY_PATH,
        _STATX_BASIC_STATS | _STATX_MNT_ID,
        ctypes.byref(stx),
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"statx(STATX_MNT_ID) failed on fd {fd}: {os.strerror(err)}")
    if (stx.stx_mask & _STATX_MNT_ID) == 0 or (stx.stx_mask & _STATX_INO) == 0:
        raise OSError(
            errno.EOPNOTSUPP,
            f"statx did not populate STATX_MNT_ID and STATX_INO (mask={stx.stx_mask:#x})",
        )
    mnt_id = int(stx.stx_mnt_id)
    if mnt_id <= 0:
        raise OSError(errno.EINVAL, f"Invalid statx stx_mnt_id: {mnt_id}")
    return (mnt_id, int(stx.stx_dev_major), int(stx.stx_dev_minor), int(stx.stx_ino))


def _resolve_overlay_superblock_dev_from_mountinfo(
    mountinfo_text: str,
    mount_id: int,
) -> tuple[int, int] | None:
    """Fail-closed lookup of OverlayFS superblock `(0, minor)` for `mount_id` in `mountinfo`.

    Rejects (returns `None`) on any malformed line, missing/ambiguous `-` separator,
    duplicate mount ID anywhere in `mountinfo`, invalid device numbers, missing entry,
    non-`overlay` filesystem type, or non-zero major device number.
    """
    if type(mount_id) is not int or mount_id <= 0:
        return None
    if not isinstance(mountinfo_text, str) or not mountinfo_text:
        return None

    seen_mount_ids: set[int] = set()
    matched: tuple[int, int, str] | None = None
    for raw_line in mountinfo_text.splitlines():
        if not raw_line:
            continue
        fields = raw_line.split(" ")
        if fields.count("-") != 1:
            return None
        sep_idx = fields.index("-")
        if sep_idx < 6 or len(fields) < sep_idx + 4:
            return None
        if not _MOUNTINFO_UINT_RE.fullmatch(fields[0]) or not _MOUNTINFO_UINT_RE.fullmatch(fields[1]):
            return None
        m_dev = _MOUNTINFO_DEV_RE.fullmatch(fields[2])
        if m_dev is None:
            return None
        row_mnt_id = int(fields[0])
        if row_mnt_id <= 0 or row_mnt_id in seen_mount_ids:
            return None
        seen_mount_ids.add(row_mnt_id)

        dev_major = int(m_dev.group(1))
        dev_minor = int(m_dev.group(2))
        if dev_major > UINT32_MAX or dev_minor > UINT32_MAX:
            return None

        fstype = fields[sep_idx + 1]
        if not fstype:
            return None
        if row_mnt_id == mount_id:
            matched = (dev_major, dev_minor, fstype)

    if matched is None:
        return None
    dev_major, dev_minor, fstype = matched
    if fstype != "overlay" or dev_major != 0:
        return None
    return (dev_major, dev_minor)


def _fd_expected_proc_maps_identity(
    fd: int,
    st: os.stat_result,
    *,
    _query_statx_fn: Callable[[int], tuple[int, int, int, int]] | None = None,
    _mountinfo_text: str | None = None,
    _dev_major_minor_fn: Callable[[int], tuple[int, int]] | None = None,
) -> tuple[int, int, int]:
    """Return the `(dev_major, dev_minor, st_ino)` identity expected in `/proc/self/maps`.

    On non-OverlayFS filesystems, returns `(major(st.st_dev), minor(st.st_dev), st.st_ino)`
    unchanged. On Linux non-samefs OverlayFS lower layers (e.g., Live ISO SquashFS + tmpfs),
    `fstat(fd)` reports a lower-layer anonymous pseudo-device `(0, pseudo_minor)` whereas
    `/proc/self/maps` prints the OverlayFS superblock device `(0, overlay_minor)` with the
    same `st_ino`. Remaps ONLY when `fstat` major is `0`, `statx(AT_EMPTY_PATH, STATX_MNT_ID)`
    matches `(dev_major, dev_minor, st_ino)` of `fstat`, and `/proc/self/mountinfo` uniquely
    maps `stx_mnt_id` to an `overlay` mount with major `0`; otherwise fails closed to `fstat`.
    """
    dev_mm_fn = (
        _dev_major_minor_fn
        if _dev_major_minor_fn is not None
        else (lambda d: (os.major(d), os.minor(d)))
    )
    fstat_major, fstat_minor = dev_mm_fn(st.st_dev)
    fstat_ino = int(st.st_ino)
    fstat_id = (int(fstat_major), int(fstat_minor), fstat_ino)
    if fstat_id[0] != 0:
        return fstat_id

    query_fn = _query_statx_fn if _query_statx_fn is not None else _query_fd_statx_identity
    try:
        mnt_id, stx_major, stx_minor, stx_ino = query_fn(fd)
    except OSError:
        return fstat_id

    if (
        type(mnt_id) is not int
        or mnt_id <= 0
        or type(stx_major) is not int
        or type(stx_minor) is not int
        or type(stx_ino) is not int
    ):
        return fstat_id
    if (stx_major, stx_minor, stx_ino) != fstat_id:
        return fstat_id

    if _mountinfo_text is None:
        try:
            with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="strict") as fh:
                mountinfo_text = fh.read()
        except (OSError, UnicodeDecodeError):
            return fstat_id
    else:
        mountinfo_text = _mountinfo_text

    overlay_dev = _resolve_overlay_superblock_dev_from_mountinfo(mountinfo_text, mnt_id)
    if overlay_dev is None:
        return fstat_id
    return (overlay_dev[0], overlay_dev[1], fstat_ino)


def _read_proc_self_maps() -> str:
    try:
        with open("/proc/self/maps", "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        raise EwfIsolationError(f"Unable to read /proc/self/maps: {exc}") from exc


def _inspect_mapped_elf_dynamic_info(entry: MappedFileEntry) -> Elf64DynamicInfo | None:
    """Open a mapped filesystem binary, verify `(dev, ino)`, and parse ELF64 `PT_DYNAMIC`.

    Returns `None` for non-ELF regular files or non-dynamic static binaries; fails
    closed (`EwfIsolationError`) on unverified deleted binaries, identity swaps,
    or malformed `ET_DYN` shared objects.
    """
    path = entry.pathname
    if not _is_candidate_mapped_elf(entry):
        return None
    if path.startswith("/memfd:") or path.endswith(" (deleted)"):
        raise EwfIsolationError(
            f"Cannot verify ELF DT_SONAME of unlinked or memfd-backed mapped binary: "
            f"{path!r} (identity={entry.identity})"
        )

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat_mod.S_ISREG(st.st_mode):
            raise EwfIsolationError(f"Mapped binary path is not a regular file: {path!r}")
        actual_id = _fd_expected_proc_maps_identity(fd, st)
        if actual_id != entry.identity:
            raise EwfIsolationError(
                f"Mapped binary identity mismatch during ELF inspection: "
                f"maps={entry.identity}, fd={actual_id} ({path!r})"
            )
        if st.st_size < 64:
            return None
        prefix = _pread_exact(fd, 0, 20)
        if prefix[:4] != _ELF_MAGIC:
            return None
        e_type = struct.unpack_from("<H", prefix, 16)[0]
        if e_type != _ET_DYN:
            # Non-ET_DYN (e.g. non-PIE ET_EXEC): parse PT_DYNAMIC if present, else skip.
            try:
                return parse_elf64_dynamic_info_from_fd(fd)
            except EwfIsolationError:
                return None
        return parse_elf64_dynamic_info_from_fd(fd)
    except EwfIsolationError:
        raise
    except OSError as exc:
        raise EwfIsolationError(
            f"Failed to open/verify mapped ELF binary {path!r} (identity={entry.identity}): {exc}"
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _deduplicate_candidate_entries(
    entries: Sequence[MappedFileEntry],
) -> dict[tuple[int, int, int], MappedFileEntry]:
    """Return one representative `MappedFileEntry` per unique `(dev_major, dev_minor, inode)`.

    Prefers an executable mapping when a file has multiple `r--p`/`r-xp`/`rw-p` VMAs.
    """
    unique: dict[tuple[int, int, int], MappedFileEntry] = {}
    for entry in entries:
        if not entry.pathname:
            continue
        existing = unique.get(entry.identity)
        if existing is None or (entry.is_executable and not existing.is_executable):
            unique[entry.identity] = entry
    return unique


def _resolve_entry_elf_info(
    entry: MappedFileEntry,
    *,
    elf_info_fn: Callable[[MappedFileEntry], Elf64DynamicInfo | None] | None,
    known_elf_info: Mapping[tuple[int, int, int], Elf64DynamicInfo] | None,
) -> Elf64DynamicInfo | None:
    if known_elf_info is not None and entry.identity in known_elf_info:
        return known_elf_info[entry.identity]
    if not _is_candidate_mapped_elf(entry):
        return None
    fn = elf_info_fn if elf_info_fn is not None else _inspect_mapped_elf_dynamic_info
    return fn(entry)


def _classify_mapped_library(
    entry: MappedFileEntry,
    info: Elf64DynamicInfo | None,
) -> tuple[bool, bool, bool]:
    """Classify a mapped binary by BOTH pathname basename AND actual ELF `DT_SONAME`.

    Returns `(is_sleuthkit, is_libewf, is_libbfio)`.
    """
    names: list[str] = []
    if entry.pathname:
        names.append(entry.pathname)
    if info is not None and info.soname:
        names.append(info.soname)

    is_tsk = any(is_forbidden_sleuthkit_path(n) for n in names)
    is_ewf = any(is_libewf_path(n) for n in names)
    is_bfio = any(is_libbfio_path(n) for n in names)
    return is_tsk, is_ewf, is_bfio


def validate_initial_ewf_role_maps(
    entries: Sequence[MappedFileEntry],
    *,
    elf_info_fn: Callable[[MappedFileEntry], Elf64DynamicInfo | None] | None = None,
) -> None:
    """Section 3.2 Layer 2: fail closed if conflicting, `libbfio`, or `libewf` is already mapped.

    Inspects both mapped pathname AND actual ELF `DT_SONAME` so renamed binaries
    cannot evade detection.
    """
    for entry in _deduplicate_candidate_entries(entries).values():
        info = _resolve_entry_elf_info(entry, elf_info_fn=elf_info_fn, known_elf_info=None)
        is_tsk, is_ewf, is_bfio = _classify_mapped_library(entry, info)
        soname_desc = f", DT_SONAME={info.soname!r}" if (info and info.soname) else ""
        if is_tsk:
            raise EwfIsolationError(
                f"Initial EWF-role entry blocked: conflicting SleuthKit-stack library "
                f"already mapped (path={entry.pathname!r}{soname_desc})"
            )
        if is_bfio:
            raise EwfIsolationError(
                f"Initial EWF-role entry blocked: pre-existing libbfio mapping detected "
                f"before shim load (path={entry.pathname!r}{soname_desc})"
            )
        if is_ewf:
            raise EwfIsolationError(
                f"Initial EWF-role entry blocked: pre-existing libewf mapping detected "
                f"before shim load (path={entry.pathname!r}{soname_desc})"
            )


def validate_post_load_maps(
    entries: Sequence[MappedFileEntry],
    *,
    shim_dev_major: int,
    shim_dev_minor: int,
    shim_inode: int,
    elf_info_fn: Callable[[MappedFileEntry], Elf64DynamicInfo | None] | None = None,
    known_elf_info: Mapping[tuple[int, int, int], Elf64DynamicInfo] | None = None,
) -> tuple[bool, frozenset[tuple[int, int, int]]]:
    """Section 3.2 Layer 3: verify loaded shim inode, `libewf`, and transitive `libbfio` rules.

    Classifies every mapped shared library by BOTH pathname AND ELF `DT_SONAME`,
    and determines `libewf_declares_libbfio` directly from each mapped `libewf`
    binary's `PT_DYNAMIC` `DT_NEEDED` entries.
    """
    expected_shim_id = (shim_dev_major, shim_dev_minor, shim_inode)
    shim_mapped = any(entry.identity == expected_shim_id for entry in entries)
    if not shim_mapped:
        raise EwfShimLoadError(
            f"Post-load verification failed: validated shim inode {expected_shim_id} "
            f"was not found in /proc/self/maps"
        )

    libewf_by_id: dict[tuple[int, int, int], tuple[MappedFileEntry, Elf64DynamicInfo | None]] = {}
    libbfio_by_id: dict[tuple[int, int, int], tuple[MappedFileEntry, Elf64DynamicInfo | None]] = {}

    for entry in _deduplicate_candidate_entries(entries).values():
        info = _resolve_entry_elf_info(
            entry,
            elf_info_fn=elf_info_fn,
            known_elf_info=known_elf_info,
        )
        is_tsk, is_ewf, is_bfio = _classify_mapped_library(entry, info)
        soname_desc = f", DT_SONAME={info.soname!r}" if (info and info.soname) else ""
        if is_tsk:
            raise EwfIsolationError(
                f"Post-load isolation violation: conflicting library mapped "
                f"(path={entry.pathname!r}{soname_desc})"
            )
        if is_ewf:
            libewf_by_id[entry.identity] = (entry, info)
        if is_bfio:
            libbfio_by_id[entry.identity] = (entry, info)

    if not libewf_by_id:
        raise EwfShimLoadError(
            "Post-load verification failed: libewf mapping not found in /proc/self/maps"
        )

    declares_flags: list[bool] = []
    for entry, info in libewf_by_id.values():
        if info is None:
            raise EwfIsolationError(
                f"Failed to read PT_DYNAMIC DT_NEEDED for mapped libewf binary: {entry.pathname!r}"
            )
        declares_flags.append(
            any(
                lib == LIBBFIO_PREFIX or lib.startswith(LIBBFIO_PREFIX + ".")
                for lib in info.dt_needed
            )
        )
    libewf_declares_libbfio = all(declares_flags)

    if libbfio_by_id and not libewf_declares_libbfio:
        offenders = sorted({e.pathname for e, _ in libbfio_by_id.values()})
        raise EwfIsolationError(
            f"Post-load isolation violation: libbfio mapped ({offenders}) even though "
            f"mapped libewf does not declare libbfio in PT_DYNAMIC DT_NEEDED"
        )

    baseline_bfio_inodes = (
        frozenset(libbfio_by_id.keys()) if libewf_declares_libbfio else frozenset()
    )
    return libewf_declares_libbfio, baseline_bfio_inodes


def validate_runtime_ewf_maps(
    entries: Sequence[MappedFileEntry],
    *,
    allowed_baseline_bfio_inodes: frozenset[tuple[int, int, int]],
    elf_info_fn: Callable[[MappedFileEntry], Elf64DynamicInfo | None] | None = None,
    known_elf_info: Mapping[tuple[int, int, int], Elf64DynamicInfo] | None = None,
) -> None:
    """Section 3.2 Layer 4: enforce runtime EWF-role isolation by pathname AND `DT_SONAME`."""
    for entry in _deduplicate_candidate_entries(entries).values():
        info = _resolve_entry_elf_info(
            entry,
            elf_info_fn=elf_info_fn,
            known_elf_info=known_elf_info,
        )
        is_tsk, _, is_bfio = _classify_mapped_library(entry, info)
        soname_desc = f", DT_SONAME={info.soname!r}" if (info and info.soname) else ""
        if is_tsk:
            raise EwfIsolationError(
                f"Runtime EWF-role isolation violation: conflicting library mapped "
                f"(path={entry.pathname!r}{soname_desc})"
            )
        if is_bfio and entry.identity not in allowed_baseline_bfio_inodes:
            raise EwfIsolationError(
                f"Runtime EWF-role isolation violation: unauthorized libbfio mapping "
                f"(path={entry.pathname!r}{soname_desc}, identity={entry.identity}, "
                f"allowed_baseline={sorted(allowed_baseline_bfio_inodes)})"
            )


# ---------------------------------------------------------------------------
# Process-Global EWF-Role State & DT_SONAME-Aware Python Audit Hook
# ---------------------------------------------------------------------------

_STATE_LOCK = threading.RLock()
_EWF_ROLE_INITIALIZED: bool = False
_LOADED_SHIM: LoadedEwfShim | None = None
_LOADED_SHIM_INODE_KEY: tuple[int, int] | None = None
_LOADED_SHIM_KNOWN_ELF_INFO: dict[tuple[int, int, int], Elf64DynamicInfo] = {}
_LIBEWF_DECLARES_LIBBFIO: bool = False
_ALLOWED_BASELINE_BFIO_INODES: frozenset[tuple[int, int, int]] = frozenset()
_AUDIT_HOOK_INSTALLED: bool = False


def _inspect_dlopen_target_soname(target_str: str) -> None:
    """Inspect an existing filesystem target of `ctypes.dlopen` for forbidden `DT_SONAME`."""
    if sys.platform != "linux" or not target_str or "\x00" in target_str:
        return
    # Only probe filesystem paths that exist directly (bare sonames like "libc.so.6"
    # are searched by ld.so and covered by pathname check + /proc/self/maps check).
    if "/" not in target_str:
        return
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    try:
        fd = os.open(target_str, flags)
        st = os.fstat(fd)
        if not stat_mod.S_ISREG(st.st_mode) or st.st_size < 64:
            return
        if _pread_exact(fd, 0, 4) != _ELF_MAGIC:
            return
        info = parse_elf64_dynamic_info_from_fd(fd)
    except EwfIsolationError:
        raise
    except OSError:
        return
    finally:
        if fd >= 0:
            os.close(fd)

    if info.soname and (
        is_forbidden_sleuthkit_path(info.soname) or is_libbfio_path(info.soname)
    ):
        raise EwfIsolationError(
            f"EWF-role process blocked Python ctypes.dlopen of conflicting library "
            f"(path={target_str!r}, DT_SONAME={info.soname!r})"
        )


def _ewf_role_audit_hook(event: str, args: tuple[Any, ...]) -> None:
    """Python-level audit hook guarding an EWF-role process.

    Inspects both target pathname AND actual ELF `DT_SONAME` for filesystem
    `ctypes.dlopen` paths. Note: `sys.addaudithook` guards Python `import` and
    `ctypes.dlopen` calls only; it does not intercept direct native C `dlopen()` calls.
    """
    if not _EWF_ROLE_INITIALIZED:
        return
    if event == "import" and args:
        mod_name = args[0]
        if isinstance(mod_name, str) and (mod_name == "pytsk3" or mod_name.startswith("pytsk3.")):
            raise EwfIsolationError(
                f"EWF-role process blocked Python import of conflicting module: {mod_name!r}"
            )
    elif event == "ctypes.dlopen" and args:
        target = args[0]
        if isinstance(target, (bytes, bytearray)):
            target_str = target.decode("utf-8", errors="replace")
        elif isinstance(target, (str, os.PathLike)):
            target_str = os.fspath(target)
            if isinstance(target_str, bytes):
                target_str = target_str.decode("utf-8", errors="replace")
        else:
            return
        if is_forbidden_sleuthkit_path(target_str) or is_libbfio_path(target_str):
            raise EwfIsolationError(
                f"EWF-role process blocked Python ctypes.dlopen of conflicting library: {target_str!r}"
            )
        _inspect_dlopen_target_soname(target_str)


def _ensure_audit_hook_installed() -> None:
    global _AUDIT_HOOK_INSTALLED
    if not _AUDIT_HOOK_INSTALLED:
        sys.addaudithook(_ewf_role_audit_hook)
        _AUDIT_HOOK_INSTALLED = True


def assert_ewf_runtime_isolation(
    *,
    _maps_text: str | None = None,
    _elf_info_fn: Callable[[MappedFileEntry], Elf64DynamicInfo | None] | None = None,
) -> None:
    """Verify current `/proc/self/maps` satisfies EWF-role isolation (pathname + `DT_SONAME`).

    Note: `/proc/self/maps` inspection detects conflicting mappings before EWF
    operations execute, but cannot prevent native ELF constructors from having
    already run when a conflicting library was loaded natively.
    """
    if _maps_text is None:
        if sys.platform != "linux":
            raise EwfIsolationError(
                f"Live /proc/self/maps EWF isolation check requires Linux (platform={sys.platform})"
            )
        text = _read_proc_self_maps()
    else:
        text = _maps_text
    entries = parse_proc_maps(text)
    with _STATE_LOCK:
        allowed = _ALLOWED_BASELINE_BFIO_INODES
        known = dict(_LOADED_SHIM_KNOWN_ELF_INFO)
    validate_runtime_ewf_maps(
        entries,
        allowed_baseline_bfio_inodes=allowed,
        elf_info_fn=_elf_info_fn,
        known_elf_info=known,
    )


def is_ewf_role_initialized() -> bool:
    """Return True if this process has locked into the EWF role via `load_ewf_shim()`."""
    with _STATE_LOCK:
        return _EWF_ROLE_INITIALIZED


# ---------------------------------------------------------------------------
# Section 3.1: Syntactic Decomposition, Trusted-Owner Policy & dir_fd Walk
# ---------------------------------------------------------------------------


def _decompose_absolute_posix_path(shim_path: str | os.PathLike[str]) -> tuple[tuple[str, ...], str]:
    """Decompose an explicit canonical absolute POSIX path into `(dir_components, leaf_name)`."""
    if not isinstance(shim_path, (str, os.PathLike)):
        raise UnsafeEvidencePathError(
            f"shim_path must be str or PathLike, got {type(shim_path).__name__}"
        )
    raw = os.fspath(shim_path)
    if not isinstance(raw, str):
        raise UnsafeEvidencePathError("shim_path must be a text POSIX path, not bytes")
    if not raw or "\x00" in raw:
        raise UnsafeEvidencePathError("shim_path must be non-empty and NUL-free")
    if not raw.startswith("/"):
        raise UnsafeEvidencePathError(f"shim_path must be an absolute POSIX path: {raw!r}")
    if raw.endswith("/"):
        raise UnsafeEvidencePathError(f"shim_path must point to a file, not a trailing slash: {raw!r}")
    if "\\" in raw:
        raise UnsafeEvidencePathError(f"shim_path must not contain backslashes: {raw!r}")

    parts = raw.split("/")[1:]  # Drop leading empty string before first "/"
    if len(parts) < 2:
        raise UnsafeEvidencePathError(
            f"shim_path must include at least one parent directory component: {raw!r}"
        )
    for comp in parts:
        if comp in ("", ".", ".."):
            raise UnsafeEvidencePathError(
                f"shim_path contains invalid or non-canonical component {comp!r}: {raw!r}"
            )
    return tuple(parts[:-1]), parts[-1]


def _validate_directory_stat(
    st: os.stat_result,
    *,
    label: str,
    is_root: bool,
    is_parent: bool,
    allow_unprivileged_test_owner: bool,
    euid: int,
) -> None:
    """Enforce Section 3.1 trusted-ownership & write-bit policy on one directory `fstat`."""
    if not stat_mod.S_ISDIR(st.st_mode):
        raise UnsafeEvidencePathError(f"Shim path component {label!r} is not a directory")

    mode = stat_mod.S_IMODE(st.st_mode)
    if is_root:
        if st.st_uid != 0:
            raise EwfShimLoadError(f"Root directory '/' must be owned by uid 0 (got uid {st.st_uid})")
        if mode & 0o022:
            raise EwfShimLoadError(
                f"Root directory '/' has forbidden group/world write bits (mode={oct(mode)})"
            )
        return

    if not allow_unprivileged_test_owner:
        if st.st_uid != 0:
            raise EwfShimLoadError(
                f"Production shim policy requires root ownership (uid 0) on {label!r}, "
                f"got uid {st.st_uid}"
            )
        if mode & 0o022:
            raise EwfShimLoadError(
                f"Directory {label!r} has forbidden group/world write bits (mode={oct(mode)})"
            )
        return

    # Test-only unprivileged mode (guaranteed euid != 0 by caller).
    if st.st_uid not in (0, euid):
        raise EwfShimLoadError(
            f"Directory {label!r} owned by untrusted uid {st.st_uid} "
            f"(allowed uids in test-only mode: 0 or {euid})"
        )
    if is_parent:
        if mode & 0o022:
            raise EwfShimLoadError(
                f"Parent directory {label!r} has forbidden group/world write bits (mode={oct(mode)})"
            )
    else:
        # Strict ancestor above parent_dir: permit either no group/world write bits
        # OR root-owned sticky system temp root (e.g., /tmp with 0o1777).
        is_root_sticky_tmp = (st.st_uid == 0) and bool(st.st_mode & stat_mod.S_ISVTX)
        if (mode & 0o022) and not is_root_sticky_tmp:
            raise EwfShimLoadError(
                f"Ancestor directory {label!r} has forbidden group/world write bits "
                f"(mode={oct(mode)}, uid={st.st_uid})"
            )


def _validate_so_stat(
    st: os.stat_result,
    *,
    label: str,
    allow_unprivileged_test_owner: bool,
    euid: int,
) -> None:
    """Enforce Section 3.1 regular-file, trusted-ownership, zero-write-bit, and size checks."""
    if not stat_mod.S_ISREG(st.st_mode):
        raise UnsafeEvidencePathError(f"Shim target {label!r} is not a regular file")

    if not allow_unprivileged_test_owner:
        if st.st_uid != 0:
            raise EwfShimLoadError(
                f"Production shim policy requires root ownership (uid 0) on {label!r}, "
                f"got uid {st.st_uid}"
            )
    else:
        if st.st_uid not in (0, euid):
            raise EwfShimLoadError(
                f"Shim binary {label!r} owned by untrusted uid {st.st_uid} "
                f"(allowed uids in test-only mode: 0 or {euid})"
            )

    mode = stat_mod.S_IMODE(st.st_mode)
    if mode & 0o222:
        raise EwfShimLoadError(
            f"Shim binary {label!r} must have zero write bits (mode={oct(mode)}, expected e.g. 0o555)"
        )

    if st.st_size <= 0 or st.st_size > MAX_SHIM_BYTES:
        raise EwfShimLoadError(
            f"Shim binary {label!r} size ({st.st_size} bytes) out of allowed bounds (1..{MAX_SHIM_BYTES})"
        )


def _hash_fd_sha256(fd: int, total_size: int) -> str:
    """Hash `fd` from byte 0 to `total_size` via `os.pread` without mutating fd offset."""
    h = hashlib.sha256()
    offset = 0
    while offset < total_size:
        to_read = min(65536, total_size - offset)
        chunk = os.pread(fd, to_read, offset)
        if not chunk:
            raise EwfShimLoadError(
                f"Unexpected EOF hashing shim fd at offset {offset}/{total_size}"
            )
        h.update(chunk)
        offset += len(chunk)
    # Ensure file did not grow past fstat size during hashing.
    extra = os.pread(fd, 1, offset)
    if extra:
        raise EwfShimLoadError("Shim file size changed while hashing so_fd")
    return h.hexdigest()


def _open_shim_fd_traversing_from_root(
    shim_path: str | os.PathLike[str],
    *,
    allow_unprivileged_test_owner: bool,
    euid: int,
) -> tuple[int, os.stat_result]:
    """Traverse from `/` component-by-component with `O_NOFOLLOW` and return `(so_fd, so_st)`."""
    dir_components, leaf_name = _decompose_absolute_posix_path(shim_path)

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    step_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    leaf_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

    cur_fd = -1
    so_fd = -1
    try:
        try:
            cur_fd = os.open("/", dir_flags)
        except OSError as exc:
            raise EwfShimLoadError(f"Failed to open root directory '/': {exc}") from exc

        _validate_directory_stat(
            os.fstat(cur_fd),
            label="/",
            is_root=True,
            is_parent=False,
            allow_unprivileged_test_owner=allow_unprivileged_test_owner,
            euid=euid,
        )

        traversed = ""
        last_idx = len(dir_components) - 1
        for idx, comp in enumerate(dir_components):
            traversed = f"{traversed}/{comp}"
            try:
                next_fd = os.open(comp, step_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise UnsafeEvidencePathError(
                        f"Symlink or non-directory component rejected at {traversed!r}: {exc}"
                    ) from exc
                raise EwfShimLoadError(
                    f"Failed to traverse directory component {traversed!r}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = next_fd

            _validate_directory_stat(
                os.fstat(cur_fd),
                label=traversed,
                is_root=False,
                is_parent=(idx == last_idx),
                allow_unprivileged_test_owner=allow_unprivileged_test_owner,
                euid=euid,
            )

        leaf_label = f"{traversed}/{leaf_name}"
        try:
            so_fd = os.open(leaf_name, leaf_flags, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise UnsafeEvidencePathError(
                    f"Symlink leaf rejected at {leaf_label!r}: {exc}"
                ) from exc
            raise EwfShimLoadError(f"Failed to open shim file {leaf_label!r}: {exc}") from exc
        finally:
            os.close(cur_fd)
            cur_fd = -1

        so_st = os.fstat(so_fd)
        _validate_so_stat(
            so_st,
            label=leaf_label,
            allow_unprivileged_test_owner=allow_unprivileged_test_owner,
            euid=euid,
        )
        return so_fd, so_st
    except Exception:
        if so_fd >= 0:
            os.close(so_fd)
        if cur_fd >= 0:
            os.close(cur_fd)
        raise


# ---------------------------------------------------------------------------
# ctypes ABI Definitions Matching `_ewf_shim.c`
# ---------------------------------------------------------------------------


class _CWriterConfig(ctypes.Structure):
    _fields_ = [
        ("base_path", ctypes.c_char_p),
        ("media_size", ctypes.c_uint64),
        ("max_segment_bytes", ctypes.c_uint64),
        ("bytes_per_sector", ctypes.c_uint32),
        ("sectors_per_chunk", ctypes.c_uint32),
        ("compression_level", ctypes.c_int32),
        ("compression_flags", ctypes.c_uint32),
        ("ewf_format", ctypes.c_uint32),
        ("media_type", ctypes.c_uint32),
        ("media_flags", ctypes.c_uint32),
        ("max_error_ranges", ctypes.c_uint32),
        ("case_number", ctypes.c_char_p),
        ("description", ctypes.c_char_p),
        ("examiner_name", ctypes.c_char_p),
        ("evidence_number", ctypes.c_char_p),
        ("notes", ctypes.c_char_p),
        ("acquiry_date", ctypes.c_char_p),
        ("system_date", ctypes.c_char_p),
        ("acquiry_operating_system", ctypes.c_char_p),
        ("acquiry_software_version", ctypes.c_char_p),
        ("model", ctypes.c_char_p),
        ("serial_number", ctypes.c_char_p),
    ]


class _CFinalizeInfo(ctypes.Structure):
    _fields_ = [
        ("bytes_written", ctypes.c_uint64),
        ("effective_max_segment_bytes", ctypes.c_uint64),
        ("error_ranges_written", ctypes.c_uint32),
        ("reserved0", ctypes.c_uint32),
    ]


class _CErrorRange(ctypes.Structure):
    _fields_ = [
        ("start_sector", ctypes.c_uint64),
        ("sector_count", ctypes.c_uint64),
    ]


class _CReadMetadata(ctypes.Structure):
    _fields_ = [
        ("media_size", ctypes.c_uint64),
        ("total_bytes_read", ctypes.c_uint64),
        ("max_segment_bytes", ctypes.c_uint64),
        ("bytes_per_sector", ctypes.c_uint32),
        ("sectors_per_chunk", ctypes.c_uint32),
        ("ewf_format", ctypes.c_uint32),
        ("has_md5", ctypes.c_uint32),
        ("has_sha1", ctypes.c_uint32),
        ("error_range_count", ctypes.c_uint32),
        ("error_ranges_copied", ctypes.c_uint32),
        ("compression_level", ctypes.c_int32),
        ("compression_flags", ctypes.c_uint32),
        ("reserved0", ctypes.c_uint32),
        ("md5_raw", ctypes.c_uint8 * 16),
        ("sha1_raw", ctypes.c_uint8 * 20),
        ("case_number", ctypes.c_char * 256),
        ("description", ctypes.c_char * 256),
        ("examiner_name", ctypes.c_char * 256),
        ("evidence_number", ctypes.c_char * 256),
        ("notes", ctypes.c_char * 512),
        ("acquiry_date", ctypes.c_char * 64),
        ("system_date", ctypes.c_char * 64),
        ("acquiry_operating_system", ctypes.c_char * 128),
        ("acquiry_software_version", ctypes.c_char * 128),
        ("model", ctypes.c_char * 128),
        ("serial_number", ctypes.c_char * 128),
    ]


_CChunkCallback = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.c_void_p,
)


@dataclass(frozen=True)
class LoadedEwfShim:
    """Handle to a verified, descriptor-bound `libvestara_ewf_shim.so` instance."""

    cdll: ctypes.CDLL
    st_dev: int
    st_ino: int
    libewf_version: str
    libewf_declares_libbfio: bool
    allowed_baseline_bfio_inodes: frozenset[tuple[int, int, int]]


def _bind_shim_prototypes(cdll: ctypes.CDLL) -> None:
    """Bind strict `argtypes` and `restype` for all 7 authorized `vestara_ewf_*` symbols."""
    cdll.vestara_ewf_get_version.argtypes = []
    cdll.vestara_ewf_get_version.restype = ctypes.c_char_p

    cdll.vestara_ewf_writer_create.argtypes = [
        ctypes.POINTER(_CWriterConfig),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    cdll.vestara_ewf_writer_create.restype = ctypes.c_int

    cdll.vestara_ewf_writer_write_chunk.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    cdll.vestara_ewf_writer_write_chunk.restype = ctypes.c_int

    cdll.vestara_ewf_writer_add_acquiry_error.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    cdll.vestara_ewf_writer_add_acquiry_error.restype = ctypes.c_int

    cdll.vestara_ewf_writer_finalize_and_close.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(_CFinalizeInfo),
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    cdll.vestara_ewf_writer_finalize_and_close.restype = ctypes.c_int

    cdll.vestara_ewf_writer_abort_and_free.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
    ]
    cdll.vestara_ewf_writer_abort_and_free.restype = None

    cdll.vestara_ewf_reader_stream_logical.argtypes = [
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.c_size_t,
        ctypes.c_size_t,
        _CChunkCallback,
        ctypes.c_void_p,
        ctypes.POINTER(_CReadMetadata),
        ctypes.POINTER(_CErrorRange),
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    cdll.vestara_ewf_reader_stream_logical.restype = ctypes.c_int


def load_ewf_shim(
    shim_path: str | os.PathLike[str],
    *,
    expected_sha256: str | None = None,
    _allow_unprivileged_test_owner: bool = False,
    _pre_dlopen_hook: Callable[[int, os.stat_result], None] | None = None,
) -> LoadedEwfShim:
    """Validate and descriptor-load `libvestara_ewf_shim.so` via `/proc/self/fd/<so_fd>`.

    Production callers MUST leave `_allow_unprivileged_test_owner=False` (the
    default). There is no CLI flag, configuration setting, environment variable,
    or injectable UID callback that enables or overrides `_allow_unprivileged_test_owner`.
    Privilege is checked strictly via `os.geteuid()`, and `os.geteuid() == 0`
    unconditionally refuses `_allow_unprivileged_test_owner=True`.
    """
    global _EWF_ROLE_INITIALIZED
    global _LOADED_SHIM
    global _LOADED_SHIM_INODE_KEY
    global _LOADED_SHIM_KNOWN_ELF_INFO
    global _LIBEWF_DECLARES_LIBBFIO
    global _ALLOWED_BASELINE_BFIO_INODES

    if type(_allow_unprivileged_test_owner) is not bool:
        raise EwfShimLoadError("_allow_unprivileged_test_owner must be a strict bool")

    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _HEX64_RE.fullmatch(expected_sha256):
            raise EwfShimLoadError(
                "expected_sha256 must be a lowercase 64-character hex SHA-256 digest"
            )

    if sys.platform != "linux":
        raise EwfShimLoadError(
            f"Descriptor-bound EWF shim loading requires Linux (current platform: {sys.platform})"
        )

    euid = os.geteuid()
    if _allow_unprivileged_test_owner and euid == 0:
        raise EwfShimLoadError(
            "_allow_unprivileged_test_owner=True is unconditionally refused when running as root (euid == 0)"
        )

    so_fd, so_st = _open_shim_fd_traversing_from_root(
        shim_path,
        allow_unprivileged_test_owner=_allow_unprivileged_test_owner,
        euid=euid,
    )
    try:
        magic = os.pread(so_fd, 4, 0)
        if magic != _ELF_MAGIC:
            raise EwfShimLoadError(
                f"Shim file does not start with ELF magic (got {magic!r})"
            )

        # Parse PT_DYNAMIC directly from so_fd (also protects against unlinked shim in TOCTOU).
        try:
            shim_elf_info = parse_elf64_dynamic_info_from_fd(so_fd)
        except EwfIsolationError as exc:
            raise EwfShimLoadError(f"Invalid shim ELF64 PT_DYNAMIC metadata: {exc}") from exc

        if shim_elf_info.soname and (
            is_forbidden_sleuthkit_path(shim_elf_info.soname)
            or is_libbfio_path(shim_elf_info.soname)
        ):
            raise EwfIsolationError(
                f"Shim binary carries forbidden DT_SONAME: {shim_elf_info.soname!r}"
            )

        if expected_sha256 is not None:
            actual_sha256 = _hash_fd_sha256(so_fd, so_st.st_size)
            if not hmac.compare_digest(actual_sha256, expected_sha256):
                raise EwfShimLoadError(
                    f"Shim SHA-256 mismatch: expected={expected_sha256}, actual={actual_sha256}"
                )

        if sys.platform == "linux":
            try:
                _get_libc_statx()
            except OSError:
                pass
        inode_key = (so_st.st_dev, so_st.st_ino)
        shim_maps_id = _fd_expected_proc_maps_identity(so_fd, so_st)
        with _STATE_LOCK:
            if _EWF_ROLE_INITIALIZED:
                if _LOADED_SHIM is not None and _LOADED_SHIM_INODE_KEY == inode_key:
                    assert_ewf_runtime_isolation()
                    return _LOADED_SHIM
                raise EwfShimLoadError(
                    f"EWF role already initialized with inode {_LOADED_SHIM_INODE_KEY}; "
                    f"refusing to load different shim inode {inode_key}"
                )

            # Section 3.2 Layer 2: fail-closed initial pre-load check BEFORE dlopen().
            pre_entries = parse_proc_maps(_read_proc_self_maps())
            validate_initial_ewf_role_maps(pre_entries)

            if _pre_dlopen_hook is not None:
                _pre_dlopen_hook(so_fd, so_st)

            proc_fd_path = f"/proc/self/fd/{so_fd}"
            if not os.path.exists(proc_fd_path):
                raise EwfShimLoadError(
                    f"Descriptor path {proc_fd_path!r} unavailable; refusing pathname fallback"
                )

            rtld_mode = getattr(os, "RTLD_NOW", 2) | getattr(os, "RTLD_LOCAL", 0)
            try:
                cdll = ctypes.CDLL(proc_fd_path, mode=rtld_mode)
            except OSError as exc:
                raise EwfShimLoadError(
                    f"Descriptor-bound ctypes.CDLL({proc_fd_path!r}) failed: {exc}"
                ) from exc

            # Section 3.2 Layer 3: post-load mapping identity & DT_SONAME isolation verification.
            post_entries = parse_proc_maps(_read_proc_self_maps())
            known_shim_map = {shim_maps_id: shim_elf_info}
            declares_bfio, baseline_bfio_inodes = validate_post_load_maps(
                post_entries,
                shim_dev_major=shim_maps_id[0],
                shim_dev_minor=shim_maps_id[1],
                shim_inode=shim_maps_id[2],
                known_elf_info=known_shim_map,
            )

            try:
                _bind_shim_prototypes(cdll)
            except AttributeError as exc:
                raise EwfShimLoadError(
                    f"Loaded shim missing required vestara_ewf_* symbol: {exc}"
                ) from exc

            raw_ver = cdll.vestara_ewf_get_version()
            if not raw_ver:
                raise EwfShimLoadError("vestara_ewf_get_version() returned empty version")
            ver_str = raw_ver.decode("utf-8", errors="replace")

            loaded = LoadedEwfShim(
                cdll=cdll,
                st_dev=so_st.st_dev,
                st_ino=so_st.st_ino,
                libewf_version=ver_str,
                libewf_declares_libbfio=declares_bfio,
                allowed_baseline_bfio_inodes=baseline_bfio_inodes,
            )

            _LOADED_SHIM = loaded
            _LOADED_SHIM_INODE_KEY = inode_key
            _LOADED_SHIM_KNOWN_ELF_INFO = known_shim_map
            _LIBEWF_DECLARES_LIBBFIO = declares_bfio
            _ALLOWED_BASELINE_BFIO_INODES = baseline_bfio_inodes
            _EWF_ROLE_INITIALIZED = True
            _ensure_audit_hook_installed()
            return loaded
    finally:
        os.close(so_fd)


# ---------------------------------------------------------------------------
# High-Level Python Writer & Reader Bindings
# ---------------------------------------------------------------------------


def _require_strict_int(value: Any, name: str) -> int:
    if type(value) is not int:
        raise EwfShimError(f"{name} must be a strict int (got {type(value).__name__})")
    return value


def _encode_optional_utf8(value: str | None, name: str) -> bytes | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise EwfShimError(f"{name} must be a str or None")
    if "\x00" in value:
        raise EwfShimError(f"{name} must not contain NUL bytes")
    if not value:
        return None
    return value.encode("utf-8")


@dataclass(frozen=True)
class EwfWriterConfig:
    """Validated configuration for `EwfWriter` (also emits `AC-9` metadata snapshot)."""

    base_path: str
    media_size_bytes: int
    bytes_per_sector: int = 512
    sectors_per_chunk: int = REQUIRED_SECTORS_PER_CHUNK
    max_segment_bytes: int = DEFAULT_MAX_SEGMENT_BYTES
    compression_level: int = EWF_COMPRESSION_FAST
    compression_flags: int = EWF_COMPRESS_FLAG_NONE
    ewf_format: int = EWF_FORMAT_ENCASE6
    media_type: int = EWF_MEDIA_TYPE_FIXED
    media_flags: int = EWF_MEDIA_FLAG_PHYSICAL
    max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES
    case_number: str | None = None
    description: str | None = None
    examiner_name: str | None = None
    evidence_number: str | None = None
    notes: str | None = None
    acquiry_date: str | None = None
    system_date: str | None = None
    acquiry_operating_system: str | None = None
    acquiry_software_version: str | None = None
    model: str | None = None
    serial_number: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.base_path, str) or not self.base_path or "\x00" in self.base_path:
            raise EwfWriteError("base_path must be a non-empty NUL-free string")
        ms = _require_strict_int(self.media_size_bytes, "media_size_bytes")
        bps = _require_strict_int(self.bytes_per_sector, "bytes_per_sector")
        spc = _require_strict_int(self.sectors_per_chunk, "sectors_per_chunk")
        max_seg = _require_strict_int(self.max_segment_bytes, "max_segment_bytes")
        comp_lvl = _require_strict_int(self.compression_level, "compression_level")
        comp_flg = _require_strict_int(self.compression_flags, "compression_flags")
        fmt = _require_strict_int(self.ewf_format, "ewf_format")
        mtype = _require_strict_int(self.media_type, "media_type")
        mflags = _require_strict_int(self.media_flags, "media_flags")
        max_err = _require_strict_int(self.max_error_ranges, "max_error_ranges")

        if bps not in VALID_SECTOR_SIZES:
            raise EwfWriteError(f"bytes_per_sector must be 512 or 4096 (got {bps})")
        if spc != REQUIRED_SECTORS_PER_CHUNK:
            raise EwfWriteError(
                f"sectors_per_chunk must be {REQUIRED_SECTORS_PER_CHUNK} (got {spc})"
            )
        if ms <= 0 or ms > UINT64_MAX or (ms % bps) != 0:
            raise EwfWriteError(
                f"media_size_bytes ({ms}) must be in (0, UINT64_MAX] and an exact multiple of {bps}"
            )
        if max_seg < MIN_SEGMENT_BYTES or max_seg > UINT64_MAX:
            raise EwfWriteError(
                f"max_segment_bytes ({max_seg}) must be in [{MIN_SEGMENT_BYTES}, UINT64_MAX]"
            )
        if comp_lvl not in (EWF_COMPRESSION_NONE, EWF_COMPRESSION_FAST, EWF_COMPRESSION_BEST):
            raise EwfWriteError(f"compression_level must be 0, 1, or 2 (got {comp_lvl})")
        if comp_flg not in (EWF_COMPRESS_FLAG_NONE, EWF_COMPRESS_FLAG_EMPTY_BLOCK):
            raise EwfWriteError(f"compression_flags must be 0 or 1 (got {comp_flg})")
        if fmt != EWF_FORMAT_ENCASE6:
            raise EwfWriteError(f"ewf_format must be EWF_FORMAT_ENCASE6 (0x06), got {fmt:#x}")
        if mtype not in (
            EWF_MEDIA_TYPE_REMOVABLE,
            EWF_MEDIA_TYPE_FIXED,
            EWF_MEDIA_TYPE_OPTICAL,
            EWF_MEDIA_TYPE_MEMORY,
        ):
            raise EwfWriteError(f"Unsupported media_type: {mtype:#x}")
        if mflags not in (EWF_MEDIA_FLAG_NONE, EWF_MEDIA_FLAG_PHYSICAL):
            raise EwfWriteError(f"Unsupported media_flags: {mflags:#x}")
        if max_err < 0 or max_err > UINT32_MAX:
            raise EwfWriteError(
                f"max_error_ranges ({max_err}) must be in [0, UINT32_MAX]"
            )

    @property
    def total_sectors(self) -> int:
        return self.media_size_bytes // self.bytes_per_sector

    def to_metadata_snapshot(self) -> dict[str, Any]:
        """Return writer-only E01 metadata snapshot (`AC-9` — no secrets/tokens)."""
        return {
            "media_size_bytes": self.media_size_bytes,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_chunk": self.sectors_per_chunk,
            "requested_max_segment_bytes": self.max_segment_bytes,
            "compression_level": self.compression_level,
            "compression_flags": self.compression_flags,
            "ewf_format": self.ewf_format,
            "media_type": self.media_type,
            "media_flags": self.media_flags,
            "max_error_ranges": self.max_error_ranges,
            "headers": {
                "case_number": self.case_number,
                "description": self.description,
                "examiner_name": self.examiner_name,
                "evidence_number": self.evidence_number,
                "notes": self.notes,
                "acquiry_date": self.acquiry_date,
                "system_date": self.system_date,
                "acquiry_operating_system": self.acquiry_operating_system,
                "acquiry_software_version": self.acquiry_software_version,
                "model": self.model,
                "serial_number": self.serial_number,
            },
        }


@dataclass(frozen=True)
class EwfFinalizeResult:
    """Result returned by `EwfWriter.finalize_and_close()`."""

    bytes_written: int
    effective_max_segment_bytes: int
    error_ranges_written: int
    stored_md5_hex: str
    stored_sha1_hex: str
    writer_metadata_snapshot: dict[str, Any]


@dataclass(frozen=True)
class EwfReadVerificationResult:
    """Result returned by `EwfReader.stream_and_verify()`."""

    segment_paths: tuple[str, ...]
    media_size_bytes: int
    total_bytes_read: int
    bytes_per_sector: int
    sectors_per_chunk: int
    max_segment_bytes: int
    ewf_format: int
    compression_level: int
    compression_flags: int
    stored_md5_hex: str | None
    stored_sha1_hex: str | None
    computed_acquired_sha256: str
    computed_acquired_blake2b: str
    computed_md5_hex: str
    computed_sha1_hex: str
    bad_sector_ranges: tuple[BadSectorRange, ...]
    readable_extents_v1: ReadableExtentsV1Result | None
    headers: dict[str, str]


class EwfWriter:
    """Context-managed E01 writer backed by `_ewf_shim.c` (`vestara_ewf_writer_*`)."""

    def __init__(self, shim: LoadedEwfShim, config: EwfWriterConfig) -> None:
        assert_ewf_runtime_isolation()
        self._shim = shim
        self._config = config
        self._handle = ctypes.c_void_p(None)
        self._bytes_written = 0
        self._closed = False
        self._poisoned = False

        base_bytes = config.base_path.encode("utf-8")
        c_cfg = _CWriterConfig(
            base_path=base_bytes,
            media_size=config.media_size_bytes,
            max_segment_bytes=config.max_segment_bytes,
            bytes_per_sector=config.bytes_per_sector,
            sectors_per_chunk=config.sectors_per_chunk,
            compression_level=config.compression_level,
            compression_flags=config.compression_flags,
            ewf_format=config.ewf_format,
            media_type=config.media_type,
            media_flags=config.media_flags,
            max_error_ranges=config.max_error_ranges,
            case_number=_encode_optional_utf8(config.case_number, "case_number"),
            description=_encode_optional_utf8(config.description, "description"),
            examiner_name=_encode_optional_utf8(config.examiner_name, "examiner_name"),
            evidence_number=_encode_optional_utf8(config.evidence_number, "evidence_number"),
            notes=_encode_optional_utf8(config.notes, "notes"),
            acquiry_date=_encode_optional_utf8(config.acquiry_date, "acquiry_date"),
            system_date=_encode_optional_utf8(config.system_date, "system_date"),
            acquiry_operating_system=_encode_optional_utf8(
                config.acquiry_operating_system, "acquiry_operating_system"
            ),
            acquiry_software_version=_encode_optional_utf8(
                config.acquiry_software_version, "acquiry_software_version"
            ),
            model=_encode_optional_utf8(config.model, "model"),
            serial_number=_encode_optional_utf8(config.serial_number, "serial_number"),
        )
        err_buf = ctypes.create_string_buffer(_ERR_BUF_SIZE)
        rc = shim.cdll.vestara_ewf_writer_create(
            ctypes.byref(c_cfg),
            ctypes.byref(self._handle),
            err_buf,
            len(err_buf),
        )
        if rc != 0 or not self._handle.value:
            self._closed = True
            self._poisoned = True
            msg = err_buf.value.decode("utf-8", errors="replace")
            raise EwfWriteError(f"vestara_ewf_writer_create failed: {msg}")

    @property
    def bytes_written(self) -> int:
        return self._bytes_written

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def is_poisoned(self) -> bool:
        return self._poisoned

    def __enter__(self) -> EwfWriter:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._closed:
            self.abort_and_free()

    def write_chunk(self, data: bytes | bytearray | memoryview) -> None:
        """Write one non-empty logical data chunk; poisons & aborts writer on any native error."""
        if self._poisoned:
            raise EwfWriteError("EwfWriter is poisoned after a prior write failure")
        if self._closed or not self._handle.value:
            raise EwfWriteError("EwfWriter is already closed or finalized")
        mv = memoryview(data)
        if mv.ndim != 1 or mv.itemsize != 1:
            mv = mv.cast("B")
        n = len(mv)
        if n == 0:
            raise EwfWriteError("write_chunk requires a non-empty buffer")
        raw_bytes = bytes(mv) if not isinstance(data, bytes) else data
        err_buf = ctypes.create_string_buffer(_ERR_BUF_SIZE)
        rc = self._shim.cdll.vestara_ewf_writer_write_chunk(
            self._handle,
            raw_bytes,
            n,
            err_buf,
            len(err_buf),
        )
        if rc != 0:
            # Poison, abort, and close immediately so partial C writes cannot leave
            # Python and native byte accounting inconsistent.
            self._poisoned = True
            self.abort_and_free()
            msg = err_buf.value.decode("utf-8", errors="replace")
            raise EwfWriteError(f"vestara_ewf_writer_write_chunk failed: {msg}")
        self._bytes_written += n

    def add_acquiry_error(self, start_sector: int, sector_count: int) -> None:
        """Append one coalesced bad-sector range after strict Python-side ABI & geometry checks."""
        if self._poisoned:
            raise EwfWriteError("EwfWriter is poisoned after a prior write failure")
        if self._closed or not self._handle.value:
            raise EwfWriteError("EwfWriter is already closed or finalized")

        start = _require_strict_int(start_sector, "start_sector")
        count = _require_strict_int(sector_count, "sector_count")

        # Validate EWF1 uint32 bounds BEFORE narrowing to ctypes.c_uint64 so
        # values > UINT64_MAX can never wrap to valid small integers.
        if start < 0 or start > UINT32_MAX:
            raise EwfWriteError(
                f"start_sector ({start}) out of EWF1 uint32 bounds [0, {UINT32_MAX}]"
            )
        if count < 1 or count > UINT32_MAX:
            raise EwfWriteError(
                f"sector_count ({count}) out of EWF1 uint32 bounds [1, {UINT32_MAX}]"
            )
        if count > (UINT32_MAX - start) + 1:
            raise EwfWriteError(
                f"acquiry error range [{start}, {start + count - 1}] overflows UINT32_MAX ({UINT32_MAX})"
            )

        total_sectors = self._config.total_sectors
        if start >= total_sectors or count > (total_sectors - start):
            raise EwfWriteError(
                f"acquiry error range [{start}, {start + count}) exceeds configured "
                f"media total_sectors ({total_sectors})"
            )

        err_buf = ctypes.create_string_buffer(_ERR_BUF_SIZE)
        rc = self._shim.cdll.vestara_ewf_writer_add_acquiry_error(
            self._handle,
            ctypes.c_uint64(start),
            ctypes.c_uint64(count),
            err_buf,
            len(err_buf),
        )
        if rc != 0:
            msg = err_buf.value.decode("utf-8", errors="replace")
            raise EwfWriteError(f"vestara_ewf_writer_add_acquiry_error failed: {msg}")

    def finalize_and_close(self, md5_hex: str, sha1_hex: str) -> EwfFinalizeResult:
        """Embed MD5/SHA-1, finalize E01 metadata, close & free unconditionally."""
        assert_ewf_runtime_isolation()
        if self._poisoned:
            raise EwfWriteError("EwfWriter is poisoned after a prior write failure")
        if self._closed or not self._handle.value:
            raise EwfWriteError("EwfWriter is already closed or finalized")
        if not isinstance(md5_hex, str) or not _HEX32_RE.fullmatch(md5_hex):
            self.abort_and_free()
            raise EwfWriteError("md5_hex must be a lowercase 32-character hex digest")
        if not isinstance(sha1_hex, str) or not _HEX40_RE.fullmatch(sha1_hex):
            self.abort_and_free()
            raise EwfWriteError("sha1_hex must be a lowercase 40-character hex digest")

        md5_raw = bytes.fromhex(md5_hex)
        sha1_raw = bytes.fromhex(sha1_hex)
        out_info = _CFinalizeInfo()
        err_buf = ctypes.create_string_buffer(_ERR_BUF_SIZE)

        rc = self._shim.cdll.vestara_ewf_writer_finalize_and_close(
            ctypes.byref(self._handle),
            md5_raw,
            len(md5_raw),
            sha1_raw,
            len(sha1_raw),
            ctypes.byref(out_info),
            err_buf,
            len(err_buf),
        )
        # C unconditionally takes ownership and NULLs self._handle on both success & error.
        self._closed = True
        if rc != 0:
            self._poisoned = True
            msg = err_buf.value.decode("utf-8", errors="replace")
            raise EwfWriteError(f"vestara_ewf_writer_finalize_and_close failed: {msg}")

        snapshot = self._config.to_metadata_snapshot()
        snapshot["effective_libewf_max_segment_bytes"] = int(out_info.effective_max_segment_bytes)
        return EwfFinalizeResult(
            bytes_written=int(out_info.bytes_written),
            effective_max_segment_bytes=int(out_info.effective_max_segment_bytes),
            error_ranges_written=int(out_info.error_ranges_written),
            stored_md5_hex=md5_hex,
            stored_sha1_hex=sha1_hex,
            writer_metadata_snapshot=snapshot,
        )

    def abort_and_free(self) -> None:
        """Idempotently close and free the native writer handle."""
        if self._handle.value:
            self._shim.cdll.vestara_ewf_writer_abort_and_free(ctypes.byref(self._handle))
        self._closed = True


class EwfReader:
    """Manifest-ordered E01 logical reader with `WS1-T8c` and `V1` verification."""

    def __init__(self, shim: LoadedEwfShim) -> None:
        self._shim = shim

    def stream_and_verify(
        self,
        segment_paths: Sequence[str | os.PathLike[str]],
        *,
        expected_media_size_bytes: int | None = None,
        expected_acquired_sha256: str | None = None,
        expected_acquired_blake2b: str | None = None,
        expected_md5_hex: str | None = None,
        expected_sha1_hex: str | None = None,
        expected_bad_sector_ranges: Sequence[BadSectorRange | tuple[int, int]] | None = None,
        compute_readable_extents_v1: bool = True,
        max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES,
        read_chunk_bytes: int = DEFAULT_READ_CHUNK_BYTES,
        chunk_callback: Callable[[bytes], None] | None = None,
    ) -> EwfReadVerificationResult:
        """Stream all logical bytes from an explicit manifest-ordered segment list and verify."""
        assert_ewf_runtime_isolation()

        if not segment_paths:
            raise EwfReadError("segment_paths must be a non-empty manifest-ordered sequence")
        max_err = _require_strict_int(max_error_ranges, "max_error_ranges")
        chunk_sz = _require_strict_int(read_chunk_bytes, "read_chunk_bytes")
        if max_err < 0 or max_err > UINT32_MAX:
            raise EwfReadError(f"max_error_ranges ({max_err}) must be in [0, UINT32_MAX]")
        if chunk_sz < 512 or chunk_sz > 64 * 1024 * 1024:
            raise EwfReadError(f"read_chunk_bytes ({chunk_sz}) out of allowed range")

        normalized_paths: list[str] = []
        seen_paths: set[str] = set()
        for idx, p in enumerate(segment_paths):
            s = os.fspath(p)
            if not isinstance(s, str) or not s or "\x00" in s:
                raise EwfReadError(f"segment_paths[{idx}] must be a non-empty NUL-free string")
            if s in seen_paths:
                raise EwfReadError(f"Duplicate segment path in manifest list: {s!r}")
            seen_paths.add(s)
            normalized_paths.append(s)

        encoded_paths = [s.encode("utf-8") for s in normalized_paths]
        c_paths = (ctypes.c_char_p * len(encoded_paths))(*encoded_paths)

        c_meta = _CReadMetadata()
        err_buf_len = max(1, max_err)
        c_err_ranges = (_CErrorRange * err_buf_len)()
        err_buf = ctypes.create_string_buffer(_ERR_BUF_SIZE)

        sha256_h = hashlib.sha256()
        blake2b_h = hashlib.blake2b(digest_size=32)
        md5_h = hashlib.md5()
        sha1_h = hashlib.sha1()

        v1_hasher: ReadableExtentsV1Hasher | None = None
        parsed_ranges: tuple[BadSectorRange, ...] | None = None
        cb_error: list[BaseException] = []

        def _on_chunk(data_ptr: Any, length: int, _ctx: Any) -> int:
            nonlocal v1_hasher, parsed_ranges
            try:
                if compute_readable_extents_v1 and v1_hasher is None:
                    # Out-meta and error2 ranges are populated in C prior to the read loop.
                    media_sz = int(c_meta.media_size)
                    bps = int(c_meta.bytes_per_sector)
                    raw_ranges = [
                        (int(c_err_ranges[i].start_sector), int(c_err_ranges[i].sector_count))
                        for i in range(int(c_meta.error_ranges_copied))
                    ]
                    parsed_ranges = coalesce_bad_sector_ranges(
                        raw_ranges,
                        media_size_bytes=media_sz,
                        sector_size=bps,
                        max_error_ranges=max_err,
                    )
                    v1_hasher = ReadableExtentsV1Hasher(
                        media_size_bytes=media_sz,
                        bad_sector_ranges=parsed_ranges,
                        sector_size=bps,
                        max_error_ranges=max_err,
                    )

                chunk = ctypes.string_at(data_ptr, length)
                sha256_h.update(chunk)
                blake2b_h.update(chunk)
                md5_h.update(chunk)
                sha1_h.update(chunk)
                if v1_hasher is not None:
                    v1_hasher.update(chunk)
                if chunk_callback is not None:
                    chunk_callback(chunk)
                return 0
            except BaseException as exc:  # pragma: no cover - surfaced below
                cb_error.append(exc)
                return -1

        c_cb = _CChunkCallback(_on_chunk)
        rc = self._shim.cdll.vestara_ewf_reader_stream_logical(
            c_paths,
            len(encoded_paths),
            chunk_sz,
            c_cb,
            None,
            ctypes.byref(c_meta),
            c_err_ranges,
            max_err,
            err_buf,
            len(err_buf),
        )

        if cb_error:
            raise EwfReadError(f"Reader callback failed: {cb_error[0]}") from cb_error[0]
        if rc != 0:
            msg = err_buf.value.decode("utf-8", errors="replace")
            raise EwfReadError(f"vestara_ewf_reader_stream_logical failed: {msg}")

        media_size = int(c_meta.media_size)
        total_read = int(c_meta.total_bytes_read)
        bps = int(c_meta.bytes_per_sector)
        if total_read != media_size:
            raise EwfReadError(
                f"Logical byte count mismatch: read={total_read}, media_size={media_size}"
            )
        if expected_media_size_bytes is not None and media_size != expected_media_size_bytes:
            raise EwfReadError(
                f"media_size mismatch: expected={expected_media_size_bytes}, actual={media_size}"
            )

        if parsed_ranges is None:
            raw_ranges = [
                (int(c_err_ranges[i].start_sector), int(c_err_ranges[i].sector_count))
                for i in range(int(c_meta.error_ranges_copied))
            ]
            parsed_ranges = coalesce_bad_sector_ranges(
                raw_ranges,
                media_size_bytes=media_size,
                sector_size=bps,
                max_error_ranges=max_err,
            )

        if expected_bad_sector_ranges is not None:
            expected_coalesced = coalesce_bad_sector_ranges(
                expected_bad_sector_ranges,
                media_size_bytes=media_size,
                sector_size=bps,
                max_error_ranges=max_err,
            )
            if parsed_ranges != expected_coalesced:
                raise EwfReadError(
                    f"E01 error2 bad-sector ranges mismatch: expected={expected_coalesced}, "
                    f"actual={parsed_ranges}"
                )

        v1_result: ReadableExtentsV1Result | None = None
        if compute_readable_extents_v1:
            if v1_hasher is None:
                raise EwfReadError("ReadableExtentsV1Hasher did not receive any logical stream bytes")
            v1_result = v1_hasher.finalize()

        computed_sha256 = sha256_h.hexdigest()
        computed_blake2b = blake2b_h.hexdigest()
        computed_md5 = md5_h.hexdigest()
        computed_sha1 = sha1_h.hexdigest()

        stored_md5 = bytes(c_meta.md5_raw).hex() if c_meta.has_md5 else None
        stored_sha1 = bytes(c_meta.sha1_raw).hex() if c_meta.has_sha1 else None

        if stored_md5 is not None and not hmac.compare_digest(stored_md5, computed_md5):
            raise EwfReadError(
                f"Stored E01 MD5 mismatch: stored={stored_md5}, computed={computed_md5}"
            )
        if stored_sha1 is not None and not hmac.compare_digest(stored_sha1, computed_sha1):
            raise EwfReadError(
                f"Stored E01 SHA-1 mismatch: stored={stored_sha1}, computed={computed_sha1}"
            )
        if expected_md5_hex is not None and not hmac.compare_digest(expected_md5_hex, computed_md5):
            raise EwfReadError(
                f"Expected MD5 mismatch: expected={expected_md5_hex}, computed={computed_md5}"
            )
        if expected_sha1_hex is not None and not hmac.compare_digest(expected_sha1_hex, computed_sha1):
            raise EwfReadError(
                f"Expected SHA-1 mismatch: expected={expected_sha1_hex}, computed={computed_sha1}"
            )
        if expected_acquired_sha256 is not None and not hmac.compare_digest(
            expected_acquired_sha256, computed_sha256
        ):
            raise EwfReadError(
                f"Expected acquired_stream_sha256 mismatch: expected={expected_acquired_sha256}, "
                f"computed={computed_sha256}"
            )
        if expected_acquired_blake2b is not None and not hmac.compare_digest(
            expected_acquired_blake2b, computed_blake2b
        ):
            raise EwfReadError(
                f"Expected acquired_stream_blake2b mismatch: expected={expected_acquired_blake2b}, "
                f"computed={computed_blake2b}"
            )

        headers = {
            "case_number": c_meta.case_number.decode("utf-8", errors="replace"),
            "description": c_meta.description.decode("utf-8", errors="replace"),
            "examiner_name": c_meta.examiner_name.decode("utf-8", errors="replace"),
            "evidence_number": c_meta.evidence_number.decode("utf-8", errors="replace"),
            "notes": c_meta.notes.decode("utf-8", errors="replace"),
            "acquiry_date": c_meta.acquiry_date.decode("utf-8", errors="replace"),
            "system_date": c_meta.system_date.decode("utf-8", errors="replace"),
            "acquiry_operating_system": c_meta.acquiry_operating_system.decode(
                "utf-8", errors="replace"
            ),
            "acquiry_software_version": c_meta.acquiry_software_version.decode(
                "utf-8", errors="replace"
            ),
            "model": c_meta.model.decode("utf-8", errors="replace"),
            "serial_number": c_meta.serial_number.decode("utf-8", errors="replace"),
        }

        return EwfReadVerificationResult(
            segment_paths=tuple(normalized_paths),
            media_size_bytes=media_size,
            total_bytes_read=total_read,
            bytes_per_sector=bps,
            sectors_per_chunk=int(c_meta.sectors_per_chunk),
            max_segment_bytes=int(c_meta.max_segment_bytes),
            ewf_format=int(c_meta.ewf_format),
            compression_level=int(c_meta.compression_level),
            compression_flags=int(c_meta.compression_flags),
            stored_md5_hex=stored_md5,
            stored_sha1_hex=stored_sha1,
            computed_acquired_sha256=computed_sha256,
            computed_acquired_blake2b=computed_blake2b,
            computed_md5_hex=computed_md5,
            computed_sha1_hex=computed_sha1,
            bad_sector_ranges=parsed_ranges,
            readable_extents_v1=v1_result,
            headers=headers,
        )
