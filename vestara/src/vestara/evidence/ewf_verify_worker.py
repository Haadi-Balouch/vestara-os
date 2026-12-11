# SPDX-License-Identifier: GPL-3.0-or-later
"""Sandboxed E01 verification parser worker (Phase 4b Revision 3).

Executed exclusively inside the hardened `_ewf_sandbox_launcher` namespace jail:
    /usr/bin/python3 -I -B -u /opt/vestara/src/vestara/evidence/ewf_verify_worker.py

Security lifecycle:
1. Reads bounded canonical JSON verification request from fd `0` (`<= 1 MiB`).
2. Validates manifest-ordered `/snap/<safe_basename>` segment paths and exact
   `/opt/vestara/shim/libvestara_ewf_shim.so` path + SHA-256.
3. Verifies single-threaded worker state (`Threads == 1` in `/proc/self/status`).
4. Loads Phase 4a's unmodified `libvestara_ewf_shim.so` via `load_ewf_shim()`
   with `_allow_unprivileged_test_owner=False`.
5. Allocates exactly ONE module-anchored `ctypes.CFUNCTYPE` (`_CChunkCallback`)
   dispatcher, transitions all `w+x` mappings in `/proc/self/maps` to strict
   `PROT_READ | PROT_EXEC` (`r-xp`) via `libc.mprotect`, and fails closed if
   any `w+x` mapping remains (`assert_no_rwx_mappings()`).
6. Installs `ewf_seccomp` with mandatory `SECCOMP_FILTER_FLAG_TSYNC` BEFORE
   opening any E01 segment.
7. Re-verifies zero `w+x` mappings immediately before calling `libewf` AND on
   the first chunk callback when untrusted E01 parsing begins, plus Phase 4a's
   `assert_ewf_runtime_isolation()`.
8. Streams logical bytes directly through `shim.cdll.vestara_ewf_reader_stream_logical`
   using the single retained `r-xp` callback (zero additional `CFUNCTYPE`
   allocations), computes SHA-256, BLAKE2b, MD5, SHA-1, and `ReadableExtentsV1`.
9. Writes bounded canonical JSON response (`<= 16 MiB`) to fd `3`, flushes
   `stderr` (fd `2`), and exits cleanly via `os._exit(exit_code)` (`exit_group`)
   so `Py_FinalizeEx` never invokes `ffi_closure_free()` on the `r-xp` slab.
"""

from __future__ import annotations

import os
import sys

# Under `python3 -I`, sys.path excludes cwd and PYTHONPATH; add the sandboxed
# `/opt/vestara/src` root explicitly when executed as the main worker script.
if __name__ == "__main__":
    _worker_src_root = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )
    if _worker_src_root not in sys.path:
        sys.path.insert(0, _worker_src_root)

import ctypes
from dataclasses import dataclass
import errno
import hashlib
import hmac
import json
import re
from typing import Any, Callable, Mapping, Sequence

from vestara.evidence.durability import UnsafeEvidencePathError
from vestara.evidence.ewf_hashing import (
    BadSectorRange,
    DEFAULT_MAX_ERROR_RANGES,
    ReadableExtentsV1Hasher,
    VALID_SECTOR_SIZES,
    coalesce_bad_sector_ranges,
)
from vestara.evidence.ewf_seccomp import SeccompInstallError, install_ewf_verify_seccomp
from vestara.evidence.ewf_shim import (
    DEFAULT_READ_CHUNK_BYTES,
    EwfIsolationError,
    EwfReadError,
    EwfShimLoadError,
    LoadedEwfShim,
    UINT32_MAX,
    VESTARA_EWF_RC_ERR_CAPACITY,
    VESTARA_EWF_RC_ERR_GENERIC,
    VESTARA_EWF_RC_ERR_INTERNAL_BOOKKEEPING,
    VESTARA_EWF_RC_ERR_INVALID_ARG,
    VESTARA_EWF_RC_ERR_IO_OR_OS,
    VESTARA_EWF_RC_ERR_LIBEWF_UNCLASSIFIED,
    VESTARA_EWF_RC_ERR_OOM,
    VESTARA_EWF_RC_ERR_PARSER_INIT,
    VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH,
    _CChunkCallback,
    _CErrorRange,
    _CReadMetadata,
    assert_ewf_runtime_isolation,
    load_ewf_shim,
)


# ---------------------------------------------------------------------------
# Constants & Strict Contracts
# ---------------------------------------------------------------------------

WORKER_REQUEST_SCHEMA_VERSION = 1
WORKER_RESPONSE_SCHEMA_VERSION = 1

SANDBOX_SHIM_PATH = "/opt/vestara/shim/libvestara_ewf_shim.so"
SANDBOX_SNAP_PREFIX = "/snap/"

REQUEST_FD = 0
RESPONSE_FD = 3

MAX_REQUEST_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB
_ERR_BUF_SIZE = 1024

PROT_READ_LINUX = 0x1
PROT_EXEC_LINUX = 0x4

_SNAP_SEG_PATH_RE = re.compile(r"^/snap/[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_ALLOWED_REQUEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "shim_path",
        "shim_sha256",
        "segment_paths",
        "expected_media_size_bytes",
        "expected_acquired_sha256",
        "expected_acquired_blake2b",
        "expected_md5_hex",
        "expected_sha1_hex",
        "expected_bad_sector_ranges",
        "compute_readable_extents_v1",
        "max_error_ranges",
        "read_chunk_bytes",
    }
)


# ---------------------------------------------------------------------------
# Structured Worker Error Classification Contract (F1 Revision 4)
# ---------------------------------------------------------------------------

ERROR_CLASS_CONTAINER_INTEGRITY = "CONTAINER_INTEGRITY_ERROR"
ERROR_CLASS_OPERATIONAL = "OPERATIONAL_ERROR"
VALID_WORKER_ERROR_CLASSES: frozenset[str] = frozenset(
    {
        ERROR_CLASS_CONTAINER_INTEGRITY,
        ERROR_CLASS_OPERATIONAL,
    }
)

CONTAINER_INTEGRITY_ERROR_CODES: frozenset[str] = frozenset(
    {
        "CONTAINER_STORED_MD5_MISMATCH",
        "CONTAINER_STORED_SHA1_MISMATCH",
        "CONTAINER_EXPECTED_MD5_MISMATCH",
        "CONTAINER_EXPECTED_SHA1_MISMATCH",
        "CONTAINER_ACQUIRED_SHA256_MISMATCH",
        "CONTAINER_ACQUIRED_BLAKE2B_MISMATCH",
        "CONTAINER_MEDIA_SIZE_MISMATCH",
        "CONTAINER_STREAM_LENGTH_MISMATCH",
        "CONTAINER_EMPTY_STREAM",
        "CONTAINER_BAD_SECTOR_RANGES_MISMATCH",
        "CONTAINER_BAD_SECTOR_METADATA_INVALID",
    }
)

OPERATIONAL_ERROR_CODES: frozenset[str] = frozenset(
    {
        "REQUEST_VALIDATION_FAILED",
        "SANDBOX_WXE_VIOLATION",
        "SANDBOX_SECCOMP_FAILED",
        "SANDBOX_THREAD_CHECK_FAILED",
        "SHIM_LOAD_FAILED",
        "SHIM_ISOLATION_FAILED",
        "SHIM_INVALID_ARGUMENT",
        "SHIM_PARSER_INIT_FAILED",
        "SHIM_IO_OR_OS_ERROR",
        "SHIM_CAPACITY_EXCEEDED",
        "SHIM_LIBEWF_UNCLASSIFIED_ERROR",
        "RESOURCE_EXHAUSTION",
        "WORKER_INTERNAL_ERROR",
        "WORKER_SIGNAL_TERMINATED",
        "WORKER_MALFORMED_ERROR_ENVELOPE",
        "WORKER_RESPONSE_PROTOCOL_ERROR",
        "WORKER_ABNORMAL_EXIT",
    }
)

_SHIM_OPERATIONAL_RC_TO_CODE: dict[int, str] = {
    VESTARA_EWF_RC_ERR_GENERIC: "WORKER_INTERNAL_ERROR",
    VESTARA_EWF_RC_ERR_INVALID_ARG: "SHIM_INVALID_ARGUMENT",
    VESTARA_EWF_RC_ERR_OOM: "RESOURCE_EXHAUSTION",
    VESTARA_EWF_RC_ERR_PARSER_INIT: "SHIM_PARSER_INIT_FAILED",
    VESTARA_EWF_RC_ERR_IO_OR_OS: "SHIM_IO_OR_OS_ERROR",
    VESTARA_EWF_RC_ERR_CAPACITY: "SHIM_CAPACITY_EXCEEDED",
    VESTARA_EWF_RC_ERR_LIBEWF_UNCLASSIFIED: "SHIM_LIBEWF_UNCLASSIFIED_ERROR",
    VESTARA_EWF_RC_ERR_INTERNAL_BOOKKEEPING: "WORKER_INTERNAL_ERROR",
}


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SandboxWorkerError(RuntimeError):
    """Base error raised inside `ewf_verify_worker.py`."""


class SandboxRequestValidationError(SandboxWorkerError):
    """Raised when the worker request JSON violates schema or path invariants."""


class SandboxWxeViolationError(SandboxWorkerError):
    """Raised fail-closed whenever any writable-executable (`w+x`) mapping exists."""


class OperationalWorkerError(SandboxWorkerError):
    """Structured non-integrity operational error inside `ewf_verify_worker.py`."""

    def __init__(self, error_code: str, message: str) -> None:
        if type(error_code) is not str or error_code not in OPERATIONAL_ERROR_CODES:
            raise ValueError(f"Invalid operational error_code: {error_code!r}")
        super().__init__(message)
        self.error_code = error_code


class ContainerIntegrityError(EwfReadError):
    """Structured container-integrity mismatch independently established by the worker."""

    def __init__(self, error_code: str, message: str) -> None:
        if type(error_code) is not str or error_code not in CONTAINER_INTEGRITY_ERROR_CODES:
            raise ValueError(f"Invalid container integrity error_code: {error_code!r}")
        super().__init__(message)
        self.error_code = error_code


class InvalidContainerBadSectorMetadataError(ContainerIntegrityError):
    """Raised strictly when container-provided EWF1 `error2` metadata violates format invariants."""

    def __init__(self, message: str) -> None:
        super().__init__("CONTAINER_BAD_SECTOR_METADATA_INVALID", message)


# ---------------------------------------------------------------------------
# Pure `/proc/self/maps` W^X & `/proc/self/status` Thread Validators
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProcMapSegment:
    """Single parsed `/proc/self/maps` VMA entry (including anonymous mappings)."""

    start: int
    end: int
    perms: str
    offset: str
    dev: str
    inode: int
    pathname: str
    raw_line: str

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def is_executable(self) -> bool:
        return "x" in self.perms

    @property
    def is_writable_and_executable(self) -> bool:
        return ("w" in self.perms) and ("x" in self.perms)


def parse_proc_maps_all(maps_text: str) -> tuple[ProcMapSegment, ...]:
    """Parse ALL `/proc/self/maps` entries (both file-backed and anonymous)."""
    segments: list[ProcMapSegment] = []
    for raw in maps_text.splitlines():
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        parts = line.split(None, 5)
        if len(parts) < 5 or "-" not in parts[0]:
            raise SandboxWxeViolationError(f"Malformed /proc/self/maps line: {line!r}")
        start_s, end_s = parts[0].split("-", 1)
        try:
            start = int(start_s, 16)
            end = int(end_s, 16)
            inode = int(parts[4], 10)
        except ValueError as exc:
            raise SandboxWxeViolationError(f"Malformed /proc/self/maps numeric field: {line!r}") from exc
        if end < start:
            raise SandboxWxeViolationError(f"Invalid /proc/self/maps address range: {line!r}")
        pathname = parts[5].strip() if len(parts) >= 6 else ""
        segments.append(
            ProcMapSegment(
                start=start,
                end=end,
                perms=parts[1],
                offset=parts[2],
                dev=parts[3],
                inode=inode,
                pathname=pathname,
                raw_line=line,
            )
        )
    if not segments:
        raise SandboxWxeViolationError("Empty /proc/self/maps — refusing to assume W^X")
    return tuple(segments)


def find_rwx_mappings(maps_text: str) -> tuple[ProcMapSegment, ...]:
    """Return every VMA entry in `maps_text` that has both `w` and `x` permissions."""
    return tuple(seg for seg in parse_proc_maps_all(maps_text) if seg.is_writable_and_executable)


def assert_no_rwx_mappings(
    maps_text: str | None = None,
    *,
    stage: str = "unspecified",
) -> tuple[int, int]:
    """Verify ZERO `w+x` mappings exist in `/proc/self/maps`.

    Returns `(exec_mapping_count, rwx_mapping_count)` where `rwx_mapping_count == 0`,
    or raises `SandboxWxeViolationError` fail-closed.
    """
    text = maps_text if maps_text is not None else _read_proc_self_maps_text()
    all_segs = parse_proc_maps_all(text)
    exec_segs = [seg for seg in all_segs if seg.is_executable]
    rwx_segs = [seg for seg in exec_segs if seg.is_writable_and_executable]
    if rwx_segs:
        offenders = [seg.raw_line for seg in rwx_segs]
        raise SandboxWxeViolationError(
            f"W^X violation at stage={stage!r}: {len(offenders)} writable-executable "
            f"mapping(s) detected: {offenders}"
        )
    return len(exec_segs), 0


def parse_proc_status_thread_count(status_text: str) -> int:
    """Extract `Threads:` integer count from `/proc/self/status`."""
    for line in status_text.splitlines():
        if line.startswith("Threads:"):
            val = line.split(":", 1)[1].strip()
            try:
                count = int(val, 10)
            except ValueError as exc:
                raise OperationalWorkerError(
                    "SANDBOX_THREAD_CHECK_FAILED",
                    f"Malformed Threads field in /proc/self/status: {line!r}",
                ) from exc
            if count < 1:
                raise OperationalWorkerError(
                    "SANDBOX_THREAD_CHECK_FAILED",
                    f"Invalid Threads count in /proc/self/status: {count}",
                )
            return count
    raise OperationalWorkerError(
        "SANDBOX_THREAD_CHECK_FAILED",
        "Missing Threads field in /proc/self/status",
    )


def assert_single_threaded(status_text: str | None = None) -> int:
    """Verify the worker is strictly single-threaded (`Threads == 1`) before hardening."""
    if status_text is None:
        try:
            with open("/proc/self/status", "r", encoding="utf-8", errors="replace") as fh:
                status_text = fh.read()
        except OSError as exc:
            raise OperationalWorkerError(
                "SANDBOX_THREAD_CHECK_FAILED",
                f"Unable to read /proc/self/status: {exc}",
            ) from exc
    threads = parse_proc_status_thread_count(status_text)
    if threads != 1:
        raise OperationalWorkerError(
            "SANDBOX_THREAD_CHECK_FAILED",
            f"Worker must be strictly single-threaded before W^X/seccomp hardening (Threads={threads})",
        )
    return threads


def _read_proc_self_maps_text() -> str:
    try:
        with open("/proc/self/maps", "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        raise SandboxWxeViolationError(f"Unable to read /proc/self/maps: {exc}") from exc


def harden_rwx_mappings_to_rx(
    *,
    _mprotect_fn: Callable[[int, int, int], int] | None = None,
    _get_errno_fn: Callable[[], int] | None = None,
) -> tuple[str, ...]:
    """Transition every `w+x` mapping in `/proc/self/maps` to `PROT_READ | PROT_EXEC`.

    Re-reads `/proc/self/maps` immediately afterward and fails closed if any
    writable-executable mapping remains.
    """
    if _mprotect_fn is None:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        libc.mprotect.restype = ctypes.c_int

        def _do_mprotect(addr: int, size: int, prot: int) -> int:
            return int(libc.mprotect(ctypes.c_void_p(addr), ctypes.c_size_t(size), prot))

        mprotect_call = _do_mprotect
        get_errno_call = ctypes.get_errno
    else:
        mprotect_call = _mprotect_fn
        get_errno_call = _get_errno_fn or (lambda: errno.EACCES)

    before_text = _read_proc_self_maps_text()
    rwx_segs = find_rwx_mappings(before_text)
    transitioned: list[str] = []
    for seg in rwx_segs:
        rc = mprotect_call(seg.start, seg.size, PROT_READ_LINUX | PROT_EXEC_LINUX)
        if rc != 0:
            err = get_errno_call()
            raise SandboxWxeViolationError(
                f"mprotect(PROT_READ|PROT_EXEC) failed on {seg.raw_line!r} (rc={rc}, errno={err})"
            )
        transitioned.append(seg.raw_line)

    assert_no_rwx_mappings(stage="post_mprotect_pre_seccomp")
    return tuple(transitioned)


# ---------------------------------------------------------------------------
# Single Retained `libffi` Callback Dispatcher (Never Recreated After RX)
# ---------------------------------------------------------------------------

_ACTIVE_CHUNK_HANDLER: Callable[[Any, int, Any], int] | None = None
_PREBOUND_CHUNK_CALLBACK: Any = None


def _static_chunk_dispatch(data_ptr: Any, length: int, ctx: Any) -> int:
    handler = _ACTIVE_CHUNK_HANDLER
    if handler is None:
        return -1
    return handler(data_ptr, length, ctx)


def get_or_create_prebound_chunk_callback() -> Any:
    """Allocate and retain strictly ONE `_CChunkCallback` closure for the worker's lifetime."""
    global _PREBOUND_CHUNK_CALLBACK
    if _PREBOUND_CHUNK_CALLBACK is None:
        _PREBOUND_CHUNK_CALLBACK = _CChunkCallback(_static_chunk_dispatch)
    return _PREBOUND_CHUNK_CALLBACK


# ---------------------------------------------------------------------------
# Request Parsing & Strict Validation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WorkerVerifyRequest:
    """Validated request envelope read from fd `0`."""

    shim_path: str
    shim_sha256: str
    segment_paths: tuple[str, ...]
    expected_media_size_bytes: int | None
    expected_acquired_sha256: str | None
    expected_acquired_blake2b: str | None
    expected_md5_hex: str | None
    expected_sha1_hex: str | None
    expected_bad_sector_ranges: tuple[tuple[int, int], ...] | None
    compute_readable_extents_v1: bool
    max_error_ranges: int
    read_chunk_bytes: int


def _require_strict_int(val: Any, name: str) -> int:
    if type(val) is not int:
        raise SandboxRequestValidationError(f"{name} must be a strict int")
    return val


def _require_optional_hex(val: Any, name: str, pattern: re.Pattern[str]) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str) or not pattern.fullmatch(val):
        raise SandboxRequestValidationError(f"{name} has invalid hex digest format")
    return val


def parse_worker_request(raw_bytes: bytes) -> WorkerVerifyRequest:
    """Validate canonical JSON request payload bytes."""
    if not raw_bytes:
        raise SandboxRequestValidationError("Empty worker request on stdin (fd 0)")
    if len(raw_bytes) > MAX_REQUEST_BYTES:
        raise SandboxRequestValidationError(
            f"Worker request exceeds MAX_REQUEST_BYTES ({len(raw_bytes)} > {MAX_REQUEST_BYTES})"
        )
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SandboxRequestValidationError(f"Invalid UTF-8/JSON worker request: {exc}") from exc

    if not isinstance(obj, dict):
        raise SandboxRequestValidationError("Worker request root must be a JSON object")

    unknown = sorted(set(obj.keys()) - _ALLOWED_REQUEST_KEYS)
    if unknown:
        raise SandboxRequestValidationError(f"Unknown keys in worker request: {unknown}")

    schema_ver = _require_strict_int(obj.get("schema_version"), "schema_version")
    if schema_ver != WORKER_REQUEST_SCHEMA_VERSION:
        raise SandboxRequestValidationError(
            f"Unsupported worker request schema_version: {schema_ver}"
        )

    shim_path = obj.get("shim_path")
    if shim_path != SANDBOX_SHIM_PATH:
        raise SandboxRequestValidationError(
            f"shim_path must be strictly {SANDBOX_SHIM_PATH!r}, got {shim_path!r}"
        )

    shim_sha256 = obj.get("shim_sha256")
    if not isinstance(shim_sha256, str) or not _HEX64_RE.fullmatch(shim_sha256):
        raise SandboxRequestValidationError("shim_sha256 must be a lowercase 64-char hex digest")

    raw_segs = obj.get("segment_paths")
    if not isinstance(raw_segs, list) or not raw_segs:
        raise SandboxRequestValidationError("segment_paths must be a non-empty list")
    seen: set[str] = set()
    validated_segs: list[str] = []
    for idx, seg in enumerate(raw_segs):
        if not isinstance(seg, str) or not _SNAP_SEG_PATH_RE.fullmatch(seg):
            raise SandboxRequestValidationError(
                f"segment_paths[{idx}] violates /snap/<safe_basename> contract: {seg!r}"
            )
        if ".." in seg:
            raise SandboxRequestValidationError(
                f"segment_paths[{idx}] contains forbidden '..' sequence: {seg!r}"
            )
        if seg in seen:
            raise SandboxRequestValidationError(f"Duplicate segment path in manifest: {seg!r}")
        seen.add(seg)
        validated_segs.append(seg)

    exp_media = obj.get("expected_media_size_bytes")
    if exp_media is not None:
        exp_media = _require_strict_int(exp_media, "expected_media_size_bytes")
        if exp_media <= 0:
            raise SandboxRequestValidationError("expected_media_size_bytes must be > 0")

    exp_sha256 = _require_optional_hex(
        obj.get("expected_acquired_sha256"), "expected_acquired_sha256", _HEX64_RE
    )
    exp_blake2b = _require_optional_hex(
        obj.get("expected_acquired_blake2b"), "expected_acquired_blake2b", _HEX64_RE
    )
    exp_md5 = _require_optional_hex(obj.get("expected_md5_hex"), "expected_md5_hex", _HEX32_RE)
    exp_sha1 = _require_optional_hex(obj.get("expected_sha1_hex"), "expected_sha1_hex", _HEX40_RE)

    raw_bad = obj.get("expected_bad_sector_ranges")
    exp_bad: tuple[tuple[int, int], ...] | None = None
    if raw_bad is not None:
        if not isinstance(raw_bad, list):
            raise SandboxRequestValidationError("expected_bad_sector_ranges must be a list")
        pairs: list[tuple[int, int]] = []
        for idx, item in enumerate(raw_bad):
            if not isinstance(item, list) or len(item) != 2:
                raise SandboxRequestValidationError(
                    f"expected_bad_sector_ranges[{idx}] must be a [start, count] pair"
                )
            st = _require_strict_int(item[0], f"expected_bad_sector_ranges[{idx}][0]")
            cnt = _require_strict_int(item[1], f"expected_bad_sector_ranges[{idx}][1]")
            if (
                st < 0
                or st > UINT32_MAX
                or cnt < 1
                or cnt > UINT32_MAX
                or cnt > (UINT32_MAX - st) + 1
            ):
                raise SandboxRequestValidationError(
                    f"expected_bad_sector_ranges[{idx}] out of EWF1 uint32 bounds"
                )
            pairs.append((st, cnt))
        exp_bad = tuple(pairs)

    compute_v1 = obj.get("compute_readable_extents_v1", True)
    if type(compute_v1) is not bool:
        raise SandboxRequestValidationError("compute_readable_extents_v1 must be a strict bool")

    max_err = _require_strict_int(
        obj.get("max_error_ranges", DEFAULT_MAX_ERROR_RANGES), "max_error_ranges"
    )
    if max_err < 0 or max_err > UINT32_MAX:
        raise SandboxRequestValidationError(f"max_error_ranges out of range: {max_err}")

    read_chunk = _require_strict_int(
        obj.get("read_chunk_bytes", DEFAULT_READ_CHUNK_BYTES), "read_chunk_bytes"
    )
    if read_chunk < 512 or read_chunk > 64 * 1024 * 1024:
        raise SandboxRequestValidationError(f"read_chunk_bytes out of range: {read_chunk}")

    return WorkerVerifyRequest(
        shim_path=shim_path,
        shim_sha256=shim_sha256,
        segment_paths=tuple(validated_segs),
        expected_media_size_bytes=exp_media,
        expected_acquired_sha256=exp_sha256,
        expected_acquired_blake2b=exp_blake2b,
        expected_md5_hex=exp_md5,
        expected_sha1_hex=exp_sha1,
        expected_bad_sector_ranges=exp_bad,
        compute_readable_extents_v1=compute_v1,
        max_error_ranges=max_err,
        read_chunk_bytes=read_chunk,
    )


# ---------------------------------------------------------------------------
# Explicit Container `error2` Bad-Sector Metadata Validator
# ---------------------------------------------------------------------------


def validate_container_bad_sector_metadata(
    raw_ranges: Sequence[tuple[int, int]],
    *,
    media_size_bytes: int,
    bytes_per_sector: int,
    max_error_ranges: int,
) -> tuple[tuple[int, int], ...]:
    """Explicitly validate container-reported geometry and EWF1 `error2` bad-sector ranges.

    Distinguishes:
    - Caller/internal type mistakes (e.g. non-strict-int / bool fields, invalid
      `max_error_ranges`, or malformed tuple structure) -> `OperationalWorkerError`.
    - Exceeding caller `max_error_ranges` capacity -> `OperationalWorkerError("SHIM_CAPACITY_EXCEEDED")`.
    - Established EWF1 container-format invariant violations (invalid geometry, negative/zero
      range, individual or combined coalesced range exceeding `UINT32_MAX`, out-of-media-bounds
      range, or out-of-order/overlapping ranges) -> `InvalidContainerBadSectorMetadataError`.
    """
    if type(media_size_bytes) is not int:
        raise OperationalWorkerError(
            "SHIM_INVALID_ARGUMENT",
            f"media_size_bytes must be a strict int (got {type(media_size_bytes).__name__})",
        )
    if type(bytes_per_sector) is not int:
        raise OperationalWorkerError(
            "SHIM_INVALID_ARGUMENT",
            f"bytes_per_sector must be a strict int (got {type(bytes_per_sector).__name__})",
        )
    if type(max_error_ranges) is not int or max_error_ranges < 0:
        raise OperationalWorkerError(
            "SHIM_INVALID_ARGUMENT",
            f"max_error_ranges must be a non-negative strict int (got {max_error_ranges!r})",
        )

    if bytes_per_sector not in VALID_SECTOR_SIZES:
        raise InvalidContainerBadSectorMetadataError(
            f"Container bytes_per_sector ({bytes_per_sector}) is not a valid sector size "
            f"({sorted(VALID_SECTOR_SIZES)})"
        )
    if media_size_bytes <= 0:
        raise InvalidContainerBadSectorMetadataError(
            f"Container media_size_bytes ({media_size_bytes}) must be > 0"
        )
    if media_size_bytes % bytes_per_sector != 0:
        raise InvalidContainerBadSectorMetadataError(
            f"Container media_size_bytes ({media_size_bytes}) is not an exact multiple of "
            f"bytes_per_sector ({bytes_per_sector})"
        )
    total_sectors = media_size_bytes // bytes_per_sector

    merged: list[tuple[int, int]] = []
    for idx, entry in enumerate(raw_ranges):
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise OperationalWorkerError(
                "WORKER_INTERNAL_ERROR",
                f"raw_ranges[{idx}] must be a 2-tuple, got {type(entry).__name__}",
            )
        start, count = entry
        if type(start) is not int or type(count) is not int:
            raise OperationalWorkerError(
                "SHIM_INVALID_ARGUMENT",
                f"raw_ranges[{idx}] fields must be strict ints "
                f"(got {type(start).__name__}, {type(count).__name__})",
            )
        if start < 0 or count <= 0:
            raise InvalidContainerBadSectorMetadataError(
                f"Container error2 range[{idx}] has non-positive count or negative start: "
                f"start={start}, count={count}"
            )
        if (
            start > UINT32_MAX
            or count > UINT32_MAX
            or count > (UINT32_MAX - start) + 1
        ):
            raise InvalidContainerBadSectorMetadataError(
                f"Container error2 range[{idx}] (start={start}, count={count}) exceeds "
                f"EWF1 32-bit uint32 limit ({UINT32_MAX})"
            )
        if start >= total_sectors or count > (total_sectors - start):
            raise InvalidContainerBadSectorMetadataError(
                f"Container error2 range[{idx}] [{start}, {start + count}) exceeds "
                f"container total_sectors ({total_sectors})"
            )

        if merged:
            prev_start, prev_count = merged[-1]
            prev_end = prev_start + prev_count
            if start < prev_end:
                raise InvalidContainerBadSectorMetadataError(
                    f"Container error2 range[{idx}] overlaps or precedes previous range "
                    f"(prev_end={prev_end}, start={start})"
                )
            if start == prev_end:
                if count > (UINT32_MAX - prev_count):
                    raise InvalidContainerBadSectorMetadataError(
                        f"Adjacent container error2 ranges starting at sector {prev_start} "
                        f"coalesce to sector_count exceeding EWF1 uint32 limit ({UINT32_MAX})"
                    )
                combined_count = prev_count + count
                if (
                    combined_count > (UINT32_MAX - prev_start) + 1
                    or combined_count > (total_sectors - prev_start)
                ):
                    raise InvalidContainerBadSectorMetadataError(
                        f"Coalesced container error2 range (start={prev_start}, "
                        f"count={combined_count}) exceeds EWF1/media bounds"
                    )
                merged[-1] = (prev_start, combined_count)
                continue

        if len(merged) >= max_error_ranges:
            raise OperationalWorkerError(
                "SHIM_CAPACITY_EXCEEDED",
                f"Coalesced bad-sector range count exceeds caller max_error_ranges ({max_error_ranges})",
            )
        merged.append((start, count))

    return tuple(merged)


# ---------------------------------------------------------------------------
# Direct Streaming Verification Through Retained RX Callback
# ---------------------------------------------------------------------------


def execute_sandboxed_stream_verification(
    shim: LoadedEwfShim,
    prebound_cb: Any,
    req: WorkerVerifyRequest,
    *,
    worker_identity: Mapping[str, int],
    pre_seccomp_exec_map_count: int,
    transitioned_rwx_count: int,
    seccomp_instruction_count: int,
) -> dict[str, Any]:
    """Run full E01 logical verification under active seccomp using the retained RX callback.

    Re-verifies zero `w+x` mappings immediately before calling `libewf`, inside
    the first chunk callback (at the exact parsing boundary), and immediately
    after streaming completes.
    """
    global _ACTIVE_CHUNK_HANDLER

    assert_ewf_runtime_isolation()
    pre_call_exec_count, pre_call_rwx = assert_no_rwx_mappings(stage="pre_libewf_call")

    encoded_paths = [s.encode("utf-8") for s in req.segment_paths]
    c_paths = (ctypes.c_char_p * len(encoded_paths))(*encoded_paths)
    c_meta = _CReadMetadata()
    c_err_ranges = (_CErrorRange * max(1, req.max_error_ranges))()
    err_buf = ctypes.create_string_buffer(_ERR_BUF_SIZE)

    sha256_h = hashlib.sha256()
    blake2b_h = hashlib.blake2b(digest_size=32)
    md5_h = hashlib.md5()
    sha1_h = hashlib.sha1()

    v1_hasher: ReadableExtentsV1Hasher | None = None
    parsed_ranges: tuple[BadSectorRange, ...] | None = None
    cb_error: list[BaseException] = []
    at_parse_start_checked = False
    at_parse_start_exec_count = 0
    at_parse_start_rwx = -1

    def _on_chunk(data_ptr: Any, length: int, _ctx: Any) -> int:
        nonlocal v1_hasher, parsed_ranges
        nonlocal at_parse_start_checked, at_parse_start_exec_count, at_parse_start_rwx
        try:
            if not at_parse_start_checked:
                at_parse_start_exec_count, at_parse_start_rwx = assert_no_rwx_mappings(
                    stage="at_parse_start_first_chunk"
                )
                at_parse_start_checked = True

            if req.compute_readable_extents_v1 and v1_hasher is None:
                media_sz = int(c_meta.media_size)
                bps = int(c_meta.bytes_per_sector)
                raw_ranges = [
                    (int(c_err_ranges[i].start_sector), int(c_err_ranges[i].sector_count))
                    for i in range(int(c_meta.error_ranges_copied))
                ]
                validated_pairs = validate_container_bad_sector_metadata(
                    raw_ranges,
                    media_size_bytes=media_sz,
                    bytes_per_sector=bps,
                    max_error_ranges=req.max_error_ranges,
                )
                parsed_ranges = coalesce_bad_sector_ranges(
                    validated_pairs,
                    media_size_bytes=media_sz,
                    sector_size=bps,
                    max_error_ranges=req.max_error_ranges,
                )
                v1_hasher = ReadableExtentsV1Hasher(
                    media_size_bytes=media_sz,
                    bad_sector_ranges=parsed_ranges,
                    sector_size=bps,
                    max_error_ranges=req.max_error_ranges,
                )

            chunk = ctypes.string_at(data_ptr, length)
            sha256_h.update(chunk)
            blake2b_h.update(chunk)
            md5_h.update(chunk)
            sha1_h.update(chunk)
            if v1_hasher is not None:
                v1_hasher.update(chunk)
            return 0
        except BaseException as exc:  # pragma: no cover - surfaced immediately below
            cb_error.append(exc)
            return -1

    _ACTIVE_CHUNK_HANDLER = _on_chunk
    try:
        rc = shim.cdll.vestara_ewf_reader_stream_logical(
            c_paths,
            len(encoded_paths),
            req.read_chunk_bytes,
            prebound_cb,
            None,
            ctypes.byref(c_meta),
            c_err_ranges,
            req.max_error_ranges,
            err_buf,
            len(err_buf),
        )
    finally:
        _ACTIVE_CHUNK_HANDLER = None

    if cb_error:
        # Preserve exact exception type from callback (never wrap operational errors as integrity).
        raise cb_error[0]
    if rc != 0:
        msg = err_buf.value.decode("utf-8", errors="replace")
        if rc == VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH:
            raise ContainerIntegrityError(
                "CONTAINER_STREAM_LENGTH_MISMATCH",
                f"vestara_ewf_reader_stream_logical reported stream length mismatch (rc={rc}): {msg}",
            )
        op_code = _SHIM_OPERATIONAL_RC_TO_CODE.get(rc, "WORKER_INTERNAL_ERROR")
        raise OperationalWorkerError(
            op_code,
            f"vestara_ewf_reader_stream_logical failed operationally (rc={rc}, code={op_code}): {msg}",
        )

    post_parse_exec_count, post_parse_rwx = assert_no_rwx_mappings(stage="post_parse")

    media_size = int(c_meta.media_size)
    total_read = int(c_meta.total_bytes_read)
    bps = int(c_meta.bytes_per_sector)

    if total_read != media_size:
        raise ContainerIntegrityError(
            "CONTAINER_STREAM_LENGTH_MISMATCH",
            f"Logical byte count mismatch: read={total_read}, media_size={media_size}",
        )
    if req.expected_media_size_bytes is not None and media_size != req.expected_media_size_bytes:
        raise ContainerIntegrityError(
            "CONTAINER_MEDIA_SIZE_MISMATCH",
            f"media_size mismatch: expected={req.expected_media_size_bytes}, actual={media_size}",
        )
    if not at_parse_start_checked:
        raise ContainerIntegrityError(
            "CONTAINER_EMPTY_STREAM",
            "E01 logical stream delivered zero chunks",
        )

    if parsed_ranges is None:
        raw_ranges = [
            (int(c_err_ranges[i].start_sector), int(c_err_ranges[i].sector_count))
            for i in range(int(c_meta.error_ranges_copied))
        ]
        validated_pairs = validate_container_bad_sector_metadata(
            raw_ranges,
            media_size_bytes=media_size,
            bytes_per_sector=bps,
            max_error_ranges=req.max_error_ranges,
        )
        parsed_ranges = coalesce_bad_sector_ranges(
            validated_pairs,
            media_size_bytes=media_size,
            sector_size=bps,
            max_error_ranges=req.max_error_ranges,
        )

    if req.expected_bad_sector_ranges is not None:
        expected_coalesced = coalesce_bad_sector_ranges(
            req.expected_bad_sector_ranges,
            media_size_bytes=media_size,
            sector_size=bps,
            max_error_ranges=req.max_error_ranges,
        )
        if parsed_ranges != expected_coalesced:
            raise ContainerIntegrityError(
                "CONTAINER_BAD_SECTOR_RANGES_MISMATCH",
                f"E01 error2 bad-sector ranges mismatch: expected={expected_coalesced}, "
                f"actual={parsed_ranges}",
            )

    v1_dict: dict[str, Any] | None = None
    if req.compute_readable_extents_v1:
        if v1_hasher is None:
            raise ContainerIntegrityError(
                "CONTAINER_EMPTY_STREAM",
                "ReadableExtentsV1Hasher did not receive any logical stream bytes",
            )
        v1_res = v1_hasher.finalize()
        v1_dict = {
            "readable_extents_sha256": v1_res.readable_extents_sha256,
            "media_size_bytes": v1_res.media_size_bytes,
            "logical_bytes_consumed": v1_res.logical_bytes_consumed,
            "readable_bytes_hashed": v1_res.readable_bytes_hashed,
            "expected_readable_bytes": v1_res.expected_readable_bytes,
            "extent_count": v1_res.extent_count,
        }

    computed_sha256 = sha256_h.hexdigest()
    computed_blake2b = blake2b_h.hexdigest()
    computed_md5 = md5_h.hexdigest()
    computed_sha1 = sha1_h.hexdigest()

    stored_md5 = bytes(c_meta.md5_raw).hex() if c_meta.has_md5 else None
    stored_sha1 = bytes(c_meta.sha1_raw).hex() if c_meta.has_sha1 else None

    if stored_md5 is not None and not hmac.compare_digest(stored_md5, computed_md5):
        raise ContainerIntegrityError(
            "CONTAINER_STORED_MD5_MISMATCH",
            f"Stored E01 MD5 mismatch: stored={stored_md5}, computed={computed_md5}",
        )
    if stored_sha1 is not None and not hmac.compare_digest(stored_sha1, computed_sha1):
        raise ContainerIntegrityError(
            "CONTAINER_STORED_SHA1_MISMATCH",
            f"Stored E01 SHA-1 mismatch: stored={stored_sha1}, computed={computed_sha1}",
        )
    if req.expected_md5_hex is not None and not hmac.compare_digest(req.expected_md5_hex, computed_md5):
        raise ContainerIntegrityError(
            "CONTAINER_EXPECTED_MD5_MISMATCH",
            f"Expected MD5 mismatch: expected={req.expected_md5_hex}, computed={computed_md5}",
        )
    if req.expected_sha1_hex is not None and not hmac.compare_digest(req.expected_sha1_hex, computed_sha1):
        raise ContainerIntegrityError(
            "CONTAINER_EXPECTED_SHA1_MISMATCH",
            f"Expected SHA-1 mismatch: expected={req.expected_sha1_hex}, computed={computed_sha1}",
        )
    if req.expected_acquired_sha256 is not None and not hmac.compare_digest(
        req.expected_acquired_sha256, computed_sha256
    ):
        raise ContainerIntegrityError(
            "CONTAINER_ACQUIRED_SHA256_MISMATCH",
            f"Expected acquired_stream_sha256 mismatch: expected={req.expected_acquired_sha256}, "
            f"computed={computed_sha256}",
        )
    if req.expected_acquired_blake2b is not None and not hmac.compare_digest(
        req.expected_acquired_blake2b, computed_blake2b
    ):
        raise ContainerIntegrityError(
            "CONTAINER_ACQUIRED_BLAKE2B_MISMATCH",
            f"Expected acquired_stream_blake2b mismatch: expected={req.expected_acquired_blake2b}, "
            f"computed={computed_blake2b}",
        )

    headers = {
        "case_number": c_meta.case_number.decode("utf-8", errors="replace"),
        "description": c_meta.description.decode("utf-8", errors="replace"),
        "examiner_name": c_meta.examiner_name.decode("utf-8", errors="replace"),
        "evidence_number": c_meta.evidence_number.decode("utf-8", errors="replace"),
        "notes": c_meta.notes.decode("utf-8", errors="replace"),
        "acquiry_date": c_meta.acquiry_date.decode("utf-8", errors="replace"),
        "system_date": c_meta.system_date.decode("utf-8", errors="replace"),
        "acquiry_operating_system": c_meta.acquiry_operating_system.decode("utf-8", errors="replace"),
        "acquiry_software_version": c_meta.acquiry_software_version.decode("utf-8", errors="replace"),
        "model": c_meta.model.decode("utf-8", errors="replace"),
        "serial_number": c_meta.serial_number.decode("utf-8", errors="replace"),
    }

    return {
        "schema_version": WORKER_RESPONSE_SCHEMA_VERSION,
        "ok": True,
        "segment_paths": list(req.segment_paths),
        "media_size_bytes": media_size,
        "total_bytes_read": total_read,
        "bytes_per_sector": bps,
        "sectors_per_chunk": int(c_meta.sectors_per_chunk),
        "max_segment_bytes": int(c_meta.max_segment_bytes),
        "ewf_format": int(c_meta.ewf_format),
        "compression_level": int(c_meta.compression_level),
        "compression_flags": int(c_meta.compression_flags),
        "stored_md5_hex": stored_md5,
        "stored_sha1_hex": stored_sha1,
        "computed_acquired_sha256": computed_sha256,
        "computed_acquired_blake2b": computed_blake2b,
        "computed_md5_hex": computed_md5,
        "computed_sha1_hex": computed_sha1,
        "bad_sector_ranges": [
            [r.start_sector, r.sector_count, r.byte_offset, r.byte_length]
            for r in parsed_ranges
        ],
        "readable_extents_v1": v1_dict,
        "headers": headers,
        "libewf_version": shim.libewf_version,
        "worker_security_attestation": {
            "pid": int(worker_identity["pid"]),
            "uid": int(worker_identity["uid"]),
            "euid": int(worker_identity["euid"]),
            "gid": int(worker_identity["gid"]),
            "egid": int(worker_identity["egid"]),
            "threads_before_hardening": 1,
            "transitioned_rwx_count": transitioned_rwx_count,
            "pre_seccomp_exec_map_count": pre_seccomp_exec_map_count,
            "pre_seccomp_rwx_count": 0,
            "pre_call_exec_map_count": pre_call_exec_count,
            "pre_call_rwx_count": pre_call_rwx,
            "at_parse_start_exec_map_count": at_parse_start_exec_count,
            "at_parse_start_rwx_count": at_parse_start_rwx,
            "post_parse_exec_map_count": post_parse_exec_count,
            "post_parse_rwx_count": post_parse_rwx,
            "seccomp_tsync_enforced": True,
            "seccomp_instruction_count": seccomp_instruction_count,
        },
    }


# ---------------------------------------------------------------------------
# Bounded FD 0 / FD 3 I/O & Worker Entrypoint
# ---------------------------------------------------------------------------


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        try:
            data = os.read(fd, min(65536, max_bytes - total + 1))
        except InterruptedError:
            continue
        if not data:
            break
        total += len(data)
        if total > max_bytes:
            raise SandboxRequestValidationError(
                f"Input on fd {fd} exceeded maximum allowed {max_bytes} bytes"
            )
        chunks.append(data)
    return b"".join(chunks)


def _write_all_fd(fd: int, payload: bytes) -> None:
    if len(payload) > MAX_RESPONSE_BYTES:
        raise SandboxWorkerError(
            f"Worker response exceeds MAX_RESPONSE_BYTES ({len(payload)} > {MAX_RESPONSE_BYTES})"
        )
    view = memoryview(payload)
    offset = 0
    while offset < len(payload):
        try:
            written = os.write(fd, view[offset:])
        except InterruptedError:
            continue
        if written <= 0:
            raise SandboxWorkerError(f"Short/zero write on response fd {fd}")
        offset += written


def _canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _classify_worker_exception(exc: BaseException) -> tuple[str, str]:
    """Classify worker exceptions strictly by exact Python type and closed error code.

    Never inspects exception message text, stderr, or binary names. Unknown or
    ambiguous exceptions default fail-safe to `OPERATIONAL_ERROR`.
    """
    if isinstance(exc, ContainerIntegrityError):
        code = getattr(exc, "error_code", None)
        if type(code) is str and code in CONTAINER_INTEGRITY_ERROR_CODES:
            return ERROR_CLASS_CONTAINER_INTEGRITY, code
        return ERROR_CLASS_OPERATIONAL, "WORKER_INTERNAL_ERROR"
    if isinstance(exc, OperationalWorkerError):
        code = getattr(exc, "error_code", None)
        if type(code) is str and code in OPERATIONAL_ERROR_CODES:
            return ERROR_CLASS_OPERATIONAL, code
        return ERROR_CLASS_OPERATIONAL, "WORKER_INTERNAL_ERROR"
    if isinstance(exc, MemoryError):
        return ERROR_CLASS_OPERATIONAL, "RESOURCE_EXHAUSTION"
    if isinstance(exc, SandboxRequestValidationError):
        return ERROR_CLASS_OPERATIONAL, "REQUEST_VALIDATION_FAILED"
    if isinstance(exc, SandboxWxeViolationError):
        return ERROR_CLASS_OPERATIONAL, "SANDBOX_WXE_VIOLATION"
    if isinstance(exc, SeccompInstallError):
        return ERROR_CLASS_OPERATIONAL, "SANDBOX_SECCOMP_FAILED"
    if isinstance(exc, (EwfShimLoadError, UnsafeEvidencePathError)):
        return ERROR_CLASS_OPERATIONAL, "SHIM_LOAD_FAILED"
    if isinstance(exc, EwfIsolationError):
        return ERROR_CLASS_OPERATIONAL, "SHIM_ISOLATION_FAILED"
    if isinstance(exc, OSError):
        return ERROR_CLASS_OPERATIONAL, "SHIM_IO_OR_OS_ERROR"
    return ERROR_CLASS_OPERATIONAL, "WORKER_INTERNAL_ERROR"


def run_worker_main() -> int:
    """Execute the full hardened worker pipeline and write canonical JSON to fd `3`."""
    try:
        raw_req = _read_bounded_fd(REQUEST_FD, MAX_REQUEST_BYTES)
        req = parse_worker_request(raw_req)

        # 1. Verify single-threaded state and capture immutable process identity
        #    before W^X hardening & TSYNC seccomp (getpid/get*uid/get*gid are
        #    intentionally omitted from the post-seccomp syscall allowlist).
        assert_single_threaded()
        worker_identity = {
            "pid": os.getpid(),
            "uid": os.getuid(),
            "euid": os.geteuid(),
            "gid": os.getgid(),
            "egid": os.getegid(),
        }

        # 2. Descriptor-load Phase 4a's unmodified shim (strict root/namespace-0 owner policy).
        shim = load_ewf_shim(
            req.shim_path,
            expected_sha256=req.shim_sha256,
            _allow_unprivileged_test_owner=False,
        )

        # 3. Allocate strictly ONE retained callback closure and harden all w+x -> r-xp.
        prebound_cb = get_or_create_prebound_chunk_callback()
        transitioned = harden_rwx_mappings_to_rx()
        pre_seccomp_exec_count, _ = assert_no_rwx_mappings(stage="pre_seccomp")

        # 4. Install fail-closed TSYNC seccomp BEFORE opening any E01 segment.
        seccomp_info = install_ewf_verify_seccomp()

        # 5. Stream & verify under active seccomp and strict W^X.
        result = execute_sandboxed_stream_verification(
            shim,
            prebound_cb,
            req,
            worker_identity=worker_identity,
            pre_seccomp_exec_map_count=pre_seccomp_exec_count,
            transitioned_rwx_count=len(transitioned),
            seccomp_instruction_count=seccomp_info.instruction_count,
        )
        _write_all_fd(RESPONSE_FD, _canonical_json_bytes(result))
        return 0
    except BaseException as exc:
        error_class, error_code = _classify_worker_exception(exc)
        err_payload = _canonical_json_bytes(
            {
                "schema_version": WORKER_RESPONSE_SCHEMA_VERSION,
                "ok": False,
                "error_class": error_class,
                "error_code": error_code,
                "error_type": type(exc).__name__,
                "error_message": str(exc)[:4096],
            }
        )
        try:
            _write_all_fd(RESPONSE_FD, err_payload)
        except OSError:
            pass
        try:
            sys.stderr.write(
                f"ewf_verify_worker error ({error_class}/{error_code} {type(exc).__name__}): {exc}\n"
            )
            sys.stderr.flush()
        except OSError:
            pass
        return 1


if __name__ == "__main__":
    exit_code = run_worker_main()
    try:
        sys.stderr.flush()
    except OSError:
        pass
    # Mandatory os._exit(): terminates via exit_group without running Py_FinalizeEx /
    # ffi_closure_free() against the hardened r-xp libffi trampoline slab.
    os._exit(exit_code)
