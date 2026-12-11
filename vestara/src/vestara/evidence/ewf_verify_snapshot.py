# SPDX-License-Identifier: GPL-3.0-or-later
"""Isolated E01 verification snapshot & privilege-separated worker orchestrator (Phase 4b Revision 3).

Implements Mechanism B (`docs/architecture/E01_ACQUISITION_DESIGN.md` Revision 2.4):

1. **Production Fail-Closed Policy:**
   - Production `verify_e01_snapshot_isolated()` requires privileged Mode 1
     (`os.geteuid() == 0`) with 5 namespaces (`CLONE_NEWNS|NEWPID|NEWNET|NEWIPC|NEWUTS`),
     `pivot_root`, two-step `MS_RDONLY` bind mounts, root-owned `0o700` outer
     snapshot directory, worker privilege drop to non-zero UID/GID (`65534:65534`),
     zero supplementary groups, zero capabilities, `PR_SET_NO_NEW_PRIVS=1`,
     strict W^X (`r-xp` retained `libffi` callback), and fail-closed `TSYNC`
     `seccomp-bpf`.
   - If `os.geteuid() != 0`, production calls fail closed with
     `SandboxUnavailableError`. Mode 2 (`CLONE_NEWUSER`) and non-namespace
     fallbacks are prohibited in production.
   - An internal underscore-prefixed programmatic kwarg
     `_allow_unprivileged_userns_test_mode: bool = False` (no CLI flag, no
     config key, zero environment-variable lookups, unconditionally refused
     when `os.geteuid() == 0`) permits unprivileged Debian 13 unit tests to
     exercise kernel namespaces/mounts/seccomp and explicitly reports
     `isolation_mode="TEST_ONLY_UNPRIVILEGED_USERNS"` and
     `production_grade_immutability=False`.

2. **Four Explicitly Separated Security Properties:**
   - Property 1 — Authenticated Snapshot Creation (Stage 3 independent byte
     copy + pre-parser SHA-256/BLAKE2b match before spawning any worker).
   - Property 2 — Snapshot Immutability During Parser Execution (Stage 4,
     enforced strictly in Production Mode 1 against `T1`–`T3`; `T4` root/kernel
     compromise is outside the stated threat model).
   - Property 3 — Post-Execution Snapshot Integrity (optional auxiliary
     post-parse re-hash; detects persistent tampering only, explicitly not a
     substitute for Mode 1 mid-parse immutability).
   - Property 4 — Original-Evidence Concurrent-Mutation Detection (Stage 5b
     `fstat`/`lstat` audit against Stage 3b pre-copy metadata).
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import selectors
import signal
import stat as stat_mod
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Sequence

if os.name == "posix":
    import fcntl
else:  # pragma: no cover - Windows host compatibility
    fcntl = None  # type: ignore[assignment]

from vestara.evidence.durability import UnsafeEvidencePathError
from vestara.evidence.ewf_hashing import (
    BadSectorRange,
    DEFAULT_MAX_ERROR_RANGES,
    ReadableExtentsV1Result,
)
from vestara.evidence.ewf_shim import DEFAULT_READ_CHUNK_BYTES
from vestara.evidence.ewf_verify_worker import (
    CONTAINER_INTEGRITY_ERROR_CODES,
    ERROR_CLASS_CONTAINER_INTEGRITY,
    ERROR_CLASS_OPERATIONAL,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    OPERATIONAL_ERROR_CODES,
    SANDBOX_SHIM_PATH,
    SANDBOX_SNAP_PREFIX,
    WORKER_REQUEST_SCHEMA_VERSION,
    WORKER_RESPONSE_SCHEMA_VERSION,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ISOLATION_MODE_PRIVILEGED = "PRIVILEGED_MODE1_MECHANISM_B"
ISOLATION_MODE_TEST_USERNS = "TEST_ONLY_UNPRIVILEGED_USERNS"

CONCURRENT_MUTATION_FLAG = "CONCURRENT_EVIDENCE_MUTATION_DETECTED"

DEFAULT_SCRATCH_MARGIN_BYTES = 16 * 1024 * 1024  # 16 MiB
DEFAULT_RLIMIT_AS_BYTES = 1024 * 1024 * 1024  # 1 GiB (justified by Rev 2/3 Debian 13 measurements)
DEFAULT_RLIMIT_CPU_SECONDS = 600
DEFAULT_WALL_TIMEOUT_SECONDS = 600.0
DEFAULT_MAX_STDERR_BYTES = 64 * 1024  # 64 KiB hard cap
DEFAULT_MAX_RESPONSE_BYTES = MAX_RESPONSE_BYTES  # 16 MiB hard cap
DEFAULT_WORKER_UID = 65534  # nobody
DEFAULT_WORKER_GID = 65534  # nogroup

MAX_LAUNCHER_BYTES = 16 * 1024 * 1024
MAX_SHIM_BYTES = 16 * 1024 * 1024
MAX_PYTHON_SRC_DEPTH = 32
MAX_PYTHON_SRC_ENTRIES = 8192
COPY_CHUNK_BYTES = 256 * 1024
MAX_NONCE_ATTEMPTS = 16

_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# Stage 3 Authoritative-Evidence Integrity Reason Codes (Closed Set)
# ---------------------------------------------------------------------------

SNAPSHOT_REASON_UNSPECIFIED = "UNSPECIFIED"
SNAPSHOT_REASON_MANIFEST_DIR_MISSING = "SNAPSHOT_MANIFEST_DIR_MISSING"
SNAPSHOT_REASON_MANIFEST_SEGMENT_MISSING = "SNAPSHOT_MANIFEST_SEGMENT_MISSING"
SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION = "SNAPSHOT_CONCURRENT_OPEN_LSTAT_MUTATION"
SNAPSHOT_REASON_PRE_PARSE_SIZE_MISMATCH = "SNAPSHOT_PRE_PARSE_SIZE_MISMATCH"
SNAPSHOT_REASON_PRE_PARSE_SHA256_MISMATCH = "SNAPSHOT_PRE_PARSE_SHA256_MISMATCH"
SNAPSHOT_REASON_PRE_PARSE_BLAKE2B_MISMATCH = "SNAPSHOT_PRE_PARSE_BLAKE2B_MISMATCH"

SNAPSHOT_INTEGRITY_REASON_CODES: frozenset[str] = frozenset(
    {
        SNAPSHOT_REASON_MANIFEST_DIR_MISSING,
        SNAPSHOT_REASON_MANIFEST_SEGMENT_MISSING,
        SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
        SNAPSHOT_REASON_PRE_PARSE_SIZE_MISMATCH,
        SNAPSHOT_REASON_PRE_PARSE_SHA256_MISMATCH,
        SNAPSHOT_REASON_PRE_PARSE_BLAKE2B_MISMATCH,
    }
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SandboxVerificationError(RuntimeError):
    """Base error for Phase 4b isolated E01 snapshot verification."""


class SandboxUnavailableError(SandboxVerificationError):
    """Raised fail-closed when required production Mode 1 isolation is unavailable."""


class InsufficientScratchSpaceError(SandboxVerificationError):
    """Raised when `fstatvfs` reports insufficient space for the isolated snapshot copy."""


class SnapshotIntegrityError(SandboxVerificationError):
    """Raised strictly when Stage 3 validates authoritative original evidence and detects
    absence, mutation, or size/digest mismatch against the Ed25519-signed manifest."""

    def __init__(self, message: str, *, reason_code: str = SNAPSHOT_REASON_UNSPECIFIED) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class SnapshotOperationalIOError(SandboxVerificationError):
    """Raised when Stage 3 or Stage 5a fails due to operational OS I/O, missing scratch dir,
    short write, or unexplained short read (never evidence tampering)."""

    def __init__(self, message: str, *, reason_code: str = "SNAPSHOT_IO_ERROR") -> None:
        super().__init__(message)
        self.reason_code = reason_code


class SnapshotIsolationError(SandboxVerificationError):
    """Raised when private verification snapshot isolation fails (shared inode with original,
    snap_dir_fd identity drift, or Stage 5a private-snapshot disappearance)."""

    def __init__(self, message: str, *, reason_code: str = "SNAPSHOT_ISOLATION_FAILURE") -> None:
        super().__init__(message)
        self.reason_code = reason_code


class SnapshotArtifactIntegrityError(SandboxVerificationError):
    """Raised when Stage 5a re-hashing of the private verification snapshot observes a
    digest or size mismatch on existing snapshot bytes (operational reliability failure,
    NOT proof that authoritative original evidence was modified)."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = "SNAPSHOT_POST_PARSE_REHASH_MISMATCH",
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class LauncherValidationError(SandboxVerificationError):
    """Raised when the sandbox launcher or shim binary fails root-anchored validation."""


class WorkerOutputLimitExceededError(SandboxVerificationError):
    """Raised when the worker exceeds the parent's hard stderr (64 KiB) or response (16 MiB) cap."""


class SandboxTimeoutError(SandboxVerificationError):
    """Raised when the worker exceeds the parent's monotonic wall-clock timeout."""


class SandboxWorkerExecutionError(SandboxVerificationError):
    """Base error raised when the sandboxed worker fails, dies by signal, or emits invalid JSON."""

    def __init__(
        self,
        message: str,
        *,
        error_class: str = ERROR_CLASS_OPERATIONAL,
        error_code: str = "WORKER_INTERNAL_ERROR",
        worker_error_type: str = "",
        worker_error_message: str = "",
        returncode: int | None = None,
    ) -> None:
        super().__init__(message)
        self.error_class = error_class
        self.error_code = error_code
        self.worker_error_type = worker_error_type
        self.worker_error_message = worker_error_message
        self.returncode = returncode


class SandboxContainerIntegrityError(SandboxWorkerExecutionError):
    """Raised ONLY when the worker emits a validated `CONTAINER_INTEGRITY_ERROR` envelope
    whose `error_code` belongs to the closed `CONTAINER_INTEGRITY_ERROR_CODES` set."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str,
        worker_error_type: str = "",
        worker_error_message: str = "",
        returncode: int | None = None,
    ) -> None:
        if type(error_code) is not str or error_code not in CONTAINER_INTEGRITY_ERROR_CODES:
            raise ValueError(f"Invalid SandboxContainerIntegrityError code: {error_code!r}")
        super().__init__(
            message,
            error_class=ERROR_CLASS_CONTAINER_INTEGRITY,
            error_code=error_code,
            worker_error_type=worker_error_type,
            worker_error_message=worker_error_message,
            returncode=returncode,
        )


class SandboxWorkerOperationalError(SandboxWorkerExecutionError):
    """Raised for all operational worker failures, signal terminations, and malformed envelopes."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "WORKER_INTERNAL_ERROR",
        worker_error_type: str = "",
        worker_error_message: str = "",
        returncode: int | None = None,
    ) -> None:
        super().__init__(
            message,
            error_class=ERROR_CLASS_OPERATIONAL,
            error_code=error_code,
            worker_error_type=worker_error_type,
            worker_error_message=worker_error_message,
            returncode=returncode,
        )


# ---------------------------------------------------------------------------
# Data Contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SegmentManifestEntry:
    """Single authenticated segment entry from the Ed25519-signed manifest."""

    segment_filename: str
    expected_size_bytes: int
    expected_sha256: str
    expected_blake2b: str

    def __post_init__(self) -> None:
        if not isinstance(self.segment_filename, str) or not _SAFE_FILENAME_RE.fullmatch(
            self.segment_filename
        ):
            raise ValueError(f"Unsafe segment_filename: {self.segment_filename!r}")
        if ".." in self.segment_filename:
            raise ValueError(f"segment_filename must not contain '..': {self.segment_filename!r}")
        if type(self.expected_size_bytes) is not int or self.expected_size_bytes <= 0:
            raise ValueError(f"expected_size_bytes must be a positive strict int")
        if not isinstance(self.expected_sha256, str) or not _HEX64_RE.fullmatch(self.expected_sha256):
            raise ValueError("expected_sha256 must be a lowercase 64-char hex digest")
        if not isinstance(self.expected_blake2b, str) or not _HEX64_RE.fullmatch(
            self.expected_blake2b
        ):
            raise ValueError("expected_blake2b must be a lowercase 64-char hex digest")


@dataclass(frozen=True)
class _StatFingerprint:
    st_dev: int
    st_ino: int
    st_size: int
    st_mtime_ns: int
    st_ctime_ns: int

    @classmethod
    def from_stat(cls, st: os.stat_result) -> _StatFingerprint:
        return cls(
            st_dev=int(st.st_dev),
            st_ino=int(st.st_ino),
            st_size=int(st.st_size),
            st_mtime_ns=int(st.st_mtime_ns),
            st_ctime_ns=int(st.st_ctime_ns),
        )


@dataclass(frozen=True)
class IsolatedVerificationResult:
    """Structured result from `verify_e01_snapshot_isolated()`."""

    evidence_id: str
    isolation_mode: str
    production_grade_immutability: bool
    snapshot_authenticated_pre_parse: bool
    post_parse_snapshot_rehash_performed: bool
    post_parse_snapshot_rehash_matched: bool | None
    concurrent_evidence_mutation_detected: bool
    concurrent_mutation_flag: str | None
    concurrent_mutation_details: tuple[str, ...]
    segment_filenames: tuple[str, ...]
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
    headers: Mapping[str, str]
    libewf_version: str
    worker_security_attestation: Mapping[str, Any]
    stderr_preview: str


# ---------------------------------------------------------------------------
# Pure Cross-Platform Validators
# ---------------------------------------------------------------------------


def validate_manifest_segments(
    segments: Sequence[SegmentManifestEntry],
) -> tuple[SegmentManifestEntry, ...]:
    """Validate non-empty, unique, manifest-ordered `SegmentManifestEntry` sequence."""
    if not segments:
        raise SandboxVerificationError("segments manifest must be non-empty")
    seen: set[str] = set()
    validated: list[SegmentManifestEntry] = []
    for idx, entry in enumerate(segments):
        if not isinstance(entry, SegmentManifestEntry):
            raise SandboxVerificationError(
                f"segments[{idx}] must be a SegmentManifestEntry instance"
            )
        if entry.segment_filename in seen:
            raise SandboxVerificationError(
                f"Duplicate segment_filename in manifest: {entry.segment_filename!r}"
            )
        seen.add(entry.segment_filename)
        validated.append(entry)
    return tuple(validated)


def check_scratch_space_bytes(
    available_bytes: int,
    total_container_bytes: int,
    *,
    margin_bytes: int = DEFAULT_SCRATCH_MARGIN_BYTES,
) -> int:
    """Verify `available_bytes >= total_container_bytes + margin_bytes`."""
    if type(available_bytes) is not int or available_bytes < 0:
        raise InsufficientScratchSpaceError(f"Invalid available_bytes: {available_bytes}")
    if type(total_container_bytes) is not int or total_container_bytes <= 0:
        raise InsufficientScratchSpaceError(f"Invalid total_container_bytes: {total_container_bytes}")
    if type(margin_bytes) is not int or margin_bytes < DEFAULT_SCRATCH_MARGIN_BYTES:
        raise InsufficientScratchSpaceError(
            f"margin_bytes ({margin_bytes}) must be >= {DEFAULT_SCRATCH_MARGIN_BYTES}"
        )
    required = total_container_bytes + margin_bytes
    if available_bytes < required:
        raise InsufficientScratchSpaceError(
            f"Insufficient scratch space for isolated verification snapshot: "
            f"available={available_bytes} bytes, required={required} bytes "
            f"(container={total_container_bytes} + margin={margin_bytes})"
        )
    return required


def resolve_isolation_mode(
    *,
    platform_name: str,
    euid: int,
    allow_unprivileged_userns_test_mode: bool,
) -> tuple[str, bool, str]:
    """Resolve isolation mode fail-closed.

    Returns `(isolation_mode, production_grade_immutability, launcher_mode_arg)`.
    Zero environment variables or fallback paths are ever consulted.
    """
    if type(allow_unprivileged_userns_test_mode) is not bool:
        raise SandboxUnavailableError(
            "_allow_unprivileged_userns_test_mode must be a strict bool"
        )
    if platform_name != "linux":
        raise SandboxUnavailableError(
            f"Mechanism B isolated E01 verification requires Linux (current platform: {platform_name})"
        )
    if euid == 0:
        if allow_unprivileged_userns_test_mode:
            raise SandboxUnavailableError(
                "_allow_unprivileged_userns_test_mode=True is strictly refused when running as root (euid == 0)"
            )
        return ISOLATION_MODE_PRIVILEGED, True, "privileged"

    if not allow_unprivileged_userns_test_mode:
        raise SandboxUnavailableError(
            f"Production Mechanism B verification requires privileged Mode 1 (euid == 0, got euid={euid}); "
            "unprivileged userns and non-namespace fallbacks are prohibited in production"
        )
    return ISOLATION_MODE_TEST_USERNS, False, "userns-test"


def compute_worker_rlimit_nofile(segment_count: int) -> int:
    """Compute bounded `RLIMIT_NOFILE = min(4096, max(64, segment_count + 32))`."""
    if type(segment_count) is not int or segment_count < 1:
        raise SandboxVerificationError(f"Invalid segment_count: {segment_count}")
    return min(4096, max(64, segment_count + 32))


def parse_worker_response_payload(
    raw_bytes: bytes,
    *,
    expected_segment_paths: Sequence[str],
    compute_readable_extents_v1: bool,
) -> dict[str, Any]:
    """Parse and strictly validate the worker's canonical JSON response envelope."""
    if not raw_bytes:
        raise SandboxWorkerOperationalError(
            "Worker produced empty response on fd 3",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        )
    if len(raw_bytes) > MAX_RESPONSE_BYTES:
        raise WorkerOutputLimitExceededError(
            f"Worker response exceeded {MAX_RESPONSE_BYTES} bytes"
        )
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SandboxWorkerOperationalError(
            f"Malformed worker response JSON: {exc}",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        ) from exc

    if not isinstance(obj, dict):
        raise SandboxWorkerOperationalError(
            "Worker response root must be a JSON object",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        )
    if obj.get("schema_version") != WORKER_RESPONSE_SCHEMA_VERSION:
        raise SandboxWorkerOperationalError(
            f"Unsupported worker response schema_version: {obj.get('schema_version')!r}",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        )
    if obj.get("ok") is False:
        err_cls = obj.get("error_class")
        err_code = obj.get("error_code")
        raw_t = obj.get("error_type", "WorkerError")
        raw_m = obj.get("error_message", "unknown error")
        err_t = raw_t if type(raw_t) is str else str(raw_t)
        err_m = raw_m if type(raw_m) is str else str(raw_m)

        # Strictly validate closed (error_class, error_code) pair; NEVER inspect
        # error_message, error_type, or stderr to infer container tampering.
        if (
            type(err_cls) is str
            and type(err_code) is str
            and err_cls == ERROR_CLASS_CONTAINER_INTEGRITY
            and err_code in CONTAINER_INTEGRITY_ERROR_CODES
        ):
            raise SandboxContainerIntegrityError(
                f"Sandboxed worker detected container integrity failure ({err_code}, {err_t}): {err_m}",
                error_code=err_code,
                worker_error_type=err_t,
                worker_error_message=err_m,
            )
        if (
            type(err_cls) is str
            and type(err_code) is str
            and err_cls == ERROR_CLASS_OPERATIONAL
            and err_code in OPERATIONAL_ERROR_CODES
        ):
            raise SandboxWorkerOperationalError(
                f"Sandboxed worker failed operationally ({err_code}, {err_t}): {err_m}",
                error_code=err_code,
                worker_error_type=err_t,
                worker_error_message=err_m,
            )
        raise SandboxWorkerOperationalError(
            f"Sandboxed worker returned malformed/unrecognized error envelope "
            f"(error_class={err_cls!r}, error_code={err_code!r}, {err_t}): {err_m}",
            error_code="WORKER_MALFORMED_ERROR_ENVELOPE",
            worker_error_type=err_t,
            worker_error_message=err_m,
        )
    if obj.get("ok") is not True:
        raise SandboxWorkerOperationalError(
            "Worker response missing boolean 'ok' status",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        )

    if obj.get("segment_paths") != list(expected_segment_paths):
        raise SandboxWorkerOperationalError(
            "Worker response segment_paths did not match manifest",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        )

    attest = obj.get("worker_security_attestation")
    if not isinstance(attest, dict):
        raise SandboxWorkerOperationalError(
            "Worker response missing worker_security_attestation",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        )
    for rwx_key in (
        "pre_seccomp_rwx_count",
        "pre_call_rwx_count",
        "at_parse_start_rwx_count",
        "post_parse_rwx_count",
    ):
        if attest.get(rwx_key) != 0:
            raise SandboxWorkerOperationalError(
                f"Worker W^X attestation failed: {rwx_key}={attest.get(rwx_key)!r} (expected 0)",
                error_code="SANDBOX_WXE_VIOLATION",
            )
    if attest.get("seccomp_tsync_enforced") is not True:
        raise SandboxWorkerOperationalError(
            "Worker seccomp TSYNC attestation missing or false",
            error_code="SANDBOX_SECCOMP_FAILED",
        )
    if attest.get("threads_before_hardening") != 1:
        raise SandboxWorkerOperationalError(
            "Worker single-thread attestation failed",
            error_code="SANDBOX_THREAD_CHECK_FAILED",
        )

    if compute_readable_extents_v1 and not isinstance(obj.get("readable_extents_v1"), dict):
        raise SandboxWorkerOperationalError(
            "Worker response missing readable_extents_v1 payload",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        )

    required_keys = (
        "media_size_bytes",
        "total_bytes_read",
        "bytes_per_sector",
        "sectors_per_chunk",
        "max_segment_bytes",
        "ewf_format",
        "compression_level",
        "compression_flags",
        "stored_md5_hex",
        "stored_sha1_hex",
        "computed_acquired_sha256",
        "computed_acquired_blake2b",
        "computed_md5_hex",
        "computed_sha1_hex",
        "bad_sector_ranges",
        "headers",
        "libewf_version",
    )
    missing = [k for k in required_keys if k not in obj]
    if missing:
        raise SandboxWorkerOperationalError(
            f"Worker response missing required keys: {missing}",
            error_code="WORKER_RESPONSE_PROTOCOL_ERROR",
        )

    return obj


# ---------------------------------------------------------------------------
# Root-Anchored `O_NOFOLLOW` + `0o555` + SHA-256 Binary Validation (Linux)
# ---------------------------------------------------------------------------


def _decompose_abs_posix_path(path: str | os.PathLike[str]) -> tuple[tuple[str, ...], str]:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or "\x00" in raw or not raw.startswith("/"):
        raise UnsafeEvidencePathError(f"Expected NUL-free absolute POSIX path, got {raw!r}")
    normalized = posixpath.normpath(raw)
    if normalized != raw.rstrip("/") and not (raw == "/" and normalized == "/"):
        raise UnsafeEvidencePathError(f"Non-canonical path rejected: {raw!r}")
    parts = [p for p in normalized.split("/") if p]
    if not parts:
        raise UnsafeEvidencePathError("Path must include a leaf filename")
    return tuple(parts[:-1]), parts[-1]


def _validate_dir_stat(
    st: os.stat_result,
    *,
    label: str,
    is_root: bool,
    is_parent: bool,
    allow_test_owner: bool,
    euid: int,
) -> None:
    if not stat_mod.S_ISDIR(st.st_mode):
        raise UnsafeEvidencePathError(f"Component {label!r} is not a directory")
    if is_root and st.st_uid != 0:
        raise LauncherValidationError(f"Root directory '/' must be owned by uid 0, got {st.st_uid}")
    if not allow_test_owner:
        if st.st_uid != 0:
            raise LauncherValidationError(
                f"Production policy requires uid 0 on {label!r}, got uid {st.st_uid}"
            )
    else:
        if st.st_uid not in (0, euid):
            raise LauncherValidationError(
                f"Directory {label!r} owned by untrusted uid {st.st_uid}"
            )
    mode = stat_mod.S_IMODE(st.st_mode)
    if not allow_test_owner:
        if mode & 0o022:
            raise LauncherValidationError(
                f"Production policy forbids group/world write bits on {label!r} (mode={oct(mode)})"
            )
    elif is_root or is_parent:
        if mode & 0o022:
            raise LauncherValidationError(
                f"Directory {label!r} has forbidden group/world write bits (mode={oct(mode)})"
            )
    else:
        is_root_sticky = (st.st_uid == 0) and bool(st.st_mode & stat_mod.S_ISVTX)
        if (mode & 0o022) and not is_root_sticky:
            raise LauncherValidationError(
                f"Ancestor directory {label!r} has forbidden group/world write bits (mode={oct(mode)})"
            )


def _pread_sha256(fd: int, expected_size: int) -> str:
    h = hashlib.sha256()
    offset = 0
    while offset < expected_size:
        chunk = os.pread(fd, min(65536, expected_size - offset), offset)
        if not chunk:
            raise LauncherValidationError(
                f"Unexpected EOF hashing descriptor at offset {offset}/{expected_size}"
            )
        h.update(chunk)
        offset += len(chunk)
    if os.pread(fd, 1, offset):
        raise LauncherValidationError("Binary size grew while hashing descriptor")
    return h.hexdigest()


def _ensure_min_fd(fd: int, min_fd: int = 4) -> int:
    """Relocate `fd` to `>= min_fd` with `FD_CLOEXEC` so it never collides with fds 0..3."""
    if fd < min_fd and fcntl is not None:
        new_fd = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, min_fd)
        os.close(fd)
        return new_fd
    return fd


def _open_validated_readonly_binary(
    binary_path: str | os.PathLike[str],
    *,
    expected_sha256: str | None,
    max_bytes: int,
    allow_test_owner: bool,
    euid: int,
    min_fd: int = 4,
    keep_parent_dir_fd: bool = False,
) -> tuple[int, int, str]:
    """Traverse from `/` with `O_NOFOLLOW`, verify `0o555` + owner + SHA-256.

    Returns `(bin_fd, parent_dir_fd, sha256)` where `parent_dir_fd` is `-1`
    unless `keep_parent_dir_fd=True`.
    """
    if expected_sha256 is not None and (
        not isinstance(expected_sha256, str) or not _HEX64_RE.fullmatch(expected_sha256)
    ):
        raise LauncherValidationError("expected_sha256 must be a lowercase 64-char hex digest")

    dir_parts, leaf = _decompose_abs_posix_path(binary_path)
    step_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    leaf_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

    cur_fd = -1
    parent_fd = -1
    bin_fd = -1
    try:
        cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        _validate_dir_stat(
            os.fstat(cur_fd),
            label="/",
            is_root=True,
            is_parent=False,
            allow_test_owner=allow_test_owner,
            euid=euid,
        )
        traversed = ""
        last_idx = len(dir_parts) - 1
        for idx, comp in enumerate(dir_parts):
            traversed = f"{traversed}/{comp}"
            try:
                nxt = os.open(comp, step_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise UnsafeEvidencePathError(
                        f"Symlink or non-directory rejected at {traversed!r}: {exc}"
                    ) from exc
                raise LauncherValidationError(f"Failed traversing {traversed!r}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = nxt
            _validate_dir_stat(
                os.fstat(cur_fd),
                label=traversed,
                is_root=False,
                is_parent=(idx == last_idx),
                allow_test_owner=allow_test_owner,
                euid=euid,
            )

        leaf_label = f"{traversed}/{leaf}"
        try:
            bin_fd = os.open(leaf, leaf_flags, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise UnsafeEvidencePathError(f"Symlink leaf rejected at {leaf_label!r}") from exc
            raise LauncherValidationError(f"Failed opening {leaf_label!r}: {exc}") from exc

        if keep_parent_dir_fd:
            parent_fd = cur_fd
            cur_fd = -1
        else:
            os.close(cur_fd)
            cur_fd = -1

        st = os.fstat(bin_fd)
        if not stat_mod.S_ISREG(st.st_mode):
            raise UnsafeEvidencePathError(f"Target {leaf_label!r} is not a regular file")
        if not allow_test_owner:
            if st.st_uid != 0:
                raise LauncherValidationError(
                    f"Production policy requires uid 0 on {leaf_label!r}, got uid {st.st_uid}"
                )
        else:
            if st.st_uid not in (0, euid):
                raise LauncherValidationError(
                    f"Binary {leaf_label!r} owned by untrusted uid {st.st_uid}"
                )
        mode = stat_mod.S_IMODE(st.st_mode)
        if mode & 0o222:
            raise LauncherValidationError(
                f"Binary {leaf_label!r} must have zero write bits (mode={oct(mode)}, expected 0o555)"
            )
        if not (mode & 0o111):
            raise LauncherValidationError(
                f"Binary {leaf_label!r} must be executable (mode={oct(mode)})"
            )
        if st.st_size <= 0 or st.st_size > max_bytes:
            raise LauncherValidationError(
                f"Binary {leaf_label!r} size ({st.st_size}) out of bounds (1..{max_bytes})"
            )

        actual_sha = _pread_sha256(bin_fd, st.st_size)
        if expected_sha256 is not None and not hmac.compare_digest(actual_sha, expected_sha256):
            raise LauncherValidationError(
                f"Binary SHA-256 mismatch for {leaf_label!r}: "
                f"expected={expected_sha256}, actual={actual_sha}"
            )

        bin_fd = _ensure_min_fd(bin_fd, min_fd=min_fd)
        if parent_fd >= 0:
            parent_fd = _ensure_min_fd(parent_fd, min_fd=min_fd)

        return bin_fd, parent_fd, actual_sha
    except Exception:
        if bin_fd >= 0:
            os.close(bin_fd)
        if parent_fd >= 0:
            os.close(parent_fd)
        if cur_fd >= 0:
            os.close(cur_fd)
        raise


def _validate_python_src_stat(
    st: os.stat_result,
    *,
    label: str,
    is_dir: bool,
    is_root: bool,
    is_ancestor: bool,
    allow_test_owner: bool,
    euid: int,
) -> None:
    if is_dir:
        if not stat_mod.S_ISDIR(st.st_mode):
            raise UnsafeEvidencePathError(f"Trusted python_src component {label!r} is not a directory")
    else:
        if not stat_mod.S_ISREG(st.st_mode):
            raise UnsafeEvidencePathError(f"Trusted python_src entry {label!r} is not a regular file")

    if is_root and st.st_uid != 0:
        raise LauncherValidationError(f"Root directory '/' must be owned by uid 0, got {st.st_uid}")

    if not allow_test_owner:
        if st.st_uid != 0:
            raise LauncherValidationError(
                f"Production policy requires uid 0 on python_src entry {label!r}, got uid {st.st_uid}"
            )
    else:
        if st.st_uid not in (0, euid):
            raise LauncherValidationError(
                f"python_src entry {label!r} owned by untrusted uid {st.st_uid}"
            )

    mode = stat_mod.S_IMODE(st.st_mode)
    if not allow_test_owner:
        if mode & 0o022:
            raise LauncherValidationError(
                f"Production policy forbids group/world write bits on python_src entry "
                f"{label!r} (mode={oct(mode)})"
            )
    else:
        is_root_sticky_ancestor = is_ancestor and (st.st_uid == 0) and bool(st.st_mode & stat_mod.S_ISVTX)
        if (mode & 0o002) and not is_root_sticky_ancestor:
            raise LauncherValidationError(
                f"python_src entry {label!r} has forbidden world write bit (mode={oct(mode)})"
            )


def _open_validated_python_src_tree(
    python_src_path: str | os.PathLike[str],
    *,
    allow_test_owner: bool,
    euid: int,
    min_fd: int = 4,
) -> tuple[int, int, int]:
    """Open and recursively authenticate the Python worker source tree root-anchored from `/`.

    In Production Mode 1 (`allow_test_owner=False`), every ancestor directory from `/`
    through `python_src_path` AND every subdirectory and regular file recursively inside
    `python_src_path` MUST be owned by UID 0 with zero group/world write bits (`0o022`),
    zero symlinks, and zero non-regular/non-directory entries, and MUST contain
    `vestara/evidence/ewf_verify_worker.py`.

    Returns `(python_src_fd, st_dev, st_ino)`.
    """
    dir_parts, leaf = _decompose_abs_posix_path(python_src_path)
    all_parts = (*dir_parts, leaf)
    step_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    cur_fd = -1
    root_fd = -1
    open_stack_fds: list[int] = []
    try:
        cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        _validate_python_src_stat(
            os.fstat(cur_fd),
            label="/",
            is_dir=True,
            is_root=True,
            is_ancestor=True,
            allow_test_owner=allow_test_owner,
            euid=euid,
        )
        traversed = ""
        last_idx = len(all_parts) - 1
        for idx, comp in enumerate(all_parts):
            traversed = f"{traversed}/{comp}"
            try:
                nxt = os.open(comp, step_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise UnsafeEvidencePathError(
                        f"Symlink or non-directory rejected in python_src path {traversed!r}: {exc}"
                    ) from exc
                raise LauncherValidationError(
                    f"Failed traversing python_src path {traversed!r}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = nxt
            _validate_python_src_stat(
                os.fstat(cur_fd),
                label=traversed,
                is_dir=True,
                is_root=False,
                is_ancestor=(idx < last_idx),
                allow_test_owner=allow_test_owner,
                euid=euid,
            )

        root_fd = _ensure_min_fd(cur_fd, min_fd=min_fd)
        cur_fd = -1
        root_st = os.fstat(root_fd)

        # Descriptor-anchored recursive validation of the entire source tree contents
        entry_count = 0
        found_worker = False
        stack: list[tuple[int, str, int, bool]] = [(root_fd, "", 0, False)]
        while stack:
            d_fd, rel_prefix, depth, owns_fd = stack.pop()
            if owns_fd and d_fd in open_stack_fds:
                open_stack_fds.remove(d_fd)
            try:
                if depth > MAX_PYTHON_SRC_DEPTH:
                    raise LauncherValidationError(
                        f"python_src tree exceeds maximum recursion depth ({MAX_PYTHON_SRC_DEPTH})"
                    )
                for name in os.listdir(d_fd):
                    if name in (".", ".."):
                        continue
                    entry_count += 1
                    if entry_count > MAX_PYTHON_SRC_ENTRIES:
                        raise LauncherValidationError(
                            f"python_src tree exceeds maximum entry count ({MAX_PYTHON_SRC_ENTRIES})"
                        )
                    rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    full_label = f"{traversed}/{rel}"
                    try:
                        est = os.lstat(name, dir_fd=d_fd)
                    except OSError as exc:
                        raise LauncherValidationError(
                            f"Failed lstat on python_src entry {full_label!r}: {exc}"
                        ) from exc
                    if stat_mod.S_ISLNK(est.st_mode):
                        raise UnsafeEvidencePathError(
                            f"Symlink rejected inside trusted python_src tree: {full_label!r}"
                        )
                    if stat_mod.S_ISDIR(est.st_mode):
                        try:
                            child_fd = os.open(name, step_flags, dir_fd=d_fd)
                        except OSError as exc:
                            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                                raise UnsafeEvidencePathError(
                                    f"Symlink or non-directory race in python_src tree: {full_label!r}"
                                ) from exc
                            raise LauncherValidationError(
                                f"Failed opening python_src subdir {full_label!r}: {exc}"
                            ) from exc
                        open_stack_fds.append(child_fd)
                        _validate_python_src_stat(
                            os.fstat(child_fd),
                            label=full_label,
                            is_dir=True,
                            is_root=False,
                            is_ancestor=False,
                            allow_test_owner=allow_test_owner,
                            euid=euid,
                        )
                        stack.append((child_fd, rel, depth + 1, True))
                    elif stat_mod.S_ISREG(est.st_mode):
                        _validate_python_src_stat(
                            est,
                            label=full_label,
                            is_dir=False,
                            is_root=False,
                            is_ancestor=False,
                            allow_test_owner=allow_test_owner,
                            euid=euid,
                        )
                        if rel == "vestara/evidence/ewf_verify_worker.py":
                            found_worker = True
                    else:
                        raise UnsafeEvidencePathError(
                            f"Non-regular/non-directory entry rejected in python_src tree: {full_label!r}"
                        )
            finally:
                if owns_fd:
                    _safe_close(d_fd)

        if not found_worker:
            raise LauncherValidationError(
                f"Trusted python_src tree {traversed!r} missing required worker module "
                "'vestara/evidence/ewf_verify_worker.py'"
            )

        return root_fd, int(root_st.st_dev), int(root_st.st_ino)
    except Exception:
        for sfd in open_stack_fds:
            _safe_close(sfd)
        _safe_close(cur_fd)
        _safe_close(root_fd)
        raise


# ---------------------------------------------------------------------------
# Stage 3 Snapshot Helpers & Cleanup
# ---------------------------------------------------------------------------


def _safe_close(fd: int | None) -> None:
    if fd is not None and fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _cleanup_verify_dir_anchored(
    *,
    scratch_dir_fd: int,
    verify_name: str | None,
    verify_dir_fd: int,
    verify_dev: int | None,
    verify_ino: int | None,
    snap_dir_fd: int,
    copied_filenames: Sequence[str],
) -> None:
    """Descriptor-anchored cleanup immune to parent-directory rename/replacement attacks.

    1. Unlinks all copied snapshot files strictly through `snap_dir_fd` (never
       by host pathname), even if `.verify.<id>.<nonce>` was renamed elsewhere.
    2. Removes `"snap"` strictly through `verify_dir_fd`.
    3. Removes `verify_name` from `scratch_dir_fd` ONLY IF `lstat(verify_name, dir_fd=scratch_dir_fd)`
       still matches the exact original `(verify_dev, verify_ino)` directory; if an
       attacker replaced `verify_name` with a different directory or symlink, cleanup
       never touches or deletes the replacement entry.
    """
    if snap_dir_fd >= 0:
        try:
            os.fchmod(snap_dir_fd, 0o700)
        except OSError:
            pass
        seen_names: set[str] = set(copied_filenames)
        try:
            seen_names.update(os.listdir(snap_dir_fd))
        except OSError:
            pass
        for fname in seen_names:
            if fname in (".", "..") or "/" in fname:
                continue
            try:
                os.unlink(fname, dir_fd=snap_dir_fd)
            except OSError:
                pass

    if verify_dir_fd >= 0:
        try:
            os.fchmod(verify_dir_fd, 0o700)
        except OSError:
            pass
        try:
            os.rmdir("snap", dir_fd=verify_dir_fd)
        except OSError:
            pass

    if (
        scratch_dir_fd >= 0
        and verify_name is not None
        and verify_dev is not None
        and verify_ino is not None
    ):
        try:
            st = os.lstat(verify_name, dir_fd=scratch_dir_fd)
            if (
                stat_mod.S_ISDIR(st.st_mode)
                and int(st.st_dev) == verify_dev
                and int(st.st_ino) == verify_ino
            ):
                os.rmdir(verify_name, dir_fd=scratch_dir_fd)
        except OSError:
            pass


def _kill_and_reap(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass


def _stream_and_drain_worker(
    proc: subprocess.Popen[bytes],
    *,
    req_w: int,
    err_r: int,
    resp_r: int,
    request_payload: bytes,
    max_stderr_bytes: int,
    max_response_bytes: int,
    timeout_seconds: float,
) -> tuple[bytes, bytes, int]:
    """Write request on fd 0 and concurrently drain fd 2 (`stderr`) and fd 3 (`resp`) with hard caps."""
    os.set_blocking(req_w, False)
    os.set_blocking(err_r, False)
    os.set_blocking(resp_r, False)

    sel = selectors.DefaultSelector()
    req_view = memoryview(request_payload)
    req_off = 0
    req_open = True
    err_open = True
    resp_open = True
    err_buf = bytearray()
    resp_buf = bytearray()

    sel.register(req_w, selectors.EVENT_WRITE, data="req")
    sel.register(err_r, selectors.EVENT_READ, data="err")
    sel.register(resp_r, selectors.EVENT_READ, data="resp")

    deadline = time.monotonic() + timeout_seconds

    try:
        while req_open or err_open or resp_open:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_and_reap(proc)
                raise SandboxTimeoutError(
                    f"Sandboxed E01 verification worker exceeded wall-clock timeout ({timeout_seconds:.1f}s)"
                )

            events = sel.select(timeout=min(0.25, remaining))
            for key, _ in events:
                tag = key.data
                fd = key.fd
                if tag == "req":
                    try:
                        n = os.write(fd, req_view[req_off : req_off + 65536])
                    except (BlockingIOError, InterruptedError):
                        continue
                    except BrokenPipeError:
                        sel.unregister(fd)
                        os.close(fd)
                        req_open = False
                        continue
                    req_off += n
                    if req_off >= len(request_payload):
                        sel.unregister(fd)
                        os.close(fd)
                        req_open = False
                elif tag == "err":
                    try:
                        chunk = os.read(fd, 65536)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not chunk:
                        sel.unregister(fd)
                        os.close(fd)
                        err_open = False
                        continue
                    err_buf.extend(chunk)
                    if len(err_buf) > max_stderr_bytes:
                        _kill_and_reap(proc)
                        raise WorkerOutputLimitExceededError(
                            f"Worker stderr exceeded hard cap ({len(err_buf)} > {max_stderr_bytes} bytes)"
                        )
                elif tag == "resp":
                    try:
                        chunk = os.read(fd, 65536)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not chunk:
                        sel.unregister(fd)
                        os.close(fd)
                        resp_open = False
                        continue
                    resp_buf.extend(chunk)
                    if len(resp_buf) > max_response_bytes:
                        _kill_and_reap(proc)
                        raise WorkerOutputLimitExceededError(
                            f"Worker response pipe exceeded hard cap ({len(resp_buf)} > {max_response_bytes} bytes)"
                        )

        rem_wait = max(0.1, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=rem_wait)
        except subprocess.TimeoutExpired as exc:
            _kill_and_reap(proc)
            raise SandboxTimeoutError(
                f"Sandboxed E01 verification worker failed to exit within {timeout_seconds:.1f}s"
            ) from exc
        return bytes(resp_buf), bytes(err_buf), rc
    finally:
        for fd_ref, is_open in ((req_w, req_open), (err_r, err_open), (resp_r, resp_open)):
            if is_open:
                try:
                    sel.unregister(fd_ref)
                except (KeyError, ValueError):
                    pass
                _safe_close(fd_ref)
        sel.close()


# ---------------------------------------------------------------------------
# Main Public Orchestrator Entrypoint
# ---------------------------------------------------------------------------


def verify_e01_snapshot_isolated(
    *,
    evidence_id: str,
    evidence_dir: str | os.PathLike[str],
    segments: Sequence[SegmentManifestEntry],
    launcher_path: str | os.PathLike[str],
    shim_path: str | os.PathLike[str],
    expected_launcher_sha256: str | None = None,
    expected_shim_sha256: str | None = None,
    scratch_parent_dir: str | os.PathLike[str] | None = None,
    expected_media_size_bytes: int | None = None,
    expected_acquired_sha256: str | None = None,
    expected_acquired_blake2b: str | None = None,
    expected_md5_hex: str | None = None,
    expected_sha1_hex: str | None = None,
    expected_bad_sector_ranges: Sequence[BadSectorRange | tuple[int, int]] | None = None,
    compute_readable_extents_v1: bool = True,
    max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES,
    read_chunk_bytes: int = DEFAULT_READ_CHUNK_BYTES,
    rlimit_as_bytes: int = DEFAULT_RLIMIT_AS_BYTES,
    rlimit_cpu_seconds: int = DEFAULT_RLIMIT_CPU_SECONDS,
    timeout_seconds: float = DEFAULT_WALL_TIMEOUT_SECONDS,
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    scratch_margin_bytes: int = DEFAULT_SCRATCH_MARGIN_BYTES,
    worker_uid: int = DEFAULT_WORKER_UID,
    worker_gid: int = DEFAULT_WORKER_GID,
    rehash_snapshot_post_parse: bool = True,
    _allow_unprivileged_userns_test_mode: bool = False,
    _python_src_override: str | os.PathLike[str] | None = None,
    _after_orig_open_hook: Callable[[Path, str], None] | None = None,
    _after_snapshot_auth_hook: Callable[[Path, Path], None] | None = None,
    _during_worker_hook: Callable[[Path, Path, int], None] | None = None,
) -> IsolatedVerificationResult:
    """Execute Mechanism B isolated E01 verification on an authenticated byte-copied snapshot.

    Production callers MUST run as `euid == 0` with default
    `_allow_unprivileged_userns_test_mode=False`. Any non-root production call
    fails closed with `SandboxUnavailableError`.
    """
    if not isinstance(evidence_id, str) or not _EVIDENCE_ID_RE.fullmatch(evidence_id):
        raise SandboxVerificationError(f"Invalid evidence_id: {evidence_id!r}")
    manifest = validate_manifest_segments(segments)

    if type(worker_uid) is not int or worker_uid <= 0:
        raise SandboxVerificationError(f"worker_uid must be a positive strict int: {worker_uid!r}")
    if type(worker_gid) is not int or worker_gid <= 0:
        raise SandboxVerificationError(f"worker_gid must be a positive strict int: {worker_gid!r}")
    if type(max_stderr_bytes) is not int or max_stderr_bytes < 1024 or max_stderr_bytes > 1024 * 1024:
        raise SandboxVerificationError(f"max_stderr_bytes out of bounds: {max_stderr_bytes!r}")
    if (
        type(max_response_bytes) is not int
        or max_response_bytes < 4096
        or max_response_bytes > MAX_RESPONSE_BYTES
    ):
        raise SandboxVerificationError(f"max_response_bytes out of bounds: {max_response_bytes!r}")
    if timeout_seconds <= 0:
        raise SandboxVerificationError(f"timeout_seconds must be > 0, got {timeout_seconds}")

    euid = os.geteuid() if hasattr(os, "geteuid") else -1
    isolation_mode, prod_immutability, launcher_mode_arg = resolve_isolation_mode(
        platform_name=sys.platform,
        euid=euid,
        allow_unprivileged_userns_test_mode=_allow_unprivileged_userns_test_mode,
    )
    allow_test_owner = not prod_immutability

    ev_dir_path = Path(evidence_dir).resolve()
    scratch_parent_path = (
        Path(scratch_parent_dir).resolve() if scratch_parent_dir is not None else ev_dir_path.parent
    )
    shim_file_path = Path(shim_path).resolve()
    if shim_file_path.name != "libvestara_ewf_shim.so":
        raise LauncherValidationError(
            f"shim_path leaf must be 'libvestara_ewf_shim.so', got {shim_file_path.name!r}"
        )
    # Note: _python_src_override never bypasses trust validation; both the default
    # source tree and any override pass through identical root-anchored recursive
    # validation in _open_validated_python_src_tree() AND in the C launcher.
    python_src_path = (
        Path(os.fspath(_python_src_override))
        if _python_src_override is not None
        else Path(__file__).resolve().parents[2]
    )

    total_container_bytes = sum(s.expected_size_bytes for s in manifest)

    # Validate launcher binary & shim binary root-anchored with O_NOFOLLOW + 0o555 + SHA-256
    launcher_fd = -1
    shim_fd = -1
    shim_dir_fd = -1
    python_src_fd = -1
    scratch_dir_fd = -1
    evidence_dir_fd = -1
    verify_dir_fd = -1
    snap_dir_fd = -1
    verify_name: str | None = None
    verify_dev: int | None = None
    verify_ino: int | None = None
    snap_dev: int | None = None
    snap_ino: int | None = None
    verify_dir_path: Path | None = None
    copied_filenames: list[str] = []
    orig_fds: dict[str, int] = {}
    orig_fstat_pre: dict[str, _StatFingerprint] = {}
    orig_lstat_pre: dict[str, _StatFingerprint] = {}
    proc: subprocess.Popen[bytes] | None = None

    try:
        launcher_fd, _, _ = _open_validated_readonly_binary(
            Path(launcher_path).resolve(),
            expected_sha256=expected_launcher_sha256,
            max_bytes=MAX_LAUNCHER_BYTES,
            allow_test_owner=allow_test_owner,
            euid=euid,
            min_fd=4,
            keep_parent_dir_fd=False,
        )
        shim_fd, shim_dir_fd, verified_shim_sha256 = _open_validated_readonly_binary(
            shim_file_path,
            expected_sha256=expected_shim_sha256,
            max_bytes=MAX_SHIM_BYTES,
            allow_test_owner=allow_test_owner,
            euid=euid,
            min_fd=4,
            keep_parent_dir_fd=True,
        )
        _safe_close(shim_fd)
        shim_fd = -1
        shim_dir_st = os.fstat(shim_dir_fd)
        shim_dev = int(shim_dir_st.st_dev)
        shim_ino = int(shim_dir_st.st_ino)

        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        python_src_fd, python_src_dev, python_src_ino = _open_validated_python_src_tree(
            python_src_path,
            allow_test_owner=allow_test_owner,
            euid=euid,
            min_fd=4,
        )

        # Open scratch parent dir & verify fstatvfs space before creating snapshot
        try:
            scratch_dir_fd = os.open(str(scratch_parent_path), dir_flags)
            vfs = os.fstatvfs(scratch_dir_fd)
        except OSError as exc:
            raise SnapshotOperationalIOError(
                f"Failed opening or stating scratch directory {str(scratch_parent_path)!r}: {exc}",
                reason_code="SCRATCH_DIR_IO_ERROR",
            ) from exc
        available_bytes = int(vfs.f_bavail) * int(vfs.f_frsize)
        check_scratch_space_bytes(
            available_bytes,
            total_container_bytes,
            margin_bytes=scratch_margin_bytes,
        )

        # Create root-owned 0o700 outer `.verify.<id>.<nonce>/` atomically
        for _ in range(MAX_NONCE_ATTEMPTS):
            cand = f".verify.{evidence_id}.{secrets.token_hex(8)}"
            try:
                os.mkdir(cand, 0o700, dir_fd=scratch_dir_fd)
                verify_name = cand
                break
            except FileExistsError:
                continue
            except OSError as exc:
                raise SnapshotOperationalIOError(
                    f"Failed creating snapshot container directory in scratch dir: {exc}",
                    reason_code="SCRATCH_DIR_IO_ERROR",
                ) from exc
        if verify_name is None:
            raise SandboxVerificationError("Failed to allocate unique .verify snapshot directory")

        verify_dir_path = scratch_parent_path / verify_name
        try:
            verify_dir_fd = os.open(verify_name, dir_flags, dir_fd=scratch_dir_fd)
            os.fchmod(verify_dir_fd, 0o700)
            verify_st = os.fstat(verify_dir_fd)
        except OSError as exc:
            raise SnapshotOperationalIOError(
                f"Failed preparing snapshot container directory {verify_name!r}: {exc}",
                reason_code="SCRATCH_DIR_IO_ERROR",
            ) from exc
        if verify_st.st_uid != euid:
            raise SandboxVerificationError("Snapshot container directory ownership mismatch")
        verify_dev = int(verify_st.st_dev)
        verify_ino = int(verify_st.st_ino)

        try:
            os.mkdir("snap", 0o700, dir_fd=verify_dir_fd)
            snap_dir_fd = _ensure_min_fd(os.open("snap", dir_flags, dir_fd=verify_dir_fd), min_fd=4)
            snap_dir_st = os.fstat(snap_dir_fd)
        except OSError as exc:
            raise SnapshotOperationalIOError(
                f"Failed preparing snapshot snap/ directory: {exc}",
                reason_code="SCRATCH_DIR_IO_ERROR",
            ) from exc
        if snap_dir_st.st_uid != euid:
            raise SandboxVerificationError("Snapshot snap/ directory ownership mismatch")
        snap_dev = int(snap_dir_st.st_dev)
        snap_ino = int(snap_dir_st.st_ino)
        snap_dir_path = verify_dir_path / "snap"

        # Stage 3: Independent byte-copy & pre-parser authentication via anchored dir_fds
        try:
            evidence_dir_fd = os.open(str(ev_dir_path), dir_flags)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise SnapshotIntegrityError(
                    f"Authoritative evidence directory missing: {str(ev_dir_path)!r}",
                    reason_code=SNAPSHOT_REASON_MANIFEST_DIR_MISSING,
                ) from exc
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise UnsafeEvidencePathError(
                    f"Evidence directory rejected (symlink or non-directory): {str(ev_dir_path)!r}"
                ) from exc
            raise SnapshotOperationalIOError(
                f"Failed opening evidence directory {str(ev_dir_path)!r}: {exc}",
                reason_code="EVIDENCE_DIR_IO_ERROR",
            ) from exc

        for seg in manifest:
            orig_fd = -1
            snap_fd = -1
            try:
                orig_fd = os.open(
                    seg.segment_filename,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=evidence_dir_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise UnsafeEvidencePathError(
                        f"Symlink segment rejected: {seg.segment_filename!r}"
                    ) from exc
                if exc.errno == errno.ENOENT:
                    raise SnapshotIntegrityError(
                        f"Authoritative manifest segment missing: {seg.segment_filename!r}",
                        reason_code=SNAPSHOT_REASON_MANIFEST_SEGMENT_MISSING,
                    ) from exc
                raise SnapshotOperationalIOError(
                    f"Operational error opening original segment {seg.segment_filename!r}: {exc}",
                    reason_code="EVIDENCE_SEGMENT_IO_ERROR",
                ) from exc

            orig_fds[seg.segment_filename] = orig_fd
            if _after_orig_open_hook is not None:
                _after_orig_open_hook(ev_dir_path, seg.segment_filename)
            try:
                f_st = os.fstat(orig_fd)
            except OSError as exc:
                raise SnapshotOperationalIOError(
                    f"Operational fstat error on original segment {seg.segment_filename!r}: {exc}",
                    reason_code="EVIDENCE_SEGMENT_IO_ERROR",
                ) from exc
            try:
                l_st = os.lstat(seg.segment_filename, dir_fd=evidence_dir_fd)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    raise SnapshotIntegrityError(
                        f"Failed lstat binding check on original segment {seg.segment_filename!r}: {exc}",
                        reason_code=SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
                    ) from exc
                raise SnapshotOperationalIOError(
                    f"Operational lstat error on original segment {seg.segment_filename!r}: {exc}",
                    reason_code="EVIDENCE_LSTAT_IO_ERROR",
                ) from exc
            if not stat_mod.S_ISREG(f_st.st_mode):
                raise UnsafeEvidencePathError(
                    f"Segment {seg.segment_filename!r} fd is not a regular file"
                )
            if not stat_mod.S_ISREG(l_st.st_mode):
                raise UnsafeEvidencePathError(
                    f"Segment {seg.segment_filename!r} directory entry is not a regular file"
                )
            f_fp = _StatFingerprint.from_stat(f_st)
            l_fp = _StatFingerprint.from_stat(l_st)
            if f_fp.st_dev != l_fp.st_dev or f_fp.st_ino != l_fp.st_ino or f_fp != l_fp:
                raise SnapshotIntegrityError(
                    f"Original segment {seg.segment_filename!r} changed between open() and lstat(): "
                    f"fstat={f_fp}, lstat={l_fp}",
                    reason_code=SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
                )
            orig_fstat_pre[seg.segment_filename] = f_fp
            orig_lstat_pre[seg.segment_filename] = l_fp

            try:
                try:
                    snap_fd = os.open(
                        seg.segment_filename,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                        0o600,
                        dir_fd=snap_dir_fd,
                    )
                    copied_filenames.append(seg.segment_filename)
                    snap_st = os.fstat(snap_fd)
                except OSError as exc:
                    raise SnapshotOperationalIOError(
                        f"Operational error creating snapshot segment {seg.segment_filename!r}: {exc}",
                        reason_code="SNAPSHOT_COPY_IO_ERROR",
                    ) from exc
                if snap_st.st_dev == f_st.st_dev and snap_st.st_ino == f_st.st_ino:
                    raise SnapshotIsolationError(
                        f"Snapshot segment {seg.segment_filename!r} shares inode with original evidence",
                        reason_code="SNAPSHOT_ISOLATION_SHARED_INODE",
                    )

                sha256_h = hashlib.sha256()
                blake2b_h = hashlib.blake2b(digest_size=32)
                copied = 0
                while True:
                    try:
                        chunk = os.read(orig_fd, COPY_CHUNK_BYTES)
                    except InterruptedError:
                        continue
                    except OSError as exc:
                        raise SnapshotOperationalIOError(
                            f"Operational read error copying segment {seg.segment_filename!r}: {exc}",
                            reason_code="SNAPSHOT_READ_IO_ERROR",
                        ) from exc
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > seg.expected_size_bytes:
                        try:
                            cur_st = os.fstat(orig_fd)
                        except OSError as exc:
                            raise SnapshotOperationalIOError(
                                f"Operational fstat error verifying oversized read on "
                                f"{seg.segment_filename!r}: {exc}",
                                reason_code="EVIDENCE_SEGMENT_IO_ERROR",
                            ) from exc
                        if int(cur_st.st_size) != f_fp.st_size:
                            raise SnapshotIntegrityError(
                                f"Segment {seg.segment_filename!r} grew during Stage 3 copy "
                                f"(pre_size={f_fp.st_size}, cur_size={cur_st.st_size})",
                                reason_code=SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
                            )
                        raise SnapshotIntegrityError(
                            f"Segment {seg.segment_filename!r} exceeded expected size "
                            f"({copied} > {seg.expected_size_bytes}) before worker spawn",
                            reason_code=SNAPSHOT_REASON_PRE_PARSE_SIZE_MISMATCH,
                        )
                    sha256_h.update(chunk)
                    blake2b_h.update(chunk)
                    view = memoryview(chunk)
                    off = 0
                    while off < len(chunk):
                        try:
                            written = os.write(snap_fd, view[off:])
                        except InterruptedError:
                            continue
                        except OSError as exc:
                            raise SnapshotOperationalIOError(
                                f"Operational write error copying snapshot segment "
                                f"{seg.segment_filename!r}: {exc}",
                                reason_code="SNAPSHOT_COPY_IO_ERROR",
                            ) from exc
                        if written <= 0:
                            raise SnapshotOperationalIOError(
                                f"Short write copying snapshot segment {seg.segment_filename!r}",
                                reason_code="SNAPSHOT_COPY_SHORT_WRITE",
                            )
                        off += written

                actual_sha256 = sha256_h.hexdigest()
                actual_blake2b = blake2b_h.hexdigest()
                if copied != seg.expected_size_bytes:
                    try:
                        post_eof_st = os.fstat(orig_fd)
                    except OSError as exc:
                        raise SnapshotOperationalIOError(
                            f"Operational fstat error after EOF on segment "
                            f"{seg.segment_filename!r}: {exc}",
                            reason_code="EVIDENCE_SEGMENT_IO_ERROR",
                        ) from exc
                    if int(post_eof_st.st_size) != f_fp.st_size:
                        raise SnapshotIntegrityError(
                            f"Segment {seg.segment_filename!r} size changed during Stage 3 copy "
                            f"(pre_size={f_fp.st_size}, post_eof_size={post_eof_st.st_size}, copied={copied})",
                            reason_code=SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
                        )
                    if int(post_eof_st.st_size) == copied:
                        raise SnapshotIntegrityError(
                            f"Segment {seg.segment_filename!r} size mismatch before worker spawn: "
                            f"expected={seg.expected_size_bytes}, copied={copied}",
                            reason_code=SNAPSHOT_REASON_PRE_PARSE_SIZE_MISMATCH,
                        )
                    raise SnapshotOperationalIOError(
                        f"Unexplained short read copying segment {seg.segment_filename!r}: "
                        f"copied={copied} < fstat.st_size={post_eof_st.st_size}",
                        reason_code="SNAPSHOT_UNEXPLAINED_SHORT_READ",
                    )
                if not hmac.compare_digest(actual_sha256, seg.expected_sha256):
                    raise SnapshotIntegrityError(
                        f"Segment {seg.segment_filename!r} SHA-256 mismatch before worker spawn: "
                        f"expected={seg.expected_sha256}, actual={actual_sha256}",
                        reason_code=SNAPSHOT_REASON_PRE_PARSE_SHA256_MISMATCH,
                    )
                if not hmac.compare_digest(actual_blake2b, seg.expected_blake2b):
                    raise SnapshotIntegrityError(
                        f"Segment {seg.segment_filename!r} BLAKE2b mismatch before worker spawn: "
                        f"expected={seg.expected_blake2b}, actual={actual_blake2b}",
                        reason_code=SNAPSHOT_REASON_PRE_PARSE_BLAKE2B_MISMATCH,
                    )

                try:
                    os.fchmod(snap_fd, 0o444)
                except OSError as exc:
                    raise SnapshotOperationalIOError(
                        f"Operational fchmod error on snapshot segment {seg.segment_filename!r}: {exc}",
                        reason_code="SNAPSHOT_COPY_IO_ERROR",
                    ) from exc
            finally:
                _safe_close(snap_fd)

        # Lock down snap/ directory permissions to 0o555 (worker reads via descriptor-anchored
        # RO bind mount; outer `.verify.<id>.<nonce>/` remains 0o700 owned by root in Mode 1).
        try:
            os.fchmod(snap_dir_fd, 0o555)
            snap_post_copy_st = os.fstat(snap_dir_fd)
        except OSError as exc:
            raise SnapshotOperationalIOError(
                f"Operational error finalizing snap_dir_fd after Stage 3 copy: {exc}",
                reason_code="SNAPSHOT_COPY_IO_ERROR",
            ) from exc
        if int(snap_post_copy_st.st_dev) != snap_dev or int(snap_post_copy_st.st_ino) != snap_ino:
            raise SnapshotIsolationError(
                "snap_dir_fd identity changed after Stage 3 copy",
                reason_code="SNAPSHOT_ISOLATION_DIR_IDENTITY_CHANGED",
            )

        if _after_snapshot_auth_hook is not None:
            _after_snapshot_auth_hook(verify_dir_path, snap_dir_path)

        # Build canonical worker request JSON
        sandbox_segment_paths = [f"{SANDBOX_SNAP_PREFIX}{s.segment_filename}" for s in manifest]
        bad_ranges_json: list[list[int]] | None = None
        if expected_bad_sector_ranges is not None:
            bad_ranges_json = [
                [r.start_sector, r.sector_count]
                if isinstance(r, BadSectorRange)
                else [int(r[0]), int(r[1])]
                for r in expected_bad_sector_ranges
            ]

        request_obj: dict[str, Any] = {
            "schema_version": WORKER_REQUEST_SCHEMA_VERSION,
            "shim_path": SANDBOX_SHIM_PATH,
            "shim_sha256": verified_shim_sha256,
            "segment_paths": sandbox_segment_paths,
            "expected_media_size_bytes": expected_media_size_bytes,
            "expected_acquired_sha256": expected_acquired_sha256,
            "expected_acquired_blake2b": expected_acquired_blake2b,
            "expected_md5_hex": expected_md5_hex,
            "expected_sha1_hex": expected_sha1_hex,
            "expected_bad_sector_ranges": bad_ranges_json,
            "compute_readable_extents_v1": compute_readable_extents_v1,
            "max_error_ranges": max_error_ranges,
            "read_chunk_bytes": read_chunk_bytes,
        }
        request_payload = json.dumps(
            request_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        if len(request_payload) > MAX_REQUEST_BYTES:
            raise SandboxVerificationError("Serialized worker request exceeds MAX_REQUEST_BYTES")

        # Stage 4: Create request/stderr/response pipes and spawn launcher via /proc/self/fd/<fd>
        req_r, req_w = os.pipe()
        err_r, err_w = os.pipe()
        resp_r, resp_w = os.pipe()

        try:
            rlimit_nofile = compute_worker_rlimit_nofile(len(manifest))
            launcher_argv = [
                f"/proc/self/fd/{launcher_fd}",
                "--snap-fd",
                str(snap_dir_fd),
                "--snap-dev",
                str(snap_dev),
                "--snap-ino",
                str(snap_ino),
                "--shim-fd",
                str(shim_dir_fd),
                "--shim-dev",
                str(shim_dev),
                "--shim-ino",
                str(shim_ino),
                "--python-src-fd",
                str(python_src_fd),
                "--python-src-dev",
                str(python_src_dev),
                "--python-src-ino",
                str(python_src_ino),
                "--rlimit-as",
                str(rlimit_as_bytes),
                "--rlimit-cpu",
                str(rlimit_cpu_seconds),
                "--rlimit-nofile",
                str(rlimit_nofile),
                "--mode",
                launcher_mode_arg,
                "--response-fd",
                str(resp_w),
            ]
            if prod_immutability:
                launcher_argv.extend(["--uid", str(worker_uid), "--gid", str(worker_gid)])

            proc = subprocess.Popen(
                launcher_argv,
                executable=f"/proc/self/fd/{launcher_fd}",
                stdin=req_r,
                stdout=subprocess.DEVNULL,
                stderr=err_w,
                pass_fds=(launcher_fd, resp_w, snap_dir_fd, shim_dir_fd, python_src_fd),
                close_fds=True,
                start_new_session=True,
                env={},
            )
        except Exception:
            for fd_c in (req_r, req_w, err_r, err_w, resp_r, resp_w):
                _safe_close(fd_c)
            raise
        finally:
            _safe_close(req_r)
            _safe_close(err_w)
            _safe_close(resp_w)
            _safe_close(launcher_fd)
            launcher_fd = -1
            _safe_close(shim_dir_fd)
            shim_dir_fd = -1
            _safe_close(python_src_fd)
            python_src_fd = -1

        if _during_worker_hook is not None:
            _during_worker_hook(ev_dir_path, verify_dir_path, proc.pid)

        resp_bytes, err_bytes, returncode = _stream_and_drain_worker(
            proc,
            req_w=req_w,
            err_r=err_r,
            resp_r=resp_r,
            request_payload=request_payload,
            max_stderr_bytes=max_stderr_bytes,
            max_response_bytes=max_response_bytes,
            timeout_seconds=timeout_seconds,
        )
        stderr_text = err_bytes.decode("utf-8", errors="replace")

        if returncode != 0:
            # Signal termination (SIGKILL, SIGSYS, SIGSEGV, etc.) is unconditionally operational;
            # never consult partial resp_bytes or stderr to infer container tampering.
            if returncode < 0:
                raise SandboxWorkerOperationalError(
                    f"Sandboxed verification worker terminated by signal {-returncode}: "
                    f"{stderr_text[:1024]!r}",
                    error_code="WORKER_SIGNAL_TERMINATED",
                    returncode=returncode,
                )
            # Non-zero normal exit: preserve SandboxContainerIntegrityError ONLY when fd 3
            # contains a strictly validated CONTAINER_INTEGRITY_ERROR envelope.
            if resp_bytes:
                try:
                    parse_worker_response_payload(
                        resp_bytes,
                        expected_segment_paths=sandbox_segment_paths,
                        compute_readable_extents_v1=compute_readable_extents_v1,
                    )
                except SandboxContainerIntegrityError as ci_err:
                    raise SandboxContainerIntegrityError(
                        f"{ci_err} (returncode={returncode})",
                        error_code=ci_err.error_code,
                        worker_error_type=ci_err.worker_error_type,
                        worker_error_message=ci_err.worker_error_message,
                        returncode=returncode,
                    ) from ci_err
                except SandboxWorkerExecutionError as op_err:
                    raise SandboxWorkerOperationalError(
                        f"{op_err} (returncode={returncode}, stderr={stderr_text[:512]!r})",
                        error_code=op_err.error_code,
                        worker_error_type=op_err.worker_error_type,
                        worker_error_message=op_err.worker_error_message,
                        returncode=returncode,
                    ) from op_err
            raise SandboxWorkerOperationalError(
                f"Sandboxed verification worker terminated abnormally (exit code {returncode}): "
                f"{stderr_text[:1024]!r}",
                error_code="WORKER_ABNORMAL_EXIT",
                returncode=returncode,
            )

        worker_obj = parse_worker_response_payload(
            resp_bytes,
            expected_segment_paths=sandbox_segment_paths,
            compute_readable_extents_v1=compute_readable_extents_v1,
        )

        # Stage 5a: Optional auxiliary post-execution private-snapshot re-hash.
        # Every Stage 5a failure concerns the private verification snapshot copy (NOT
        # authoritative original evidence) and therefore raises a strictly operational
        # exception (SnapshotIsolationError, SnapshotArtifactIntegrityError, or
        # SnapshotOperationalIOError), never SnapshotIntegrityError / TAMPER_DETECTED.
        post_rehash_matched: bool | None = None
        if rehash_snapshot_post_parse:
            try:
                post_snap_st = os.fstat(snap_dir_fd)
            except OSError as exc:
                raise SnapshotOperationalIOError(
                    f"Operational fstat error on snap_dir_fd during Stage 5a: {exc}",
                    reason_code="POST_PARSE_REHASH_IO_ERROR",
                ) from exc
            if int(post_snap_st.st_dev) != snap_dev or int(post_snap_st.st_ino) != snap_ino:
                raise SnapshotIsolationError(
                    "Post-parse snap_dir_fd identity mismatch against authenticated snapshot",
                    reason_code="SNAPSHOT_ISOLATION_DIR_IDENTITY_CHANGED",
                )
            for seg in manifest:
                try:
                    check_fd = os.open(
                        seg.segment_filename,
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                        dir_fd=snap_dir_fd,
                    )
                except OSError as exc:
                    if exc.errno == errno.ENOENT:
                        raise SnapshotIsolationError(
                            f"Private verification snapshot segment disappeared during Stage 5a: "
                            f"{seg.segment_filename!r}",
                            reason_code="SNAPSHOT_DISAPPEARED_DURING_VERIFICATION",
                        ) from exc
                    raise SnapshotOperationalIOError(
                        f"Operational error opening private snapshot segment "
                        f"{seg.segment_filename!r} during Stage 5a: {exc}",
                        reason_code="POST_PARSE_REHASH_IO_ERROR",
                    ) from exc
                try:
                    sha_h = hashlib.sha256()
                    b2_h = hashlib.blake2b(digest_size=32)
                    total = 0
                    while True:
                        try:
                            blk = os.read(check_fd, COPY_CHUNK_BYTES)
                        except InterruptedError:
                            continue
                        except OSError as exc:
                            raise SnapshotOperationalIOError(
                                f"Operational read error re-hashing private snapshot segment "
                                f"{seg.segment_filename!r}: {exc}",
                                reason_code="POST_PARSE_REHASH_IO_ERROR",
                            ) from exc
                        if not blk:
                            break
                        total += len(blk)
                        sha_h.update(blk)
                        b2_h.update(blk)
                    try:
                        check_st = os.fstat(check_fd)
                    except OSError as exc:
                        raise SnapshotOperationalIOError(
                            f"Operational fstat error after Stage 5a re-hash on "
                            f"{seg.segment_filename!r}: {exc}",
                            reason_code="POST_PARSE_REHASH_IO_ERROR",
                        ) from exc
                finally:
                    _safe_close(check_fd)
                if total < int(check_st.st_size):
                    raise SnapshotOperationalIOError(
                        f"Unexplained short read re-hashing private snapshot segment "
                        f"{seg.segment_filename!r}: total={total} < fstat.st_size={check_st.st_size}",
                        reason_code="POST_PARSE_REHASH_UNEXPLAINED_SHORT_READ",
                    )
                if (
                    total != seg.expected_size_bytes
                    or not hmac.compare_digest(sha_h.hexdigest(), seg.expected_sha256)
                    or not hmac.compare_digest(b2_h.hexdigest(), seg.expected_blake2b)
                ):
                    raise SnapshotArtifactIntegrityError(
                        f"Post-parse auxiliary snapshot re-hash observed private snapshot "
                        f"size/digest mismatch on {seg.segment_filename!r}",
                        reason_code="SNAPSHOT_POST_PARSE_REHASH_MISMATCH",
                    )
            post_rehash_matched = True

        # Stage 5b: Original-evidence concurrent-mutation audit (fstat + lstat comparison)
        mutation_details: list[str] = []
        for seg in manifest:
            fname = seg.segment_filename
            f_post = _StatFingerprint.from_stat(os.fstat(orig_fds[fname]))
            if f_post != orig_fstat_pre[fname]:
                mutation_details.append(
                    f"fstat changed on {fname}: pre={orig_fstat_pre[fname]} post={f_post}"
                )
            try:
                l_post = _StatFingerprint.from_stat(os.lstat(fname, dir_fd=evidence_dir_fd))
                if l_post != orig_lstat_pre[fname]:
                    mutation_details.append(
                        f"lstat changed on {fname}: pre={orig_lstat_pre[fname]} post={l_post}"
                    )
            except OSError as exc:
                mutation_details.append(f"lstat failed on {fname} after verification: {exc}")

        mutated = bool(mutation_details)

        bad_ranges = tuple(
            BadSectorRange(
                start_sector=int(item[0]),
                sector_count=int(item[1]),
                byte_offset=int(item[2]),
                byte_length=int(item[3]),
            )
            for item in worker_obj["bad_sector_ranges"]
        )
        v1_obj = worker_obj.get("readable_extents_v1")
        v1_res: ReadableExtentsV1Result | None = None
        if v1_obj is not None:
            v1_res = ReadableExtentsV1Result(
                readable_extents_sha256=str(v1_obj["readable_extents_sha256"]),
                media_size_bytes=int(v1_obj["media_size_bytes"]),
                logical_bytes_consumed=int(v1_obj["logical_bytes_consumed"]),
                readable_bytes_hashed=int(v1_obj["readable_bytes_hashed"]),
                expected_readable_bytes=int(v1_obj["expected_readable_bytes"]),
                extent_count=int(v1_obj["extent_count"]),
            )

        return IsolatedVerificationResult(
            evidence_id=evidence_id,
            isolation_mode=isolation_mode,
            production_grade_immutability=prod_immutability,
            snapshot_authenticated_pre_parse=True,
            post_parse_snapshot_rehash_performed=rehash_snapshot_post_parse,
            post_parse_snapshot_rehash_matched=post_rehash_matched,
            concurrent_evidence_mutation_detected=mutated,
            concurrent_mutation_flag=CONCURRENT_MUTATION_FLAG if mutated else None,
            concurrent_mutation_details=tuple(mutation_details),
            segment_filenames=tuple(s.segment_filename for s in manifest),
            media_size_bytes=int(worker_obj["media_size_bytes"]),
            total_bytes_read=int(worker_obj["total_bytes_read"]),
            bytes_per_sector=int(worker_obj["bytes_per_sector"]),
            sectors_per_chunk=int(worker_obj["sectors_per_chunk"]),
            max_segment_bytes=int(worker_obj["max_segment_bytes"]),
            ewf_format=int(worker_obj["ewf_format"]),
            compression_level=int(worker_obj["compression_level"]),
            compression_flags=int(worker_obj["compression_flags"]),
            stored_md5_hex=worker_obj["stored_md5_hex"],
            stored_sha1_hex=worker_obj["stored_sha1_hex"],
            computed_acquired_sha256=str(worker_obj["computed_acquired_sha256"]),
            computed_acquired_blake2b=str(worker_obj["computed_acquired_blake2b"]),
            computed_md5_hex=str(worker_obj["computed_md5_hex"]),
            computed_sha1_hex=str(worker_obj["computed_sha1_hex"]),
            bad_sector_ranges=bad_ranges,
            readable_extents_v1=v1_res,
            headers=dict(worker_obj["headers"]),
            libewf_version=str(worker_obj["libewf_version"]),
            worker_security_attestation=dict(worker_obj["worker_security_attestation"]),
            stderr_preview=stderr_text[:2048],
        )
    finally:
        _kill_and_reap(proc)
        _cleanup_verify_dir_anchored(
            scratch_dir_fd=scratch_dir_fd,
            verify_name=verify_name,
            verify_dir_fd=verify_dir_fd,
            verify_dev=verify_dev,
            verify_ino=verify_ino,
            snap_dir_fd=snap_dir_fd,
            copied_filenames=copied_filenames,
        )
        for ofd in orig_fds.values():
            _safe_close(ofd)
        _safe_close(evidence_dir_fd)
        _safe_close(snap_dir_fd)
        _safe_close(verify_dir_fd)
        _safe_close(scratch_dir_fd)
        _safe_close(launcher_fd)
        _safe_close(shim_fd)
        _safe_close(shim_dir_fd)
        _safe_close(python_src_fd)
