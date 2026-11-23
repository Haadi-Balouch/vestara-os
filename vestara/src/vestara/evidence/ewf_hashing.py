# SPDX-License-Identifier: GPL-3.0-or-later
"""Four-way E01 acquisition hashing and exact Revision 2.4 V1 readable-extents hashing (Phase 4a).

Implements the pure-Python cryptographic hashing primitives authorized in VESTARA OS v0.2.0
Phase 4a (Revision 4):
- Pass-1 single-pass streaming hasher (`AcquisitionStreamHasher`) computing:
  1. `acquired_stream_sha256` & `acquired_stream_blake2b` (full logical stream including
     deterministic `0x00` fills for unreadable sectors),
  2. `source_stream_sha256` & `source_stream_blake2b` (equal to `acquired_stream_*` iff
     `bad_sector_count == 0`, strictly `None` when `bad_sector_count > 0`),
  3. E01 container `MD5` (32 lowercase hex) & `SHA-1` (40 lowercase hex),
  4. Maximal contiguous coalesced `BadSectorRange` list enforcing `--max-error-ranges`
     (`DEFAULT_MAX_ERROR_RANGES = 65_536`) and the EWF1 32-bit `error2` sector-index limit
     (`EWF1_MAX_SECTOR_INDEX = 0xFFFFFFFF`).
- Post-acquisition `V1` readable-extents hasher (`ReadableExtentsV1Hasher`) implementing
  Revision 2.4 Section 8.1 verbatim (**Option A — no V2**):
      SHA-256("VESTARA-READABLE-EXTENTS-V1\\0"
              || concat_{j=1..m} (uint64_be(offset_j) || uint64_be(length_j) || bytes_j))
  maintaining two strictly distinct byte counters:
  - `logical_bytes_consumed`: all logical stream bytes traversed (including skipped bad ranges),
  - `readable_bytes_hashed`: only healthy bytes belonging to readable extents fed to SHA-256.

Memory complexity:
- `AcquisitionStreamHasher` uses O(1) memory with respect to `media_size_bytes` and O(E)
  memory for its coalesced `_bad_ranges` list, where E <= `max_error_ranges` (default 65,536).
- `ReadableExtentsV1Hasher` streams directly against the caller's existing coalesced
  `bad_sector_ranges` tuple using scalar cursors without materializing a complement-extent
  list (O(1) additional memory beyond the caller's pre-coalesced `bad_sector_ranges`;
  coalescing raw/uncoalesced caller input takes O(E) bounded by `max_error_ranges`).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from typing import Any, Sequence

READABLE_EXTENTS_V1_DOMAIN = b"VESTARA-READABLE-EXTENTS-V1\x00"

EWF1_MAX_SECTOR_INDEX = (1 << 32) - 1  # 4,294,967,295 (32-bit unsigned EWF1 error2 limit)
DEFAULT_MAX_ERROR_RANGES = 65_536
VALID_SECTOR_SIZES: frozenset[int] = frozenset({512, 4096})

_ZERO_CHUNK_SIZE = 65_536
_ZERO_BUF = bytes(_ZERO_CHUNK_SIZE)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class EwfHashingError(ValueError):
    """Base error for E01 four-way hashing and bad-sector range validation."""


class ErrorRangeLimitExceeded(EwfHashingError):
    """Raised when distinct non-adjacent bad-sector ranges exceed `max_error_ranges`."""


class SectorIndexOverflowError(EwfHashingError):
    """Raised when a bad-sector range exceeds EWF1's 32-bit `error2` sector-index ceiling."""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BadSectorRange:
    """One maximal contiguous run of unreadable logical sectors."""

    start_sector: int
    sector_count: int
    byte_offset: int
    byte_length: int

    def to_dict(self) -> dict[str, int]:
        return {
            "start_sector": self.start_sector,
            "sector_count": self.sector_count,
            "byte_offset": self.byte_offset,
            "byte_length": self.byte_length,
        }


@dataclass(frozen=True)
class ReadableExtent:
    """One maximal contiguous readable byte extent over `[0, media_size_bytes)`."""

    byte_offset: int
    byte_length: int


@dataclass(frozen=True)
class AcquisitionHashResult:
    """Finalized Pass-1 four-way acquisition hash result."""

    media_size_bytes: int
    sector_size: int
    acquired_stream_sha256: str
    acquired_stream_blake2b: str
    source_stream_sha256: str | None
    source_stream_blake2b: str | None
    md5_hex: str
    sha1_hex: str
    bad_sector_count: int
    bad_sector_ranges: tuple[BadSectorRange, ...]
    read_error_assurance: str
    verification_status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "media_size_bytes": self.media_size_bytes,
            "sector_size": self.sector_size,
            "acquired_stream_sha256": self.acquired_stream_sha256,
            "acquired_stream_blake2b": self.acquired_stream_blake2b,
            "source_stream_sha256": self.source_stream_sha256,
            "source_stream_blake2b": self.source_stream_blake2b,
            "md5_hex": self.md5_hex,
            "sha1_hex": self.sha1_hex,
            "bad_sector_count": self.bad_sector_count,
            "bad_sector_ranges": [r.to_dict() for r in self.bad_sector_ranges],
            "read_error_assurance": self.read_error_assurance,
            "verification_status": self.verification_status,
        }


@dataclass(frozen=True)
class ReadableExtentsV1Result:
    """Finalized post-acquisition Revision 2.4 `V1` readable-extents digest result."""

    readable_extents_sha256: str
    media_size_bytes: int
    logical_bytes_consumed: int
    readable_bytes_hashed: int
    expected_readable_bytes: int
    extent_count: int


# ---------------------------------------------------------------------------
# Strict Validation & Coalescing Helpers
# ---------------------------------------------------------------------------


def _require_strict_int(value: Any, name: str) -> int:
    if type(value) is not int:
        raise EwfHashingError(f"{name} must be a strict int (got {type(value).__name__})")
    return value


def _validate_geometry(media_size_bytes: Any, sector_size: Any) -> tuple[int, int, int]:
    ms = _require_strict_int(media_size_bytes, "media_size_bytes")
    ss = _require_strict_int(sector_size, "sector_size")
    if ss not in VALID_SECTOR_SIZES:
        raise EwfHashingError(f"sector_size must be one of {sorted(VALID_SECTOR_SIZES)}, got {ss}")
    if ms <= 0:
        raise EwfHashingError(f"media_size_bytes must be > 0, got {ms}")
    if ms % ss != 0:
        raise EwfHashingError(
            f"media_size_bytes ({ms}) must be an exact multiple of sector_size ({ss})"
        )
    return ms, ss, ms // ss


def validate_sector_range(
    start_sector: Any,
    sector_count: Any,
    *,
    total_sectors: int,
    sector_size: int,
) -> BadSectorRange:
    """Validate one bad-sector range against media bounds and EWF1's `UINT32_MAX` limit."""
    start = _require_strict_int(start_sector, "start_sector")
    count = _require_strict_int(sector_count, "sector_count")
    if start < 0:
        raise EwfHashingError(f"start_sector must be >= 0, got {start}")
    if count <= 0:
        raise EwfHashingError(f"sector_count must be >= 1, got {count}")
    # Overflow-safe EWF1 32-bit error2 guard: both start_sector and sector_count
    # are stored as uint32_t, and last affected sector index <= UINT32_MAX.
    if (
        start > EWF1_MAX_SECTOR_INDEX
        or count > EWF1_MAX_SECTOR_INDEX
        or count > (EWF1_MAX_SECTOR_INDEX - start) + 1
    ):
        raise SectorIndexOverflowError(
            f"Bad-sector range [{start}, {start + count - 1}] (count={count}) exceeds "
            f"EWF1 32-bit error2 uint32 limit ({EWF1_MAX_SECTOR_INDEX})"
        )
    if start >= total_sectors or count > (total_sectors - start):
        raise EwfHashingError(
            f"Bad-sector range [{start}, {start + count}) exceeds total_sectors ({total_sectors})"
        )
    return BadSectorRange(
        start_sector=start,
        sector_count=count,
        byte_offset=start * sector_size,
        byte_length=count * sector_size,
    )


def coalesce_bad_sector_ranges(
    ranges: Sequence[BadSectorRange | tuple[int, int]],
    *,
    media_size_bytes: int,
    sector_size: int = 512,
    max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES,
) -> tuple[BadSectorRange, ...]:
    """Validate strict ordering/non-overlap, merge adjacent runs, and enforce `max_error_ranges`."""
    _, ss, total_sectors = _validate_geometry(media_size_bytes, sector_size)
    cap = _require_strict_int(max_error_ranges, "max_error_ranges")
    if cap < 0:
        raise EwfHashingError(f"max_error_ranges must be >= 0, got {cap}")

    merged: list[BadSectorRange] = []
    for item in ranges:
        if isinstance(item, BadSectorRange):
            raw_start, raw_count = item.start_sector, item.sector_count
        elif isinstance(item, tuple) and len(item) == 2:
            raw_start, raw_count = item
        else:
            raise EwfHashingError(
                f"Each bad-sector range must be BadSectorRange or (start, count) tuple, got {item!r}"
            )
        cur = validate_sector_range(
            raw_start, raw_count, total_sectors=total_sectors, sector_size=ss
        )
        if isinstance(item, BadSectorRange):
            if item.byte_offset != cur.byte_offset or item.byte_length != cur.byte_length:
                raise EwfHashingError(
                    f"BadSectorRange byte fields ({item.byte_offset}, {item.byte_length}) "
                    f"do not match sector geometry ({cur.byte_offset}, {cur.byte_length})"
                )

        if merged:
            prev = merged[-1]
            prev_end = prev.start_sector + prev.sector_count
            if cur.start_sector < prev_end:
                raise EwfHashingError(
                    f"Bad-sector ranges must be strictly ordered and non-overlapping: "
                    f"previous ended at sector {prev_end}, got start_sector={cur.start_sector}"
                )
            if cur.start_sector == prev_end:
                merged[-1] = validate_sector_range(
                    prev.start_sector,
                    prev.sector_count + cur.sector_count,
                    total_sectors=total_sectors,
                    sector_size=ss,
                )
                continue

        if len(merged) >= cap:
            raise ErrorRangeLimitExceeded(
                f"ERROR_RANGE_LIMIT_EXCEEDED: coalesced bad-sector ranges exceed max_error_ranges ({cap})"
            )
        merged.append(cur)

    return tuple(merged)


def compute_readable_extents(
    media_size_bytes: int,
    bad_sector_ranges: Sequence[BadSectorRange | tuple[int, int]],
    *,
    sector_size: int = 512,
    max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES,
) -> tuple[ReadableExtent, ...]:
    """Return the unique ordered maximal contiguous readable byte extents over `[0, media_size_bytes)`.

    Standalone helper materializing an O(E) tuple (where E <= `max_error_ranges`).
    `ReadableExtentsV1Hasher` does not call this helper; it streams directly over
    `bad_sector_ranges` with scalar cursors in O(1) additional memory.
    """
    ms, ss, _ = _validate_geometry(media_size_bytes, sector_size)
    coalesced = coalesce_bad_sector_ranges(
        bad_sector_ranges,
        media_size_bytes=ms,
        sector_size=ss,
        max_error_ranges=max_error_ranges,
    )
    extents: list[ReadableExtent] = []
    cursor = 0
    for rng in coalesced:
        if rng.byte_offset > cursor:
            extents.append(ReadableExtent(byte_offset=cursor, byte_length=rng.byte_offset - cursor))
        cursor = rng.byte_offset + rng.byte_length
    if cursor < ms:
        extents.append(ReadableExtent(byte_offset=cursor, byte_length=ms - cursor))
    return tuple(extents)


# ---------------------------------------------------------------------------
# Pass-1 Single-Pass Acquisition Four-Way Stream Hasher
# ---------------------------------------------------------------------------


class AcquisitionStreamHasher:
    """Single-pass acquisition hasher (`acquired_stream_*`, `source_stream_*`, MD5, SHA-1).

    Memory complexity is O(1) with respect to `media_size_bytes` and O(E) for the
    coalesced `_bad_ranges` list (bounded by `max_error_ranges`, default 65,536).

    Per approved Option A, `readable_extents_sha256` (exact `VESTARA-READABLE-EXTENTS-V1\\0`)
    is NOT buffered during Pass 1; it is computed during post-acquisition verification by
    `ReadableExtentsV1Hasher` streaming directly over `bad_sector_ranges` with O(1)
    additional memory.
    """

    def __init__(
        self,
        media_size_bytes: int,
        *,
        sector_size: int = 512,
        max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES,
    ) -> None:
        ms, ss, total_sectors = _validate_geometry(media_size_bytes, sector_size)
        cap = _require_strict_int(max_error_ranges, "max_error_ranges")
        if cap < 0:
            raise EwfHashingError(f"max_error_ranges must be >= 0, got {cap}")

        self.media_size_bytes = ms
        self.sector_size = ss
        self.total_sectors = total_sectors
        self.max_error_ranges = cap

        self._sha256 = hashlib.sha256()
        self._blake2b = hashlib.blake2b(digest_size=32)
        self._md5 = hashlib.md5()
        self._sha1 = hashlib.sha1()

        self._logical_bytes_consumed = 0
        self._bad_sector_count = 0
        self._bad_ranges: list[BadSectorRange] = []
        self._finalized = False

    @property
    def logical_bytes_consumed(self) -> int:
        return self._logical_bytes_consumed

    @property
    def bad_sector_count(self) -> int:
        return self._bad_sector_count

    @property
    def bad_sector_ranges(self) -> tuple[BadSectorRange, ...]:
        return tuple(self._bad_ranges)

    def _check_not_finalized(self) -> None:
        if self._finalized:
            raise EwfHashingError("AcquisitionStreamHasher has already been finalized")

    def _feed_all_digests(self, data: bytes | bytearray | memoryview) -> None:
        self._sha256.update(data)
        self._blake2b.update(data)
        self._md5.update(data)
        self._sha1.update(data)

    def update_readable(self, data: bytes | bytearray | memoryview) -> None:
        """Feed healthy source bytes sequentially into all Pass-1 stream digests."""
        self._check_not_finalized()
        mv = memoryview(data)
        if mv.ndim != 1 or mv.format != "B":
            mv = mv.cast("B")
        n = len(mv)
        if n == 0:
            return
        if self._logical_bytes_consumed + n > self.media_size_bytes:
            raise EwfHashingError(
                f"Readable update overflows media_size_bytes ({self.media_size_bytes}): "
                f"at offset {self._logical_bytes_consumed} + {n}"
            )
        self._feed_all_digests(mv)
        self._logical_bytes_consumed += n

    def record_bad_sectors(self, start_sector: int, sector_count: int) -> BadSectorRange:
        """Record a contiguous run of unreadable sectors, feeding deterministic 0x00 bytes."""
        self._check_not_finalized()
        rng = validate_sector_range(
            start_sector,
            sector_count,
            total_sectors=self.total_sectors,
            sector_size=self.sector_size,
        )
        if rng.byte_offset != self._logical_bytes_consumed:
            raise EwfHashingError(
                f"Bad-sector range byte_offset ({rng.byte_offset}) does not match current "
                f"stream offset ({self._logical_bytes_consumed})"
            )

        # Coalesce adjacent unreadable runs; enforce max_error_ranges before adding a new range.
        if self._bad_ranges:
            prev = self._bad_ranges[-1]
            prev_end = prev.start_sector + prev.sector_count
            if rng.start_sector < prev_end:
                raise EwfHashingError(
                    f"Overlapping/out-of-order bad-sector range at sector {rng.start_sector}"
                )
            if rng.start_sector == prev_end:
                merged = validate_sector_range(
                    prev.start_sector,
                    prev.sector_count + rng.sector_count,
                    total_sectors=self.total_sectors,
                    sector_size=self.sector_size,
                )
                self._bad_ranges[-1] = merged
            else:
                if len(self._bad_ranges) >= self.max_error_ranges:
                    raise ErrorRangeLimitExceeded(
                        f"ERROR_RANGE_LIMIT_EXCEEDED: bad-sector ranges exceed max_error_ranges "
                        f"({self.max_error_ranges})"
                    )
                self._bad_ranges.append(rng)
        else:
            if self.max_error_ranges < 1:
                raise ErrorRangeLimitExceeded(
                    "ERROR_RANGE_LIMIT_EXCEEDED: bad-sector ranges exceed max_error_ranges (0)"
                )
            self._bad_ranges.append(rng)

        # Feed exact zero-fill bytes in O(1) RAM chunks.
        remaining = rng.byte_length
        while remaining > 0:
            step = _ZERO_CHUNK_SIZE if remaining >= _ZERO_CHUNK_SIZE else remaining
            self._feed_all_digests(_ZERO_BUF if step == _ZERO_CHUNK_SIZE else _ZERO_BUF[:step])
            remaining -= step

        self._logical_bytes_consumed += rng.byte_length
        self._bad_sector_count += rng.sector_count
        return self._bad_ranges[-1]

    def finalize(self) -> AcquisitionHashResult:
        """Finalize Pass-1 four-way hashes; fails closed if stream is incomplete."""
        self._check_not_finalized()
        if self._logical_bytes_consumed != self.media_size_bytes:
            raise EwfHashingError(
                f"Cannot finalize incomplete stream: logical_bytes_consumed "
                f"({self._logical_bytes_consumed}) != media_size_bytes ({self.media_size_bytes})"
            )
        self._finalized = True

        acq_sha256 = self._sha256.hexdigest()
        acq_blake2b = self._blake2b.hexdigest()
        md5_hex = self._md5.hexdigest()
        sha1_hex = self._sha1.hexdigest()

        if self._bad_sector_count == 0:
            src_sha256: str | None = acq_sha256
            src_blake2b: str | None = acq_blake2b
            assurance = "VERIFIED_ZERO_ERRORS"
            vstatus = "VERIFIED_AT_ACQUISITION"
        else:
            src_sha256 = None
            src_blake2b = None
            assurance = "DEGRADED_ZERO_FILLED"
            vstatus = "ACQUIRED_WITH_READ_ERRORS_VERIFIED"

        return AcquisitionHashResult(
            media_size_bytes=self.media_size_bytes,
            sector_size=self.sector_size,
            acquired_stream_sha256=acq_sha256,
            acquired_stream_blake2b=acq_blake2b,
            source_stream_sha256=src_sha256,
            source_stream_blake2b=src_blake2b,
            md5_hex=md5_hex,
            sha1_hex=sha1_hex,
            bad_sector_count=self._bad_sector_count,
            bad_sector_ranges=tuple(self._bad_ranges),
            read_error_assurance=assurance,
            verification_status=vstatus,
        )


# ---------------------------------------------------------------------------
# Post-Acquisition Exact Revision 2.4 V1 Readable-Extents Hasher
# ---------------------------------------------------------------------------


def _try_validate_precoalesced_tuple(
    ranges: Sequence[BadSectorRange | tuple[int, int]],
    *,
    total_sectors: int,
    sector_size: int,
    max_error_ranges: int,
) -> tuple[BadSectorRange, ...] | None:
    """Validate an already-coalesced `tuple[BadSectorRange, ...]` in O(1) additional memory.

    Returns the exact input tuple untouched if every item is a strictly ascending,
    non-adjacent, geometry-valid `BadSectorRange` within `max_error_ranges`; returns
    `None` if coalescing/normalization is required.
    """
    if type(ranges) is not tuple:
        return None
    if len(ranges) > max_error_ranges:
        raise ErrorRangeLimitExceeded(
            f"ERROR_RANGE_LIMIT_EXCEEDED: coalesced bad-sector ranges exceed max_error_ranges ({max_error_ranges})"
        )
    prev_end: int | None = None
    for item in ranges:
        if type(item) is not BadSectorRange:
            return None
        validated = validate_sector_range(
            item.start_sector,
            item.sector_count,
            total_sectors=total_sectors,
            sector_size=sector_size,
        )
        if item.byte_offset != validated.byte_offset or item.byte_length != validated.byte_length:
            return None
        if prev_end is not None:
            if item.start_sector < prev_end:
                raise EwfHashingError(
                    f"Bad-sector ranges must be strictly ordered and non-overlapping "
                    f"(prev_end={prev_end}, got start={item.start_sector})"
                )
            if item.start_sector == prev_end:
                # Adjacent ranges require coalescing before streaming.
                return None
        prev_end = item.start_sector + item.sector_count
    return ranges


class ReadableExtentsV1Hasher:
    """Exact Revision 2.4 `VESTARA-READABLE-EXTENTS-V1\\0` streaming hasher (Option A).

    Streams directly against the caller's `bad_sector_ranges` sequence using scalar
    cursors without materializing a complement-extent list:
    - When passed an already-coalesced `tuple[BadSectorRange, ...]`, allocates strictly
      O(1) additional memory with respect to both `media_size_bytes` and error-range count.
    - When passed raw/uncoalesced tuples or lists, coalesces them into an O(E) tuple
      bounded by `max_error_ranges` before streaming.

    Maintains two strictly distinct byte counters:
    - `logical_bytes_consumed`: all logical stream bytes traversed across `[0, media_size_bytes)`,
      including skipped bad-sector zero-fill ranges.
    - `readable_bytes_hashed`: strictly healthy bytes belonging to readable extents `E_1..E_m`
      actually fed into SHA-256.

    For an all-bad-sector image: `extent_count == 0`, `expected_readable_bytes == 0`,
    `readable_bytes_hashed == 0`, `logical_bytes_consumed == media_size_bytes`, and the
    finalized digest equals `SHA-256(b"VESTARA-READABLE-EXTENTS-V1\\x00")`.
    """

    def __init__(
        self,
        media_size_bytes: int,
        bad_sector_ranges: Sequence[BadSectorRange | tuple[int, int]] = (),
        *,
        sector_size: int = 512,
        max_error_ranges: int = DEFAULT_MAX_ERROR_RANGES,
    ) -> None:
        ms, ss, total_sectors = _validate_geometry(media_size_bytes, sector_size)
        cap = _require_strict_int(max_error_ranges, "max_error_ranges")
        if cap < 0:
            raise EwfHashingError(f"max_error_ranges must be >= 0, got {cap}")

        self.media_size_bytes = ms
        self.sector_size = ss

        pre = _try_validate_precoalesced_tuple(
            bad_sector_ranges,
            total_sectors=total_sectors,
            sector_size=ss,
            max_error_ranges=cap,
        )
        if pre is not None:
            self._bad_ranges = pre
        else:
            self._bad_ranges = coalesce_bad_sector_ranges(
                bad_sector_ranges,
                media_size_bytes=ms,
                sector_size=ss,
                max_error_ranges=cap,
            )

        # Compute scalar expected_readable_bytes and expected_extent_count in O(1) extra RAM.
        bad_bytes = 0
        expected_extents = 0
        cursor = 0
        for br in self._bad_ranges:
            if br.byte_offset > cursor:
                expected_extents += 1
            bad_bytes += br.byte_length
            cursor = br.byte_offset + br.byte_length
        if cursor < ms:
            expected_extents += 1

        self.expected_readable_bytes = ms - bad_bytes
        self._expected_extent_count = expected_extents

        self._sha256 = hashlib.sha256(READABLE_EXTENTS_V1_DOMAIN)
        self._logical_bytes_consumed = 0
        self._readable_bytes_hashed = 0
        self._bad_idx = 0
        self._extents_completed = 0
        self._cur_extent_end: int | None = None
        self._finalized = False

    @property
    def logical_bytes_consumed(self) -> int:
        return self._logical_bytes_consumed

    @property
    def readable_bytes_hashed(self) -> int:
        return self._readable_bytes_hashed

    def update(self, chunk: bytes | bytearray | memoryview) -> None:
        """Consume an arbitrary-sized sequential chunk of the full logical stream `[0..media_size)`."""
        if self._finalized:
            raise EwfHashingError("ReadableExtentsV1Hasher has already been finalized")
        mv = memoryview(chunk)
        if mv.ndim != 1 or mv.format != "B":
            mv = mv.cast("B")
        n = len(mv)
        if n == 0:
            return
        if self._logical_bytes_consumed + n > self.media_size_bytes:
            raise EwfHashingError(
                f"Logical stream chunk overflows media_size_bytes ({self.media_size_bytes}): "
                f"at offset {self._logical_bytes_consumed} + {n}"
            )

        pos = 0
        bad_ranges = self._bad_ranges
        num_bad = len(bad_ranges)
        while pos < n:
            cur_off = self._logical_bytes_consumed
            rem = n - pos

            while self._bad_idx < num_bad and (
                bad_ranges[self._bad_idx].byte_offset + bad_ranges[self._bad_idx].byte_length
            ) <= cur_off:
                self._bad_idx += 1

            if self._bad_idx < num_bad:
                br = bad_ranges[self._bad_idx]
                br_start = br.byte_offset
                br_end = br_start + br.byte_length
                if cur_off >= br_start:
                    # Inside bad-sector range [br_start, br_end): skip without hashing.
                    skip = min(rem, br_end - cur_off)
                    self._logical_bytes_consumed += skip
                    pos += skip
                    continue
                next_readable_end = br_start
            else:
                next_readable_end = self.media_size_bytes

            if self._cur_extent_end is None:
                ext_len = next_readable_end - cur_off
                self._sha256.update(struct.pack(">QQ", cur_off, ext_len))
                self._cur_extent_end = next_readable_end

            take = min(rem, self._cur_extent_end - cur_off)
            self._sha256.update(mv[pos : pos + take])
            self._logical_bytes_consumed += take
            self._readable_bytes_hashed += take
            pos += take

            if self._logical_bytes_consumed == self._cur_extent_end:
                self._extents_completed += 1
                self._cur_extent_end = None

    def finalize(self) -> ReadableExtentsV1Result:
        """Validate both independent byte counters and return the finalized V1 digest."""
        if self._finalized:
            raise EwfHashingError("ReadableExtentsV1Hasher has already been finalized")
        if self._logical_bytes_consumed != self.media_size_bytes:
            raise EwfHashingError(
                f"Incomplete logical stream: logical_bytes_consumed "
                f"({self._logical_bytes_consumed}) != media_size_bytes ({self.media_size_bytes})"
            )
        if self._readable_bytes_hashed != self.expected_readable_bytes:
            raise EwfHashingError(
                f"Readable byte accounting mismatch: readable_bytes_hashed "
                f"({self._readable_bytes_hashed}) != expected_readable_bytes "
                f"({self.expected_readable_bytes})"
            )
        if self._extents_completed != self._expected_extent_count or self._cur_extent_end is not None:
            raise EwfHashingError("Internal extent cursor mismatch at finalization")

        self._finalized = True
        return ReadableExtentsV1Result(
            readable_extents_sha256=self._sha256.hexdigest(),
            media_size_bytes=self.media_size_bytes,
            logical_bytes_consumed=self._logical_bytes_consumed,
            readable_bytes_hashed=self._readable_bytes_hashed,
            expected_readable_bytes=self.expected_readable_bytes,
            extent_count=self._extents_completed,
        )
