# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-platform unit tests for Phase 4a four-way E01 hashing and Revision 2.4 V1 framing.

Covers:
- Clean (`bad_sector_count == 0`) vs. degraded (`bad_sector_count > 0`) Pass-1 four-way
  hashing (`source_stream_* is None` when degraded, exact MD5/SHA-1/SHA-256/BLAKE2b).
- Exact Revision 2.4 `VESTARA-READABLE-EXTENTS-V1\\0` golden-vector verification.
- Separate `logical_bytes_consumed` vs. `readable_bytes_hashed` counter validation,
  including the explicit all-bad-sector edge case (`readable_bytes_hashed == 0`,
  `logical_bytes_consumed == media_size_bytes`, digest == `SHA-256(b"VESTARA-READABLE-EXTENTS-V1\\x00")`).
- Chunk-size invariance across `1` B, `37` B, `512` B, `4 KiB`, `32 KiB`, and `1 MiB` splits.
- Maximal contiguous range coalescing, out-of-order/overlap rejection, `--max-error-ranges`
  cap enforcement (`E_cap` vs `E_cap + 1`), EWF1 `UINT32_MAX` sector-index pass/overflow,
  and strict `int` checks (`bool`/`float` rejected).
"""

from __future__ import annotations

import hashlib
import struct
import unittest

from vestara.evidence.ewf_hashing import (
    EWF1_MAX_SECTOR_INDEX,
    READABLE_EXTENTS_V1_DOMAIN,
    AcquisitionStreamHasher,
    BadSectorRange,
    ErrorRangeLimitExceeded,
    EwfHashingError,
    ReadableExtentsV1Hasher,
    SectorIndexOverflowError,
    coalesce_bad_sector_ranges,
    compute_readable_extents,
    validate_sector_range,
)


def _reference_v1_digest(
    logical_image: bytes,
    bad_ranges: list[tuple[int, int]],
    *,
    sector_size: int = 512,
) -> tuple[str, int]:
    """Independent brute-force reference for Revision 2.4 Section 8.1 V1 digest."""
    total_sectors = len(logical_image) // sector_size
    bad_mask = [False] * total_sectors
    for start, count in bad_ranges:
        for s in range(start, start + count):
            bad_mask[s] = True

    h = hashlib.sha256(b"VESTARA-READABLE-EXTENTS-V1\x00")
    readable_total = 0
    s = 0
    while s < total_sectors:
        if bad_mask[s]:
            s += 1
            continue
        run_start = s
        while s < total_sectors and not bad_mask[s]:
            s += 1
        offset = run_start * sector_size
        length = (s - run_start) * sector_size
        h.update(struct.pack(">QQ", offset, length))
        h.update(logical_image[offset : offset + length])
        readable_total += length
    return h.hexdigest(), readable_total


class TestPass1FourWayHashing(unittest.TestCase):
    def test_clean_zero_error_acquisition_hashes(self) -> None:
        data = bytes((i * 31) & 0xFF for i in range(4096))
        hasher = AcquisitionStreamHasher(len(data), sector_size=512)
        hasher.update_readable(data[:1500])
        hasher.update_readable(data[1500:])
        res = hasher.finalize()

        self.assertEqual(res.bad_sector_count, 0)
        self.assertEqual(res.bad_sector_ranges, ())
        self.assertEqual(res.read_error_assurance, "VERIFIED_ZERO_ERRORS")
        self.assertEqual(res.verification_status, "VERIFIED_AT_ACQUISITION")
        self.assertEqual(res.acquired_stream_sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(res.acquired_stream_blake2b, hashlib.blake2b(data, digest_size=32).hexdigest())
        self.assertEqual(res.source_stream_sha256, res.acquired_stream_sha256)
        self.assertEqual(res.source_stream_blake2b, res.acquired_stream_blake2b)
        self.assertEqual(res.md5_hex, hashlib.md5(data).hexdigest())
        self.assertEqual(res.sha1_hex, hashlib.sha1(data).hexdigest())

    def test_degraded_zero_continue_sets_source_stream_null_and_coalesces_adjacent(self) -> None:
        sec0 = b"A" * 512
        sec3 = b"D" * 512
        expected_acquired = sec0 + (b"\x00" * 1024) + sec3

        hasher = AcquisitionStreamHasher(2048, sector_size=512)
        hasher.update_readable(sec0)
        # Two adjacent single-sector errors (sector 1 then sector 2) must coalesce into (1, 2).
        hasher.record_bad_sectors(1, 1)
        hasher.record_bad_sectors(2, 1)
        hasher.update_readable(sec3)
        res = hasher.finalize()

        self.assertIsNone(res.source_stream_sha256)
        self.assertIsNone(res.source_stream_blake2b)
        self.assertEqual(res.read_error_assurance, "DEGRADED_ZERO_FILLED")
        self.assertEqual(res.verification_status, "ACQUIRED_WITH_READ_ERRORS_VERIFIED")
        self.assertEqual(res.bad_sector_count, 2)
        self.assertEqual(
            res.bad_sector_ranges,
            (BadSectorRange(start_sector=1, sector_count=2, byte_offset=512, byte_length=1024),),
        )
        self.assertEqual(res.acquired_stream_sha256, hashlib.sha256(expected_acquired).hexdigest())
        self.assertEqual(
            res.acquired_stream_blake2b,
            hashlib.blake2b(expected_acquired, digest_size=32).hexdigest(),
        )
        self.assertEqual(res.md5_hex, hashlib.md5(expected_acquired).hexdigest())
        self.assertEqual(res.sha1_hex, hashlib.sha1(expected_acquired).hexdigest())

    def test_pass1_rejects_incomplete_overrun_misaligned_and_double_finalize(self) -> None:
        h = AcquisitionStreamHasher(1024, sector_size=512)
        h.update_readable(b"x" * 512)
        with self.assertRaises(EwfHashingError):
            h.finalize()  # Only 512 of 1024 bytes consumed
        with self.assertRaises(EwfHashingError):
            h.record_bad_sectors(0, 1)  # Offset mismatch (at byte 512, not 0)
        with self.assertRaises(EwfHashingError):
            h.update_readable(b"x" * 513)  # Overrun
        h.update_readable(b"y" * 512)
        h.finalize()
        with self.assertRaises(EwfHashingError):
            h.finalize()


class TestReadableExtentsV1Hasher(unittest.TestCase):
    def test_v1_golden_vector_and_chunk_size_invariance(self) -> None:
        # 16 sectors (8 KiB) with bad sectors at start (0..1), middle (5..6), and end (14..15).
        sector_size = 512
        total_sectors = 16
        media_size = total_sectors * sector_size
        raw = bytearray(bytes(((i * 17 + 7) & 0xFF) for i in range(media_size)))
        bad_tuples = [(0, 2), (5, 2), (14, 2)]
        for start, count in bad_tuples:
            raw[start * sector_size : (start + count) * sector_size] = b"\x00" * (count * sector_size)
        logical = bytes(raw)

        ref_digest, ref_readable = _reference_v1_digest(logical, bad_tuples, sector_size=sector_size)
        self.assertEqual(ref_readable, 10 * 512)

        # Feed the exact same stream with wildly different chunk sizes (including misaligned 1B & 37B).
        for chunk_size in (1, 37, 512, 1024, 4096, 32768, 1048576):
            with self.subTest(chunk_size=chunk_size):
                v1 = ReadableExtentsV1Hasher(media_size, bad_tuples, sector_size=sector_size)
                for off in range(0, media_size, chunk_size):
                    v1.update(logical[off : off + chunk_size])
                res = v1.finalize()
                self.assertEqual(res.readable_extents_sha256, ref_digest)
                self.assertEqual(res.logical_bytes_consumed, media_size)
                self.assertEqual(res.readable_bytes_hashed, ref_readable)
                self.assertEqual(res.expected_readable_bytes, ref_readable)
                self.assertEqual(res.extent_count, 2)  # [2..5) and [7..14)

    def test_v1_all_bad_sectors_edge_case(self) -> None:
        """Condition D explicit test: all-bad-sector image has readable_bytes_hashed == 0,
        logical_bytes_consumed == media_size_bytes, zero extent records, and V1 digest
        strictly equal to SHA-256(b'VESTARA-READABLE-EXTENTS-V1\\x00')."""
        media_size = 4096
        zero_stream = b"\x00" * media_size
        v1 = ReadableExtentsV1Hasher(media_size, [(0, 8)], sector_size=512)
        v1.update(zero_stream[:1000])
        v1.update(zero_stream[1000:])
        res = v1.finalize()

        self.assertEqual(res.extent_count, 0)
        self.assertEqual(res.logical_bytes_consumed, media_size)
        self.assertEqual(res.readable_bytes_hashed, 0)
        self.assertEqual(res.expected_readable_bytes, 0)
        self.assertEqual(
            res.readable_extents_sha256,
            hashlib.sha256(READABLE_EXTENTS_V1_DOMAIN).hexdigest(),
        )

    def test_v1_streams_directly_over_precoalesced_ranges_without_materializing_extents(self) -> None:
        """P2 regression: ReadableExtentsV1Hasher must not materialize a complement _extents tuple."""
        media_size = 16 * 512
        logical = bytes((i * 13) & 0xFF for i in range(media_size))
        precoalesced = (
            BadSectorRange(start_sector=2, sector_count=1, byte_offset=1024, byte_length=512),
            BadSectorRange(start_sector=6, sector_count=3, byte_offset=3072, byte_length=1536),
        )
        v1 = ReadableExtentsV1Hasher(media_size, precoalesced, sector_size=512)
        self.assertFalse(hasattr(v1, "_extents"))
        self.assertIs(v1._bad_ranges, precoalesced)
        v1.update(logical)
        res = v1.finalize()
        ref_digest, ref_readable = _reference_v1_digest(logical, [(2, 1), (6, 3)], sector_size=512)
        self.assertEqual(res.readable_extents_sha256, ref_digest)
        self.assertEqual(res.readable_bytes_hashed, ref_readable)
        self.assertEqual(res.extent_count, 3)

    def test_v1_zero_bad_sectors_single_full_extent(self) -> None:
        media_size = 2048
        data = b"\xAB" * media_size
        v1 = ReadableExtentsV1Hasher(media_size, [], sector_size=512)
        v1.update(data)
        res = v1.finalize()

        expected = hashlib.sha256(
            READABLE_EXTENTS_V1_DOMAIN + struct.pack(">QQ", 0, media_size) + data
        ).hexdigest()
        self.assertEqual(res.readable_extents_sha256, expected)
        self.assertEqual(res.logical_bytes_consumed, media_size)
        self.assertEqual(res.readable_bytes_hashed, media_size)
        self.assertEqual(res.extent_count, 1)

    def test_v1_truncation_and_overrun_fail_closed(self) -> None:
        v1 = ReadableExtentsV1Hasher(1024, [(1, 1)], sector_size=512)
        v1.update(b"A" * 512)
        # All readable bytes (512) are hashed, yet logical stream is only half consumed (512/1024)!
        self.assertEqual(v1.readable_bytes_hashed, 512)
        self.assertEqual(v1.logical_bytes_consumed, 512)
        with self.assertRaises(EwfHashingError):
            v1.finalize()

        with self.assertRaises(EwfHashingError):
            v1.update(b"\x00" * 513)  # Overrun past 1024

        v1.update(b"\x00" * 512)
        res = v1.finalize()
        self.assertEqual(res.logical_bytes_consumed, 1024)
        self.assertEqual(res.readable_bytes_hashed, 512)


class TestRangeCapsUint32BoundsAndStrictTypes(unittest.TestCase):
    def test_max_error_ranges_exact_boundary(self) -> None:
        # 10 sectors (5120 B), max_error_ranges=3: non-adjacent sectors 0, 2, 4 pass; adding 6 fails.
        h = AcquisitionStreamHasher(5120, sector_size=512, max_error_ranges=3)
        h.record_bad_sectors(0, 1)
        h.update_readable(b"1" * 512)
        h.record_bad_sectors(2, 1)
        h.update_readable(b"3" * 512)
        h.record_bad_sectors(4, 1)
        h.update_readable(b"5" * 512)
        with self.assertRaises(ErrorRangeLimitExceeded):
            h.record_bad_sectors(6, 1)

        # Adjacent coalescing does NOT consume an extra error-range slot!
        h2 = AcquisitionStreamHasher(2048, sector_size=512, max_error_ranges=1)
        h2.record_bad_sectors(0, 1)
        h2.record_bad_sectors(1, 1)  # Merges with (0, 1) -> still 1 range!
        h2.update_readable(b"2" * 512)
        with self.assertRaises(ErrorRangeLimitExceeded):
            h2.record_bad_sectors(3, 1)  # 2nd distinct range -> exceeds cap=1

    def test_uint32_max_ewf1_sector_index_boundary(self) -> None:
        huge_total = EWF1_MAX_SECTOR_INDEX + 100
        # Exact UINT32_MAX single sector succeeds.
        rng_ok = validate_sector_range(
            EWF1_MAX_SECTOR_INDEX, 1, total_sectors=huge_total, sector_size=512
        )
        self.assertEqual(rng_ok.start_sector, EWF1_MAX_SECTOR_INDEX)
        self.assertEqual(rng_ok.sector_count, 1)

        # Crossing past UINT32_MAX fails closed with SectorIndexOverflowError.
        with self.assertRaises(SectorIndexOverflowError):
            validate_sector_range(
                EWF1_MAX_SECTOR_INDEX, 2, total_sectors=huge_total, sector_size=512
            )
        with self.assertRaises(SectorIndexOverflowError):
            validate_sector_range(
                EWF1_MAX_SECTOR_INDEX + 1, 1, total_sectors=huge_total, sector_size=512
            )
        with self.assertRaises(SectorIndexOverflowError):
            validate_sector_range(
                0, EWF1_MAX_SECTOR_INDEX + 1, total_sectors=huge_total, sector_size=512
            )

    def test_overlap_out_of_order_and_strict_int_rejections(self) -> None:
        with self.assertRaises(EwfHashingError):
            coalesce_bad_sector_ranges([(2, 2), (1, 1)], media_size_bytes=4096)
        with self.assertRaises(EwfHashingError):
            coalesce_bad_sector_ranges([(1, 2), (2, 1)], media_size_bytes=4096)

        # Strict int checks reject bool and float.
        with self.assertRaises(EwfHashingError):
            AcquisitionStreamHasher(True, sector_size=512)  # type: ignore[arg-type]
        with self.assertRaises(EwfHashingError):
            AcquisitionStreamHasher(1024, sector_size=512.0)  # type: ignore[arg-type]
        with self.assertRaises(EwfHashingError):
            validate_sector_range(False, 1, total_sectors=10, sector_size=512)  # type: ignore[arg-type]
        with self.assertRaises(EwfHashingError):
            compute_readable_extents(4096, [(0, 1)], max_error_ranges=True)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
