# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit, calibration-regression, adversarial, and Linux-native tests for `vestara.evidence.capacity`.

Covers Phase 3b Revision 4 requirements R5, R6, R8, R9, R11, R12, R14.
"""

from __future__ import annotations

import os
from pathlib import Path
import stat as stat_mod
import sys
import tempfile
from types import SimpleNamespace
import unittest

from vestara.evidence.capacity import (
    CAPACITY_CLASSIFICATION,
    DB_BASE_RESERVE_BYTES,
    DEFAULT_MAX_ERROR_RANGES,
    DEFAULT_SEGMENT_BYTES,
    EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS,
    EWF1_ERROR2_MAX_SECTOR_INDEX,
    MIN_SEGMENT_BYTES,
    UINT64_MAX,
    VFAT_MAX_SEGMENT_BYTES,
    CapacityEstimateRequest,
    CapacityPlanningError,
    Ewf1Error2BoundaryError,
    InsufficientCapacityError,
    UnsupportedDestinationError,
    check_destination_capacity,
    estimate_e01_capacity,
    validate_ewf1_error2_range,
)
from vestara.evidence.source_safety import encode_dev_major_minor


def _dir_stat(major: int, minor: int, st_ino: int = 100) -> SimpleNamespace:
    return SimpleNamespace(
        st_mode=stat_mod.S_IFDIR | 0o755,
        st_dev=encode_dev_major_minor(major, minor),
        st_ino=st_ino,
    )


def _statvfs(
    *,
    f_bsize: int = 4096,
    f_frsize: int = 4096,
    f_blocks: int = 1_000_000,
    f_bavail: int = 500_000,
    f_flag: int = 0,
) -> SimpleNamespace:
    return SimpleNamespace(
        f_bsize=f_bsize,
        f_frsize=f_frsize,
        f_blocks=f_blocks,
        f_bavail=f_bavail,
        f_flag=f_flag,
    )


class TestCapacityFormulaAndBoundaries(unittest.TestCase):
    """R5, R6, R11: Exact Revision 2.4 six-term formula & hard EWF1 error2 boundary enforcement."""

    def test_01_r6_exact_revision24_six_term_formula_and_phase1_calibration_parity(self) -> None:
        # Phase 1 Calibration 3: 8 MiB incompressible random, M = 1 MiB, abort, ext4 4 KiB
        # Hand-verified Revision 2.4 Section 9.2 values:
        # S = 8,388,608; C = ceil(8,388,608 / 32,768) = 256
        # N_chunks_min(1,048,576) = floor((1,048,576 - 65,536) / 32,832) = floor(983,040 / 32,832) = 29
        # N_seg_est = ceil(256 / 29) + 1 = 9 + 1 = 10 (observed libewf count was 9 -> conservative!)
        # O_chunk = 256 * 64 = 16,384
        # O_seg = 10 * 65,536 = 655,360
        # O_error2 = 0
        # O_fs = 10 * 4,096 * 2 = 81,920
        # O_db = 134,217,728
        est = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=8 * 1024 * 1024,
                max_segment_bytes=1 * 1024 * 1024,
                error_policy="abort",
                fs_block_size_bytes=4096,
                destination_fs_type="ext4",
            )
        )
        self.assertEqual(est.classification, CAPACITY_CLASSIFICATION)
        self.assertTrue(est.preflight_only)
        self.assertTrue(est.within_calibrated_envelope)
        self.assertEqual(est.envelope_warnings, ())
        self.assertEqual(est.estimated_chunk_count, 256)
        self.assertEqual(est.min_chunks_per_segment, 29)
        self.assertEqual(est.estimated_segment_count, 10)
        self.assertEqual(est.bounded_error_ranges, 0)
        self.assertEqual(est.payload_bytes, 8_388_608)
        self.assertEqual(est.chunk_overhead_bytes, 16_384)
        self.assertEqual(est.segment_overhead_bytes, 655_360)
        self.assertEqual(est.error2_overhead_bytes, 0)
        self.assertEqual(est.fs_rounding_overhead_bytes, 81_920)
        self.assertEqual(est.db_wal_reserve_bytes, DB_BASE_RESERVE_BYTES)
        expected_total = 8_388_608 + 16_384 + 655_360 + 0 + 81_920 + DB_BASE_RESERVE_BYTES
        self.assertEqual(est.required_free_bytes, expected_total)
        # Must conservatively exceed Phase 1 measured ext4 staging usage (8,429,568 B) + DB reserve
        self.assertGreater(est.required_free_bytes, 8_429_568 + DB_BASE_RESERVE_BYTES)

        # Phase 1 Calibration 2: 32 KiB + 1,000 error ranges (measured container 45,456 B)
        est_err = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=32_768,
                max_segment_bytes=DEFAULT_SEGMENT_BYTES,
                error_policy="zero-continue",
                max_error_ranges=1000,
                fs_block_size_bytes=4096,
                destination_fs_type="ext4",
            )
        )
        # 32,768 / 512 = 64 sectors -> checkerboard max = 32 < 1000 -> E_bound = 32
        self.assertEqual(est_err.bounded_error_ranges, 32)
        self.assertEqual(est_err.error2_overhead_bytes, 4_096 + 32 * 16)
        self.assertEqual(est_err.db_wal_reserve_bytes, DB_BASE_RESERVE_BYTES + 32 * 256)
        self.assertGreater(est_err.required_free_bytes - est_err.db_wal_reserve_bytes, 45_456)

    def test_02_r6_abort_vs_zero_continue_checkerboard_and_cap(self) -> None:
        # Tiny disk: 4,096 B / 512 = 8 sectors -> checkerboard = 4 < 65,536
        est_small = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=4096,
                error_policy="zero-continue",
                max_error_ranges=DEFAULT_MAX_ERROR_RANGES,
            )
        )
        self.assertEqual(est_small.bounded_error_ranges, 4)
        self.assertEqual(est_small.error2_overhead_bytes, 4096 + 4 * 16)
        self.assertEqual(est_small.db_wal_reserve_bytes, DB_BASE_RESERVE_BYTES + 4 * 256)

        # Large 1 TiB disk: checkerboard ~1.07e9 -> capped at E_cap = 65,536
        est_1tib = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=1 << 40,
                error_policy="zero-continue",
                max_error_ranges=DEFAULT_MAX_ERROR_RANGES,
            )
        )
        self.assertEqual(est_1tib.bounded_error_ranges, DEFAULT_MAX_ERROR_RANGES)
        self.assertEqual(est_1tib.error2_overhead_bytes, 4096 + DEFAULT_MAX_ERROR_RANGES * 16)
        self.assertEqual(
            est_1tib.db_wal_reserve_bytes,
            DB_BASE_RESERVE_BYTES + DEFAULT_MAX_ERROR_RANGES * 256,
        )

    def test_03_r5_r11_ewf1_error2_range_boundary_and_total_media_sectors_validation(self) -> None:
        # Last representable single sector (2^32 - 1) -> valid
        self.assertEqual(
            validate_ewf1_error2_range(EWF1_ERROR2_MAX_SECTOR_INDEX, 1),
            EWF1_ERROR2_MAX_SECTOR_INDEX,
        )
        # Range ending exactly at 2^32 - 1 -> valid
        self.assertEqual(
            validate_ewf1_error2_range(
                EWF1_ERROR2_MAX_SECTOR_INDEX - 9,
                10,
                total_media_sectors=EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS,
            ),
            EWF1_ERROR2_MAX_SECTOR_INDEX,
        )
        # Range exceeding 2^32 - 1 by exactly 1 -> Ewf1Error2BoundaryError
        with self.assertRaises(Ewf1Error2BoundaryError):
            validate_ewf1_error2_range(EWF1_ERROR2_MAX_SECTOR_INDEX - 9, 11)
        with self.assertRaises(Ewf1Error2BoundaryError):
            validate_ewf1_error2_range(EWF1_ERROR2_MAX_SECTOR_INDEX, 2)
        with self.assertRaises(Ewf1Error2BoundaryError):
            validate_ewf1_error2_range(EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS, 1)

        # Range exceeding media bounds -> CapacityPlanningError
        with self.assertRaises(CapacityPlanningError):
            validate_ewf1_error2_range(100, 10, total_media_sectors=109)

        # Strict validation of total_media_sectors (R5 clarification)
        for bad_total in (0, -1, True, False, 100.0, "100"):
            with self.subTest(bad_total=bad_total):
                with self.assertRaises(CapacityPlanningError):
                    validate_ewf1_error2_range(0, 1, total_media_sectors=bad_total)  # type: ignore[arg-type]

        # Strict validation of start_sector and sector_count
        for bad_start, bad_count in ((-1, 1), (0, 0), (True, 1), (0, True), (0.0, 1)):
            with self.assertRaises(CapacityPlanningError):
                validate_ewf1_error2_range(bad_start, bad_count)  # type: ignore[arg-type]

    def test_04_r11_hard_enforcement_zero_continue_512_and_4096_sector_boundaries(self) -> None:
        for bps in (512, 4096):
            with self.subTest(bytes_per_sector=bps):
                exact_boundary_bytes = EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS * bps
                over_boundary_bytes = (EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS + 1) * bps

                # Exactly 2^32 sectors (last sector index = 2^32 - 1): VALID under zero-continue!
                est_ok = estimate_e01_capacity(
                    CapacityEstimateRequest(
                        media_size_bytes=exact_boundary_bytes,
                        bytes_per_sector=bps,
                        error_policy="zero-continue",
                    )
                )
                self.assertEqual(est_ok.total_media_sectors, EWF1_ERROR2_MAX_ADDRESSABLE_SECTORS)

                # 2^32 + 1 sectors (last sector index = 2^32): HARD REJECTED under zero-continue!
                with self.assertRaises(Ewf1Error2BoundaryError) as ctx:
                    estimate_e01_capacity(
                        CapacityEstimateRequest(
                            media_size_bytes=over_boundary_bytes,
                            bytes_per_sector=bps,
                            error_policy="zero-continue",
                        )
                    )
                self.assertIn(str(bps), str(ctx.exception))
                self.assertIn(str(EWF1_ERROR2_MAX_SECTOR_INDEX), str(ctx.exception))

                # Under abort (0 error2 entries), > 2^32 sectors is not blocked by error2
                est_abort = estimate_e01_capacity(
                    CapacityEstimateRequest(
                        media_size_bytes=over_boundary_bytes,
                        bytes_per_sector=bps,
                        error_policy="abort",
                    )
                )
                self.assertEqual(est_abort.bounded_error_ranges, 0)

    def test_05_r6_r8_fs_rounding_vfat_limits_strict_types_and_envelope_warnings(self) -> None:
        # exFAT 128 KiB block scaling & non-ext4 warning
        est_exfat = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=4 * 1024 * 1024,
                max_segment_bytes=MIN_SEGMENT_BYTES,
                fs_block_size_bytes=131_072,
                destination_fs_type="exfat",
            )
        )
        self.assertEqual(
            est_exfat.fs_rounding_overhead_bytes,
            est_exfat.estimated_segment_count * 131_072 * 2,
        )
        self.assertFalse(est_exfat.within_calibrated_envelope)
        self.assertTrue(any("NON_EXT4_UNCALIBRATED" in w for w in est_exfat.envelope_warnings))

        # btrfs / zfs CoW warning
        for cow_fs in ("btrfs", "zfs"):
            est_cow = estimate_e01_capacity(
                CapacityEstimateRequest(media_size_bytes=1024 * 1024, destination_fs_type=cow_fs)
            )
            self.assertFalse(est_cow.within_calibrated_envelope)
            self.assertTrue(any("COW_FILESYSTEM" in w for w in est_cow.envelope_warnings))

        # vfat 4 GiB - 1 accepted vs 4 GiB rejected
        est_vfat_ok = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=1024 * 1024,
                max_segment_bytes=VFAT_MAX_SEGMENT_BYTES,
                destination_fs_type="vfat",
            )
        )
        self.assertEqual(est_vfat_ok.max_segment_bytes, VFAT_MAX_SEGMENT_BYTES)
        with self.assertRaises(UnsupportedDestinationError):
            estimate_e01_capacity(
                CapacityEstimateRequest(
                    media_size_bytes=1024 * 1024,
                    max_segment_bytes=VFAT_MAX_SEGMENT_BYTES + 1,
                    destination_fs_type="vfat",
                )
            )

        # Segment < 1 MiB rejected; invalid error_policy rejected; bool/float rejected
        with self.assertRaises(CapacityPlanningError):
            estimate_e01_capacity(
                CapacityEstimateRequest(media_size_bytes=1024, max_segment_bytes=MIN_SEGMENT_BYTES - 1)
            )
        with self.assertRaises(CapacityPlanningError):
            estimate_e01_capacity(CapacityEstimateRequest(media_size_bytes=1024, error_policy="skip"))
        for bad_size in (0, -100, True, 1024.0):
            with self.assertRaises(CapacityPlanningError):
                estimate_e01_capacity(CapacityEstimateRequest(media_size_bytes=bad_size))  # type: ignore[arg-type]

    def test_09_r6_exact_formula_512_vs_4096_sectors_and_non_32kib_chunk_rejection(self) -> None:
        # 1. 512 B x 64 = 32,768 B (default calibrated envelope)
        est_512 = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=8 * 1024 * 1024,
                max_segment_bytes=MIN_SEGMENT_BYTES,
                bytes_per_sector=512,
                error_policy="zero-continue",
                max_error_ranges=100_000,
                fs_block_size_bytes=4096,
                destination_fs_type="ext4",
            )
        )
        self.assertEqual(est_512.sectors_per_chunk, 64)
        self.assertEqual(est_512.chunk_size_bytes, 32_768)
        self.assertEqual(est_512.estimated_chunk_count, 256)
        self.assertEqual(est_512.min_chunks_per_segment, 29)
        self.assertEqual(est_512.estimated_segment_count, 10)
        self.assertEqual(est_512.total_media_sectors, 16_384)
        self.assertEqual(est_512.bounded_error_ranges, 8_192)
        self.assertTrue(est_512.within_calibrated_envelope)

        # 2. 4,096 B x 8 = 32,768 B (exact Revision 2.4 32 KiB chunk formula + true 4,096 B sector count!)
        for explicit_spc in (None, 8):
            with self.subTest(sectors_per_chunk=explicit_spc):
                est_4k = estimate_e01_capacity(
                    CapacityEstimateRequest(
                        media_size_bytes=8 * 1024 * 1024,
                        max_segment_bytes=MIN_SEGMENT_BYTES,
                        bytes_per_sector=4096,
                        sectors_per_chunk=explicit_spc,
                        error_policy="zero-continue",
                        max_error_ranges=100_000,
                        fs_block_size_bytes=4096,
                        destination_fs_type="ext4",
                    )
                )
                self.assertEqual(est_4k.sectors_per_chunk, 8)
                self.assertEqual(est_4k.chunk_size_bytes, 32_768)
                # Identical Revision 2.4 C, N_chunks_min, N_seg_est, O_chunk, O_seg, O_fs!
                self.assertEqual(est_4k.estimated_chunk_count, 256)
                self.assertEqual(est_4k.min_chunks_per_segment, 29)
                self.assertEqual(est_4k.estimated_segment_count, 10)
                self.assertEqual(est_4k.chunk_overhead_bytes, 256 * 64)
                self.assertEqual(est_4k.segment_overhead_bytes, 10 * 65_536)
                self.assertEqual(est_4k.fs_rounding_overhead_bytes, 10 * 4_096 * 2)
                # Sector-dependent terms use 4,096-byte sectors (2,048 sectors -> checkerboard 1,024)
                self.assertEqual(est_4k.total_media_sectors, 2_048)
                self.assertEqual(est_4k.bounded_error_ranges, 1_024)
                self.assertEqual(est_4k.error2_overhead_bytes, 4_096 + 1_024 * 16)
                self.assertEqual(est_4k.db_wal_reserve_bytes, DB_BASE_RESERVE_BYTES + 1_024 * 256)
                self.assertFalse(est_4k.within_calibrated_envelope)
                self.assertTrue(any("NON_CALIBRATED_GEOMETRY" in w for w in est_4k.envelope_warnings))

        # 3. Non-32 KiB chunk geometries (e.g. 4,096 B x 64 = 262,144 B) MUST be rejected!
        for bad_bps, bad_spc in ((4096, 64), (512, 32), (512, 128), (65536, None)):
            with self.subTest(bad_bps=bad_bps, bad_spc=bad_spc):
                with self.assertRaises(CapacityPlanningError):
                    estimate_e01_capacity(
                        CapacityEstimateRequest(
                            media_size_bytes=8 * 1024 * 1024,
                            bytes_per_sector=bad_bps,
                            sectors_per_chunk=bad_spc,
                        )
                    )


class TestDestinationCapacityValidation(unittest.TestCase):
    """R8, R12, R14: Descriptor-anchored destination capacity, statvfs validation, RO & volatile policies."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.mountinfo = self.tmp_path / "mountinfo"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_mountinfo(self, lines: list[str]) -> None:
        self.mountinfo.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_06_r8_invalid_statvfs_f_bsize_zero_f_blocks_and_overflow(self) -> None:
        self._write_mountinfo(["42 1 8:17 / /mnt/case rw,relatime - ext4 /dev/sdb1 rw"])

        bad_vfs_cases = [
            ("f_bsize=0", _statvfs(f_bsize=0)),
            ("f_bsize=-4096", _statvfs(f_bsize=-4096)),
            ("f_bsize=bool", _statvfs(f_bsize=True)),  # type: ignore[arg-type]
            ("f_bsize=float", _statvfs(f_bsize=4096.0)),  # type: ignore[arg-type]
            ("f_frsize=0", _statvfs(f_frsize=0)),
            ("f_bavail=-1", _statvfs(f_bavail=-1)),
            ("f_blocks=-1", _statvfs(f_blocks=-1)),
            ("f_blocks=bool", _statvfs(f_blocks=True)),  # type: ignore[arg-type]
            ("f_bavail>f_blocks", _statvfs(f_blocks=100, f_bavail=101)),
            ("f_blocks=0_with_bavail>0", _statvfs(f_blocks=0, f_bavail=1)),
            ("uint64_overflow", _statvfs(f_frsize=4096, f_blocks=(1 << 60), f_bavail=(1 << 55))),
        ]
        for label, bad_vfs in bad_vfs_cases:
            with self.subTest(case=label):
                with self.assertRaises(CapacityPlanningError):
                    check_destination_capacity(
                        "/mnt/case",
                        media_size_bytes=1024 * 1024,
                        proc_mountinfo_path=self.mountinfo,
                        open_dir_fn=lambda _p, _f: 21,
                        close_dir_fn=lambda _fd: None,
                        fstat_fn=lambda _fd: _dir_stat(8, 17, 100),
                        path_stat_fn=lambda _p: _dir_stat(8, 17, 100),
                        fstatvfs_fn=lambda _fd, v=bad_vfs: v,
                        mount_id_fn=lambda _fd: (42, 8, 17, 100),
                        fd_path_fn=lambda _fd: "/mnt/case",
                        realpath_fn=lambda p: p,
                    )

    def test_07_r8_r12_r14_ro_bind_mount_volatile_pathname_swap_and_exact_shortfall(self) -> None:
        # 1. Bind mount of SAME filesystem (8:17, ino=100): mount_id=42 (rw) vs mount_id=99 (ro bind)
        self._write_mountinfo([
            "42 1 8:17 / /mnt/case rw,relatime - ext4 /dev/sdb1 rw",
            "99 42 8:17 / /mnt/case_ro ro,relatime - ext4 /dev/sdb1 rw",
        ])
        with self.assertRaises(UnsupportedDestinationError):
            check_destination_capacity(
                "/mnt/case_ro",
                media_size_bytes=1024 * 1024,
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 22,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(8, 17, 100),
                path_stat_fn=lambda _p: _dir_stat(8, 17, 100),
                fstatvfs_fn=lambda _fd: _statvfs(),
                mount_id_fn=lambda _fd: (99, 8, 17, 100),
                fd_path_fn=lambda _fd: "/mnt/case_ro",
                realpath_fn=lambda p: p,
            )

        # 2. ST_RDONLY flag on fstatvfs rejected even if mountinfo looks rw
        with self.assertRaises(UnsupportedDestinationError):
            check_destination_capacity(
                "/mnt/case",
                media_size_bytes=1024 * 1024,
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 22,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(8, 17, 100),
                path_stat_fn=lambda _p: _dir_stat(8, 17, 100),
                fstatvfs_fn=lambda _fd: _statvfs(f_flag=getattr(os, "ST_RDONLY", 1)),
                mount_id_fn=lambda _fd: (42, 8, 17, 100),
                fd_path_fn=lambda _fd: "/mnt/case",
                realpath_fn=lambda p: p,
            )

        # 3. Pathname redirected after dir_fd open -> UnsupportedDestinationError (R12)
        calls = {"n": 0}
        def _redirected_path_stat(_p: str) -> SimpleNamespace:
            calls["n"] += 1
            return _dir_stat(8, 17, 100) if calls["n"] == 1 else _dir_stat(8, 17, 555)

        with self.assertRaises(UnsupportedDestinationError):
            check_destination_capacity(
                "/mnt/case",
                media_size_bytes=1024 * 1024,
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 22,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(8, 17, 100),
                path_stat_fn=_redirected_path_stat,
                fstatvfs_fn=lambda _fd: _statvfs(),
                mount_id_fn=lambda _fd: (42, 8, 17, 100),
                fd_path_fn=lambda _fd: "/mnt/case",
                realpath_fn=lambda p: p,
            )

        # 4. Volatile tmpfs rejected by default; allowed with opt-in + VOLATILE warning (R8)
        self._write_mountinfo(["50 1 0:30 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw"])
        with self.assertRaises(UnsupportedDestinationError):
            check_destination_capacity(
                "/tmp",
                media_size_bytes=1024 * 1024,
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 23,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(0, 30, 10),
                path_stat_fn=lambda _p: _dir_stat(0, 30, 10),
                fstatvfs_fn=lambda _fd: _statvfs(f_blocks=100_000, f_bavail=100_000),
                mount_id_fn=lambda _fd: (50, 0, 30, 10),
                fd_path_fn=lambda _fd: "/tmp",
                realpath_fn=lambda p: p,
            )

        vol_res = check_destination_capacity(
            "/tmp",
            media_size_bytes=1024 * 1024,
            allow_volatile_destination=True,
            proc_mountinfo_path=self.mountinfo,
            open_dir_fn=lambda _p, _f: 23,
            close_dir_fn=lambda _fd: None,
            fstat_fn=lambda _fd: _dir_stat(0, 30, 10),
            path_stat_fn=lambda _p: _dir_stat(0, 30, 10),
            fstatvfs_fn=lambda _fd: _statvfs(f_blocks=100_000, f_bavail=100_000),
            mount_id_fn=lambda _fd: (50, 0, 30, 10),
            fd_path_fn=lambda _fd: "/tmp",
            realpath_fn=lambda p: p,
        )
        self.assertTrue(vol_res.is_volatile_fs)
        self.assertFalse(vol_res.estimate.within_calibrated_envelope)
        self.assertTrue(
            any("VOLATILE_DESTINATION_OUT_OF_ENVELOPE" in w for w in vol_res.estimate.envelope_warnings)
        )

        # 5. Exact available_bytes == required - 1 (InsufficientCapacityError) vs == required (headroom 0)
        self._write_mountinfo(["42 1 8:17 / /mnt/case rw,relatime - ext4 /dev/sdb1 rw"])
        est = estimate_e01_capacity(
            CapacityEstimateRequest(
                media_size_bytes=1024 * 1024,
                fs_block_size_bytes=4096,
                destination_fs_type="ext4",
            )
        )
        req = est.required_free_bytes
        with self.assertRaises(InsufficientCapacityError) as ctx_insuff:
            check_destination_capacity(
                "/mnt/case",
                media_size_bytes=1024 * 1024,
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 24,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(8, 17, 100),
                path_stat_fn=lambda _p: _dir_stat(8, 17, 100),
                fstatvfs_fn=lambda _fd: _statvfs(f_bsize=4096, f_frsize=1, f_blocks=req, f_bavail=req - 1),
                mount_id_fn=lambda _fd: (42, 8, 17, 100),
                fd_path_fn=lambda _fd: "/mnt/case",
                realpath_fn=lambda p: p,
            )
        self.assertEqual(ctx_insuff.exception.shortfall_bytes, 1)
        self.assertEqual(ctx_insuff.exception.estimate.required_free_bytes, req)

        exact_ok = check_destination_capacity(
            "/mnt/case",
            media_size_bytes=1024 * 1024,
            proc_mountinfo_path=self.mountinfo,
            open_dir_fn=lambda _p, _f: 24,
            close_dir_fn=lambda _fd: None,
            fstat_fn=lambda _fd: _dir_stat(8, 17, 100),
            path_stat_fn=lambda _p: _dir_stat(8, 17, 100),
            fstatvfs_fn=lambda _fd: _statvfs(f_bsize=4096, f_frsize=1, f_blocks=req, f_bavail=req),
            mount_id_fn=lambda _fd: (42, 8, 17, 100),
            fd_path_fn=lambda _fd: "/mnt/case",
            realpath_fn=lambda p: p,
        )
        self.assertTrue(exact_ok.sufficient_space)
        self.assertEqual(exact_ok.headroom_bytes, 0)

    @unittest.skipUnless(sys.platform == "linux", "Linux statx + fstatvfs integration test")
    def test_08_linux_native_unprivileged_destination_capacity_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Allow volatile in case /tmp is tmpfs on a given Linux host; verify live statx + fstatvfs
            res = check_destination_capacity(
                td,
                media_size_bytes=1024 * 1024,
                allow_volatile_destination=True,
            )
            self.assertTrue(res.sufficient_space)
            self.assertGreaterEqual(res.mount_id, 0)
            self.assertGreater(res.fs_block_size_bytes, 0)
            self.assertGreater(res.available_bytes, res.estimate.required_free_bytes)
            self.assertEqual(res.estimate.classification, CAPACITY_CLASSIFICATION)
            self.assertTrue(res.preflight_only)


if __name__ == "__main__":
    unittest.main()
