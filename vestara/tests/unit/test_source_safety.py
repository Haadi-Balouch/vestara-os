# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit, adversarial, and Linux-native integration tests for `vestara.evidence.source_safety`.

Covers Phase 3b Revision 4 requirements R1-R4, R7, R9, R10, R12-R15.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
import shutil
import stat as stat_mod
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from vestara.evidence.source_safety import (
    BLKGETDISKSEQ_IOCTL,
    BLKGETSIZE64_IOCTL,
    BLKPBSZGET_IOCTL,
    BLKSSZGET_IOCTL,
    ActiveMountOrSwapError,
    CollisionStatus,
    DiskSeqStatus,
    GeometryStatus,
    IdentityAssuranceLevel,
    SourceDestinationCollisionError,
    SourceIdentityError,
    SysfsInspectionError,
    capture_source_identity,
    check_source_destination_collision,
    encode_dev_major_minor,
    find_mount_for_path,
    inspect_anchored_destination_dir,
    inspect_device_holders_and_mounts,
    parse_mountinfo,
    parse_proc_swaps,
    require_no_active_mounts_or_swap,
    require_no_source_destination_collision,
    require_source_identity_unchanged,
    require_source_path_identity_unchanged,
    unescape_proc_field,
    verify_source_identity_unchanged,
    verify_source_path_identity_unchanged,
)


def _fake_stat(
    *,
    mode: int,
    st_dev: int = 0,
    st_ino: int = 1,
    st_rdev: int = 0,
    st_size: int = 0,
) -> SimpleNamespace:
    return SimpleNamespace(
        st_mode=mode,
        st_dev=st_dev,
        st_ino=st_ino,
        st_rdev=st_rdev,
        st_size=st_size,
    )


def _blk_stat(major: int, minor: int, st_ino: int = 100) -> SimpleNamespace:
    return _fake_stat(
        mode=stat_mod.S_IFBLK | 0o660,
        st_dev=encode_dev_major_minor(0, 5),
        st_ino=st_ino,
        st_rdev=encode_dev_major_minor(major, minor),
    )


def _dir_stat(major: int, minor: int, st_ino: int = 200) -> SimpleNamespace:
    return _fake_stat(
        mode=stat_mod.S_IFDIR | 0o755,
        st_dev=encode_dev_major_minor(major, minor),
        st_ino=st_ino,
    )


def _reg_stat(major: int, minor: int, st_ino: int = 300, size: int = 4096) -> SimpleNamespace:
    return _fake_stat(
        mode=stat_mod.S_IFREG | 0o644,
        st_dev=encode_dev_major_minor(major, minor),
        st_ino=st_ino,
        st_size=size,
    )


class _SyntheticSysfs:
    """Portable synthetic `/sys` builder for deterministic topology & collision tests."""

    def __init__(self, root: Path) -> None:
        self.root = root
        (root / "block").mkdir(parents=True, exist_ok=True)
        (root / "class" / "block").mkdir(parents=True, exist_ok=True)
        (root / "dev" / "block").mkdir(parents=True, exist_ok=True)

    def add_disk(self, kname: str, major: int, minor: int) -> Path:
        d = self.root / "block" / kname
        d.mkdir(parents=True, exist_ok=True)
        (d / "dev").write_text(f"{major}:{minor}\n", encoding="utf-8")
        (d / "holders").mkdir(exist_ok=True)
        (d / "slaves").mkdir(exist_ok=True)
        return d

    def add_partition(self, parent_kname: str, part_kname: str, major: int, minor: int) -> Path:
        p = self.root / "block" / parent_kname / part_kname
        p.mkdir(parents=True, exist_ok=True)
        (p / "dev").write_text(f"{major}:{minor}\n", encoding="utf-8")
        (p / "partition").write_text("1\n", encoding="utf-8")
        (p / "holders").mkdir(exist_ok=True)
        (p / "slaves").mkdir(exist_ok=True)
        return p

    def link_holder(self, underlying_dir: Path, holder_kname: str) -> None:
        (underlying_dir / "holders" / holder_kname).mkdir(exist_ok=True)

    def link_slave(self, upper_dir: Path, slave_kname: str) -> None:
        (upper_dir / "slaves" / slave_kname).mkdir(exist_ok=True)

    def link_stack(self, underlying_dir: Path, underlying_kname: str, upper_dir: Path, upper_kname: str) -> None:
        self.link_holder(underlying_dir, upper_kname)
        self.link_slave(upper_dir, underlying_kname)

    def add_btrfs_fs(self, fs_uuid: str, member_knames: list[str]) -> Path:
        dev_dir = self.root / "fs" / "btrfs" / fs_uuid / "devices"
        dev_dir.mkdir(parents=True, exist_ok=True)
        for name in member_knames:
            (dev_dir / name).mkdir(exist_ok=True)
        return dev_dir


class TestSourceIdentityR1(unittest.TestCase):
    """R1: Descriptor-bound identity, block geometry ioctls, fail-closed diskseq, reopened path."""

    def test_01_r1_block_identity_complete_512_and_4096_sectors(self) -> None:
        for lss, pss in ((512, 512), (4096, 4096), (512, 4096)):
            with self.subTest(logical_sector_size=lss, physical_sector_size=pss):
                ioctls = {
                    BLKGETSIZE64_IOCTL: 16 * 1024 * 1024,
                    BLKSSZGET_IOCTL: lss,
                    BLKPBSZGET_IOCTL: pss,
                    BLKGETDISKSEQ_IOCTL: 77,
                }
                snap = capture_source_identity(
                    9,
                    "/dev/sda",
                    require_block_device=True,
                    ioctl_fn=lambda _fd, req: ioctls[req],
                    fstat_fn=lambda _fd: _blk_stat(8, 0),
                )
                self.assertTrue(snap.is_block_device)
                self.assertEqual(snap.major, 8)
                self.assertEqual(snap.minor, 0)
                self.assertEqual(snap.size_bytes, 16 * 1024 * 1024)
                self.assertEqual(snap.logical_sector_size, lss)
                self.assertEqual(snap.physical_sector_size, pss)
                self.assertEqual(snap.geometry_status, GeometryStatus.COMPLETE)
                self.assertEqual(snap.diskseq, 77)
                self.assertEqual(snap.diskseq_status, DiskSeqStatus.AVAILABLE)
                self.assertEqual(snap.assurance_level, IdentityAssuranceLevel.FULL_BLOCK_IDENTITY)

                ver = require_source_identity_unchanged(
                    snap,
                    9,
                    ioctl_fn=lambda _fd, req: ioctls[req],
                    fstat_fn=lambda _fd: _blk_stat(8, 0),
                )
                self.assertTrue(ver.matched)
                self.assertTrue(ver.diskseq_verified)
                self.assertEqual(ver.assurance_level, IdentityAssuranceLevel.FULL_BLOCK_IDENTITY)
                self.assertEqual(ver.mismatches, ())

    def test_02_r1_blkpbszget_unsupported_vs_malformed_and_mandatory_blksszget(self) -> None:
        # BLKPBSZGET unsupported (ENOTTY) -> PARTIAL, physical_sector_size=None
        def _ioctl_no_pbsz(_fd: int, req: int) -> int:
            if req == BLKPBSZGET_IOCTL:
                raise OSError(errno.ENOTTY, "Inappropriate ioctl")
            return {
                BLKGETSIZE64_IOCTL: 8 * 1024 * 1024,
                BLKSSZGET_IOCTL: 4096,
                BLKGETDISKSEQ_IOCTL: 12,
            }[req]

        snap = capture_source_identity(
            5,
            "/dev/nvme0n1",
            ioctl_fn=_ioctl_no_pbsz,
            fstat_fn=lambda _fd: _blk_stat(259, 0),
        )
        self.assertEqual(snap.logical_sector_size, 4096)
        self.assertIsNone(snap.physical_sector_size)
        self.assertEqual(snap.geometry_status, GeometryStatus.PARTIAL)
        self.assertEqual(snap.physical_sector_errno, errno.ENOTTY)

        # BLKPBSZGET succeeding with malformed value MUST fail closed (never treated as PARTIAL!)
        for bad_pbsz in (0, -512, 300, 512, 3072):  # 512 < logical 4096, 3072 non-power-of-2
            with self.subTest(bad_pbsz=bad_pbsz):
                ioctls = {
                    BLKGETSIZE64_IOCTL: 8 * 1024 * 1024,
                    BLKSSZGET_IOCTL: 4096,
                    BLKPBSZGET_IOCTL: bad_pbsz,
                    BLKGETDISKSEQ_IOCTL: 12,
                }
                with self.assertRaises(SourceIdentityError):
                    capture_source_identity(
                        5,
                        "/dev/nvme0n1",
                        ioctl_fn=lambda _fd, req, m=ioctls: m[req],
                        fstat_fn=lambda _fd: _blk_stat(259, 0),
                    )

        # BLKSSZGET failing MUST fail closed (never silently substitute 512!)
        def _ioctl_fail_ssz(_fd: int, req: int) -> int:
            if req == BLKSSZGET_IOCTL:
                raise OSError(errno.ENOTTY, "No sector size")
            return {
                BLKGETSIZE64_IOCTL: 8 * 1024 * 1024,
                BLKPBSZGET_IOCTL: 4096,
                BLKGETDISKSEQ_IOCTL: 12,
            }[req]

        with self.assertRaises(SourceIdentityError):
            capture_source_identity(
                5,
                "/dev/sda",
                ioctl_fn=_ioctl_fail_ssz,
                fstat_fn=lambda _fd: _blk_stat(8, 0),
            )

    def test_03_r1_diskseq_fail_closed_default_and_explicit_degraded_opt_in(self) -> None:
        for err_code, expected_status in (
            (errno.ENOTTY, DiskSeqStatus.UNSUPPORTED),
            (errno.EINVAL, DiskSeqStatus.UNSUPPORTED),
            (errno.EACCES, DiskSeqStatus.UNAVAILABLE),
            (errno.EIO, DiskSeqStatus.UNAVAILABLE),
        ):
            with self.subTest(errno=err_code):
                def _ioctl(_fd: int, req: int, ec: int = err_code) -> int:
                    if req == BLKGETDISKSEQ_IOCTL:
                        raise OSError(ec, "diskseq unavailable")
                    return {
                        BLKGETSIZE64_IOCTL: 4 * 1024 * 1024,
                        BLKSSZGET_IOCTL: 512,
                        BLKPBSZGET_IOCTL: 512,
                    }[req]

                # Default fail-closed for block devices
                with self.assertRaises(SourceIdentityError):
                    capture_source_identity(
                        7,
                        "/dev/sdb",
                        ioctl_fn=_ioctl,
                        fstat_fn=lambda _fd: _blk_stat(8, 16),
                    )

                # Explicit degraded opt-in records DEGRADED_NO_DISKSEQ & diskseq_verified=False
                snap = capture_source_identity(
                    7,
                    "/dev/sdb",
                    allow_missing_diskseq=True,
                    ioctl_fn=_ioctl,
                    fstat_fn=lambda _fd: _blk_stat(8, 16),
                )
                self.assertEqual(snap.diskseq_status, expected_status)
                self.assertEqual(snap.diskseq_errno, err_code)
                self.assertIsNone(snap.diskseq)
                self.assertEqual(snap.assurance_level, IdentityAssuranceLevel.DEGRADED_NO_DISKSEQ)

                ver = verify_source_identity_unchanged(
                    snap,
                    7,
                    allow_missing_diskseq=True,
                    ioctl_fn=_ioctl,
                    fstat_fn=lambda _fd: _blk_stat(8, 16),
                )
                self.assertTrue(ver.matched)
                self.assertFalse(ver.diskseq_verified)
                self.assertEqual(ver.assurance_level, IdentityAssuranceLevel.DEGRADED_NO_DISKSEQ)

                # Strict require_source_identity_unchanged without opt-in MUST still reject!
                with self.assertRaises(SourceIdentityError):
                    require_source_identity_unchanged(
                        snap,
                        7,
                        allow_missing_diskseq=False,
                        ioctl_fn=_ioctl,
                        fstat_fn=lambda _fd: _blk_stat(8, 16),
                    )

    def test_04_r1_adversarial_replacement_downgrade_and_reopened_path_swap(self) -> None:
        base_ioctls = {
            BLKGETSIZE64_IOCTL: 8 * 1024 * 1024,
            BLKSSZGET_IOCTL: 512,
            BLKPBSZGET_IOCTL: 512,
            BLKGETDISKSEQ_IOCTL: 101,
        }
        before = capture_source_identity(
            10,
            "/dev/sdc",
            ioctl_fn=lambda _fd, req: base_ioctls[req],
            fstat_fn=lambda _fd: _blk_stat(8, 32),
        )

        # 1. Hot-unplug/replug: same st_rdev (8:32), incremented diskseq (102)
        swapped_seq = {**base_ioctls, BLKGETDISKSEQ_IOCTL: 102}
        ver_seq = verify_source_identity_unchanged(
            before,
            10,
            ioctl_fn=lambda _fd, req: swapped_seq[req],
            fstat_fn=lambda _fd: _blk_stat(8, 32),
        )
        self.assertFalse(ver_seq.matched)
        self.assertFalse(ver_seq.diskseq_verified)
        with self.assertRaises(SourceIdentityError):
            require_source_identity_unchanged(
                before,
                10,
                ioctl_fn=lambda _fd, req: swapped_seq[req],
                fstat_fn=lambda _fd: _blk_stat(8, 32),
            )

        # 2. AVAILABLE -> UNSUPPORTED downgrade must fail
        def _downgraded_ioctl(_fd: int, req: int) -> int:
            if req == BLKGETDISKSEQ_IOCTL:
                raise OSError(errno.ENOTTY, "lost diskseq")
            return base_ioctls[req]

        ver_down = verify_source_identity_unchanged(
            before,
            10,
            allow_missing_diskseq=True,
            ioctl_fn=_downgraded_ioctl,
            fstat_fn=lambda _fd: _blk_stat(8, 32),
        )
        self.assertFalse(ver_down.matched)
        self.assertFalse(ver_down.diskseq_verified)

        # 3. Reopened /dev/sdc node replaced while original fd=10 remains open (R1 clarification)
        closed_fds: list[int] = []
        replaced_ioctls = {**base_ioctls, BLKGETDISKSEQ_IOCTL: 202}
        ver_reopen = verify_source_path_identity_unchanged(
            before,
            "/dev/sdc",
            open_fn=lambda _p, _f: 11,
            close_fn=lambda fd: closed_fds.append(fd),
            ioctl_fn=lambda fd, req: base_ioctls[req] if fd == 10 else replaced_ioctls[req],
            fstat_fn=lambda fd: _blk_stat(8, 32) if fd == 10 else _blk_stat(8, 48),
        )
        self.assertEqual(closed_fds, [11])
        self.assertFalse(ver_reopen.matched)
        self.assertIn("st_rdev changed", "; ".join(ver_reopen.mismatches))
        self.assertIn("diskseq changed", "; ".join(ver_reopen.mismatches))

        with self.assertRaises(SourceIdentityError):
            require_source_path_identity_unchanged(
                before,
                "/dev/sdc",
                open_fn=lambda _p, _f: 11,
                close_fn=lambda _fd: None,
                ioctl_fn=lambda _fd, req: replaced_ioctls[req],
                fstat_fn=lambda _fd: _blk_stat(8, 48),
            )

        # 4. Non-block FIFO rejected
        with self.assertRaises(SourceIdentityError):
            capture_source_identity(
                12,
                "/tmp/fifo",
                require_block_device=False,
                fstat_fn=lambda _fd: _fake_stat(mode=stat_mod.S_IFIFO | 0o600),
            )


class TestTopologyMountsSwapsAndCollision(unittest.TestCase):
    """R2, R3, R4, R7, R10, R12, R13, R14, R15 unit & adversarial tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.sysfs_root = self.tmp_path / "sys"
        self.sysfs = _SyntheticSysfs(self.sysfs_root)
        self.mountinfo = self.tmp_path / "mountinfo"
        self.swaps = self.tmp_path / "swaps"
        self.swaps.write_text("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_mountinfo(self, lines: list[str]) -> None:
        self.mountinfo.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_05_r2_clean_disk_and_whole_disk_partition_mounts(self) -> None:
        sda = self.sysfs.add_disk("sda", 8, 0)
        self.sysfs.add_partition("sda", "sda1", 8, 1)
        sdb = self.sysfs.add_disk("sdb", 8, 16)
        self.sysfs.add_partition("sdb", "sdb1", 8, 17)
        _ = (sda, sdb)

        self._write_mountinfo([
            "20 1 8:17 / / rw,relatime - ext4 /dev/sdb1 rw",
        ])
        dev_map = {"/dev/sda": _blk_stat(8, 0), "/dev/sdb1": _blk_stat(8, 17)}

        # Clean unmounted /dev/sda -> safe
        rep = require_no_active_mounts_or_swap(
            "/dev/sda",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps,
            stat_fn=lambda p: dev_map[p],
        )
        self.assertTrue(rep.is_safe_for_acquisition)
        self.assertIn(("sda1", 8, 1), rep.mount_and_swap_scope_nodes)

        # RO mount on sda1: rejected by default, permitted with allow_readonly_mounts=True
        self._write_mountinfo([
            "20 1 8:17 / / rw,relatime - ext4 /dev/sdb1 rw",
            "21 20 8:1 / /mnt/ro ro,relatime - ext4 /dev/sda1 ro",
        ])
        dev_map["/dev/sda1"] = _blk_stat(8, 1)
        with self.assertRaises(ActiveMountOrSwapError):
            require_no_active_mounts_or_swap(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=lambda p: dev_map[p],
            )
        rep_ro = require_no_active_mounts_or_swap(
            "/dev/sda",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps,
            allow_readonly_mounts=True,
            stat_fn=lambda p: dev_map[p],
        )
        self.assertTrue(rep_ro.is_safe_for_acquisition)

    def test_06_r10_dm_source_holder_of_intermediate_slave_mounted(self) -> None:
        # sda -> sda2 -> dm-0 -> dm-1 (source) AND dm-0 -> dm-2 (mounted RW!)
        self.sysfs.add_disk("sda", 8, 0)
        sda2 = self.sysfs.add_partition("sda", "sda2", 8, 2)
        dm0 = self.sysfs.add_disk("dm-0", 253, 0)
        dm1 = self.sysfs.add_disk("dm-1", 253, 1)
        dm2 = self.sysfs.add_disk("dm-2", 253, 2)
        self.sysfs.link_stack(sda2, "sda2", dm0, "dm-0")
        self.sysfs.link_stack(dm0, "dm-0", dm1, "dm-1")
        self.sysfs.link_stack(dm0, "dm-0", dm2, "dm-2")

        self._write_mountinfo([
            "30 1 253:2 / /mnt/sibling_lv rw,relatime - ext4 /dev/mapper/vg0-sibling rw",
        ])
        dev_map = {
            "/dev/dm-1": _blk_stat(253, 1),
            "/dev/mapper/vg0-sibling": _blk_stat(253, 2),
        }
        with self.assertRaises(ActiveMountOrSwapError) as ctx:
            require_no_active_mounts_or_swap(
                "/dev/dm-1",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=lambda p: dev_map[p],
            )
        self.assertIn("dm-2", str(ctx.exception))

    def test_07_r10_holder_with_additional_underlying_slaves_mounted(self) -> None:
        # sda1 + sdb1 -> md0; acquiring sda1 must discover md0 AND md0's other slave sdb1!
        self.sysfs.add_disk("sda", 8, 0)
        sda1 = self.sysfs.add_partition("sda", "sda1", 8, 1)
        self.sysfs.add_disk("sdb", 8, 16)
        sdb1 = self.sysfs.add_partition("sdb", "sdb1", 8, 17)
        md0 = self.sysfs.add_disk("md0", 9, 0)
        self.sysfs.link_stack(sda1, "sda1", md0, "md0")
        self.sysfs.link_stack(sdb1, "sdb1", md0, "md0")

        self._write_mountinfo([
            "31 1 8:17 / /mnt/raid_member rw,relatime - ext4 /dev/sdb1 rw",
        ])
        dev_map = {"/dev/sda1": _blk_stat(8, 1), "/dev/sdb1": _blk_stat(8, 17)}
        with self.assertRaises(ActiveMountOrSwapError) as ctx:
            require_no_active_mounts_or_swap(
                "/dev/sda1",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=lambda p: dev_map[p],
            )
        self.assertIn("sdb1", str(ctx.exception))

    def test_08_r13_parent_disk_enqueued_without_expanding_unrelated_siblings(self) -> None:
        # sda has partitions sda1 (unrelated sibling, mounted RO /boot) and sda2 (source).
        # sda itself has independent holder dm-9 AND underlying slave dm-base (stacked parent disk)!
        sda = self.sysfs.add_disk("sda", 8, 0)
        self.sysfs.add_partition("sda", "sda1", 8, 1)
        self.sysfs.add_partition("sda", "sda2", 8, 2)
        dm9 = self.sysfs.add_disk("dm-9", 253, 9)
        dm_base = self.sysfs.add_disk("dm-base", 253, 20)
        self.sysfs.link_stack(sda, "sda", dm9, "dm-9")
        self.sysfs.link_stack(dm_base, "dm-base", sda, "sda")

        # 1. Parent disk's independent holder dm-9 is mounted -> MUST be detected!
        self._write_mountinfo([
            "40 1 253:9 / /mnt/parent_holder rw,relatime - ext4 /dev/dm-9 rw",
        ])
        dev_map = {
            "/dev/sda2": _blk_stat(8, 2),
            "/dev/sda1": _blk_stat(8, 1),
            "/dev/dm-9": _blk_stat(253, 9),
            "/dev/dm-base": _blk_stat(253, 20),
        }
        with self.assertRaises(ActiveMountOrSwapError) as ctx:
            require_no_active_mounts_or_swap(
                "/dev/sda2",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=lambda p: dev_map[p],
            )
        self.assertIn("dm-9", str(ctx.exception))

        # 2. When only unrelated sibling sda1 is mounted, sda1 is NOT expanded into sda2's mount scope,
        #    while parent disk sda and its stacked slave dm-base ARE in collision_scope_nodes!
        self._write_mountinfo([
            "41 1 8:1 / /boot ro,relatime - ext4 /dev/sda1 ro",
        ])
        rep = inspect_device_holders_and_mounts(
            "/dev/sda2",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps,
            stat_fn=lambda p: dev_map[p],
        )
        self.assertTrue(rep.is_safe_for_acquisition)
        scope_names = {k for k, _, _ in rep.mount_and_swap_scope_nodes}
        self.assertNotIn("sda1", scope_names)
        self.assertIn("sda", scope_names)
        self.assertIn("dm-9", scope_names)
        self.assertIn("dm-base", scope_names)
        coll_names = {k for k, _, _ in rep.collision_scope_nodes}
        self.assertIn("sda", coll_names)
        self.assertIn("dm-base", coll_names)

        # 3. Destination backed by dm-base (parent disk's stacked relationship) -> COLLISION!
        self._write_mountinfo([
            "50 1 253:20 / /mnt/base_dest rw,relatime - ext4 /dev/dm-base rw",
        ])
        with self.assertRaises(SourceDestinationCollisionError):
            require_no_source_destination_collision(
                rep,
                "/mnt/base_dest",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                stat_fn=lambda p: dev_map[p],
                open_dir_fn=lambda _p, _f: 55,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(253, 20, 700),
                path_stat_fn=lambda _p: _dir_stat(253, 20, 700),
                mount_id_fn=lambda _fd: (50, 253, 20, 700),
                fd_path_fn=lambda _fd: "/mnt/base_dest",
                realpath_fn=lambda p: p,
            )

    def test_09_r2_r13_diamond_dag_vs_genuine_cycles_depth_32_and_escaping_symlink(self) -> None:
        # 1. Legitimate diamond DAG: sda -> dm-1, sda -> dm-2, dm-1 -> dm-3, dm-2 -> dm-3
        sda = self.sysfs.add_disk("sda", 8, 0)
        dm1 = self.sysfs.add_disk("dm-1", 253, 1)
        dm2 = self.sysfs.add_disk("dm-2", 253, 2)
        dm3 = self.sysfs.add_disk("dm-3", 253, 3)
        self.sysfs.link_stack(sda, "sda", dm1, "dm-1")
        self.sysfs.link_stack(sda, "sda", dm2, "dm-2")
        self.sysfs.link_stack(dm1, "dm-1", dm3, "dm-3")
        self.sysfs.link_stack(dm2, "dm-2", dm3, "dm-3")

        self._write_mountinfo(["10 1 8:99 / / rw - ext4 /dev/sdz1 rw"])
        dev_map = {"/dev/sda": _blk_stat(8, 0), "/dev/sdz1": _blk_stat(8, 99)}
        rep = inspect_device_holders_and_mounts(
            "/dev/sda",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps,
            stat_fn=lambda p: dev_map[p],
        )
        self.assertTrue(rep.is_safe_for_acquisition)
        self.assertEqual({n.kname for n in rep.closure_nodes}, {"sda", "dm-1", "dm-2", "dm-3"})

        # 2. Genuine directed cycle in holders: dm-3 -> dm-1 -> dm-3 -> MUST fail closed
        self.sysfs.link_holder(dm3, "dm-1")
        with self.assertRaises(SysfsInspectionError) as ctx:
            inspect_device_holders_and_mounts(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=lambda p: dev_map[p],
            )
        self.assertIn("Cycle detected", str(ctx.exception))

        # 3. Depth > 32 chain -> MUST fail closed
        deep_root = self.tmp_path / "sys_deep"
        deep_sys = _SyntheticSysfs(deep_root)
        prev_dir = deep_sys.add_disk("d0", 250, 0)
        prev_name = "d0"
        for i in range(1, 35):
            cur_name = f"d{i}"
            cur_dir = deep_sys.add_disk(cur_name, 250, i)
            deep_sys.link_stack(prev_dir, prev_name, cur_dir, cur_name)
            prev_dir, prev_name = cur_dir, cur_name
        with self.assertRaises(SysfsInspectionError) as ctx_d:
            inspect_device_holders_and_mounts(
                "d0",
                sysfs_root=deep_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=lambda p: dev_map[p],
            )
        self.assertIn("maximum depth", str(ctx_d.exception))

        # 4. Escaping symlink inside holders/ (POSIX or Windows symlink when supported)
        esc_root = self.tmp_path / "sys_esc"
        esc_sys = _SyntheticSysfs(esc_root)
        esc_sda = esc_sys.add_disk("sda", 8, 0)
        outside = self.tmp_path / "outside_dir"
        outside.mkdir()
        try:
            os.symlink(str(outside), esc_sda / "holders" / "evil_escape")
            can_symlink = True
        except OSError:
            can_symlink = False
        if can_symlink:
            with self.assertRaises(SysfsInspectionError):
                inspect_device_holders_and_mounts(
                    "sda",
                    sysfs_root=esc_root,
                    proc_mountinfo_path=self.mountinfo,
                    proc_swaps_path=self.swaps,
                    stat_fn=lambda p: dev_map[p],
                )

    def test_10_r3_union_alias_escaped_whitespace_component_boundary_and_corrupt_mountinfo(self) -> None:
        self.sysfs.add_disk("sda", 8, 0)
        sda2 = self.sysfs.add_partition("sda", "sda2", 8, 2)
        dm1 = self.sysfs.add_disk("dm-1", 253, 1)
        self.sysfs.link_stack(sda2, "sda2", dm1, "dm-1")

        # Escaped whitespace (\040), tab (\011), backslash (\134) + mount-source alias with matching 253:1
        self._write_mountinfo([
            r"10 1 8:99 / / rw,relatime - ext4 /dev/sdz1 rw",
            r"11 10 253:1 / /mnt/my\040case\011dir\1341 rw,relatime - ext4 /dev/mapper/vg0-data rw",
            r"12 10 8:99 / /mnt/data rw,relatime - ext4 /dev/sdz1 rw",
            r"13 10 8:98 / /mnt/data2 rw,relatime - ext4 /dev/sdy1 rw",
        ])
        entries = parse_mountinfo(self.mountinfo)
        self.assertEqual(unescape_proc_field(r"/mnt/my\040dir\011\134x"), "/mnt/my dir\t\\x")
        self.assertEqual(entries[1].mount_point, "/mnt/my case\tdir\\1")

        # Component boundary: /mnt/data2 MUST match mount_id=13, NEVER /mnt/data (mount_id=12)
        m_data2 = find_mount_for_path("/mnt/data2/sub", entries)
        assert m_data2 is not None
        self.assertEqual(m_data2.mount_id, 13)

        dev_map = {
            "/dev/sda": _blk_stat(8, 0),
            "/dev/sdz1": _blk_stat(8, 99),
            "/dev/sdy1": _blk_stat(8, 98),
            "/dev/mapper/vg0-data": _blk_stat(253, 1),
        }
        with self.assertRaises(ActiveMountOrSwapError) as ctx:
            require_no_active_mounts_or_swap(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=lambda p: dev_map[p],
            )
        self.assertIn("/mnt/my case\tdir\\1", str(ctx.exception))

        # Corrupt line after valid entries -> fail closed
        self._write_mountinfo([
            "10 1 8:99 / / rw,relatime - ext4 /dev/sdz1 rw",
            "11 10 TRUNCATED_CORRUPT_LINE",
        ])
        with self.assertRaises(SysfsInspectionError):
            parse_mountinfo(self.mountinfo)

        # Unresolvable /dev/... mount source with non-matching major:minor -> fail closed (R3 clarification)
        self._write_mountinfo([
            "10 1 8:99 / / rw,relatime - ext4 /dev/sdz1 rw",
            "14 10 8:77 / /mnt/ghost rw,relatime - ext4 /dev/ghost_missing rw",
        ])
        def _stat_missing(p: str) -> SimpleNamespace:
            if p in dev_map:
                return dev_map[p]
            raise FileNotFoundError(errno.ENOENT, "No such device", p)

        with self.assertRaises(SysfsInspectionError) as ctx_g:
            inspect_device_holders_and_mounts(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=_stat_missing,
            )
        self.assertIn("ghost_missing", str(ctx_g.exception))

    def test_11_r4_swap_partition_and_swapfile_on_partition_and_stacked_holder(self) -> None:
        self.sysfs.add_disk("sda", 8, 0)
        sda2 = self.sysfs.add_partition("sda", "sda2", 8, 2)
        dm0 = self.sysfs.add_disk("dm-0", 253, 0)
        dm1 = self.sysfs.add_disk("dm-1", 253, 1)
        self.sysfs.link_stack(sda2, "sda2", dm0, "dm-0")
        self.sysfs.link_stack(dm0, "dm-0", dm1, "dm-1")

        self.sysfs.add_disk("sdb", 8, 16)
        self.sysfs.add_partition("sdb", "sdb1", 8, 17)

        dev_map = {
            "/dev/sda": _blk_stat(8, 0),
            "/dev/sda2": _blk_stat(8, 2),
            "/dev/sdb1": _blk_stat(8, 17),
            "/dev/mapper/vg0-luks": _blk_stat(253, 1),
            "/mnt/data/swapfile": _reg_stat(8, 2, 901),
            "/mnt/luks/swapfile": _reg_stat(253, 1, 902),
        }

        # 1. Swapfile on mounted source partition (/mnt/data/swapfile -> sda2)
        self._write_mountinfo([
            "10 1 8:17 / / rw - ext4 /dev/sdb1 rw",
            "11 10 8:2 / /mnt/data ro - ext4 /dev/sda2 ro",
        ])
        self.swaps.write_text(
            "Filename\tType\tSize\tUsed\tPriority\n"
            "/mnt/data/swapfile\tfile\t1024\t0\t-2\n",
            encoding="utf-8",
        )
        with self.assertRaises(ActiveMountOrSwapError) as ctx1:
            require_no_active_mounts_or_swap(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                allow_readonly_mounts=True,
                stat_fn=lambda p: dev_map[p],
                lstat_fn=lambda p: dev_map[p],
            )
        self.assertIn("/mnt/data/swapfile", str(ctx1.exception))

        # 2. Swapfile on mounted stacked holder (/mnt/luks/swapfile -> dm-1 -> dm-0 -> sda2)
        self._write_mountinfo([
            "10 1 8:17 / / rw - ext4 /dev/sdb1 rw",
            "12 10 253:1 / /mnt/luks ro - ext4 /dev/mapper/vg0-luks ro",
        ])
        self.swaps.write_text(
            "Filename\tType\tSize\tUsed\tPriority\n"
            "/mnt/luks/swapfile\tfile\t2048\t0\t-2\n",
            encoding="utf-8",
        )
        with self.assertRaises(ActiveMountOrSwapError) as ctx2:
            require_no_active_mounts_or_swap(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                allow_readonly_mounts=True,
                stat_fn=lambda p: dev_map[p],
                lstat_fn=lambda p: dev_map[p],
            )
        self.assertIn("/mnt/luks/swapfile", str(ctx2.exception))

    def test_12_r4_deleted_symlinked_inaccessible_and_unresolvable_swapfiles(self) -> None:
        self.sysfs.add_disk("sda", 8, 0)
        self.sysfs.add_partition("sda", "sda2", 8, 2)
        self.sysfs.add_disk("sdb", 8, 16)
        self.sysfs.add_partition("sdb", "sdb1", 8, 17)

        dev_map = {
            "/dev/sda": _blk_stat(8, 0),
            "/dev/sda2": _blk_stat(8, 2),
            "/dev/sdb1": _blk_stat(8, 17),
        }

        # 1. Deleted swapfile on source partition
        self._write_mountinfo([
            "10 1 8:17 / / rw - ext4 /dev/sdb1 rw",
            "11 10 8:2 / /mnt/data ro - ext4 /dev/sda2 ro",
        ])
        self.swaps.write_text(
            "Filename\tType\tSize\tUsed\tPriority\n"
            "/mnt/data/swapfile\\040(deleted)\tfile\t1024\t0\t-2\n",
            encoding="utf-8",
        )
        sw_entries = parse_proc_swaps(self.swaps)
        self.assertTrue(sw_entries[0].is_deleted)
        self.assertEqual(sw_entries[0].filename, "/mnt/data/swapfile")
        with self.assertRaises(ActiveMountOrSwapError):
            require_no_active_mounts_or_swap(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                allow_readonly_mounts=True,
                stat_fn=lambda p: dev_map[p],
            )

        # 2. Symlinked swapfile (/var/swaplink on sdb1 -> /mnt/data/swapfile on sda2)
        self.swaps.write_text(
            "Filename\tType\tSize\tUsed\tPriority\n"
            "/var/swaplink\tfile\t1024\t0\t-2\n",
            encoding="utf-8",
        )
        lstat_map = {
            "/var/swaplink": _fake_stat(mode=stat_mod.S_IFLNK | 0o777, st_dev=encode_dev_major_minor(8, 17)),
        }
        stat_map = dict(dev_map, **{"/var/swaplink": _reg_stat(8, 2, 950)})
        with self.assertRaises(ActiveMountOrSwapError):
            require_no_active_mounts_or_swap(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                allow_readonly_mounts=True,
                stat_fn=lambda p: stat_map[p],
                lstat_fn=lambda p: lstat_map[p],
                realpath_fn=lambda _p: "/mnt/data/swapfile",
            )

        # 3. Inaccessible swapfile (EACCES on stat) on source mount -> still detected via mountinfo!
        self.swaps.write_text(
            "Filename\tType\tSize\tUsed\tPriority\n"
            "/mnt/data/secret_swap\tfile\t1024\t0\t-2\n",
            encoding="utf-8",
        )
        def _stat_eacces(p: str) -> SimpleNamespace:
            if p in dev_map:
                return dev_map[p]
            raise PermissionError(errno.EACCES, "Permission denied", p)

        with self.assertRaises(ActiveMountOrSwapError):
            require_no_active_mounts_or_swap(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                allow_readonly_mounts=True,
                stat_fn=_stat_eacces,
                lstat_fn=_stat_eacces,
            )

        # 4. Unresolvable swapfile backing (on opaque overlay FS) -> MUST fail closed (SysfsInspectionError)
        self._write_mountinfo([
            "10 1 8:17 / / rw - ext4 /dev/sdb1 rw",
            "15 10 0:55 / /mnt/ovl rw - overlay overlay rw",
        ])
        self.swaps.write_text(
            "Filename\tType\tSize\tUsed\tPriority\n"
            "/mnt/ovl/swapfile\tfile\t1024\t0\t-2\n",
            encoding="utf-8",
        )
        with self.assertRaises(SysfsInspectionError):
            inspect_device_holders_and_mounts(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                stat_fn=_stat_eacces,
                lstat_fn=_stat_eacces,
            )

    def test_13_r12_r14_bind_mount_overmount_midcheck_change_and_unavailable_mnt_id(self) -> None:
        # 1. Bind mount of SAME filesystem (8:17, ino=200): mount_id=42 (rw) vs mount_id=99 (ro bind)
        self._write_mountinfo([
            "42 1 8:17 / /mnt/case rw,relatime - ext4 /dev/sdb1 rw",
            "99 42 8:17 / /mnt/case_ro ro,relatime - ext4 /dev/sdb1 rw",
        ])
        anchored = inspect_anchored_destination_dir(
            "/mnt/case_ro",
            proc_mountinfo_path=self.mountinfo,
            open_dir_fn=lambda _p, _f: 33,
            close_dir_fn=lambda _fd: None,
            fstat_fn=lambda _fd: _dir_stat(8, 17, 200),
            path_stat_fn=lambda _p: _dir_stat(8, 17, 200),
            mount_id_fn=lambda _fd: (99, 8, 17, 200),
            fd_path_fn=lambda _fd: "/mnt/case_ro",
            realpath_fn=lambda p: p,
        )
        self.assertEqual(anchored.mount_id, 99)
        self.assertTrue(anchored.mount.is_vfs_ro)
        self.assertEqual((anchored.dev_major, anchored.dev_minor), (8, 17))
        self.assertEqual(anchored.st_ino, 200)

        # 2. Overmount using SAME backing filesystem (8:17): fd has mount_id=42, pathname resolves to 105!
        self._write_mountinfo([
            "42 1 8:17 / /mnt/case rw,relatime - ext4 /dev/sdb1 rw",
            "105 42 8:17 /sub /mnt/case ro,relatime - ext4 /dev/sdb1 rw",
        ])
        with self.assertRaises(SourceDestinationCollisionError) as ctx_ov:
            inspect_anchored_destination_dir(
                "/mnt/case",
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 33,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(8, 17, 200),
                path_stat_fn=lambda _p: _dir_stat(8, 17, 200),
                mount_id_fn=lambda _fd: (42, 8, 17, 200),
                fd_path_fn=lambda _fd: "/mnt/case",
                realpath_fn=lambda p: p,
            )
        self.assertIn("overmount", str(ctx_ov.exception).lower())

        # 3. Mount change / pathname replacement between initial inspection and final validation
        self._write_mountinfo([
            "42 1 8:17 / /mnt/case rw,relatime - ext4 /dev/sdb1 rw",
        ])
        path_stat_calls = {"n": 0}
        def _swapped_path_stat(_p: str) -> SimpleNamespace:
            path_stat_calls["n"] += 1
            return _dir_stat(8, 17, 200) if path_stat_calls["n"] == 1 else _dir_stat(8, 17, 999)

        with self.assertRaises(SourceDestinationCollisionError):
            inspect_anchored_destination_dir(
                "/mnt/case",
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 33,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(8, 17, 200),
                path_stat_fn=_swapped_path_stat,
                mount_id_fn=lambda _fd: (42, 8, 17, 200),
                fd_path_fn=lambda _fd: "/mnt/case",
                realpath_fn=lambda p: p,
            )

        # Mid-check mount_id change
        mnt_calls = {"n": 0}
        def _changing_mnt_id(_fd: int) -> tuple[int, int, int, int]:
            mnt_calls["n"] += 1
            return (42, 8, 17, 200) if mnt_calls["n"] == 1 else (43, 8, 17, 200)

        with self.assertRaises(SourceDestinationCollisionError):
            inspect_anchored_destination_dir(
                "/mnt/case",
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 33,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(8, 17, 200),
                path_stat_fn=lambda _p: _dir_stat(8, 17, 200),
                mount_id_fn=_changing_mnt_id,
                fd_path_fn=lambda _fd: "/mnt/case",
                realpath_fn=lambda p: p,
            )

        # 4. Unavailable or inconsistent mount-identity result -> fails closed
        def _fail_statx(_fd: int) -> int:
            raise OSError(errno.EOPNOTSUPP, "STATX_MNT_ID unavailable")

        with self.assertRaises(SourceDestinationCollisionError):
            inspect_anchored_destination_dir(
                "/mnt/case",
                proc_mountinfo_path=self.mountinfo,
                open_dir_fn=lambda _p, _f: 33,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(8, 17, 200),
                path_stat_fn=lambda _p: _dir_stat(8, 17, 200),
                mount_id_fn=_fail_statx,
                fd_path_fn=lambda _fd: "/mnt/case",
                realpath_fn=lambda p: p,
            )

    def test_14_r7_single_device_sibling_partition_and_distinct_disk_collisions(self) -> None:
        self.sysfs.add_disk("sda", 8, 0)
        self.sysfs.add_partition("sda", "sda1", 8, 1)
        sda2 = self.sysfs.add_partition("sda", "sda2", 8, 2)
        dm1 = self.sysfs.add_disk("dm-1", 253, 1)
        self.sysfs.link_stack(sda2, "sda2", dm1, "dm-1")

        self.sysfs.add_disk("sdb", 8, 16)
        self.sysfs.add_partition("sdb", "sdb1", 8, 17)

        self._write_mountinfo([
            "60 1 8:1 / /mnt/same_disk rw - ext4 /dev/sda1 rw",
            "61 1 8:17 / /mnt/other_disk rw - ext4 /dev/sdb1 rw",
        ])
        dev_map = {
            "/dev/dm-1": _blk_stat(253, 1),
            "/dev/sda1": _blk_stat(8, 1),
            "/dev/sdb1": _blk_stat(8, 17),
        }
        src_rep = inspect_device_holders_and_mounts(
            "/dev/dm-1",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps,
            stat_fn=lambda p: dev_map[p],
        )

        # Destination on sibling partition /dev/sda1 collides on underlying physical disk sda!
        coll = check_source_destination_collision(
            src_rep,
            "/mnt/same_disk",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            stat_fn=lambda p: dev_map[p],
            open_dir_fn=lambda _p, _f: 40,
            close_dir_fn=lambda _fd: None,
            fstat_fn=lambda _fd: _dir_stat(8, 1, 500),
            path_stat_fn=lambda _p: _dir_stat(8, 1, 500),
            mount_id_fn=lambda _fd: (60, 8, 1, 500),
            fd_path_fn=lambda _fd: "/mnt/same_disk",
            realpath_fn=lambda p: p,
        )
        self.assertEqual(coll.status, CollisionStatus.COLLISION)
        self.assertIn(("sda", 8, 0), coll.overlapping_devices)

        # Destination on distinct physical disk /dev/sdb1 -> NO_COLLISION
        ok = require_no_source_destination_collision(
            src_rep,
            "/mnt/other_disk",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            stat_fn=lambda p: dev_map[p],
            open_dir_fn=lambda _p, _f: 41,
            close_dir_fn=lambda _fd: None,
            fstat_fn=lambda _fd: _dir_stat(8, 17, 501),
            path_stat_fn=lambda _p: _dir_stat(8, 17, 501),
            mount_id_fn=lambda _fd: (61, 8, 17, 501),
            fd_path_fn=lambda _fd: "/mnt/other_disk",
            realpath_fn=lambda p: p,
        )
        self.assertEqual(ok.status, CollisionStatus.NO_COLLISION)
        self.assertTrue(ok.complete_backing_enumeration)

    def test_15_r15_multidevice_btrfs_overlap_non_overlap_and_incomplete_inconclusive(self) -> None:
        self.sysfs.add_disk("sda", 8, 0)
        self.sysfs.add_partition("sda", "sda2", 8, 2)
        self.sysfs.add_disk("sdb", 8, 16)
        self.sysfs.add_partition("sdb", "sdb1", 8, 17)
        self.sysfs.add_disk("sdc", 8, 32)
        self.sysfs.add_partition("sdc", "sdc1", 8, 33)

        dev_map = {
            "/dev/sda": _blk_stat(8, 0),
            "/dev/sda2": _blk_stat(8, 2),
            "/dev/sdb1": _blk_stat(8, 17),
            "/dev/sdc1": _blk_stat(8, 33),
        }
        self._write_mountinfo(["70 1 8:17 / / rw - ext4 /dev/sdb1 rw"])
        src_rep = inspect_device_holders_and_mounts(
            "/dev/sda",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps,
            stat_fn=lambda p: dev_map[p],
        )

        # 1. Multi-device btrfs spanning sdb1 + sda2 (mountinfo only lists /dev/sdb1!) -> COLLISION!
        self.sysfs.add_btrfs_fs("11111111-1111-1111-1111-111111111111", ["sdb1", "sda2"])
        self._write_mountinfo([
            "71 1 0:40 / /mnt/btrfs_hit rw - btrfs /dev/sdb1 rw",
        ])
        hit = check_source_destination_collision(
            src_rep,
            "/mnt/btrfs_hit",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            stat_fn=lambda p: dev_map[p],
            open_dir_fn=lambda _p, _f: 50,
            close_dir_fn=lambda _fd: None,
            fstat_fn=lambda _fd: _dir_stat(0, 40, 800),
            path_stat_fn=lambda _p: _dir_stat(0, 40, 800),
            mount_id_fn=lambda _fd: (71, 0, 40, 800),
            fd_path_fn=lambda _fd: "/mnt/btrfs_hit",
            realpath_fn=lambda p: p,
        )
        self.assertEqual(hit.status, CollisionStatus.COLLISION)
        self.assertIn(("sda2", 8, 2), hit.overlapping_devices)

        # 2. Multi-device btrfs spanning sdb1 + sdc1 (complete enumeration, zero overlap) -> NO_COLLISION!
        sysfs_clean = _SyntheticSysfs(self.tmp_path / "sys_btrfs_ok")
        sysfs_clean.add_disk("sda", 8, 0)
        sysfs_clean.add_disk("sdb", 8, 16)
        sysfs_clean.add_partition("sdb", "sdb1", 8, 17)
        sysfs_clean.add_disk("sdc", 8, 32)
        sysfs_clean.add_partition("sdc", "sdc1", 8, 33)
        sysfs_clean.add_btrfs_fs("22222222-2222-2222-2222-222222222222", ["sdb1", "sdc1"])
        self._write_mountinfo([
            "72 1 0:41 / /mnt/btrfs_ok rw - btrfs /dev/sdb1 rw",
        ])
        ok = require_no_source_destination_collision(
            src_rep,
            "/mnt/btrfs_ok",
            sysfs_root=self.tmp_path / "sys_btrfs_ok",
            proc_mountinfo_path=self.mountinfo,
            stat_fn=lambda p: dev_map[p],
            open_dir_fn=lambda _p, _f: 51,
            close_dir_fn=lambda _fd: None,
            fstat_fn=lambda _fd: _dir_stat(0, 41, 801),
            path_stat_fn=lambda _p: _dir_stat(0, 41, 801),
            mount_id_fn=lambda _fd: (72, 0, 41, 801),
            fd_path_fn=lambda _fd: "/mnt/btrfs_ok",
            realpath_fn=lambda p: p,
        )
        self.assertEqual(ok.status, CollisionStatus.NO_COLLISION)
        self.assertTrue(ok.complete_backing_enumeration)
        self.assertIn(("sdc1", 8, 33), ok.destination_backing_devices)

        # 3. Incomplete multi-device btrfs enumeration (unresolvable 2nd member) -> INCONCLUSIVE & fails closed!
        sysfs_inc = _SyntheticSysfs(self.tmp_path / "sys_btrfs_inc")
        sysfs_inc.add_disk("sdb", 8, 16)
        sysfs_inc.add_partition("sdb", "sdb1", 8, 17)
        sysfs_inc.add_btrfs_fs("33333333-3333-3333-3333-333333333333", ["sdb1", "missing_member"])
        inc = check_source_destination_collision(
            src_rep,
            "/mnt/btrfs_ok",
            sysfs_root=self.tmp_path / "sys_btrfs_inc",
            proc_mountinfo_path=self.mountinfo,
            stat_fn=lambda p: dev_map[p],
            open_dir_fn=lambda _p, _f: 52,
            close_dir_fn=lambda _fd: None,
            fstat_fn=lambda _fd: _dir_stat(0, 41, 801),
            path_stat_fn=lambda _p: _dir_stat(0, 41, 801),
            mount_id_fn=lambda _fd: (72, 0, 41, 801),
            fd_path_fn=lambda _fd: "/mnt/btrfs_ok",
            realpath_fn=lambda p: p,
        )
        self.assertEqual(inc.status, CollisionStatus.INCONCLUSIVE)
        self.assertFalse(inc.complete_backing_enumeration)
        with self.assertRaises(SourceDestinationCollisionError):
            require_no_source_destination_collision(
                src_rep,
                "/mnt/btrfs_ok",
                sysfs_root=self.tmp_path / "sys_btrfs_inc",
                proc_mountinfo_path=self.mountinfo,
                stat_fn=lambda p: dev_map[p],
                open_dir_fn=lambda _p, _f: 52,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(0, 41, 801),
                path_stat_fn=lambda _p: _dir_stat(0, 41, 801),
                mount_id_fn=lambda _fd: (72, 0, 41, 801),
                fd_path_fn=lambda _fd: "/mnt/btrfs_ok",
                realpath_fn=lambda p: p,
            )

        # 4. Opaque FS (zfs) & unresolved XFS external logdev -> INCONCLUSIVE
        self._write_mountinfo([
            "73 1 0:42 / /mnt/zfs rw - zfs tank/cases rw",
            "74 1 8:17 / /mnt/xfs_ext rw - xfs /dev/sdb1 rw,logdev=/dev/missing_log",
        ])
        for m_id, m_path, dev_mm in ((73, "/mnt/zfs", (0, 42)), (74, "/mnt/xfs_ext", (8, 17))):
            res = check_source_destination_collision(
                src_rep,
                m_path,
                sysfs_root=self.tmp_path / "sys_btrfs_ok",
                proc_mountinfo_path=self.mountinfo,
                stat_fn=lambda p: dev_map[p] if p in dev_map else (_ for _ in ()).throw(FileNotFoundError(p)),
                open_dir_fn=lambda _p, _f: 53,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd, dm=dev_mm: _dir_stat(dm[0], dm[1], 805),
                path_stat_fn=lambda _p, dm=dev_mm: _dir_stat(dm[0], dm[1], 805),
                mount_id_fn=lambda _fd, mi=m_id, dm=dev_mm: (mi, dm[0], dm[1], 805),
                fd_path_fn=lambda _fd, mp=m_path: mp,
                realpath_fn=lambda p: p,
            )
            self.assertEqual(res.status, CollisionStatus.INCONCLUSIVE)
            self.assertFalse(res.complete_backing_enumeration)

    def test_17_r1_diskseq_unsupported_or_unavailable_to_available_transition(self) -> None:
        base_ioctls = {
            BLKGETSIZE64_IOCTL: 8 * 1024 * 1024,
            BLKSSZGET_IOCTL: 512,
            BLKPBSZGET_IOCTL: 512,
        }
        for init_err, expected_status in (
            (errno.ENOTTY, DiskSeqStatus.UNSUPPORTED),
            (errno.EACCES, DiskSeqStatus.UNAVAILABLE),
        ):
            with self.subTest(init_errno=init_err):
                def _before_ioctl(_fd: int, req: int, ec: int = init_err) -> int:
                    if req == BLKGETDISKSEQ_IOCTL:
                        raise OSError(ec, "missing diskseq")
                    return base_ioctls[req]

                before = capture_source_identity(
                    20,
                    "/dev/sdd",
                    allow_missing_diskseq=True,
                    ioctl_fn=_before_ioctl,
                    fstat_fn=lambda _fd: _blk_stat(8, 48),
                )
                self.assertEqual(before.diskseq_status, expected_status)
                self.assertEqual(before.assurance_level, IdentityAssuranceLevel.DEGRADED_NO_DISKSEQ)

                after_ioctls = {**base_ioctls, BLKGETDISKSEQ_IOCTL: 55}
                ver = verify_source_identity_unchanged(
                    before,
                    20,
                    allow_missing_diskseq=True,
                    ioctl_fn=lambda _fd, req: after_ioctls[req],
                    fstat_fn=lambda _fd: _blk_stat(8, 48),
                )
                # All checkable fields matched, yet diskseq_verified MUST remain False & DEGRADED_NO_DISKSEQ
                self.assertTrue(ver.matched)
                self.assertFalse(ver.diskseq_verified)
                self.assertEqual(ver.assurance_level, IdentityAssuranceLevel.DEGRADED_NO_DISKSEQ)
                self.assertEqual(ver.mismatches, ())

                # Strict require_source_identity_unchanged without opt-in STILL rejects!
                with self.assertRaises(SourceIdentityError):
                    require_source_identity_unchanged(
                        before,
                        20,
                        allow_missing_diskseq=False,
                        ioctl_fn=lambda _fd, req: after_ioctls[req],
                        fstat_fn=lambda _fd: _blk_stat(8, 48),
                    )

    def test_18_r3_r4_literal_posix_backslash_mountpoint_and_swapfile_overlap(self) -> None:
        # Source /dev/sda2 mounted at literal POSIX path /mnt/dir\1 (encoded as \134 in mountinfo & swaps).
        # Replacing '\' with '/' would mis-route /mnt/dir\1/swapfile to '/' (/dev/sdb1) and HIDE the overlap!
        self.sysfs.add_disk("sda", 8, 0)
        self.sysfs.add_partition("sda", "sda2", 8, 2)
        self.sysfs.add_disk("sdb", 8, 16)
        self.sysfs.add_partition("sdb", "sdb1", 8, 17)

        self._write_mountinfo([
            r"10 1 8:17 / / rw,relatime - ext4 /dev/sdb1 rw",
            r"11 10 8:2 / /mnt/dir\1341 ro,relatime - ext4 /dev/sda2 ro",
        ])
        entries = parse_mountinfo(self.mountinfo)
        self.assertEqual(entries[1].mount_point, "/mnt/dir\\1")

        # Direct find_mount_for_path MUST match mount_id=11 (/mnt/dir\1), NOT mount_id=10 (/)
        matched = find_mount_for_path("/mnt/dir\\1/swapfile", entries)
        assert matched is not None
        self.assertEqual(matched.mount_id, 11)
        self.assertEqual(matched.mount_point, "/mnt/dir\\1")

        # Swapfile at /mnt/dir\1/swapfile MUST be detected on sda2 and rejected!
        self.swaps.write_text(
            "Filename\tType\tSize\tUsed\tPriority\n"
            r"/mnt/dir\1341/swapfile	file	1024	0	-2" + "\n",
            encoding="utf-8",
        )
        dev_map = {
            "/dev/sda": _blk_stat(8, 0),
            "/dev/sda2": _blk_stat(8, 2),
            "/dev/sdb1": _blk_stat(8, 17),
        }
        def _stat_fn(p: str) -> SimpleNamespace:
            if p in dev_map:
                return dev_map[p]
            raise FileNotFoundError(errno.ENOENT, "Not accessible", p)

        rep = inspect_device_holders_and_mounts(
            "/dev/sda",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps,
            allow_readonly_mounts=True,
            stat_fn=_stat_fn,
            lstat_fn=_stat_fn,
        )
        self.assertFalse(rep.is_safe_for_acquisition)
        self.assertEqual(len(rep.swap_conflicts), 1)
        self.assertEqual(rep.swap_conflicts[0].backing_mount_point, "/mnt/dir\\1")

        with self.assertRaises(ActiveMountOrSwapError) as ctx:
            require_no_active_mounts_or_swap(
                "/dev/sda",
                sysfs_root=self.sysfs_root,
                proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps,
                allow_readonly_mounts=True,
                stat_fn=_stat_fn,
                lstat_fn=_stat_fn,
            )
        self.assertIn(r"/mnt/dir\1341/swapfile", str(ctx.exception))

    def test_19_r2_r10_r13_missing_malformed_and_dangling_relation_directories(self) -> None:
        self._write_mountinfo(["10 1 8:99 / / rw - ext4 /dev/sdz1 rw"])
        dev_map = {"/dev/sda": _blk_stat(8, 0), "/dev/sda1": _blk_stat(8, 1), "/dev/sdz1": _blk_stat(8, 99)}

        # 1. Missing holders/ on whole disk -> SysfsInspectionError
        s1 = self.tmp_path / "sys_no_holders"
        b1 = _SyntheticSysfs(s1)
        d1 = b1.add_disk("sda", 8, 0)
        shutil.rmtree(d1 / "holders")
        with self.assertRaises(SysfsInspectionError):
            inspect_device_holders_and_mounts(
                "/dev/sda", sysfs_root=s1, proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps, stat_fn=lambda p: dev_map[p],
            )

        # 2. Missing slaves/ on whole disk -> SysfsInspectionError
        s2 = self.tmp_path / "sys_no_slaves"
        b2 = _SyntheticSysfs(s2)
        d2 = b2.add_disk("sda", 8, 0)
        shutil.rmtree(d2 / "slaves")
        with self.assertRaises(SysfsInspectionError):
            inspect_device_holders_and_mounts(
                "/dev/sda", sysfs_root=s2, proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps, stat_fn=lambda p: dev_map[p],
            )

        # 3. Missing holders/ on partition -> SysfsInspectionError
        s3 = self.tmp_path / "sys_part_no_holders"
        b3 = _SyntheticSysfs(s3)
        b3.add_disk("sda", 8, 0)
        p3 = b3.add_partition("sda", "sda1", 8, 1)
        shutil.rmtree(p3 / "holders")
        with self.assertRaises(SysfsInspectionError):
            inspect_device_holders_and_mounts(
                "/dev/sda1", sysfs_root=s3, proc_mountinfo_path=self.mountinfo,
                proc_swaps_path=self.swaps, stat_fn=lambda p: dev_map[p],
            )

        # 4. Partition legitimately omitting slaves/ (ENOENT, matching Linux kernel sysfs) -> succeeds
        s4 = self.tmp_path / "sys_part_no_slaves_ok"
        b4 = _SyntheticSysfs(s4)
        b4.add_disk("sda", 8, 0)
        p4 = b4.add_partition("sda", "sda1", 8, 1)
        shutil.rmtree(p4 / "slaves")
        rep_ok = inspect_device_holders_and_mounts(
            "/dev/sda1", sysfs_root=s4, proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps, stat_fn=lambda p: dev_map[p],
        )
        self.assertTrue(rep_ok.is_safe_for_acquisition)

        # 4b. PermissionError / EIO while inspecting partition sda1's slaves/ MUST fail closed
        #     (never mistaken for genuine ENOENT absence!)
        real_lstat = os.lstat
        for err_cls, err_no, err_msg in (
            (PermissionError, errno.EACCES, "Permission denied"),
            (OSError, errno.EIO, "Input/output error"),
        ):
            with self.subTest(partition_slaves_errno=err_no):
                def _failing_lstat(path, *args, _cls=err_cls, _eno=err_no, _msg=err_msg, **kwargs):
                    p_str = os.fspath(path)
                    if p_str.endswith(os.path.join("sda1", "slaves")):
                        raise _cls(_eno, _msg, p_str)
                    return real_lstat(path, *args, **kwargs)

                with mock.patch("vestara.evidence.source_safety.os.lstat", side_effect=_failing_lstat):
                    with self.assertRaises(SysfsInspectionError) as ctx_perm:
                        inspect_device_holders_and_mounts(
                            "/dev/sda1", sysfs_root=s4, proc_mountinfo_path=self.mountinfo,
                            proc_swaps_path=self.swaps, stat_fn=lambda p: dev_map[p],
                        )
                self.assertIn("slaves", str(ctx_perm.exception))

        # 5. Non-directory regular file in place of holders/ or slaves/ -> SysfsInspectionError
        for rel_name in ("holders", "slaves"):
            s5 = self.tmp_path / f"sys_file_{rel_name}"
            b5 = _SyntheticSysfs(s5)
            d5 = b5.add_disk("sda", 8, 0)
            shutil.rmtree(d5 / rel_name)
            (d5 / rel_name).write_text("not_a_dir\n", encoding="utf-8")
            with self.assertRaises(SysfsInspectionError):
                inspect_device_holders_and_mounts(
                    "/dev/sda", sysfs_root=s5, proc_mountinfo_path=self.mountinfo,
                    proc_swaps_path=self.swaps, stat_fn=lambda p: dev_map[p],
                )

        # 6. Dangling relation-directory symlink (when symlinks supported; always runs on Linux)
        s6 = self.tmp_path / "sys_dangling_holders"
        b6 = _SyntheticSysfs(s6)
        d6 = b6.add_disk("sda", 8, 0)
        shutil.rmtree(d6 / "holders")
        try:
            os.symlink(str(s6 / "nonexistent_target"), d6 / "holders")
            can_sym = True
        except OSError:
            can_sym = False
        if can_sym:
            with self.assertRaises(SysfsInspectionError):
                inspect_device_holders_and_mounts(
                    "/dev/sda", sysfs_root=s6, proc_mountinfo_path=self.mountinfo,
                    proc_swaps_path=self.swaps, stat_fn=lambda p: dev_map[p],
                )

    def test_20_r15_btrfs_fail_closed_uuid_uniqueness_and_incomplete_known_collision(self) -> None:
        def _make_base_sys(name: str) -> tuple[Path, _SyntheticSysfs]:
            r = self.tmp_path / name
            s = _SyntheticSysfs(r)
            s.add_disk("sda", 8, 0)
            s.add_partition("sda", "sda2", 8, 2)
            s.add_disk("sdb", 8, 16)
            s.add_partition("sdb", "sdb1", 8, 17)
            s.add_disk("sdc", 8, 32)
            s.add_partition("sdc", "sdc1", 8, 33)
            return r, s

        dev_map = {
            "/dev/sda": _blk_stat(8, 0),
            "/dev/sda2": _blk_stat(8, 2),
            "/dev/sdb1": _blk_stat(8, 17),
            "/dev/sdc1": _blk_stat(8, 33),
        }
        self._write_mountinfo(["70 1 8:17 / / rw - ext4 /dev/sdb1 rw"])
        r0, _ = _make_base_sys("sys_src0")
        src_rep = inspect_device_holders_and_mounts(
            "/dev/sda", sysfs_root=r0, proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps, stat_fn=lambda p: dev_map[p],
        )

        self._write_mountinfo(["72 1 0:41 / /mnt/btrfs rw - btrfs /dev/sdb1 rw"])

        def _check(sys_root: Path):
            return check_source_destination_collision(
                src_rep,
                "/mnt/btrfs",
                sysfs_root=sys_root,
                proc_mountinfo_path=self.mountinfo,
                stat_fn=lambda p: dev_map[p],
                open_dir_fn=lambda _p, _f: 55,
                close_dir_fn=lambda _fd: None,
                fstat_fn=lambda _fd: _dir_stat(0, 41, 801),
                path_stat_fn=lambda _p: _dir_stat(0, 41, 801),
                mount_id_fn=lambda _fd: (72, 0, 41, 801),
                fd_path_fn=lambda _fd: "/mnt/btrfs",
                realpath_fn=lambda p: p,
            )

        # 1. Accessible matching UUID-A + candidate UUID-B missing devices/ -> INCONCLUSIVE
        r1, s1 = _make_base_sys("sys_btrfs_missing_cand")
        s1.add_btrfs_fs("aaaa-1111", ["sdb1", "sdc1"])
        (r1 / "fs" / "btrfs" / "bbbb-2222").mkdir(parents=True)  # missing devices/
        res1 = _check(r1)
        self.assertEqual(res1.status, CollisionStatus.INCONCLUSIVE)
        self.assertFalse(res1.complete_backing_enumeration)

        # 2. Accessible matching UUID-A + candidate UUID-B with unresolved member -> INCONCLUSIVE
        r2, s2 = _make_base_sys("sys_btrfs_unres_cand")
        s2.add_btrfs_fs("aaaa-1111", ["sdb1", "sdc1"])
        s2.add_btrfs_fs("bbbb-2222", ["ghost_dev"])
        res2 = _check(r2)
        self.assertEqual(res2.status, CollisionStatus.INCONCLUSIVE)
        self.assertFalse(res2.complete_backing_enumeration)

        # 3. Duplicate matching UUIDs both referencing sdb1 -> INCONCLUSIVE
        r3, s3 = _make_base_sys("sys_btrfs_dup_uuid")
        s3.add_btrfs_fs("aaaa-1111", ["sdb1", "sdc1"])
        s3.add_btrfs_fs("bbbb-2222", ["sdb1"])
        res3 = _check(r3)
        self.assertEqual(res3.status, CollisionStatus.INCONCLUSIVE)
        self.assertFalse(res3.complete_backing_enumeration)

        # 4. Incomplete btrfs enumeration that ALSO reveals known source overlap (sda2) -> COLLISION (NOT INCONCLUSIVE!)
        r4, s4 = _make_base_sys("sys_btrfs_inc_with_overlap")
        s4.add_btrfs_fs("aaaa-1111", ["sdb1", "sda2", "missing_third_member"])
        res4 = _check(r4)
        self.assertEqual(res4.status, CollisionStatus.COLLISION)
        self.assertFalse(res4.complete_backing_enumeration)
        self.assertIn(("sda2", 8, 2), res4.overlapping_devices)

    def test_21_r15_external_logdev_rtdev_journal_dev_and_journal_path_ok_and_collision(self) -> None:
        self.sysfs.add_disk("sda", 8, 0)
        self.sysfs.add_partition("sda", "sda2", 8, 2)
        self.sysfs.add_disk("sdb", 8, 16)
        self.sysfs.add_partition("sdb", "sdb1", 8, 17)
        self.sysfs.add_disk("sdc", 8, 32)
        self.sysfs.add_partition("sdc", "sdc1", 8, 33)
        self.sysfs.add_partition("sdc", "sdc2", 8, 34)
        self.sysfs.add_partition("sdc", "sdc3", 8, 35)
        self.sysfs.add_partition("sdc", "sdc4", 8, 36)

        dev_map = {
            "/dev/sda": _blk_stat(8, 0),
            "/dev/sda2": _blk_stat(8, 2),
            "/dev/sdb1": _blk_stat(8, 17),
            "/dev/sdc1": _blk_stat(8, 33),
            "/dev/sdc2": _blk_stat(8, 34),
            "/dev/sdc3": _blk_stat(8, 35),
            "/dev/sdc4": _blk_stat(8, 36),
        }
        self._write_mountinfo(["80 1 8:17 / / rw - ext4 /dev/sdb1 rw"])
        src_rep = inspect_device_holders_and_mounts(
            "/dev/sda",
            sysfs_root=self.sysfs_root,
            proc_mountinfo_path=self.mountinfo,
            proc_swaps_path=self.swaps,
            stat_fn=lambda p: dev_map[p],
        )

        sdc4_dev_hex = hex(encode_dev_major_minor(8, 36))
        sda2_dev_hex = hex(encode_dev_major_minor(8, 2))

        # Successful resolution (unrelated external devices on sdc) -> NO_COLLISION & complete
        ok_cases = [
            ("logdev", "xfs", f"rw,logdev=/dev/sdc1", ("sdc1", 8, 33)),
            ("rtdev", "xfs", f"rw,rtdev=/dev/sdc2", ("sdc2", 8, 34)),
            ("journal_path", "ext4", f"rw,journal_path=/dev/sdc3", ("sdc3", 8, 35)),
            ("journal_dev", "ext4", f"rw,journal_dev={sdc4_dev_hex}", ("sdc4", 8, 36)),
        ]
        for label, fs_type, super_opts, expected_ext in ok_cases:
            with self.subTest(mode="no_collision", opt=label):
                self._write_mountinfo([f"81 1 8:17 / /mnt/ext_ok rw - {fs_type} /dev/sdb1 {super_opts}"])
                res = require_no_source_destination_collision(
                    src_rep,
                    "/mnt/ext_ok",
                    sysfs_root=self.sysfs_root,
                    proc_mountinfo_path=self.mountinfo,
                    stat_fn=lambda p: dev_map[p],
                    open_dir_fn=lambda _p, _f: 60,
                    close_dir_fn=lambda _fd: None,
                    fstat_fn=lambda _fd: _dir_stat(8, 17, 900),
                    path_stat_fn=lambda _p: _dir_stat(8, 17, 900),
                    mount_id_fn=lambda _fd: (81, 8, 17, 900),
                    fd_path_fn=lambda _fd: "/mnt/ext_ok",
                    realpath_fn=lambda p: p,
                )
                self.assertEqual(res.status, CollisionStatus.NO_COLLISION)
                self.assertTrue(res.complete_backing_enumeration)
                self.assertIn(expected_ext, res.destination_backing_devices)

        # Collision detection (external device resides on source disk sda2!) -> COLLISION
        hit_cases = [
            ("logdev", "xfs", "rw,logdev=/dev/sda2"),
            ("rtdev", "xfs", "rw,rtdev=/dev/sda2"),
            ("journal_path", "ext4", "rw,journal_path=/dev/sda2"),
            ("journal_dev", "ext4", f"rw,journal_dev={sda2_dev_hex}"),
        ]
        for label, fs_type, super_opts in hit_cases:
            with self.subTest(mode="collision", opt=label):
                self._write_mountinfo([f"82 1 8:17 / /mnt/ext_hit rw - {fs_type} /dev/sdb1 {super_opts}"])
                res = check_source_destination_collision(
                    src_rep,
                    "/mnt/ext_hit",
                    sysfs_root=self.sysfs_root,
                    proc_mountinfo_path=self.mountinfo,
                    stat_fn=lambda p: dev_map[p],
                    open_dir_fn=lambda _p, _f: 61,
                    close_dir_fn=lambda _fd: None,
                    fstat_fn=lambda _fd: _dir_stat(8, 17, 901),
                    path_stat_fn=lambda _p: _dir_stat(8, 17, 901),
                    mount_id_fn=lambda _fd: (82, 8, 17, 901),
                    fd_path_fn=lambda _fd: "/mnt/ext_hit",
                    realpath_fn=lambda p: p,
                )
                self.assertEqual(res.status, CollisionStatus.COLLISION)
                self.assertIn(("sda2", 8, 2), res.overlapping_devices)
                with self.assertRaises(SourceDestinationCollisionError):
                    require_no_source_destination_collision(
                        src_rep,
                        "/mnt/ext_hit",
                        sysfs_root=self.sysfs_root,
                        proc_mountinfo_path=self.mountinfo,
                        stat_fn=lambda p: dev_map[p],
                        open_dir_fn=lambda _p, _f: 61,
                        close_dir_fn=lambda _fd: None,
                        fstat_fn=lambda _fd: _dir_stat(8, 17, 901),
                        path_stat_fn=lambda _p: _dir_stat(8, 17, 901),
                        mount_id_fn=lambda _fd: (82, 8, 17, 901),
                        fd_path_fn=lambda _fd: "/mnt/ext_hit",
                        realpath_fn=lambda p: p,
                    )


class TestLinuxNativeUnprivilegedIntegration(unittest.TestCase):
    """Unprivileged native Linux procfs/sysfs/statx(STATX_MNT_ID) integration tests (R9)."""

    @unittest.skipUnless(sys.platform == "linux", "Linux procfs/sysfs/statx integration test")
    def test_16_linux_live_mountinfo_statx_and_regular_file_diskseq_enotty(self) -> None:
        # 1. Live /proc/self/mountinfo parses cleanly and locates root '/'
        entries = parse_mountinfo(Path("/proc/self/mountinfo"))
        root_mount = find_mount_for_path("/", entries)
        self.assertIsNotNone(root_mount)
        assert root_mount is not None

        # 2. Live descriptor-anchored inspection via real kernel statx(STATX_MNT_ID) on a temp dir
        with tempfile.TemporaryDirectory() as td:
            anchored = inspect_anchored_destination_dir(td, capture_statvfs=True)
            self.assertGreaterEqual(anchored.mount_id, 0)
            self.assertEqual(anchored.mount.mount_id, anchored.mount_id)
            self.assertIsNotNone(anchored.statvfs_result)

            # 3. Live regular file triggers real kernel fcntl.ioctl(BLKGETDISKSEQ) -> ENOTTY UNSUPPORTED
            reg_file = Path(td) / "probe.bin"
            reg_file.write_bytes(b"VESTARA_PHASE3B_PROBE" * 64)
            fd = os.open(str(reg_file), os.O_RDONLY | os.O_CLOEXEC)
            try:
                snap = capture_source_identity(fd, reg_file, require_block_device=False)
                self.assertFalse(snap.is_block_device)
                self.assertEqual(snap.diskseq_status, DiskSeqStatus.UNSUPPORTED)
                self.assertEqual(snap.diskseq_errno, errno.ENOTTY)
                self.assertEqual(snap.geometry_status, GeometryStatus.REGULAR_FILE)
                self.assertIsNone(snap.logical_sector_size)
                self.assertEqual(snap.assurance_level, IdentityAssuranceLevel.REGULAR_FILE_IDENTITY)
            finally:
                os.close(fd)

        # 4. If root '/' is backed by a standard block device (/dev/...), live topology MUST reject it as mounted RW
        if root_mount.major != 0 and root_mount.mount_source.startswith("/dev/"):
            with self.assertRaises(ActiveMountOrSwapError):
                require_no_active_mounts_or_swap(root_mount.mount_source)


def verify_privileged_loop_device(loop_dev_path: str) -> dict[str, object]:
    """Explicitly invoked privileged Debian 13 loop-device verification (R9).

    Fails loudly (never skips) if real kernel block ioctls (`BLKGETDISKSEQ`, `BLKGETSIZE64`,
    `BLKSSZGET`, `BLKPBSZGET`) or live `/sys/block/loopN` inspection do not succeed.
    """
    if sys.platform != "linux":
        raise RuntimeError("verify_privileged_loop_device requires Linux")
    fd = os.open(loop_dev_path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        before = capture_source_identity(fd, loop_dev_path, require_block_device=True)
        assert before.is_block_device is True
        assert before.diskseq_status == DiskSeqStatus.AVAILABLE and before.diskseq is not None and before.diskseq >= 1
        assert before.size_bytes > 0
        assert before.logical_sector_size is not None and before.logical_sector_size >= 512
        assert before.assurance_level == IdentityAssuranceLevel.FULL_BLOCK_IDENTITY

        fd_ver = require_source_identity_unchanged(before, fd)
        assert fd_ver.matched is True and fd_ver.diskseq_verified is True

        path_ver = require_source_path_identity_unchanged(before, loop_dev_path)
        assert path_ver.matched is True and path_ver.diskseq_verified is True
    finally:
        os.close(fd)

    holder_report = require_no_active_mounts_or_swap(loop_dev_path)
    assert holder_report.is_safe_for_acquisition is True

    return {
        "loop_dev_path": loop_dev_path,
        "identity": before.to_dict(),
        "fd_verification_matched": fd_ver.matched,
        "fd_diskseq_verified": fd_ver.diskseq_verified,
        "path_verification_matched": path_ver.matched,
        "path_diskseq_verified": path_ver.diskseq_verified,
        "holder_report_safe": holder_report.is_safe_for_acquisition,
        "target_kname": holder_report.target_kname,
    }


if __name__ == "__main__":
    unittest.main()
