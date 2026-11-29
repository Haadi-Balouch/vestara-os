# SPDX-License-Identifier: GPL-3.0-or-later
"""Phase 5 unit tests for Debian packaging metadata, live-build lists, and doctor.py diagnostics."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest

import vestara
from vestara.case.db import EvidenceRecord
from vestara.diagnostics.doctor import (
    DEFAULT_LAUNCHER_NAME,
    DEFAULT_SHIM_NAME,
    run_system_diagnostics,
)
from vestara.evidence.commit_recovery import CommitOutcome, CommitResult
from vestara.evidence.e01_acquire import E01AcquisitionResult
from vestara.evidence.ewf_hashing import ReadableExtentsV1Result
from vestara.evidence.ewf_verify_snapshot import (
    ISOLATION_MODE_PRIVILEGED,
    IsolatedVerificationResult,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _make_elf_bytes(tag: bytes) -> bytes:
    return b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + tag


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestPhase5PackagingInvariants(unittest.TestCase):
    """Static verification of authorized Phase 5 Debian packaging and live-build contracts."""

    def test_01_version_parity_between_python_and_debian_changelog(self) -> None:
        self.assertEqual(vestara.__version__, "0.2.0")
        changelog = (REPO_ROOT / "packaging" / "debian" / "changelog").read_text(encoding="utf-8")
        first_line = changelog.splitlines()[0]
        match = re.match(r"^vestara-tools \(([^)]+)\) trixie; urgency=\w+$", first_line)
        self.assertIsNotNone(match, f"Unexpected changelog header: {first_line!r}")
        assert match is not None
        deb_ver = match.group(1)
        upstream_ver = deb_ver.split("-", 1)[0]
        self.assertEqual(upstream_ver, vestara.__version__)

    def test_02_debian_control_audited_dependencies_and_exclusions(self) -> None:
        control = (REPO_ROOT / "packaging" / "debian" / "control").read_text(encoding="utf-8")
        self.assertIn("Source: vestara-tools", control)
        self.assertIn("Package: vestara-tools", control)
        self.assertIn("Architecture: amd64", control)
        self.assertIn("debhelper-compat (= 13)", control)
        self.assertIn("Rules-Requires-Root: no", control)

        # Split Build-Depends vs Package stanza so Build-Depends vs Depends are checked accurately.
        src_stanza, pkg_stanza = control.split("\nPackage: vestara-tools\n", 1)
        for bd in ("gcc", "libc6-dev", "binutils", "libewf-dev", "python3"):
            self.assertIn(bd, src_stanza)

        for req_dep in (
            "${shlibs:Depends}",
            "python3 (>= 3.11)",
            "python3-cryptography",
            "python3-yaml",
            "libewf2 (>= 20140816-1)",
            "ewf-tools",
            "fuse3",
            "openssh-client",
        ):
            self.assertIn(req_dep, pkg_stanza)

        for rec in ("dmsetup", "sleuthkit", "sqlite3"):
            self.assertIn(rec, pkg_stanza)

        for forbidden in ("libewf-dev", "python3-rich", "python3-jinja2", "gcc", "libc6-dev", "make"):
            self.assertIsNone(
                re.search(rf"\b{re.escape(forbidden)}\b", pkg_stanza),
                f"Forbidden package {forbidden!r} found in vestara-tools binary stanza",
            )

    def test_03_debian_rules_lifecycle_gates_and_tabs(self) -> None:
        rules_raw = (REPO_ROOT / "packaging" / "debian" / "rules").read_bytes()
        self.assertNotIn(b"\r\n", rules_raw, "packaging/debian/rules must use strict LF")
        rules = rules_raw.decode("utf-8")

        for required_snippet in (
            "override_dh_auto_build:",
            "vestara.evidence._native.build_shim",
            "vestara.evidence._native.build_sandbox_launcher",
            "#!/usr/bin/python3 -I",
            "is_relative_to",
            "vestara.pth",
            "override_dh_strip:",
            "verify_compiled_shim",
            "verify_compiled_launcher",
            "native-artifacts.json",
            "INTEGRITY_REFERENCE_NOT_INDEPENDENT_TRUST_ANCHOR",
            "override_dh_fixperms:",
            "chmod 0555",
        ):
            self.assertIn(required_snippet, rules)

        # Verify recipe lines use genuine leading TAB characters.
        self.assertIn("\n\tdh $@\n", rules)
        self.assertIn("\n\tdh_strip\n", rules)
        self.assertIn("\n\tdh_fixperms\n", rules)

    def test_04_postinst_and_prerm_non_destructive_legacy_policy(self) -> None:
        postinst = (REPO_ROOT / "packaging" / "debian" / "postinst").read_text(encoding="utf-8")
        prerm = (REPO_ROOT / "packaging" / "debian" / "prerm").read_text(encoding="utf-8")

        self.assertIn("py3compile", postinst)
        self.assertIn("/usr/share/vestara/python", postinst)
        self.assertIn("-type l", postinst)
        self.assertIn("/usr/local/bin/vestara", postinst)
        self.assertIn("/usr/lib/python3/dist-packages/vestara", postinst)
        # Must warn only; must never execute rm on user-managed legacy paths.
        for line in postinst.splitlines():
            stripped = line.strip()
            if stripped.startswith(("rm ", "unlink ")):
                self.fail(f"postinst must not delete files: {line!r}")

        self.assertIn("py3clean", prerm)
        self.assertIn("/usr/share/vestara/python", prerm)

    def test_05_live_build_forensics_package_list_invariants(self) -> None:
        pkg_list_path = (
            REPO_ROOT / "live-build" / "config" / "package-lists" / "vestara-forensics.list.chroot"
        )
        pkgs = {
            ln.strip()
            for ln in pkg_list_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        }
        for req in (
            "libewf2",
            "ewf-tools",
            "fuse3",
            "dmsetup",
            "sleuthkit",
            "python3",
            "python3-cryptography",
            "python3-yaml",
        ):
            self.assertIn(req, pkgs)
        for forbidden in ("libewf-dev", "gcc", "libc6-dev", "make", "python3-jinja2", "python3-rich"):
            self.assertNotIn(forbidden, pkgs)

    def test_06_live_build_base_package_list_includes_user_setup(self) -> None:
        base_list_path = (
            REPO_ROOT / "live-build" / "config" / "package-lists" / "vestara-base.list.chroot"
        )
        lines = [
            ln.strip()
            for ln in base_list_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertIn("live-config", lines)
        self.assertIn("live-config-systemd", lines)
        self.assertIn(
            "user-setup",
            lines,
            "user-setup must be explicitly listed because --apt-recommends false skips live-config Recommends",
        )
        self.assertEqual(
            lines.index("user-setup"),
            lines.index("live-config-systemd") + 1,
            "user-setup must appear immediately after live-config-systemd",
        )


class TestPhase5DoctorDiagnostics(unittest.TestCase):
    """Read-only diagnostics coverage for native artifacts, isolated Python tree, and FUSE tools."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vestara_p5_doctor_")
        self.root = Path(self._tmp.name)

        self.sysfs = self.root / "sys"
        (self.sysfs / "block" / "sda").mkdir(parents=True)
        (self.sysfs / "block" / "sda" / "ro").write_text("1\n", encoding="utf-8")
        (self.sysfs / "block" / "sda" / "vestara_protected").write_text("1\n", encoding="utf-8")

        self.proc = self.root / "proc"
        self.proc.mkdir()
        (self.proc / "swaps").write_text("Filename\tType\tSize\tUsed\tPriority\n", encoding="utf-8")

        self.udev = self.root / "99-vestara.rules"
        self.udev.write_text("# rules\n", encoding="utf-8")

        self.native_dir = self.root / "usr_lib_vestara"
        self.native_dir.mkdir()
        self.shim_bytes = _make_elf_bytes(b"SHIM_PAYLOAD_V020")
        self.launcher_bytes = _make_elf_bytes(b"LAUNCHER_PAYLOAD_V020")
        self.shim_path = self.native_dir / DEFAULT_SHIM_NAME
        self.launcher_path = self.native_dir / DEFAULT_LAUNCHER_NAME
        self.shim_path.write_bytes(self.shim_bytes)
        self.launcher_path.write_bytes(self.launcher_bytes)
        if os.name == "posix":
            os.chmod(self.shim_path, 0o555)
            os.chmod(self.launcher_path, 0o555)

        self.manifest_path = self.root / "native-artifacts.json"
        self._write_valid_manifest(self.shim_bytes, self.launcher_bytes)

        self.py_root = self.root / "isolated_python"
        worker = self.py_root / "vestara" / "evidence" / "ewf_verify_worker.py"
        worker.parent.mkdir(parents=True)
        worker.write_text("# worker\n", encoding="utf-8")
        if os.name == "posix":
            for p in (
                self.py_root,
                self.py_root / "vestara",
                self.py_root / "vestara" / "evidence",
            ):
                os.chmod(p, 0o755)
            os.chmod(worker, 0o644)

        self.bin_dir = self.root / "fake_bin"
        self.bin_dir.mkdir()
        self.fake_tools: dict[str, str] = {}
        for tool in ("ewfverify", "ewfinfo", "ewfmount", "fusermount3", "dmsetup"):
            tp = self.bin_dir / tool
            tp.write_text("#!/bin/sh\n", encoding="utf-8")
            self.fake_tools[tool] = str(tp)
        fm = self.bin_dir / "fusermount"
        if os.name == "posix":
            os.symlink("fusermount3", fm)
        else:
            fm.write_text("#!/bin/sh\n", encoding="utf-8")
        self.fake_tools["fusermount"] = str(fm)

    def tearDown(self) -> None:
        if os.name == "posix":
            for p in (self.shim_path, self.launcher_path):
                if p.exists() and not p.is_symlink():
                    try:
                        os.chmod(p, 0o644)
                    except OSError:
                        pass
        self._tmp.cleanup()

    def _write_valid_manifest(self, shim_data: bytes, launcher_data: bytes) -> None:
        manifest = {
            "schema_version": 1,
            "package_name": "vestara-tools",
            "package_version": "0.2.0-1",
            "build_timestamp_utc": "2026-11-28T08:00:00Z",
            "trust_qualification": "INTEGRITY_REFERENCE_NOT_INDEPENDENT_TRUST_ANCHOR",
            "libewf2_dpkg_version": "20140816-1+b1",
            "libewf_dev_dpkg_version": "20140816-1+b1",
            "artifacts": {
                DEFAULT_SHIM_NAME: {
                    "installed_path": "/usr/lib/vestara/libvestara_ewf_shim.so",
                    "sha256": _sha256_bytes(shim_data),
                    "size_bytes": len(shim_data),
                    "expected_mode": "0o555",
                },
                DEFAULT_LAUNCHER_NAME: {
                    "installed_path": "/usr/lib/vestara/vestara_ewf_sandbox_launcher",
                    "sha256": _sha256_bytes(launcher_data),
                    "size_bytes": len(launcher_data),
                    "expected_mode": "0o555",
                },
            },
        }
        self.manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    def _run_diag(
        self,
        *,
        tools: dict[str, str] | None = None,
        legacy_bin: Path | None = None,
        legacy_pkg: Path | None = None,
    ):
        tool_map = self.fake_tools if tools is None else tools
        return run_system_diagnostics(
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            udev_rules_path=self.udev,
            native_dir=self.native_dir,
            manifest_path=self.manifest_path,
            python_src_root=self.py_root,
            legacy_bin_path=legacy_bin or (self.root / "no_legacy_bin"),
            legacy_dist_pkg_path=legacy_pkg or (self.root / "no_legacy_pkg"),
            which_fn=lambda name: tool_map.get(name),
            require_root_owner=False,
        )

    def test_01_healthy_staged_native_artifacts_and_tools(self) -> None:
        diag = self._run_diag()
        data = diag.to_dict()

        self.assertTrue(diag.native_manifest_present)
        self.assertTrue(diag.native_manifest_valid)
        self.assertEqual(
            diag.native_manifest_trust_qualification,
            "INTEGRITY_REFERENCE_NOT_INDEPENDENT_TRUST_ANCHOR",
        )
        self.assertTrue(diag.native_shim_status["ok"])
        self.assertTrue(diag.native_shim_status["manifest_sha256_match"])
        self.assertTrue(diag.native_launcher_status["ok"])
        self.assertTrue(diag.native_launcher_status["manifest_sha256_match"])
        self.assertTrue(diag.python_src_isolated_ok)
        self.assertEqual(diag.legacy_shadow_paths, [])
        self.assertTrue(diag.ewf_tools["fusermount"]["found"])
        self.assertTrue(diag.ewf_tools["fusermount3"]["found"])
        if os.name == "posix":
            self.assertTrue(diag.ewf_tools["fusermount"]["is_symlink"])
            self.assertEqual(diag.ewf_tools["fusermount"]["symlink_target"], "fusermount3")
        self.assertEqual(diag.e01_runtime_ready, diag.production_crypto_available)
        self.assertIn("e01_runtime_ready", data)

    def test_02_tampered_single_byte_in_shim_detected(self) -> None:
        if os.name == "posix":
            os.chmod(self.shim_path, 0o644)
        tampered = bytearray(self.shim_bytes)
        tampered[-1] ^= 0x01
        self.shim_path.write_bytes(bytes(tampered))
        if os.name == "posix":
            os.chmod(self.shim_path, 0o555)

        diag = self._run_diag()
        self.assertFalse(diag.native_shim_status["ok"])
        self.assertFalse(diag.native_shim_status["manifest_sha256_match"])
        self.assertFalse(diag.e01_runtime_ready)
        self.assertTrue(any("SHA-256 mismatch" in w for w in diag.warnings))

    def test_03_non_elf_binary_and_missing_launcher_detected(self) -> None:
        if os.name == "posix":
            os.chmod(self.shim_path, 0o644)
            os.chmod(self.launcher_path, 0o644)
        self.shim_path.write_bytes(b"NOT_AN_ELF_FILE")
        self._write_valid_manifest(b"NOT_AN_ELF_FILE", self.launcher_bytes)
        if os.name == "posix":
            os.chmod(self.shim_path, 0o555)
        self.launcher_path.unlink()

        diag = self._run_diag()
        self.assertFalse(diag.native_shim_status["elf_magic_ok"])
        self.assertFalse(diag.native_shim_status["ok"])
        self.assertFalse(diag.native_launcher_status["exists"])
        self.assertFalse(diag.native_launcher_status["ok"])
        self.assertFalse(diag.e01_runtime_ready)

    def test_04_malformed_manifest_flagged(self) -> None:
        self.manifest_path.write_text("{not valid json", encoding="utf-8")
        diag = self._run_diag()
        self.assertTrue(diag.native_manifest_present)
        self.assertFalse(diag.native_manifest_valid)
        self.assertFalse(diag.e01_runtime_ready)
        self.assertTrue(any("manifest invalid" in w.lower() for w in diag.warnings))

    def test_05_missing_fusermount_and_fusermount3_flagged(self) -> None:
        reduced = {k: v for k, v in self.fake_tools.items() if k not in ("fusermount", "fusermount3")}
        diag = self._run_diag(tools=reduced)
        self.assertFalse(diag.ewf_tools["fusermount"]["found"])
        self.assertFalse(diag.ewf_tools["fusermount3"]["found"])
        self.assertFalse(diag.e01_runtime_ready)
        self.assertTrue(any("fusermount" in w for w in diag.warnings))

    def test_06_legacy_shadow_paths_reported_without_deletion(self) -> None:
        legacy_bin = self.root / "legacy_vestara_bin"
        legacy_pkg = self.root / "legacy_dist_vestara"
        legacy_bin.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        legacy_pkg.mkdir()
        (legacy_pkg / "__init__.py").write_text("# legacy\n", encoding="utf-8")

        diag = self._run_diag(legacy_bin=legacy_bin, legacy_pkg=legacy_pkg)
        self.assertEqual(len(diag.legacy_shadow_paths), 2)
        self.assertTrue(legacy_bin.exists(), "doctor must never delete legacy binaries")
        self.assertTrue(legacy_pkg.is_dir(), "doctor must never delete legacy packages")

    @unittest.skipUnless(os.name == "posix", "POSIX permission and symlink enforcement test")
    def test_07_posix_writable_binary_and_python_symlink_rejected(self) -> None:
        os.chmod(self.shim_path, 0o755)
        diag_writable = self._run_diag()
        self.assertFalse(diag_writable.native_shim_status["non_writable"])
        self.assertFalse(diag_writable.native_shim_status["ok"])
        self.assertFalse(diag_writable.e01_runtime_ready)
        os.chmod(self.shim_path, 0o555)

        link_path = self.py_root / "vestara" / "rogue_link.py"
        os.symlink("/etc/passwd", link_path)
        try:
            diag_link = self._run_diag()
            self.assertFalse(diag_link.python_src_isolated_ok)
            self.assertFalse(diag_link.e01_runtime_ready)
            self.assertTrue(any("symlink" in i.lower() for i in diag_link.python_src_issues))
        finally:
            link_path.unlink()

        # Confirm diagnostic call did not alter staged native artifact modes or contents.
        self.assertEqual(stat.S_IMODE(os.lstat(self.shim_path).st_mode), 0o555)
        self.assertEqual(self.shim_path.read_bytes(), self.shim_bytes)


class TestE01AcquisitionResultSerialization(unittest.TestCase):
    """Regression tests for E01AcquisitionResult.to_dict() CommitResult warning serialization."""

    def _build_result(self, *, wal_checkpoint_warning: str | None) -> E01AcquisitionResult:
        ev = EvidenceRecord(
            evidence_id="EV-SER-01",
            label="serialization-test",
            source_path="/dev/loop0",
            image_path="evidence/EV-SER-01.e01",
            size_bytes=4096,
            sha256="a" * 64,
            blake2b="b" * 64,
            acquisition_mode="offline",
            protection_state="KERNEL_EVIDENCE_LOCKED_RO",
            acquired_at="2026-11-28T08:00:00Z",
            verified_at="2026-11-28T08:00:00Z",
            verification_status="VERIFIED_AT_ACQUISITION",
        )
        commit_res = CommitResult(
            evidence_id="EV-SER-01",
            outcome=CommitOutcome.COMMITTED,
            reason="Committed cleanly",
            commit_intent_relpath="evidence/EV-SER-01.e01.COMMIT_INTENT.json",
            wal_checkpoint_warning=wal_checkpoint_warning,
        )
        v1 = ReadableExtentsV1Result(
            readable_extents_sha256="c" * 64,
            media_size_bytes=4096,
            logical_bytes_consumed=4096,
            readable_bytes_hashed=4096,
            expected_readable_bytes=4096,
            extent_count=1,
        )
        step11 = IsolatedVerificationResult(
            evidence_id="EV-SER-01",
            isolation_mode=ISOLATION_MODE_PRIVILEGED,
            production_grade_immutability=True,
            snapshot_authenticated_pre_parse=True,
            post_parse_snapshot_rehash_performed=False,
            post_parse_snapshot_rehash_matched=None,
            concurrent_evidence_mutation_detected=False,
            concurrent_mutation_flag=None,
            concurrent_mutation_details=(),
            segment_filenames=("EV-SER-01.E01",),
            media_size_bytes=4096,
            total_bytes_read=4096,
            bytes_per_sector=512,
            sectors_per_chunk=64,
            max_segment_bytes=1572864000,
            ewf_format=6,
            compression_level=1,
            compression_flags=0,
            stored_md5_hex="d" * 32,
            stored_sha1_hex="e" * 40,
            computed_acquired_sha256="a" * 64,
            computed_acquired_blake2b="b" * 64,
            computed_md5_hex="d" * 32,
            computed_sha1_hex="e" * 40,
            bad_sector_ranges=(),
            readable_extents_v1=v1,
            headers={},
            libewf_version="20140816",
            worker_security_attestation={"pid": 1, "seccomp_tsync_enforced": True},
            stderr_preview="",
        )
        return E01AcquisitionResult(
            evidence_record=ev,
            commit_result=commit_res,
            step11_verification=step11,
            source_identity_verification=None,  # type: ignore[arg-type]
            capacity_check=None,  # type: ignore[arg-type]
            source_protection_assurance="KERNEL_EVIDENCE_LOCKED_RO",
            standard_ro_fallback_used=False,
            continuous_kernel_write_block_guaranteed=True,
            assurance_warnings=(),
        )

    def test_01_to_dict_with_no_wal_checkpoint_warning_returns_empty_list(self) -> None:
        res = self._build_result(wal_checkpoint_warning=None)
        payload = res.to_dict()
        self.assertEqual(payload["wal_checkpoint_warnings"], [])
        self.assertEqual(payload["commit_outcome"], "COMMITTED")
        self.assertEqual(payload["commit_intent_relpath"], "evidence/EV-SER-01.e01.COMMIT_INTENT.json")
        self.assertEqual(payload["isolation_mode"], ISOLATION_MODE_PRIVILEGED)
        self.assertTrue(payload["production_grade_immutability"])
        self.assertEqual(payload["readable_extents_sha256"], "c" * 64)
        # Must serialize cleanly to JSON without raising
        encoded = json.dumps(payload, sort_keys=True)
        self.assertEqual(json.loads(encoded)["wal_checkpoint_warnings"], [])

    def test_02_to_dict_with_populated_wal_checkpoint_warning_returns_single_element_list(self) -> None:
        warning_msg = "WAL checkpoint busy: busy=1, log=4, checkpointed=2"
        res = self._build_result(wal_checkpoint_warning=warning_msg)
        payload = res.to_dict()
        self.assertEqual(payload["wal_checkpoint_warnings"], [warning_msg])
        encoded = json.dumps(payload, sort_keys=True)
        self.assertEqual(json.loads(encoded)["wal_checkpoint_warnings"], [warning_msg])


class TestOverlayFsProcMapsIdentityResolution(unittest.TestCase):
    """Fail-closed OverlayFS /proc/self/maps superblock identity resolution tests (Phase 4a amendment)."""

    _VALID_MOUNTINFO = (
        "24 33 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:14 - proc proc rw\n"
        "29 27 7:0 / /run/live/rootfs/filesystem.squashfs ro,noatime shared:7 - squashfs /dev/loop0 ro\n"
        "33 1 0:26 / / rw,noatime shared:1 - overlay overlay rw,lowerdir=/run/live/rootfs/filesystem.squashfs/,upperdir=/run/live/overlay/rw,workdir=/run/live/overlay/work\n"
        "49 33 0:40 / /tmp rw,nosuid,nodev,relatime shared:36 - tmpfs tmpfs rw,inode64\n"
        "53 33 8:0 / /cases rw,relatime shared:65 - ext4 /dev/sda rw\n"
        "99 33 0:77 / /mnt/other_overlay rw,relatime shared:70 - overlay overlay rw,lowerdir=/a,upperdir=/b,workdir=/c\n"
    )

    @staticmethod
    def _fake_stat(dev_major: int, dev_minor: int, ino: int) -> tuple[object, object]:
        class _FakeStat:
            st_dev = (dev_major << 16) | dev_minor
            st_ino = ino

        def _mm(dev: int) -> tuple[int, int]:
            return (dev >> 16, dev & 0xFFFF)

        return _FakeStat(), _mm

    def test_01_overlayfs_lower_layer_pseudo_dev_resolves_to_mount_superblock(self) -> None:
        from vestara.evidence.ewf_shim import _fd_expected_proc_maps_identity

        st, mm = self._fake_stat(0, 28, 7197)
        resolved = _fd_expected_proc_maps_identity(
            10,
            st,  # type: ignore[arg-type]
            _query_statx_fn=lambda _fd: (33, 0, 28, 7197),
            _mountinfo_text=self._VALID_MOUNTINFO,
            _dev_major_minor_fn=mm,
        )
        self.assertEqual(resolved, (0, 26, 7197))

    def test_02_different_overlayfs_mount_superblock_does_not_match(self) -> None:
        from vestara.evidence.ewf_shim import _fd_expected_proc_maps_identity

        # Descriptor resides on OverlayFS mount 33 (superblock 0:26); must NOT match mount 99 (0:77).
        st, mm = self._fake_stat(0, 28, 7197)
        resolved = _fd_expected_proc_maps_identity(
            10,
            st,  # type: ignore[arg-type]
            _query_statx_fn=lambda _fd: (33, 0, 28, 7197),
            _mountinfo_text=self._VALID_MOUNTINFO,
            _dev_major_minor_fn=mm,
        )
        self.assertEqual(resolved, (0, 26, 7197))
        self.assertNotEqual(resolved, (0, 77, 7197))

        # And a descriptor on mount 99 resolves strictly to (0, 77, 7197), not (0, 26, 7197).
        resolved_other = _fd_expected_proc_maps_identity(
            11,
            st,  # type: ignore[arg-type]
            _query_statx_fn=lambda _fd: (99, 0, 28, 7197),
            _mountinfo_text=self._VALID_MOUNTINFO,
            _dev_major_minor_fn=mm,
        )
        self.assertEqual(resolved_other, (0, 77, 7197))
        self.assertNotEqual(resolved_other, (0, 26, 7197))

    def test_03_same_overlayfs_mount_different_inode_still_mismatches(self) -> None:
        from vestara.evidence.ewf_shim import _fd_expected_proc_maps_identity

        st, mm = self._fake_stat(0, 28, 9999)
        resolved = _fd_expected_proc_maps_identity(
            10,
            st,  # type: ignore[arg-type]
            _query_statx_fn=lambda _fd: (33, 0, 28, 9999),
            _mountinfo_text=self._VALID_MOUNTINFO,
            _dev_major_minor_fn=mm,
        )
        self.assertEqual(resolved, (0, 26, 9999))
        self.assertNotEqual(resolved, (0, 26, 7197))

    def test_04_non_overlay_tmpfs_and_block_ext4_never_remap(self) -> None:
        from vestara.evidence.ewf_shim import _fd_expected_proc_maps_identity

        # tmpfs has major 0, but fstype != overlay -> must fail closed to exact fstat identity.
        st_tmpfs, mm_tmpfs = self._fake_stat(0, 41, 1234)
        resolved_tmpfs = _fd_expected_proc_maps_identity(
            10,
            st_tmpfs,  # type: ignore[arg-type]
            _query_statx_fn=lambda _fd: (49, 0, 41, 1234),
            _mountinfo_text=self._VALID_MOUNTINFO,
            _dev_major_minor_fn=mm_tmpfs,
        )
        self.assertEqual(resolved_tmpfs, (0, 41, 1234))

        # Block-backed ext4 (major 8 != 0) must return immediately without even calling statx.
        called = False

        def _should_not_call(_fd: int) -> tuple[int, int, int, int]:
            nonlocal called
            called = True
            return (53, 8, 0, 5678)

        st_ext4, mm_ext4 = self._fake_stat(8, 0, 5678)
        resolved_ext4 = _fd_expected_proc_maps_identity(
            10,
            st_ext4,  # type: ignore[arg-type]
            _query_statx_fn=_should_not_call,
            _mountinfo_text=self._VALID_MOUNTINFO,
            _dev_major_minor_fn=mm_ext4,
        )
        self.assertFalse(called)
        self.assertEqual(resolved_ext4, (8, 0, 5678))

    def test_05_statx_vs_fstat_mismatch_and_statx_errors_fail_closed(self) -> None:
        from vestara.evidence.ewf_shim import _fd_expected_proc_maps_identity

        st, mm = self._fake_stat(0, 28, 7197)

        # statx device minor disagrees with fstat -> fail closed.
        self.assertEqual(
            _fd_expected_proc_maps_identity(
                10,
                st,  # type: ignore[arg-type]
                _query_statx_fn=lambda _fd: (33, 0, 29, 7197),
                _mountinfo_text=self._VALID_MOUNTINFO,
                _dev_major_minor_fn=mm,
            ),
            (0, 28, 7197),
        )
        # statx inode disagrees with fstat -> fail closed.
        self.assertEqual(
            _fd_expected_proc_maps_identity(
                10,
                st,  # type: ignore[arg-type]
                _query_statx_fn=lambda _fd: (33, 0, 28, 8888),
                _mountinfo_text=self._VALID_MOUNTINFO,
                _dev_major_minor_fn=mm,
            ),
            (0, 28, 7197),
        )
        # statx raises OSError (e.g., EOPNOTSUPP / missing STATX_MNT_ID) -> fail closed.
        def _raise_eopnotsupp(_fd: int) -> tuple[int, int, int, int]:
            raise OSError(errno.EOPNOTSUPP, "STATX_MNT_ID unavailable")

        self.assertEqual(
            _fd_expected_proc_maps_identity(
                10,
                st,  # type: ignore[arg-type]
                _query_statx_fn=_raise_eopnotsupp,
                _mountinfo_text=self._VALID_MOUNTINFO,
                _dev_major_minor_fn=mm,
            ),
            (0, 28, 7197),
        )

    def test_06_malformed_duplicate_and_invalid_mountinfo_fail_closed(self) -> None:
        from vestara.evidence.ewf_shim import _resolve_overlay_superblock_dev_from_mountinfo

        # Duplicate mount ID anywhere in mountinfo -> fail closed.
        dup_mi = (
            self._VALID_MOUNTINFO
            + "33 1 0:99 / /dup rw - overlay overlay rw\n"
        )
        self.assertIsNone(_resolve_overlay_superblock_dev_from_mountinfo(dup_mi, 33))

        # Missing '-' separator -> fail closed.
        no_sep = "33 1 0:26 / / rw,noatime shared:1 overlay overlay rw\n"
        self.assertIsNone(_resolve_overlay_superblock_dev_from_mountinfo(no_sep, 33))

        # Ambiguous multiple '-' separators -> fail closed.
        two_sep = "33 1 0:26 / / rw - - overlay overlay rw\n"
        self.assertIsNone(_resolve_overlay_superblock_dev_from_mountinfo(two_sep, 33))

        # Invalid device numbers (non-numeric / negative / non-zero overlay major) -> fail closed.
        bad_dev = "33 1 0:abc / / rw - overlay overlay rw\n"
        self.assertIsNone(_resolve_overlay_superblock_dev_from_mountinfo(bad_dev, 33))
        nonzero_maj = "33 1 8:26 / / rw - overlay overlay rw\n"
        self.assertIsNone(_resolve_overlay_superblock_dev_from_mountinfo(nonzero_maj, 33))

        # Truncated / malformed unrelated line in mountinfo -> entire parse fails closed.
        corrupt_other = self._VALID_MOUNTINFO + "broken line without fields\n"
        self.assertIsNone(_resolve_overlay_superblock_dev_from_mountinfo(corrupt_other, 33))

        # Non-int / zero mount_id rejected.
        self.assertIsNone(_resolve_overlay_superblock_dev_from_mountinfo(self._VALID_MOUNTINFO, 0))
        self.assertIsNone(_resolve_overlay_superblock_dev_from_mountinfo(self._VALID_MOUNTINFO, -1))


if __name__ == "__main__":
    unittest.main()
