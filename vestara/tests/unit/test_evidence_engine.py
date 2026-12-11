# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for the VESTARA Evidence Engine, Case DB, Custody Chain, and Manifests."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from vestara.case.db import CaseWorkspace
from vestara.cli.main import main
from vestara.common.ed25519 import (
    SigningKeyPair,
    _pure_public_key_from_seed,
    _pure_sign,
    _pure_verify,
    sign_bytes,
    verify_signature,
)
from vestara.common.hashing import canonical_json_bytes, hash_file, sha256_hex
from vestara.common.time import parse_utc_iso, utc_now_iso
from vestara.evidence.acquire import build_acquisition_command
from vestara.evidence.custody import CustodyChain
from vestara.evidence.devices import discover_block_devices
from vestara.evidence.manifest import export_signed_manifest, verify_signed_manifest
from vestara.evidence.mount import build_forensic_mount_plan
from vestara.evidence.protection import (
    EvidenceProtectionError,
    check_device_protection,
    designate_device_protected,
    infer_parent_disk_name,
    require_device_protected,
)
from vestara.evidence.verify import acquire_into_case, verify_evidence_image


class TestEd25519Rfc8032(unittest.TestCase):
    def test_rfc8032_test_vector_1_empty_message(self) -> None:
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        expected_pub = (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        expected_sig = (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        kp = SigningKeyPair.from_seed(seed)
        self.assertEqual(kp.public_key_hex, expected_pub)
        self.assertEqual(_pure_public_key_from_seed(seed).hex(), expected_pub)

        sig = sign_bytes(kp.private_seed_hex, b"")
        self.assertEqual(sig, expected_sig)
        self.assertEqual(_pure_sign(seed, b"").hex(), expected_sig)
        self.assertTrue(verify_signature(kp.public_key_hex, b"", sig))
        self.assertTrue(_pure_verify(bytes.fromhex(expected_pub), b"", bytes.fromhex(sig)))
        self.assertFalse(verify_signature(kp.public_key_hex, b"tampered", sig))

    def test_rfc8032_test_vector_2_one_byte(self) -> None:
        seed = bytes.fromhex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
        )
        expected_pub = (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        )
        expected_sig = (
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        kp = SigningKeyPair.from_seed(seed)
        self.assertEqual(kp.public_key_hex, expected_pub)
        sig = sign_bytes(kp.private_seed_hex, b"\x72")
        self.assertEqual(sig, expected_sig)
        self.assertTrue(verify_signature(kp.public_key_hex, b"\x72", sig))


class TestCommonHelpers(unittest.TestCase):
    def test_time_roundtrip(self) -> None:
        iso = utc_now_iso()
        self.assertTrue(iso.endswith("Z"))
        dt = parse_utc_iso(iso)
        self.assertIsNotNone(dt.tzinfo)

    def test_canonical_json_key_ordering(self) -> None:
        a = {"b": 1, "a": {"y": 2, "x": 3}}
        b = {"a": {"x": 3, "y": 2}, "b": 1}
        self.assertEqual(canonical_json_bytes(a), canonical_json_bytes(b))

    def test_hash_file_streaming(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.bin"
            payload = b"vestara-forensic-evidence-" * 5000
            p.write_bytes(payload)
            seen_bytes: list[int] = []
            res = hash_file(p, chunk_size=4096, progress_cb=seen_bytes.append)
            self.assertEqual(res.size_bytes, len(payload))
            self.assertEqual(res.sha256, sha256_hex(payload))
            self.assertEqual(seen_bytes[-1], len(payload))


class TestDeviceProtection(unittest.TestCase):
    def _make_fake_sysfs(
        self,
        root: Path,
        disk: str = "sdb",
        part: str | None = "sdb1",
        disk_ro: str = "0",
        part_ro: str = "0",
        vestara_protected: str | None = "0",
    ) -> Path:
        sysfs = root / "sys"
        disk_dir = sysfs / "block" / disk
        disk_dir.mkdir(parents=True, exist_ok=True)
        (disk_dir / "ro").write_text(f"{disk_ro}\n", encoding="utf-8")
        if vestara_protected is not None:
            (disk_dir / "vestara_protected").write_text(
                f"{vestara_protected}\n", encoding="utf-8"
            )
        if part:
            part_dir = disk_dir / part
            part_dir.mkdir(parents=True, exist_ok=True)
            (part_dir / "ro").write_text(f"{part_ro}\n", encoding="utf-8")
        return sysfs

    def test_infer_parent_disk_name_heuristics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_sys = Path(tmp) / "sys"
            self.assertEqual(infer_parent_disk_name("sdb1", empty_sys), "sdb")
            self.assertEqual(infer_parent_disk_name("nvme0n1p2", empty_sys), "nvme0n1")
            self.assertEqual(infer_parent_disk_name("loop0p1", empty_sys), "loop0")

    def test_unprotected_device_aborts_acquisition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sysfs = self._make_fake_sysfs(
                Path(tmp), disk="sdb", part="sdb1", disk_ro="0", part_ro="0", vestara_protected="0"
            )
            status = check_device_protection("/dev/sdb1", sysfs_root=sysfs)
            self.assertFalse(status.is_fully_protected)
            self.assertEqual(status.protection_state_label, "UNPROTECTED_READ_WRITE")
            with self.assertRaises(EvidenceProtectionError):
                require_device_protected("/dev/sdb1", sysfs_root=sysfs)

    def test_standard_ro_without_kernel_lock_aborts_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sysfs = self._make_fake_sysfs(
                Path(tmp), disk="sdb", part="sdb1", disk_ro="1", part_ro="1", vestara_protected="0"
            )
            with self.assertRaises(EvidenceProtectionError):
                require_device_protected("/dev/sdb1", sysfs_root=sysfs)
            # Fallback mode succeeds when explicitly enabled for baseline stock kernel
            status = require_device_protected(
                "/dev/sdb1", sysfs_root=sysfs, allow_standard_ro_fallback=True
            )
            self.assertEqual(status.protection_state_label, "STANDARD_BLOCK_RO_ONLY")

    def test_kernel_evidence_locked_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sysfs = self._make_fake_sysfs(
                Path(tmp), disk="sdb", part="sdb1", disk_ro="1", part_ro="1", vestara_protected="1"
            )
            status = require_device_protected("/dev/sdb1", sysfs_root=sysfs)
            self.assertTrue(status.is_fully_protected)
            self.assertEqual(status.protection_state_label, "KERNEL_EVIDENCE_LOCKED_RO")

    def test_designate_device_protected_writes_sysfs_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Simulate a disk where ro=1 and vestara_protected starts at 0
            sysfs = self._make_fake_sysfs(
                Path(tmp), disk="sdb", part=None, disk_ro="1", vestara_protected="0"
            )
            status = designate_device_protected("/dev/sdb", sysfs_root=sysfs)
            self.assertTrue(status.is_fully_protected)

    def test_discover_devices_mount_plan_and_acquire_builder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sysfs = self._make_fake_sysfs(
                root, disk="sdb", part="sdb1", disk_ro="1", part_ro="1", vestara_protected="1"
            )
            (sysfs / "block" / "sdb" / "size").write_text("2048\n", encoding="utf-8")
            (sysfs / "block" / "sdb" / "removable").write_text("1\n", encoding="utf-8")
            (sysfs / "block" / "sdb" / "sdb1" / "partition").write_text("1\n", encoding="utf-8")
            (sysfs / "block" / "sdb" / "sdb1" / "size").write_text("1024\n", encoding="utf-8")

            proc_mounts = root / "mounts"
            proc_mounts.write_text("/dev/sda1 / ext4 rw 0 0\n", encoding="utf-8")

            devs = discover_block_devices(sysfs_root=sysfs, proc_mounts_path=proc_mounts)
            self.assertEqual(len(devs), 1)
            self.assertEqual(devs[0].name, "sdb")
            self.assertEqual(devs[0].size_bytes, 2048 * 512)
            self.assertTrue(devs[0].vestara_protected)
            self.assertFalse(devs[0].is_live_system_disk)
            self.assertEqual(len(devs[0].partitions), 1)

            # ext4 mount plan must include noload + ro + noexec + nosuid + nodev + noatime
            mplan = build_forensic_mount_plan(
                "/dev/sdb1", "/mnt/evidence", "ext4", sysfs_root=sysfs
            )
            self.assertIn("noload", mplan.options)
            self.assertIn("ro", mplan.options)

            # xfs image mount plan must include loop + norecovery
            xfs_plan = build_forensic_mount_plan(
                "/cases/CASE-1/evidence/disk.raw", "/mnt/xfs", "xfs", sysfs_root=sysfs
            )
            self.assertIn("loop", xfs_plan.options)
            self.assertIn("norecovery", xfs_plan.options)

            # dc3dd and ewfacquire builders verify device protection first
            dc3dd_plan = build_acquisition_command(
                "dc3dd",
                "/dev/sdb",
                "/cases/CASE-1/evidence/EV-1.raw",
                "/cases/CASE-1/evidence/EV-1.log",
                sysfs_root=sysfs,
            )
            self.assertEqual(dc3dd_plan.argv[0], "dc3dd")
            self.assertIn("hash=sha256", dc3dd_plan.argv)

            ewf_plan = build_acquisition_command(
                "ewfacquire",
                "/dev/sdb",
                "/cases/CASE-1/evidence/EV-1.E01",
                "/cases/CASE-1/evidence/EV-1.log",
                case_id="CASE-1",
                evidence_id="EV-1",
                examiner="Haadi",
                sysfs_root=sysfs,
            )
            self.assertEqual(ewf_plan.argv[0], "ewfacquire")
            self.assertIn("/cases/CASE-1/evidence/EV-1", ewf_plan.argv)


class TestCaseCustodyVerifyAndManifest(unittest.TestCase):
    def setUp(self) -> None:
        self._keystore_tmp = tempfile.mkdtemp(prefix="vestara-keystore-")
        self._prev_keystore = os.environ.get("VESTARA_KEY_STORE")
        os.environ["VESTARA_KEY_STORE"] = self._keystore_tmp

    def tearDown(self) -> None:
        if self._prev_keystore is None:
            os.environ.pop("VESTARA_KEY_STORE", None)
        else:
            os.environ["VESTARA_KEY_STORE"] = self._prev_keystore
        shutil.rmtree(self._keystore_tmp, ignore_errors=True)

    def test_end_to_end_acquisition_tamper_detection_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_dir = root / "CASE-2026-001"
            src_disk = root / "suspect-usb.img"
            src_disk.write_bytes(b"EXT4_SUPERBLOCK_AND_EVIDENCE_DATA\n" * 256)

            ws, kp = CaseWorkspace.initialize(
                root_dir=case_dir,
                case_id="CASE-2026-001",
                examiner="Abdul Haadi",
                title="USB Evidence Acquisition Test",
            )

            # Acquire image into case
            rec = acquire_into_case(
                workspace=ws,
                source_path=src_disk,
                evidence_id="EV-USB-01",
                label="Suspect 16GB USB Stick",
                actor="Abdul Haadi",
            )
            self.assertEqual(rec.verification_status, "VERIFIED_AT_ACQUISITION")

            # F5: Before trusting the signer key, verification must fail closed with CUSTODY_TRUST_FAILURE
            untrusted_report = verify_evidence_image(ws, "EV-USB-01", actor="Abdul Haadi")
            self.assertFalse(untrusted_report.passed)
            self.assertEqual(untrusted_report.verification_status, "CUSTODY_TRUST_FAILURE")
            self.assertFalse(untrusted_report.custody_mutated)
            self.assertIsNone(untrusted_report.custody_seq)

            # Trust the case signer key in the isolated TrustedKeyStore
            from vestara.common.ed25519 import TrustedKeyStore
            TrustedKeyStore(ws.private_key_store_dir).add_key(
                kp.public_key_hex, label="Examiner Key"
            )

            # Verify intact image passes with authenticated custody
            ok_report = verify_evidence_image(ws, "EV-USB-01", actor="Abdul Haadi")
            self.assertTrue(ok_report.passed)
            self.assertTrue(ok_report.authenticated_custody)
            self.assertEqual(ok_report.mismatches, [])

            # Create a modified copy (1 byte flipped) and verify VESTARA detects tampering
            tampered_copy = root / "suspect-usb-tampered.img"
            raw = bytearray(Path(rec.image_path).read_bytes())
            raw[42] ^= 0xFF
            tampered_copy.write_bytes(bytes(raw))

            bad_report = verify_evidence_image(
                ws,
                "EV-USB-01",
                actor="Abdul Haadi",
                image_path_override=tampered_copy,
            )
            self.assertFalse(bad_report.passed)
            self.assertEqual(len(bad_report.mismatches), 2)  # sha256 + blake2b

            # Verify custody journal hash links and Ed25519 checkpoints (all 5 entries checkpointed)
            with ws.connect() as conn:
                chain = CustodyChain(conn)
                c_res = chain.verify_chain()
                self.assertTrue(c_res.valid)
                self.assertEqual(c_res.entries_checked, 5)
                self.assertEqual(c_res.checkpoints_checked, 5)
                self.assertEqual(c_res.uncheckpointed_tail_count, 0)
                entries = chain.list_entries()
                self.assertEqual(
                    [e.action for e in entries],
                    [
                        "CASE_INIT",
                        "EVIDENCE_ACQUISITION_STARTED",
                        "EVIDENCE_ACQUIRED",
                        "EVIDENCE_VERIFY_PASS",
                        "EVIDENCE_VERIFY_TAMPER_DETECTED",
                    ],
                )
                checkpoints = chain.list_checkpoints()
                self.assertEqual([cp.up_to_seq for cp in checkpoints], [1, 2, 3, 4, 5])

            # Export signed manifest and verify offline
            manifest_path = ws.exports_dir / "manifest.json"
            export_signed_manifest(ws, manifest_path)
            m_res = verify_signed_manifest(manifest_path)
            self.assertTrue(m_res.valid)
            self.assertEqual(m_res.case_id, "CASE-2026-001")
            self.assertEqual(m_res.evidence_count, 1)

            # Tamper with the exported manifest JSON and confirm offline verifier rejects it
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            data["manifest"]["case"]["examiner"] = "Attacker"
            tampered_manifest = ws.exports_dir / "manifest-tampered.json"
            tampered_manifest.write_text(json.dumps(data), encoding="utf-8")
            m_bad = verify_signed_manifest(tampered_manifest)
            self.assertFalse(m_bad.valid)
            self.assertGreaterEqual(len(m_bad.errors), 1)

    def test_custody_chain_detects_sqlite_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "CASE-TAMPER"
            ws, _ = CaseWorkspace.initialize(
                root_dir=case_dir,
                case_id="CASE-TAMPER",
                examiner="Abdul Haadi",
            )
            with ws.connect() as conn:
                conn.execute(
                    "UPDATE custody_journal SET actor = 'Mallory' WHERE seq = 1"
                )
            with ws.connect() as conn:
                res = CustodyChain(conn).verify_chain()
                self.assertFalse(res.valid)
                self.assertTrue(
                    any("Tampered entry at seq 1" in err for err in res.errors)
                )

    def test_cli_workflow_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_dir = root / "case-cli"
            img = root / "disk.img"
            img.write_bytes(b"CLI_EVIDENCE_BYTES" * 100)

            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(
                    main(
                        [
                            "case",
                            "init",
                            str(case_dir),
                            "--case-id",
                            "CASE-CLI-1",
                            "--examiner",
                            "Haadi",
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        [
                            "evidence",
                            "acquire",
                            str(case_dir),
                            str(img),
                            "--evidence-id",
                            "EV-1",
                            "--label",
                            "Test Disk",
                        ]
                    ),
                    0,
                )
                # F5: Before trusting the case signer key, both evidence verify and custody verify fail closed (exit 4)
                self.assertEqual(
                    main(["evidence", "verify", str(case_dir), "EV-1"]),
                    4,
                )
                self.assertEqual(
                    main(["custody", "verify", str(case_dir)]),
                    4,
                )
                # Register the case public key in the trusted key store
                pub_files = list((case_dir / "keys").glob("*.ed25519.pub"))
                self.assertEqual(len(pub_files), 1)
                self.assertEqual(
                    main(["trust", "add", str(pub_files[0]), "--label", "CLI Examiner"]),
                    0,
                )
                self.assertEqual(
                    main(["evidence", "verify", str(case_dir), "EV-1"]),
                    0,
                )
                self.assertEqual(
                    main(["custody", "verify", str(case_dir)]),
                    0,
                )

            # Modify a copy and verify CLI returns exit code 3 (tamper detected)
            bad_img = root / "disk-bad.img"
            bad_img.write_bytes(b"TAMPERED_BYTES" * 100)
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main(
                        [
                            "evidence",
                            "verify",
                            str(case_dir),
                            "EV-1",
                            "--image",
                            str(bad_img),
                        ]
                    ),
                    3,
                )


class TestF4RawAcquisitionValidationTransactionsAndCli(unittest.TestCase):
    """F4 tests for evidence_id grammar, atomic BEGIN IMMEDIATE checkpoints, and CLI error separation."""

    def setUp(self) -> None:
        self._ks_tmp = tempfile.TemporaryDirectory()
        self._prev_ks = os.environ.get("VESTARA_KEY_STORE")
        os.environ["VESTARA_KEY_STORE"] = str(Path(self._ks_tmp.name) / "keystore")

    def tearDown(self) -> None:
        if self._prev_ks is None:
            os.environ.pop("VESTARA_KEY_STORE", None)
        else:
            os.environ["VESTARA_KEY_STORE"] = self._prev_ks
        self._ks_tmp.cleanup()

    def test_f4_evidence_id_exact_grammar_and_legacy_verify_exception(self) -> None:
        from vestara.case.migration import PROVENANCE_MIGRATED_DB_ONLY
        from vestara.common.hashing import hash_file
        from vestara.evidence.durability import UnsafeEvidencePathError
        from vestara.evidence.verify import validate_raw_evidence_id

        # Accepted grammar edge cases: len 1, len 128, internal dots, case-sensitivity
        valid_ids = [
            "A",
            "9",
            "EV-01",
            "ev-01",
            "EV.2026.01",
            "A" + ("b1._-" * 25) + "cd",  # exact length 128
        ]
        self.assertEqual(len(valid_ids[-1]), 128)
        for vid in valid_ids:
            self.assertEqual(validate_raw_evidence_id(vid), vid)

        # Rejected IDs: len 0, len 129, traversal, separators, leading/trailing punctuation,
        # consecutive dots, reserved .e01/.raw (any case), whitespace, NUL, Unicode, non-str.
        invalid_ids = [
            "",
            "A" * 129,
            "../escaped",
            "..\\escaped",
            "a/b",
            "a\\b",
            ".hidden",
            "-flag",
            "_tmp",
            "EV-1.",
            "EV-1-",
            "EV-1_",
            "EV..01",
            "EV.e01",
            "EV.E01",
            "EV-CASE.e01",
            "EV-CASE.E01",
            "EV-CASE.e01-backup",
            "EV-CASE.E01_copy",
            "ev.E01.part1",
            "EV.raw",
            "EV.RAW",
            "EV-CASE.RaW",
            "EV-CASE.raw-backup",
            "EV 01",
            "EV\t01",
            "EV\n01",
            "EV\x0001",
            "EV-\u00e901",
            None,
            123,
            b"EV-01",
        ]
        for bad in invalid_ids:
            with self.assertRaises(UnsafeEvidencePathError, msg=f"Should reject {bad!r}"):
                validate_raw_evidence_id(bad)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_dir = root / "case-grammar"
            ws, _ = CaseWorkspace.initialize(
                root_dir=case_dir,
                case_id="CASE-GRAMMAR",
                examiner="Abdul Haadi",
            )
            src_img = root / "src.img"
            src_img.write_bytes(b"GRAMMAR_TEST_PAYLOAD" * 32)

            # Traversal ID must fail before any disk or custody mutation
            with self.assertRaises(UnsafeEvidencePathError):
                acquire_into_case(
                    workspace=ws,
                    source_path=src_img,
                    evidence_id="../escaped",
                    label="Traversal",
                    actor="Abdul Haadi",
                )
            self.assertFalse((case_dir / "escaped.raw").exists())
            self.assertEqual(list(ws.evidence_dir.iterdir()), [])
            with ws.connect() as conn:
                self.assertEqual(len(CustodyChain(conn).list_entries()), 1)

            # Non-existent invalid ID in verify_evidence_image raises UnsafeEvidencePathError
            with self.assertRaises(UnsafeEvidencePathError):
                verify_evidence_image(ws, "../escaped", actor="Abdul Haadi")

            # Read-only compatibility exception: pre-v0.2.0 migrated legacy raw row with spaces in ID
            # verifies safely through segment_relpath without interpolating evidence_id into a path.
            legacy_file = ws.evidence_dir / "legacy_safe_disk.raw"
            legacy_file.write_bytes(b"LEGACY_MIGRATED_PAYLOAD" * 64)
            lh = hash_file(legacy_file)
            legacy_id = "LEGACY EV 01"
            with ws.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence_items (
                        evidence_id, label, source_path, image_path, size_bytes,
                        sha256, blake2b, acquisition_mode, protection_state,
                        acquired_at, verification_status, image_format,
                        container_relpath, segment_count, total_container_bytes,
                        read_error_assurance
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'offline', 'FILE_IMAGE_SOURCE',
                              '2026-01-01T00:00:00Z', 'VERIFIED_DB_ONLY', 'raw',
                              'evidence/legacy_safe_disk.raw', 1, ?, 'LEGACY_UNKNOWN_ASSURANCE')
                    """,
                    (
                        legacy_id,
                        "Legacy Disk",
                        "/legacy/src.img",
                        str(legacy_file),
                        lh.size_bytes,
                        lh.sha256,
                        lh.blake2b,
                        lh.size_bytes,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO evidence_segments (
                        evidence_id, segment_index, segment_filename, segment_relpath,
                        size_bytes, sha256, blake2b, provenance_source, verification_status
                    ) VALUES (?, 1, 'legacy_safe_disk.raw', 'evidence/legacy_safe_disk.raw',
                              ?, ?, ?, ?, 'VERIFIED_DB_ONLY')
                    """,
                    (
                        legacy_id,
                        lh.size_bytes,
                        lh.sha256,
                        lh.blake2b,
                        PROVENANCE_MIGRATED_DB_ONLY,
                    ),
                )
            rep = verify_evidence_image(ws, legacy_id, actor="Abdul Haadi")
            self.assertTrue(rep.passed)
            self.assertEqual(rep.verification_status, "VERIFIED_DB_ONLY")

    def test_f4_e01_verify_dispatch_not_blocked_by_raw_evidence_id_grammar(self) -> None:
        from unittest.mock import patch
        from vestara.evidence.durability import UnsafeEvidencePathError, validate_evidence_id
        from vestara.evidence.verify import validate_raw_evidence_id

        # IDs accepted by the general E01 validator (`validate_evidence_id`) but rejected
        # by the stricter raw validator (`validate_raw_evidence_id`).
        e01_only_ids = [
            "EV-E01-TRAILING.",
            "EV-E01-LEGACY.raw",
        ]
        for eid in e01_only_ids:
            self.assertEqual(validate_evidence_id(eid), eid)
            with self.assertRaises(UnsafeEvidencePathError):
                validate_raw_evidence_id(eid)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_dir = root / "case-e01-id-compat"
            ws, _ = CaseWorkspace.initialize(
                root_dir=case_dir,
                case_id="CASE-E01-COMPAT",
                examiner="Abdul Haadi",
            )

            # 1. Existing DB record with image_format='e01' and raw-rejected ID -> dispatches to verify_e01_evidence
            db_e01_id = e01_only_ids[0]
            with ws.connect() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence_items (
                        evidence_id, label, source_path, image_path, size_bytes,
                        sha256, blake2b, acquisition_mode, protection_state,
                        acquired_at, verification_status, image_format,
                        container_relpath, segment_count, total_container_bytes,
                        read_error_assurance
                    ) VALUES (?, 'E01 Legacy ID', '/dev/loop0', ?, 4096,
                              ?, ?, 'offline', 'KERNEL_EVIDENCE_LOCKED_RO',
                              '2026-06-01T00:00:00Z', 'VERIFIED_AT_ACQUISITION', 'e01',
                              ?, 1, 4096, 'VERIFIED_ZERO_ERRORS')
                    """,
                    (
                        db_e01_id,
                        str(ws.evidence_dir / f"{db_e01_id}.e01"),
                        "a" * 64,
                        "b" * 64,
                        f"evidence/{db_e01_id}.e01",
                    ),
                )

            dispatched_ids: list[str] = []

            def fake_verify_e01(**kwargs: object) -> dict[str, object]:
                dispatched_ids.append(str(kwargs["evidence_id"]))
                return {"dispatched_e01": kwargs["evidence_id"]}

            with patch(
                "vestara.evidence.e01_verify.verify_e01_evidence",
                side_effect=fake_verify_e01,
            ):
                res1 = verify_evidence_image(ws, db_e01_id, actor="Abdul Haadi")
            self.assertEqual(res1, {"dispatched_e01": db_e01_id})
            self.assertEqual(dispatched_ids, [db_e01_id])

            # 2. Missing DB record with on-disk E01 artifact matching general validator ID -> dispatches safely
            disk_e01_id = e01_only_ids[1]
            (ws.evidence_dir / f"{disk_e01_id}.e01").mkdir()
            with patch(
                "vestara.evidence.e01_verify.verify_e01_evidence",
                side_effect=fake_verify_e01,
            ):
                res2 = verify_evidence_image(ws, disk_e01_id, actor="Abdul Haadi")
            self.assertEqual(res2, {"dispatched_e01": disk_e01_id})
            self.assertEqual(dispatched_ids, [db_e01_id, disk_e01_id])

            # 3. Missing DB record with no E01 artifact and traversal ID still raises UnsafeEvidencePathError
            with self.assertRaises(UnsafeEvidencePathError):
                verify_evidence_image(ws, "../outside", actor="Abdul Haadi")

            # 4. Missing DB record with valid raw ID and no E01 artifact still raises KeyError
            with self.assertRaises(KeyError):
                verify_evidence_image(ws, "EV-NOT-FOUND", actor="Abdul Haadi")

    def test_f4_transaction_rollback_checkpoint_atomicity_and_no_id_reuse(self) -> None:
        from unittest.mock import patch
        from vestara.evidence import verify as verify_mod
        from vestara.evidence.verify import _durable_begin_immediate_tx

        # Verify INSERT OR REPLACE SQL statement was completely removed from verify.py
        verify_src = Path(verify_mod.__file__).read_text(encoding="utf-8")
        self.assertNotIn("INSERT OR REPLACE INTO", verify_src)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_dir = root / "case-tx"
            ws, kp = CaseWorkspace.initialize(
                root_dir=case_dir,
                case_id="CASE-TX",
                examiner="Abdul Haadi",
            )
            src_img = root / "src.img"
            src_img.write_bytes(b"TX_ATOMICITY_BLOCK" * 256)

            # 1. Rollback after append_entry(STARTED) before create_checkpoint() -> zero partial commit
            with self.assertRaises(RuntimeError):
                with _durable_begin_immediate_tx(ws) as conn:
                    CustodyChain(conn).append_entry(
                        actor="Abdul Haadi",
                        action="EVIDENCE_ACQUISITION_STARTED",
                        evidence_id="EV-RB-1",
                        details={"image_format": "raw"},
                    )
                    raise RuntimeError("injected failure before checkpoint")

            with ws.connect() as conn:
                chain = CustodyChain(conn)
                res = chain.verify_chain()
                self.assertTrue(res.valid)
                self.assertEqual(res.entries_checked, 1)
                self.assertEqual(res.checkpoints_checked, 1)
                self.assertEqual(res.uncheckpointed_tail_count, 0)

            # 2. Rollback inside create_checkpoint() during acquire_into_case() -> zero orphaned STARTED
            with patch.object(
                CustodyChain,
                "create_checkpoint",
                side_effect=RuntimeError("injected checkpoint signing error"),
            ):
                with self.assertRaises(RuntimeError):
                    acquire_into_case(
                        workspace=ws,
                        source_path=src_img,
                        evidence_id="EV-RB-2",
                        label="Rollback",
                        actor="Abdul Haadi",
                    )

            self.assertEqual(list(ws.evidence_dir.iterdir()), [])
            with ws.connect() as conn:
                chain = CustodyChain(conn)
                res = chain.verify_chain()
                self.assertTrue(res.valid)
                self.assertEqual(res.entries_checked, 1)
                self.assertEqual(res.checkpoints_checked, 1)
                self.assertEqual(res.uncheckpointed_tail_count, 0)

            # 3. Active mid-stream acquisition has zero uncheckpointed tail
            mid_checks: list[tuple[int, int, int]] = []

            def inspect_mid_stream(chunk: bytes, offset: int) -> None:
                if offset == 0:
                    with ws.connect() as conn:
                        cres = CustodyChain(conn).verify_chain()
                        mid_checks.append(
                            (cres.entries_checked, cres.checkpoints_checked, cres.uncheckpointed_tail_count)
                        )

            rec = acquire_into_case(
                workspace=ws,
                source_path=src_img,
                evidence_id="EV-OK-TX",
                label="Clean",
                actor="Abdul Haadi",
                chunk_size=1024,
                write_chunk_hook=inspect_mid_stream,
            )
            self.assertEqual(rec.verification_status, "VERIFIED_AT_ACQUISITION")
            self.assertEqual(mid_checks, [(2, 2, 0)])

            # 4. Zero-byte Step 10 failure removes .part, writes no evidence_items row, checkpoints
            #    EVIDENCE_ACQUISITION_FAILED, and blocks subsequent reuse of the same evidence_id!
            def fail_immediately(chunk: bytes, offset: int) -> None:
                raise OSError("Simulated failure before first write")

            with self.assertRaises(OSError):
                acquire_into_case(
                    workspace=ws,
                    source_path=src_img,
                    evidence_id="EV-ZERO-FAIL",
                    label="Zero Byte Fail",
                    actor="Abdul Haadi",
                    write_chunk_hook=fail_immediately,
                )

            self.assertFalse((ws.evidence_dir / "EV-ZERO-FAIL.raw.part").exists())
            self.assertFalse((ws.evidence_dir / "EV-ZERO-FAIL.raw.incomplete").exists())
            with self.assertRaises(KeyError):
                ws.get_evidence("EV-ZERO-FAIL")
            with ws.connect() as conn:
                chain = CustodyChain(conn)
                cres = chain.verify_chain()
                self.assertTrue(cres.valid)
                self.assertEqual(cres.uncheckpointed_tail_count, 0)
                fail_entries = [
                    e for e in chain.list_entries()
                    if e.evidence_id == "EV-ZERO-FAIL" and e.action == "EVIDENCE_ACQUISITION_FAILED"
                ]
                self.assertEqual(len(fail_entries), 1)
                self.assertIsNone(fail_entries[0].details["retained_incomplete_path"])
                self.assertIsNone(fail_entries[0].details["retained_incomplete_relpath"])
                self.assertEqual(fail_entries[0].details["retained_size_bytes"], 0)
                self.assertIsNone(fail_entries[0].details["retained_sha256"])
                self.assertIsNone(fail_entries[0].details["retained_blake2b"])

            # Reusing EV-ZERO-FAIL must fail closed because custody_journal already references it
            with self.assertRaises(FileExistsError):
                acquire_into_case(
                    workspace=ws,
                    source_path=src_img,
                    evidence_id="EV-ZERO-FAIL",
                    label="Reuse Attempt",
                    actor="Abdul Haadi",
                )

    def test_f4_cli_input_vs_state_error_separation_and_f5_untouched(self) -> None:
        from unittest.mock import patch
        from vestara.evidence.durability import CaseLockError

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_dir = root / "case-cli-f4"
            ws, _ = CaseWorkspace.initialize(
                root_dir=case_dir,
                case_id="CASE-CLI-F4",
                examiner="Abdul Haadi",
            )
            src_img = root / "disk.img"
            src_img.write_bytes(b"CLI_F4_PAYLOAD" * 64)

            # 1. Invalid evidence_id on raw acquire -> exit 2 (ARGUMENT ERROR), zero files/custody
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                rc = main(
                    [
                        "evidence",
                        "acquire",
                        str(case_dir),
                        str(src_img),
                        "--evidence-id",
                        "../escaped",
                        "--label",
                        "Bad ID",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("ARGUMENT ERROR:", err.getvalue())
            self.assertFalse((case_dir / "escaped.raw").exists())

            # 2. Invalid evidence_id on verify -> exit 2 (ARGUMENT ERROR)
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                rc = main(["evidence", "verify", str(case_dir), "../escaped"])
            self.assertEqual(rc, 2)
            self.assertIn("ARGUMENT ERROR:", err.getvalue())

            # 3. Persisted INCOMPLETE_FAILED state -> RawAcquisitionStateError -> exit 1 (ERROR, NOT ARGUMENT ERROR)
            def fail_mid(chunk: bytes, offset: int) -> None:
                if offset >= 256:
                    raise OSError("Simulated mid-write failure")

            with self.assertRaises(OSError):
                acquire_into_case(
                    workspace=ws,
                    source_path=src_img,
                    evidence_id="EV-INC-CLI",
                    label="Incomplete",
                    actor="Abdul Haadi",
                    chunk_size=256,
                    write_chunk_hook=fail_mid,
                )
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                rc = main(["evidence", "verify", str(case_dir), "EV-INC-CLI"])
            self.assertEqual(rc, 1)
            self.assertIn("ERROR:", err.getvalue())
            self.assertNotIn("ARGUMENT ERROR:", err.getvalue())

            # 4. Unexpected internal ValueError -> exit 1 (ERROR, NOT ARGUMENT ERROR)
            with patch(
                "vestara.cli.main.acquire_into_case",
                side_effect=ValueError("unexpected internal bug"),
            ):
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                    rc = main(
                        [
                            "evidence",
                            "acquire",
                            str(case_dir),
                            str(src_img),
                            "--evidence-id",
                            "EV-INT-ERR",
                            "--label",
                            "Internal Error",
                        ]
                    )
                self.assertEqual(rc, 1)
                self.assertIn("ERROR:", err.getvalue())
                self.assertNotIn("ARGUMENT ERROR:", err.getvalue())

            # 5. CaseLockError -> exit 1 (CASE LOCKED)
            with patch(
                "vestara.cli.main.acquire_into_case",
                side_effect=CaseLockError("lock busy"),
            ):
                err = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                    rc = main(
                        [
                            "evidence",
                            "acquire",
                            str(case_dir),
                            str(src_img),
                            "--evidence-id",
                            "EV-LOCKED-CLI",
                            "--label",
                            "Locked",
                        ]
                    )
                self.assertEqual(rc, 1)
                self.assertIn("CASE LOCKED:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
