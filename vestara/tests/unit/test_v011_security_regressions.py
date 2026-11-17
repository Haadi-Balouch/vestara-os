# SPDX-License-Identifier: GPL-3.0-or-later
"""Negative and adversarial security regression test suite for VESTARA v0.1.1 (F3–F9)."""

from __future__ import annotations

import errno
from http.client import HTTPConnection
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

os.environ.setdefault("VESTARA_ALLOW_TEST_CRYPTO", "1")

from vestara.case.db import CaseWorkspace
from vestara.cli.main import main
from vestara.common import ed25519
from vestara.common.ed25519 import SigningKeyPair, TrustedKeyStore
from vestara.dashboard.server import create_dashboard_server
from vestara.diagnostics.doctor import run_system_diagnostics
from vestara.evidence.custody import (
    STATUS_MISSING_OR_INVALID_CHECKPOINT,
    STATUS_MODIFIED_CUSTODY_CHAIN,
    STATUS_UNCHECKPOINTED_TAIL,
    STATUS_VALID_AND_TRUSTED,
    STATUS_VALID_UNTRUSTED_KEY,
    CustodyChain,
)
from vestara.evidence.manifest import export_signed_manifest, verify_signed_manifest
from vestara.evidence.verify import acquire_into_case, verify_evidence_image
from vestara.orchestrator.collectors.live_ssh.collector import LiveSshCollector
from vestara.orchestrator.collectors.offline.collector import OfflineCollector
from vestara.orchestrator.playbook import PlaybookStep


class TestV011SecurityRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="vestara-v011-sec-"))
        self.keystore_dir = self.tmp_dir / "isolated-keystore"
        self._prev_ks = os.environ.get("VESTARA_KEY_STORE")
        os.environ["VESTARA_KEY_STORE"] = str(self.keystore_dir)

    def tearDown(self) -> None:
        if self._prev_ks is None:
            os.environ.pop("VESTARA_KEY_STORE", None)
        else:
            os.environ["VESTARA_KEY_STORE"] = self._prev_ks
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # ---- F4 & F6: Key Isolation & Fail-Closed Cryptography ------------------
    def test_f4_private_keys_are_isolated_outside_case_workspace(self) -> None:
        case_dir = self.tmp_dir / "case-f4"
        ws, kp = CaseWorkspace.initialize(
            root_dir=case_dir,
            case_id="CASE-F4",
            examiner="Abdul Haadi",
        )
        # Case keys/ directory must contain ONLY the .pub file, never .key
        pub_files = list(ws.keys_dir.glob("*.pub"))
        priv_in_ws = list(ws.keys_dir.glob("*.key"))
        self.assertEqual(len(pub_files), 1)
        self.assertEqual(priv_in_ws, [])

        # Isolated keystore outside case_dir holds the private .key file
        isolated_priv = self.keystore_dir / f"{kp.key_id}.ed25519.key"
        self.assertTrue(isolated_priv.is_file())

        # Attempting to place key_store_dir inside case_dir must be rejected
        with self.assertRaises(ValueError):
            CaseWorkspace(case_dir, key_store_dir=case_dir / "keys")

        # Placing a legacy .key file inside <case_dir>/keys/ must raise PermissionError
        shutil.copyfile(isolated_priv, ws.keys_dir / f"{kp.key_id}.ed25519.key")
        with self.assertRaises(PermissionError):
            ws.load_signing_keypair()

    def test_f6_production_crypto_fails_closed_when_cryptography_missing(self) -> None:
        with patch.object(ed25519, "HAS_CRYPTOGRAPHY", False):
            with patch.dict(os.environ, {"VESTARA_ALLOW_TEST_CRYPTO": "0"}):
                with self.assertRaises(RuntimeError):
                    SigningKeyPair.generate()
                with self.assertRaises(RuntimeError):
                    ed25519.sign_bytes("00" * 32, b"test")
                with self.assertRaises(RuntimeError):
                    ed25519.verify_signature("00" * 32, b"test", "00" * 64)

    # ---- F5: 5-State Custody & Manifest Verification ------------------------
    def test_f5_five_custody_and_manifest_verification_states(self) -> None:
        case_dir = self.tmp_dir / "case-f5"
        ws, kp = CaseWorkspace.initialize(
            root_dir=case_dir,
            case_id="CASE-F5",
            examiner="Abdul Haadi",
        )
        pub_file = ws.keys_dir / f"{kp.key_id}.ed25519.pub"
        rogue_kp = SigningKeyPair.generate()
        rogue_pub_file = self.tmp_dir / "rogue.ed25519.pub"
        rogue_kp.save_public_key_file(self.tmp_dir)
        rogue_pub_file = self.tmp_dir / f"{rogue_kp.key_id}.ed25519.pub"

        manifest_path = self.tmp_dir / "manifest.json"
        export_signed_manifest(ws, manifest_path)

        # State 1: Valid but untrusted key (no trusted key registered yet)
        with ws.connect() as conn:
            res_untrusted = CustodyChain(conn).verify_chain()
        self.assertTrue(res_untrusted.valid)
        self.assertFalse(res_untrusted.trusted_signer)
        self.assertEqual(res_untrusted.status, STATUS_VALID_UNTRUSTED_KEY)

        m_untrusted = verify_signed_manifest(manifest_path)
        self.assertTrue(m_untrusted.valid)
        self.assertFalse(m_untrusted.trusted_signer)
        self.assertEqual(m_untrusted.status, STATUS_VALID_UNTRUSTED_KEY)

        # Explicitly supplying a mismatched --trusted-pubkey must fail verification
        m_wrong_key = verify_signed_manifest(manifest_path, trusted_pubkey=rogue_pub_file)
        self.assertFalse(m_wrong_key.valid)
        self.assertFalse(m_wrong_key.trusted_signer)
        self.assertEqual(m_wrong_key.status, STATUS_VALID_UNTRUSTED_KEY)

        # State 2: Valid and trusted (via explicit --trusted-pubkey or TrustedKeyStore)
        m_trusted = verify_signed_manifest(manifest_path, trusted_pubkey=pub_file)
        self.assertTrue(m_trusted.valid)
        self.assertTrue(m_trusted.trusted_signer)
        self.assertEqual(m_trusted.status, STATUS_VALID_AND_TRUSTED)

        t_store = TrustedKeyStore(self.keystore_dir)
        t_store.add_key(pub_file, label="Examiner Key")
        with ws.connect() as conn:
            res_trusted = CustodyChain(conn).verify_chain(trust_store=t_store)
        self.assertTrue(res_trusted.valid)
        self.assertTrue(res_trusted.trusted_signer)
        self.assertEqual(res_trusted.status, STATUS_VALID_AND_TRUSTED)

        # State 3: Uncheckpointed tail entry added after last checkpoint
        with ws.connect() as conn:
            CustodyChain(conn).append_entry(
                actor="Abdul Haadi",
                action="UNCHECKPOINTED_NOTE",
                details={"note": "tail without checkpoint"},
            )
            res_tail = CustodyChain(conn).verify_chain(trust_store=t_store)
        self.assertFalse(res_tail.valid)
        self.assertEqual(res_tail.status, STATUS_UNCHECKPOINTED_TAIL)
        self.assertEqual(res_tail.uncheckpointed_tail_count, 1)

        # Exporting a manifest with an uncheckpointed tail must be refused
        with self.assertRaises(ValueError):
            export_signed_manifest(ws, self.tmp_dir / "should-fail.json")

        # Checkpoint the tail, then test State 4: Revoked / Invalid checkpoint
        with ws.connect() as conn:
            CustodyChain(conn).create_checkpoint(kp)
        t_store.revoke_key(kp.key_id)
        with ws.connect() as conn:
            res_revoked = CustodyChain(conn).verify_chain(trust_store=t_store)
        self.assertFalse(res_revoked.valid)
        self.assertEqual(res_revoked.status, STATUS_MISSING_OR_INVALID_CHECKPOINT)

        # State 5: Modified custody chain (sequence deletion or tamper)
        with ws.connect() as conn:
            conn.execute("UPDATE custody_journal SET action = 'FORGED' WHERE seq = 1")
            res_mod = CustodyChain(conn).verify_chain()
        self.assertFalse(res_mod.valid)
        self.assertEqual(res_mod.status, STATUS_MODIFIED_CUSTODY_CHAIN)

    # ---- F3: Offline Collector Symlink Escape & Metadata --------------------
    def test_f3_offline_collector_blocks_symlinks_to_host_and_records_metadata(self) -> None:
        host_secret = self.tmp_dir / "host_etc_shadow"
        host_secret.write_text("root:$6$HOST_SECRET_SHADOW_DO_NOT_LEAK:19000:0:99999:7:::\n", encoding="utf-8")

        outside_dir = self.tmp_dir / "host_outside_dir"
        outside_dir.mkdir()
        (outside_dir / "secret.txt").write_text("OUTSIDE_DIR_SECRET\n", encoding="utf-8")

        mounted = self.tmp_dir / "mounted_evidence"
        (mounted / "etc" / "cron.d").mkdir(parents=True)
        (mounted / "etc" / "cron.d" / "legit_job").write_text(
            "*/10 * * * * root /usr/bin/true\n", encoding="utf-8"
        )

        # Create symlinks inside mounted_root pointing to host_secret, outside_dir, and a broken target
        try:
            os.symlink(host_secret, mounted / "etc" / "passwd")
            os.symlink(host_secret, mounted / "etc" / "cron.d" / "evil_shadow_link")
            os.symlink(outside_dir, mounted / "etc" / "cron.d" / "linked_subdir")
            os.symlink("/nonexistent/broken/target", mounted / "etc" / "cron.d" / "broken_link")
        except OSError as exc:
            self.skipTest(f"OS does not permit unprivileged symlink creation in test environment: {exc}")

        collector = OfflineCollector(mounted)

        # 1. Direct file symlink (/etc/passwd -> host_etc_shadow)
        origin_pw, data_pw = collector.collect_step(
            PlaybookStep(
                step_id="pw",
                title="pw",
                collector="offline_passwd",
                target="/etc/passwd",
            )
        )
        self.assertNotIn(b"HOST_SECRET_SHADOW_DO_NOT_LEAK", data_pw)
        self.assertIn(b"[VESTARA-SYMLINK]", data_pw)
        self.assertEqual(len(collector.last_collected_metadata), 1)
        self.assertEqual(collector.last_collected_metadata[0].entry_type, "symlink")
        self.assertEqual(
            collector.last_collected_metadata[0].collection_status,
            "RECORDED_SYMLINK_NOT_DEREFERENCED",
        )

        # 2. Directory walk containing regular file, file symlink, dir symlink, and broken symlink
        origin_cron, data_cron = collector.collect_step(
            PlaybookStep(
                step_id="cron_dir",
                title="cron_dir",
                collector="offline_cron",
                target="/etc/cron.d",
            )
        )
        self.assertNotIn(b"HOST_SECRET_SHADOW_DO_NOT_LEAK", data_cron)
        self.assertNotIn(b"OUTSIDE_DIR_SECRET", data_cron)
        self.assertIn(b"/usr/bin/true", data_cron)
        self.assertIn(b"evil_shadow_link", data_cron)
        self.assertIn(b"linked_subdir", data_cron)
        self.assertIn(b"broken_link", data_cron)

        statuses = {m.relative_path: m.collection_status for m in collector.last_collected_metadata}
        self.assertEqual(statuses["/etc/cron.d/legit_job"], "COLLECTED_OK")
        self.assertEqual(
            statuses["/etc/cron.d/evil_shadow_link"],
            "RECORDED_SYMLINK_NOT_DEREFERENCED",
        )
        self.assertEqual(
            statuses["/etc/cron.d/broken_link"],
            "RECORDED_SYMLINK_NOT_DEREFERENCED",
        )
        self.assertEqual(
            statuses["/etc/cron.d/linked_subdir"],
            "RECORDED_SYMLINK_DIR_NOT_ENTERED",
        )

        # 3. Intermediate directory symlink (/etc/cron.d/linked_subdir/secret.txt)
        _, data_inter = collector.collect_step(
            PlaybookStep(
                step_id="inter",
                title="inter",
                collector="offline_cron",
                target="/etc/cron.d/linked_subdir/secret.txt",
            )
        )
        self.assertNotIn(b"OUTSIDE_DIR_SECRET", data_inter)
        self.assertEqual(
            collector.last_collected_metadata[0].collection_status,
            "UNFOLLOWED_INTERMEDIATE_SYMLINK",
        )

    # ---- F7: Interrupted & Disk-Full Atomic Acquisition ---------------------
    def test_f7_interrupted_and_disk_full_acquisitions_never_appear_verified(self) -> None:
        case_dir = self.tmp_dir / "case-f7"
        ws, _ = CaseWorkspace.initialize(
            root_dir=case_dir,
            case_id="CASE-F7",
            examiner="Abdul Haadi",
        )
        src_img = self.tmp_dir / "source.img"
        src_img.write_bytes(b"EVIDENCE_BLOCK_" * 1024)  # 15 KiB

        # Simulate ENOSPC (disk full) after the first 4 KiB chunk is written
        def fail_enospc(chunk: bytes, offset: int) -> None:
            if offset >= 4096:
                raise OSError(errno.ENOSPC, "No space left on destination device")

        with self.assertRaises(OSError):
            acquire_into_case(
                workspace=ws,
                source_path=src_img,
                evidence_id="EV-FULL-01",
                label="Disk Full Test",
                actor="Abdul Haadi",
                chunk_size=4096,
                write_chunk_hook=fail_enospc,
            )

        # Final .raw and .part must NOT exist; .incomplete must be retained and marked INCOMPLETE_FAILED
        self.assertFalse((ws.evidence_dir / "EV-FULL-01.raw").exists())
        self.assertFalse((ws.evidence_dir / "EV-FULL-01.raw.part").exists())
        self.assertTrue((ws.evidence_dir / "EV-FULL-01.raw.incomplete").is_file())

        rec = ws.get_evidence("EV-FULL-01")
        self.assertEqual(rec.verification_status, "INCOMPLETE_FAILED")
        self.assertEqual(rec.size_bytes, 4096)

        # Attempting to verify an INCOMPLETE_FAILED acquisition must raise ValueError
        with self.assertRaises(ValueError):
            verify_evidence_image(ws, "EV-FULL-01", actor="Abdul Haadi")

        # Custody journal must record both STARTED and FAILED and remain validly checkpointed
        with ws.connect() as conn:
            chain = CustodyChain(conn)
            actions = [e.action for e in chain.list_entries()]
            self.assertIn("EVIDENCE_ACQUISITION_STARTED", actions)
            self.assertIn("EVIDENCE_ACQUISITION_FAILED", actions)
            self.assertTrue(chain.verify_chain().valid)

    # ---- F8: Live SSH Host-Key, Timeout & Output-Limit Hardening ------------
    def test_f8_live_ssh_strict_host_key_output_bound_and_timeout(self) -> None:
        collector = LiveSshCollector(
            ssh_target="root@10.0.0.99",
            max_stdout_bytes=128,
            timeout_seconds=1.0,
            command_runner=lambda ctype, cmd: b"X" * 1024,
        )
        argv = collector.build_ssh_argv("ps auxww")
        self.assertIn("StrictHostKeyChecking=yes", " ".join(argv))
        self.assertNotIn("accept-new", " ".join(argv))

        step = PlaybookStep(
            step_id="procs",
            title="procs",
            collector="live_processes",
            target="ps_auxww",
        )
        _, out = collector.collect_step(step)
        self.assertIn(b"[VESTARA-TRUNCATED]", out)
        self.assertTrue(collector.last_collected_metadata["stdout_truncated"])

        # Test subprocess timeout and cleanup using python executable as mock ssh
        hanging_collector = LiveSshCollector(
            ssh_target="root@10.0.0.99",
            timeout_seconds=0.4,
        )
        with patch.object(
            hanging_collector,
            "build_ssh_argv",
            return_value=[sys.executable, "-c", "import time; time.sleep(30)"],
        ):
            with self.assertRaises(TimeoutError):
                hanging_collector.collect_step(step)

        # Test SSH host-key verification failure (exit 255)
        hostkey_fail_collector = LiveSshCollector(
            ssh_target="root@10.0.0.99",
            timeout_seconds=2.0,
        )
        with patch.object(
            hostkey_fail_collector,
            "build_ssh_argv",
            return_value=[
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('Host key verification failed.\\n'); sys.exit(255)",
            ],
        ):
            with self.assertRaises(RuntimeError) as ctx:
                hostkey_fail_collector.collect_step(step)
            self.assertIn("Host key verification failed", str(ctx.exception))

    # ---- F9: Dashboard DNS-Rebinding Defense & Doctor Diagnostics -----------
    def test_f9_dashboard_rejects_malicious_host_and_origin_headers(self) -> None:
        case_dir = self.tmp_dir / "case-f9"
        CaseWorkspace.initialize(
            root_dir=case_dir,
            case_id="CASE-F9",
            examiner="Abdul Haadi",
        )
        srv = create_dashboard_server(case_dir, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Spoofed Host header (DNS rebinding attack) -> 403 Forbidden
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/summary", headers={"Host": "evil.attacker.com"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 403)
            conn.close()

            # 2. Spoofed Origin header -> 403 Forbidden
            conn2 = HTTPConnection("127.0.0.1", port, timeout=5)
            conn2.request(
                "GET",
                "/api/summary",
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Origin": "http://evil.attacker.com",
                },
            )
            resp2 = conn2.getresponse()
            self.assertEqual(resp2.status, 403)
            conn2.close()

            # 3. Legitimate loopback request -> 200 OK + CSP & X-Frame-Options headers
            conn3 = HTTPConnection("127.0.0.1", port, timeout=5)
            conn3.request("GET", "/", headers={"Host": f"127.0.0.1:{port}"})
            resp3 = conn3.getresponse()
            self.assertEqual(resp3.status, 200)
            self.assertEqual(resp3.getheader("X-Frame-Options"), "DENY")
            self.assertEqual(resp3.getheader("X-Content-Type-Options"), "nosniff")
            self.assertIn("default-src 'none'", resp3.getheader("Content-Security-Policy", ""))
            conn3.close()
        finally:
            srv.shutdown()
            srv.server_close()

        # Verify vestara doctor runs cleanly against synthetic sysfs/procfs
        sysfs = self.tmp_dir / "sys"
        (sysfs / "block" / "sda").mkdir(parents=True)
        (sysfs / "block" / "sda" / "ro").write_text("1\n", encoding="utf-8")
        (sysfs / "block" / "sda" / "vestara_protected").write_text("1\n", encoding="utf-8")
        proc = self.tmp_dir / "proc"
        proc.mkdir()
        (proc / "swaps").write_text("Filename\tType\tSize\tUsed\tPriority\n", encoding="utf-8")

        diag = run_system_diagnostics(sysfs_root=sysfs, proc_root=proc)
        self.assertTrue(diag.swap_disabled)
        self.assertTrue(diag.kernel_protection_sysfs_present)
        self.assertEqual(len(diag.block_devices), 1)


if __name__ == "__main__":
    unittest.main()
