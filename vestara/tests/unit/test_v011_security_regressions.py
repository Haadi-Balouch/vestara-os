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
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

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


def _snapshot_f4_case(case_dir: Path) -> dict[str, object]:
    """Capture exact filesystem + SQLite + custody snapshot to prove zero mutation."""
    ev_dir = case_dir / "evidence"
    files: dict[str, tuple[str, int, bytes]] = {}
    if ev_dir.exists():
        for entry in sorted(ev_dir.iterdir(), key=lambda p: p.name):
            st = os.lstat(entry)
            if stat.S_ISLNK(st.st_mode):
                files[entry.name] = ("symlink", 0, os.readlink(entry).encode("utf-8"))
            elif stat.S_ISDIR(st.st_mode):
                files[entry.name] = ("dir", 0, b"")
            else:
                files[entry.name] = ("file", int(st.st_size), entry.read_bytes())

    conn = sqlite3.connect(str(case_dir / "case.sqlite"))
    try:
        items = conn.execute("SELECT * FROM evidence_items ORDER BY evidence_id ASC").fetchall()
        segs = conn.execute(
            "SELECT * FROM evidence_segments ORDER BY evidence_id ASC, segment_index ASC"
        ).fetchall()
        cust = conn.execute("SELECT * FROM custody_journal ORDER BY seq ASC").fetchall()
        cps = conn.execute("SELECT * FROM custody_checkpoints ORDER BY checkpoint_id ASC").fetchall()
    finally:
        conn.close()
    return {
        "files": files,
        "evidence_items": items,
        "evidence_segments": segs,
        "custody_journal": cust,
        "custody_checkpoints": cps,
    }


def _spawn_lock_holder_process(case_dir: Path, hold_seconds: float = 0.0) -> tuple[subprocess.Popen[str], Path]:
    """Spawn a genuinely separate OS process holding `CaseLifecycleLock` on `case_dir`."""
    ready_file = case_dir / f".lock_ready_{os.getpid()}_{time.monotonic_ns()}"
    script = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from vestara.evidence.durability import CaseLifecycleLock\n"
        "case_dir = Path(sys.argv[1])\n"
        "ready_file = Path(sys.argv[2])\n"
        "hold_s = float(sys.argv[3])\n"
        "lock = CaseLifecycleLock(case_dir)\n"
        "lock.acquire(blocking=True)\n"
        "try:\n"
        "    ready_file.write_text('LOCKED', encoding='utf-8')\n"
        "    if hold_s > 0:\n"
        "        time.sleep(hold_s)\n"
        "    else:\n"
        "        sys.stdin.readline()\n"
        "finally:\n"
        "    lock.release()\n"
    )
    env = dict(os.environ)
    src_root = str(Path(__file__).resolve().parents[2] / "src")
    env["PYTHONPATH"] = src_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.Popen(
        [sys.executable, "-c", script, str(case_dir), str(ready_file), str(hold_seconds)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    deadline = time.monotonic() + 10.0
    while not ready_file.exists():
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(f"Lock holder exited early ({proc.returncode}): {out} {err}")
        if time.monotonic() > deadline:
            proc.kill()
            raise TimeoutError("Timed out waiting for competing lock holder process")
        time.sleep(0.02)
    return proc, ready_file


class TestF4RawAcquisitionSecurityConcurrencyAndRecovery(unittest.TestCase):
    """Comprehensive F4 security, competing-lock, sysfs identity, and raw crash-recovery tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self._old_key_dir = os.environ.get("VESTARA_KEY_STORE")
        os.environ["VESTARA_KEY_STORE"] = str(self.tmp_dir / "isolated_keystore")

    def tearDown(self) -> None:
        if self._old_key_dir is None:
            os.environ.pop("VESTARA_KEY_STORE", None)
        else:
            os.environ["VESTARA_KEY_STORE"] = self._old_key_dir
        self._tmp.cleanup()

    def _new_case(self, name: str) -> tuple[CaseWorkspace, object, TrustedKeyStore]:
        case_dir = self.tmp_dir / name
        ws, kp = CaseWorkspace.initialize(
            root_dir=case_dir,
            case_id=name.upper(),
            examiner="Abdul Haadi",
        )
        trust_dir = self.tmp_dir / "trusted_pubkeys"
        store = TrustedKeyStore(trust_dir)
        store.add_key(kp.public_key_hex, label=name)
        return ws, kp, store

    # ---- F4a: Collisions, non-destructive quarantine, symlinks, renameat2 ---
    def test_f4a_collision_no_overwrite_non_destructive_quarantine_and_renameat2_fail_closed(self) -> None:
        from vestara.evidence import verify as verify_mod
        from vestara.evidence.durability import (
            UnsafeEvidencePathError,
            UnsupportedDurabilityPrimitiveError,
        )

        ws, _, _ = self._new_case("case-f4a-coll")
        src_img = self.tmp_dir / "src_f4a.img"
        src_img.write_bytes(b"F4A_COLLISION_DATA_" * 256)

        # Pre-existing collisions of every raw/E01 artifact name must fail before Step 2 (zero custody mutation)
        collision_cases = [
            ("EV-COL-1", "EV-COL-1.raw", False),
            ("EV-COL-2", "EV-COL-2.raw.part", False),
            ("EV-COL-3", "EV-COL-3.raw.incomplete", False),
            ("EV-COL-4", "EV-COL-4.raw.incomplete.0123456789abcdef", False),
            ("EV-COL-5", "EV-COL-5.e01", True),
            ("EV-COL-6", ".staging.EV-COL-6.e01", True),
        ]
        for eid, fname, is_dir in collision_cases:
            p = ws.evidence_dir / fname
            if is_dir:
                p.mkdir()
            else:
                p.write_bytes(b"EXISTING_SENTINEL")
            before = _snapshot_f4_case(ws.root_dir)
            with self.assertRaises(FileExistsError, msg=f"Should reject collision {fname}"):
                acquire_into_case(
                    workspace=ws,
                    source_path=src_img,
                    evidence_id=eid,
                    label="Collision",
                    actor="Abdul Haadi",
                )
            self.assertEqual(_snapshot_f4_case(ws.root_dir), before)

        # Mid-stream external creation of `<id>.raw.incomplete` before Step 10 failure:
        # Step 10 must preserve the planted file untouched and write partial bytes to `<id>.raw.incomplete.<16hex>`.
        planted_sentinel = b"PRE_EXISTING_INCOMPLETE_MUST_NOT_BE_OVERWRITTEN"

        def plant_and_fail(chunk: bytes, offset: int) -> None:
            if offset >= 1024:
                (ws.evidence_dir / "EV-NONCE-Q.raw.incomplete").write_bytes(planted_sentinel)
                raise OSError(errno.ENOSPC, "Disk full mid-stream")

        with self.assertRaises(OSError):
            acquire_into_case(
                workspace=ws,
                source_path=src_img,
                evidence_id="EV-NONCE-Q",
                label="Nonce Quarantine",
                actor="Abdul Haadi",
                chunk_size=1024,
                write_chunk_hook=plant_and_fail,
            )

        self.assertEqual((ws.evidence_dir / "EV-NONCE-Q.raw.incomplete").read_bytes(), planted_sentinel)
        nonce_files = [
            p for p in ws.evidence_dir.iterdir()
            if p.name.startswith("EV-NONCE-Q.raw.incomplete.")
        ]
        self.assertEqual(len(nonce_files), 1)
        rec_q = ws.get_evidence("EV-NONCE-Q")
        self.assertEqual(rec_q.verification_status, "INCOMPLETE_FAILED")
        self.assertEqual(rec_q.container_relpath, f"evidence/{nonce_files[0].name}")
        self.assertEqual(rec_q.size_bytes, 1024)

        # POSIX-specific real symlinked evidence/ dir + renameat2(RENAME_NOREPLACE) unavailability
        if os.name == "posix":
            ws_sym, _, _ = self._new_case("case-f4a-sym")
            outside = self.tmp_dir / "outside_ev_target"
            outside.mkdir()
            ws_sym.evidence_dir.rmdir()
            os.symlink(outside, ws_sym.evidence_dir)
            with self.assertRaises(UnsafeEvidencePathError):
                acquire_into_case(
                    workspace=ws_sym,
                    source_path=src_img,
                    evidence_id="EV-SYM-DIR",
                    label="Symlink Dir",
                    actor="Abdul Haadi",
                )
            self.assertEqual(list(outside.iterdir()), [])

            # Simulated renameat2(RENAME_NOREPLACE) ENOSYS -> fail closed with UnsupportedDurabilityPrimitiveError
            ws_rn, _, _ = self._new_case("case-f4a-rn2")

            def fake_no_renameat2(*args: object, **kwargs: object) -> None:
                raise UnsupportedDurabilityPrimitiveError("Simulated ENOSYS renameat2")

            with patch.object(verify_mod, "_posix_renameat2_noreplace", side_effect=fake_no_renameat2):
                with self.assertRaises(UnsupportedDurabilityPrimitiveError):
                    acquire_into_case(
                        workspace=ws_rn,
                        source_path=src_img,
                        evidence_id="EV-NO-RN2",
                        label="No renameat2",
                        actor="Abdul Haadi",
                    )
            self.assertFalse((ws_rn.evidence_dir / "EV-NO-RN2.raw").exists())

    # ---- F4b: Real competing-process CaseLifecycleLock serialization --------
    def test_f4b_competing_process_and_independent_fd_lock_serialization(self) -> None:
        from vestara.evidence.commit_recovery import recover_interrupted_acquisitions
        from vestara.evidence.durability import CaseLifecycleLock, CaseLockError

        ws, kp, store = self._new_case("case-f4b-lock")
        src1 = self.tmp_dir / "src_lock_1.img"
        src1.write_bytes(b"LOCK_BASE_EVIDENCE_" * 128)
        src2 = self.tmp_dir / "src_lock_2.img"
        src2.write_bytes(b"LOCK_SECOND_EVIDENCE_" * 128)

        # Acquire one clean raw image first so verify_evidence_image() has a real target
        acquire_into_case(ws, src1, "EV-LOCK-1", "Base", "Abdul Haadi")

        # 1. Competing OS process holds CaseLifecycleLock -> non-blocking acquire, verify, recovery
        #    all raise CaseLockError with ZERO filesystem, DB, or custody mutation!
        proc, ready_file = _spawn_lock_holder_process(ws.root_dir, hold_seconds=0.0)
        try:
            snap_before = _snapshot_f4_case(ws.root_dir)
            with self.assertRaises(CaseLockError):
                acquire_into_case(
                    ws, src2, "EV-LOCK-2", "Blocked", "Abdul Haadi", blocking_lock=False
                )
            with self.assertRaises(CaseLockError):
                verify_evidence_image(ws, "EV-LOCK-1", actor="Abdul Haadi", blocking_lock=False)
            with self.assertRaises(CaseLockError):
                recover_interrupted_acquisitions(
                    ws.root_dir,
                    actor="Abdul Haadi",
                    keypair=kp,
                    trusted_key_store=store,
                    blocking_lock=False,
                )
            self.assertEqual(_snapshot_f4_case(ws.root_dir), snap_before)
        finally:
            try:
                proc.communicate(input="\n", timeout=5)
            except Exception:
                proc.kill()
                proc.communicate(timeout=2)
            ready_file.unlink(missing_ok=True)

        # 2. Blocking serialization behind a genuinely competing OS process holding the lock for 0.4s
        proc2, ready2 = _spawn_lock_holder_process(ws.root_dir, hold_seconds=0.4)
        try:
            t0 = time.monotonic()
            rec2 = acquire_into_case(
                ws, src2, "EV-LOCK-2", "Serialized", "Abdul Haadi", blocking_lock=True
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(rec2.verification_status, "VERIFIED_AT_ACQUISITION")
            self.assertGreaterEqual(elapsed, 0.25)
        finally:
            proc2.communicate(timeout=5)
            ready2.unlink(missing_ok=True)

        # 3. While raw acquisition is actively mid-stream, an independent lock descriptor AND
        #    non-blocking recovery both observe CaseLockError with zero mutation.
        src3 = self.tmp_dir / "src_lock_3.img"
        src3.write_bytes(b"ACTIVE_STREAM_LOCK_CHECK_" * 128)
        observed_mid_lock_errors: list[str] = []

        def check_lock_mid_stream(chunk: bytes, offset: int) -> None:
            if offset == 0:
                indep_lock = CaseLifecycleLock(ws.root_dir)
                with self.assertRaises(CaseLockError):
                    indep_lock.acquire(blocking=False)
                observed_mid_lock_errors.append("indep_lock_blocked")
                with self.assertRaises(CaseLockError):
                    recover_interrupted_acquisitions(
                        ws.root_dir,
                        actor="Abdul Haadi",
                        keypair=kp,
                        trusted_key_store=store,
                        blocking_lock=False,
                    )
                observed_mid_lock_errors.append("recovery_blocked")

        rec3 = acquire_into_case(
            ws,
            src3,
            "EV-LOCK-3",
            "Midstream Lock",
            "Abdul Haadi",
            chunk_size=1024,
            write_chunk_hook=check_lock_mid_stream,
        )
        self.assertEqual(rec3.verification_status, "VERIFIED_AT_ACQUISITION")
        self.assertEqual(observed_mid_lock_errors, ["indep_lock_blocked", "recovery_blocked"])

        # After acquisition completes, recovery sees clean state (0 items) and custody is fully valid
        rep = recover_interrupted_acquisitions(
            ws.root_dir,
            actor="Abdul Haadi",
            keypair=kp,
            trusted_key_store=store,
            blocking_lock=True,
        )
        self.assertEqual(rep.items, ())
        with ws.connect() as conn:
            cres = CustodyChain(conn).verify_chain()
            self.assertTrue(cres.valid)
            self.assertEqual(cres.uncheckpointed_tail_count, 0)

    # ---- F4b (R3): E01 re-dispatch releases raw lock without self-deadlock --
    def test_f4b_verify_e01_redispatch_releases_raw_lock_without_deadlock(self) -> None:
        from vestara.evidence.durability import CaseLifecycleLock
        from vestara.evidence.verify import RawAcquisitionStateError

        ws, _, _ = self._new_case("case-f4b-redisp")
        src = self.tmp_dir / "redisp.img"
        src.write_bytes(b"REDISPATCH_PAYLOAD" * 64)
        acquire_into_case(ws, src, "EV-REDISP", "Raw First", "Abdul Haadi")

        # 1. Simulate record transitioning raw -> e01 between pre-lock read and under-lock re-read
        real_get = ws.get_evidence
        call_count = {"n": 0}

        def flipped_get(eid: str, *, read_only: bool = False):
            call_count["n"] += 1
            rec = real_get(eid, read_only=read_only)
            if call_count["n"] == 2:
                # Under lock: pretend row transitioned to e01
                with ws.connect() as conn:
                    conn.execute(
                        "UPDATE evidence_items SET image_format = 'e01' WHERE evidence_id = ?",
                        (eid,),
                    )
                return real_get(eid, read_only=read_only)
            return rec

        lock_free_at_e01_entry = {"acquired": False}

        def fake_verify_e01(**kwargs: object) -> dict[str, object]:
            # Prove raw CaseLifecycleLock was completely released before verify_e01_evidence() ran!
            test_lock = CaseLifecycleLock(ws.root_dir)
            test_lock.acquire(blocking=False)
            try:
                lock_free_at_e01_entry["acquired"] = True
            finally:
                test_lock.release()
            return {"dispatched": "e01"}

        with patch.object(ws, "get_evidence", side_effect=flipped_get), patch(
            "vestara.evidence.e01_verify.verify_e01_evidence",
            side_effect=fake_verify_e01,
        ):
            res = verify_evidence_image(ws, "EV-REDISP", actor="Abdul Haadi")
        self.assertEqual(res, {"dispatched": "e01"})
        self.assertTrue(lock_free_at_e01_entry["acquired"])

        # Restore image_format='raw' and test record disappearing under lock -> KeyError, zero mutation
        with ws.connect() as conn:
            conn.execute(
                "UPDATE evidence_items SET image_format = 'raw' WHERE evidence_id = 'EV-REDISP'"
            )
        snap_before = _snapshot_f4_case(ws.root_dir)
        call_count2 = {"n": 0}

        def vanishing_get(eid: str, *, read_only: bool = False):
            call_count2["n"] += 1
            if call_count2["n"] == 2:
                raise KeyError(f"Evidence {eid!r} vanished")
            return real_get(eid, read_only=read_only)

        with patch.object(ws, "get_evidence", side_effect=vanishing_get):
            with self.assertRaises(KeyError):
                verify_evidence_image(ws, "EV-REDISP", actor="Abdul Haadi")
        self.assertEqual(_snapshot_f4_case(ws.root_dir), snap_before)

        # Record transitioning to INCOMPLETE_FAILED under lock -> RawAcquisitionStateError, zero mutation
        with ws.connect() as conn:
            conn.execute(
                "UPDATE evidence_items SET verification_status = 'INCOMPLETE_FAILED' WHERE evidence_id = 'EV-REDISP'"
            )
        snap_inc = _snapshot_f4_case(ws.root_dir)
        with self.assertRaises(RawAcquisitionStateError):
            verify_evidence_image(ws, "EV-REDISP", actor="Abdul Haadi")
        self.assertEqual(_snapshot_f4_case(ws.root_dir), snap_inc)

    # ---- F4c: Fail-stop EIO invariant (never EVIDENCE_ACQUIRED_WITH_READ_ERRORS)
    def test_f4c_raw_fail_stop_on_source_eio_never_emits_read_errors_action(self) -> None:
        ws, _, _ = self._new_case("case-f4c-eio")
        src = self.tmp_dir / "eio_src.img"
        src.write_bytes(b"EIO_TEST_BLOCK_" * 512)

        real_os_read = os.read
        reads = {"n": 0}

        def flaky_read(fd: int, size: int) -> bytes:
            reads["n"] += 1
            if reads["n"] == 2:
                raise OSError(errno.EIO, "Simulated source I/O read error")
            return real_os_read(fd, size)

        with patch("vestara.evidence.verify.os.read", side_effect=flaky_read):
            with self.assertRaises(OSError):
                acquire_into_case(
                    ws,
                    src,
                    "EV-EIO-RAW",
                    "EIO Fail-Stop",
                    "Abdul Haadi",
                    chunk_size=1024,
                )

        rec = ws.get_evidence("EV-EIO-RAW")
        self.assertEqual(rec.verification_status, "INCOMPLETE_FAILED")
        self.assertEqual(rec.read_error_assurance, "INCOMPLETE_OR_FAILED")
        self.assertNotEqual(rec.verification_status, "VERIFIED_AT_ACQUISITION")
        with ws.connect() as conn:
            chain = CustodyChain(conn)
            actions = [e.action for e in chain.list_entries() if e.evidence_id == "EV-EIO-RAW"]
            self.assertEqual(actions, ["EVIDENCE_ACQUISITION_STARTED", "EVIDENCE_ACQUISITION_FAILED"])
            self.assertNotIn("EVIDENCE_ACQUIRED_WITH_READ_ERRORS", actions)
            cres = chain.verify_chain()
            self.assertTrue(cres.valid)
            self.assertEqual(cres.uncheckpointed_tail_count, 0)

    # ---- F4c (R5 / R4): Source types, whole-disk & nested partition sysfs identity
    def test_f4c_source_type_whole_disk_and_partition_sysfs_identity_and_revalidation(self) -> None:
        from vestara.evidence.durability import UnsafeEvidencePathError
        from vestara.evidence.protection import EvidenceProtectionError

        ws, _, _ = self._new_case("case-f4c-sysfs")
        reg_src = self.tmp_dir / "plain_file.img"
        reg_src.write_bytes(b"REGULAR_FILE_BYTES" * 64)

        # 1. Regular file with require_block_protection=True -> fail closed with zero custody mutation
        snap0 = _snapshot_f4_case(ws.root_dir)
        with self.assertRaises(EvidenceProtectionError):
            acquire_into_case(
                ws,
                reg_src,
                "EV-REG-PROT",
                "Regular Not Block",
                "Abdul Haadi",
                require_block_protection=True,
            )
        self.assertEqual(_snapshot_f4_case(ws.root_dir), snap0)

        # 2. Directory / FIFO source rejected without hanging
        if os.name == "posix":
            dir_src = self.tmp_dir / "not_a_file_dir"
            dir_src.mkdir()
            with self.assertRaises(UnsafeEvidencePathError):
                acquire_into_case(ws, dir_src, "EV-DIR-SRC", "Dir", "Abdul Haadi")

            fifo_src = self.tmp_dir / "source.fifo"
            os.mkfifo(fifo_src)
            with self.assertRaises(UnsafeEvidencePathError):
                acquire_into_case(ws, fifo_src, "EV-FIFO-SRC", "FIFO", "Abdul Haadi")
            self.assertEqual(_snapshot_f4_case(ws.root_dir), snap0)

        # 3. Synthetic sysfs whole-disk AND nested partition tests (cross-platform via mocked fstat/major/minor)
        sysfs = self.tmp_dir / "fake_sys"
        # Whole disk: devices/virtual/block/sdb (8:16)
        dev_sdb = sysfs / "devices" / "virtual" / "block" / "sdb"
        dev_sdb.mkdir(parents=True)
        (dev_sdb / "dev").write_text("8:16\n", encoding="utf-8")
        (dev_sdb / "ro").write_text("1\n", encoding="utf-8")
        (dev_sdb / "vestara_protected").write_text("1\n", encoding="utf-8")

        # Parent disk sda (8:0) + nested partition sda1 (8:1)
        dev_sda = sysfs / "devices" / "pci0" / "block" / "sda"
        dev_sda1 = dev_sda / "sda1"
        dev_sda1.mkdir(parents=True)
        (dev_sda / "dev").write_text("8:0\n", encoding="utf-8")
        (dev_sda / "ro").write_text("1\n", encoding="utf-8")
        (dev_sda / "vestara_protected").write_text("1\n", encoding="utf-8")
        (dev_sda1 / "dev").write_text("8:1\n", encoding="utf-8")
        (dev_sda1 / "partition").write_text("1\n", encoding="utf-8")
        (dev_sda1 / "ro").write_text("1\n", encoding="utf-8")

        # On Windows without symlink privilege, test direct directory hierarchy if symlink unavailable;
        # on POSIX (and Windows with Developer Mode), use real symlinks matching Linux /sys layout.
        (sysfs / "block").mkdir(parents=True)
        (sysfs / "dev" / "block").mkdir(parents=True)
        try:
            os.symlink(dev_sdb, sysfs / "block" / "sdb")
            os.symlink(dev_sdb, sysfs / "dev" / "block" / "8:16")
            os.symlink(dev_sda, sysfs / "block" / "sda")
            os.symlink(dev_sda, sysfs / "dev" / "block" / "8:0")
            os.symlink(dev_sda1, sysfs / "dev" / "block" / "8:1")
            symlinks_supported = True
        except OSError:
            symlinks_supported = False

        if symlinks_supported:
            real_fstat = os.fstat

            def _make_blk_fstat(src_fd_box: dict[str, int], maj: int, mn: int):
                rdev_val = (maj << 8) | mn

                def _fake_fstat(fd: int):
                    st = real_fstat(fd)
                    if fd == src_fd_box.get("fd"):
                        return SimpleNamespace(
                            st_mode=(stat.S_IFBLK | 0o660),
                            st_rdev=rdev_val,
                            st_dev=st.st_dev,
                            st_ino=st.st_ino,
                            st_size=st.st_size,
                        )
                    return st

                return _fake_fstat

            def _run_with_mocked_blk(eid: str, maj: int, mn: int, **extra_kwargs):
                real_open = os.open
                box: dict[str, int] = {}

                def _capture_open(path, flags, *args, **kwargs):
                    fd = real_open(path, flags, *args, **kwargs)
                    if str(path) == str(reg_src) and "fd" not in box:
                        box["fd"] = fd
                    return fd

                with patch("vestara.evidence.verify.os.open", side_effect=_capture_open), patch(
                    "vestara.evidence.verify.os.fstat",
                    side_effect=_make_blk_fstat(box, maj, mn),
                ), patch.object(
                    os, "major", side_effect=lambda r: (r >> 8) & 0xFF, create=True
                ), patch.object(
                    os, "minor", side_effect=lambda r: r & 0xFF, create=True
                ):
                    return acquire_into_case(
                        ws,
                        reg_src,  # non-/dev/ path!
                        eid,
                        f"Block {eid}",
                        "Abdul Haadi",
                        sysfs_root=sysfs,
                        **extra_kwargs,
                    )

            # 3a. Whole disk via non-/dev/ path -> canonical /dev/sdb + KERNEL_EVIDENCE_LOCKED_RO
            rec_sdb = _run_with_mocked_blk("EV-BLK-SDB", 8, 16)
            self.assertEqual(rec_sdb.source_path, "/dev/sdb")
            self.assertEqual(rec_sdb.protection_state, "KERNEL_EVIDENCE_LOCKED_RO")

            # 3b. Nested partition sda1 via non-/dev/ path -> canonical /dev/sda1 + KERNEL_EVIDENCE_LOCKED_RO
            rec_sda1 = _run_with_mocked_blk("EV-BLK-SDA1", 8, 1)
            self.assertEqual(rec_sda1.source_path, "/dev/sda1")
            self.assertEqual(rec_sda1.protection_state, "KERNEL_EVIDENCE_LOCKED_RO")

            # 3c. Partition ro=0 while parent disk ro=1 & vestara_protected=1 -> MUST FAIL CLOSED!
            (dev_sda1 / "ro").write_text("0\n", encoding="utf-8")
            with self.assertRaises(EvidenceProtectionError):
                _run_with_mocked_blk("EV-BLK-PART-RW", 8, 1)
            (dev_sda1 / "ro").write_text("1\n", encoding="utf-8")

            # 3d. Mismatched sysfs dev attribute (dev="8:99" vs rdev 8:1) -> MUST FAIL CLOSED!
            (dev_sda1 / "dev").write_text("8:99\n", encoding="utf-8")
            with self.assertRaises(EvidenceProtectionError):
                _run_with_mocked_blk("EV-BLK-DEVMIS", 8, 1)
            (dev_sda1 / "dev").write_text("8:1\n", encoding="utf-8")

            # 3e. Escaping sysfs symlink -> MUST FAIL CLOSED!
            outside_dev = self.tmp_dir / "outside_sysfs_blk"
            outside_dev.mkdir()
            (outside_dev / "dev").write_text("8:32\n", encoding="utf-8")
            (outside_dev / "ro").write_text("1\n", encoding="utf-8")
            (outside_dev / "vestara_protected").write_text("1\n", encoding="utf-8")
            os.symlink(outside_dev, sysfs / "dev" / "block" / "8:32")
            with self.assertRaises(EvidenceProtectionError):
                _run_with_mocked_blk("EV-BLK-ESC", 8, 32)

            # 3f. Pre-stream protection revocation between initial check and Step 3 -> aborts before streaming!
            from vestara.evidence import verify as verify_mod

            real_verify_blk = verify_mod._verify_block_source_identity_and_protection
            verify_calls = {"n": 0}

            def revoke_on_second_call(*args, **kwargs):
                verify_calls["n"] += 1
                if verify_calls["n"] == 2:
                    (dev_sdb / "ro").write_text("0\n", encoding="utf-8")
                return real_verify_blk(*args, **kwargs)

            with patch.object(
                verify_mod,
                "_verify_block_source_identity_and_protection",
                side_effect=revoke_on_second_call,
            ):
                with self.assertRaises(EvidenceProtectionError):
                    _run_with_mocked_blk("EV-BLK-REVOKE", 8, 16)
            (dev_sdb / "ro").write_text("1\n", encoding="utf-8")
            self.assertFalse((ws.evidence_dir / "EV-BLK-REVOKE.raw").exists())

    # ---- R-1..R-9 + R-6b/R-7b Raw Crash-Recovery Matrix + 3x Idempotency ----
    def test_f4_r1_through_r9_raw_recovery_matrix_and_3x_idempotency(self) -> None:
        from vestara.common.hashing import hash_file
        from vestara.evidence.commit_recovery import (
            CommitOutcome,
            InconsistentRecoveryStateError,
            RecoveryAction,
            recover_interrupted_acquisitions,
        )

        def _assert_3x_idempotent(
            ws: CaseWorkspace,
            kp: object,
            store: TrustedKeyStore,
            eid: str,
            expected_outcome: CommitOutcome | None,
            expected_action: RecoveryAction | None,
            expected_err: str | None,
            expect_inconsistent_exc: bool = False,
        ) -> None:
            snap0 = _snapshot_f4_case(ws.root_dir)
            for _ in range(3):
                rep = recover_interrupted_acquisitions(
                    ws.root_dir,
                    actor="Abdul Haadi",
                    keypair=kp,
                    trusted_key_store=store,
                    blocking_lock=True,
                )
                matched = [it for it in rep.items if it.evidence_id == eid]
                if expected_outcome is None:
                    self.assertEqual(matched, [], f"Expected {eid} untouched/excluded, got {matched}")
                else:
                    self.assertEqual(len(matched), 1, f"Expected 1 item for {eid}, got {rep.items}")
                    self.assertEqual(matched[0].outcome, expected_outcome)
                    self.assertEqual(matched[0].action, expected_action)
                    self.assertEqual(matched[0].error_code, expected_err)
                self.assertEqual(_snapshot_f4_case(ws.root_dir), snap0)
            if expect_inconsistent_exc:
                with self.assertRaises(InconsistentRecoveryStateError):
                    recover_interrupted_acquisitions(
                        ws.root_dir,
                        actor="Abdul Haadi",
                        keypair=kp,
                        trusted_key_store=store,
                        raise_on_inconsistent=True,
                    )
                self.assertEqual(_snapshot_f4_case(ws.root_dir), snap0)

        def _append_signed(ws: CaseWorkspace, kp: object, eid: str, action: str, details: dict) -> None:
            ts = "2026-06-01T12:00:00Z"
            with ws.connect() as conn:
                ch = CustodyChain(conn)
                ch.append_entry("Abdul Haadi", action, evidence_id=eid, details=details, timestamp=ts)
                ch.create_checkpoint(kp, timestamp=ts)

        # R-1: Open raw start, 0 disk artifacts -> INDETERMINATE / RAW_OPEN_START_NO_ARTIFACT
        ws1, kp1, st1 = self._new_case("case-rec-r1")
        _append_signed(
            ws1, kp1, "EV-R1", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R1.raw.part"},
        )
        _assert_3x_idempotent(
            ws1, kp1, st1, "EV-R1",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_OPEN_START_NO_ARTIFACT",
        )

        # R-2: Open raw start + `.raw.part` -> INDETERMINATE / RAW_INTERRUPTED_STAGING_PART
        ws2, kp2, st2 = self._new_case("case-rec-r2")
        _append_signed(
            ws2, kp2, "EV-R2", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R2.raw.part"},
        )
        (ws2.evidence_dir / "EV-R2.raw.part").write_bytes(b"PARTIAL_RAW_STREAM")
        _assert_3x_idempotent(
            ws2, kp2, st2, "EV-R2",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_INTERRUPTED_STAGING_PART",
        )

        # R-3: Open raw start + promoted uncommitted `.raw` -> INDETERMINATE / RAW_PROMOTED_UNCOMMITTED
        ws3, kp3, st3 = self._new_case("case-rec-r3")
        _append_signed(
            ws3, kp3, "EV-R3", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R3.raw.part"},
        )
        (ws3.evidence_dir / "EV-R3.raw").write_bytes(b"PROMOTED_BEFORE_DB_COMMIT")
        _assert_3x_idempotent(
            ws3, kp3, st3, "EV-R3",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_PROMOTED_UNCOMMITTED",
        )

        # R-4: Open raw start + single quarantine `.raw.incomplete` (and nonce variant) -> RAW_QUARANTINE_UNCOMMITTED
        ws4, kp4, st4 = self._new_case("case-rec-r4")
        _append_signed(
            ws4, kp4, "EV-R4A", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R4A.raw.part"},
        )
        (ws4.evidence_dir / "EV-R4A.raw.incomplete").write_bytes(b"QUARANTINED_BEFORE_DB")
        _assert_3x_idempotent(
            ws4, kp4, st4, "EV-R4A",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_QUARANTINE_UNCOMMITTED",
        )
        _append_signed(
            ws4, kp4, "EV-R4B", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R4B.raw.part"},
        )
        (ws4.evidence_dir / "EV-R4B.raw.incomplete.0123456789abcdef").write_bytes(b"NONCE_QUARANTINED")
        _assert_3x_idempotent(
            ws4, kp4, st4, "EV-R4B",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_QUARANTINE_UNCOMMITTED",
        )

        # R-5a: `.raw.part` + `.raw.incomplete` conflict -> RAW_CONFLICTING_ARTIFACTS
        ws5, kp5, st5 = self._new_case("case-rec-r5")
        _append_signed(
            ws5, kp5, "EV-R5-PI", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R5-PI.raw.part"},
        )
        (ws5.evidence_dir / "EV-R5-PI.raw.part").write_bytes(b"PART")
        (ws5.evidence_dir / "EV-R5-PI.raw.incomplete").write_bytes(b"INC")
        _assert_3x_idempotent(
            ws5, kp5, st5, "EV-R5-PI",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_CONFLICTING_ARTIFACTS",
            expect_inconsistent_exc=True,
        )

        # R-5b: Multiple quarantine artifacts -> RAW_CONFLICTING_ARTIFACTS
        ws5b, kp5b, st5b = self._new_case("case-rec-r5b")
        (ws5b.evidence_dir / "EV-R5-MQ.raw.incomplete").write_bytes(b"Q1")
        (ws5b.evidence_dir / "EV-R5-MQ.raw.incomplete.abcdef0123456789").write_bytes(b"Q2")
        _assert_3x_idempotent(
            ws5b, kp5b, st5b, "EV-R5-MQ",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_CONFLICTING_ARTIFACTS",
            expect_inconsistent_exc=True,
        )

        # R-5c: Cross-format raw + E01 artifact conflict -> RAW_CONFLICTING_ARTIFACTS
        ws5c, kp5c, st5c = self._new_case("case-rec-r5c")
        (ws5c.evidence_dir / "EV-R5-XF.raw.part").write_bytes(b"RAW")
        (ws5c.evidence_dir / "EV-R5-XF.e01").mkdir()
        _assert_3x_idempotent(
            ws5c, kp5c, st5c, "EV-R5-XF",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_CONFLICTING_ARTIFACTS",
            expect_inconsistent_exc=True,
        )

        # R-5d: Anomalous custody sequences (duplicate start, duplicate FAILED, duplicate INTERRUPTED,
        #       mixed FAILED+INTERRUPTED, start-after-terminal, orphan FAILED, verify-on-failed,
        #       AND EVIDENCE_ACQUIRED_WITH_READ_ERRORS on raw) -> RAW_ANOMALOUS_CUSTODY_SEQUENCE
        anomalous_sequences = [
            ("EV-AN-DUPSTART", ["EVIDENCE_ACQUISITION_STARTED", "EVIDENCE_ACQUISITION_STARTED"]),
            ("EV-AN-DUPFAIL", ["EVIDENCE_ACQUISITION_STARTED", "EVIDENCE_ACQUISITION_FAILED", "EVIDENCE_ACQUISITION_FAILED"]),
            ("EV-AN-DUPINT", ["EVIDENCE_ACQUISITION_STARTED", "EVIDENCE_ACQUISITION_INTERRUPTED", "EVIDENCE_ACQUISITION_INTERRUPTED"]),
            ("EV-AN-MIXFI", ["EVIDENCE_ACQUISITION_STARTED", "EVIDENCE_ACQUISITION_FAILED", "EVIDENCE_ACQUISITION_INTERRUPTED"]),
            ("EV-AN-MIXAF", ["EVIDENCE_ACQUISITION_STARTED", "EVIDENCE_ACQUIRED", "EVIDENCE_ACQUISITION_FAILED"]),
            ("EV-AN-AFTER", ["EVIDENCE_ACQUISITION_FAILED", "EVIDENCE_ACQUISITION_STARTED"]),
            ("EV-AN-ORPHAN", ["EVIDENCE_ACQUISITION_FAILED"]),
            ("EV-AN-VERFAIL", ["EVIDENCE_ACQUISITION_STARTED", "EVIDENCE_ACQUISITION_FAILED", "EVIDENCE_VERIFY_PASS"]),
            ("EV-AN-VERONLY1", ["EVIDENCE_VERIFY_PASS"]),
            ("EV-AN-VERONLY2", ["EVIDENCE_VERIFY_PASS", "EVIDENCE_VERIFY_DB_ONLY_PASS"]),
            ("EV-AN-READERR", ["EVIDENCE_ACQUISITION_STARTED", "EVIDENCE_ACQUIRED_WITH_READ_ERRORS"]),
        ]
        from vestara.evidence.commit_recovery import _classify_raw_custody_sequence

        self.assertEqual(_classify_raw_custody_sequence([]), "EMPTY")
        self.assertEqual(
            _classify_raw_custody_sequence([{"seq": 1, "action": "EVIDENCE_ACQUIRED"}]),
            "COMMITTED_LEGACY",
        )
        self.assertEqual(
            _classify_raw_custody_sequence(
                [{"seq": 1, "action": "EVIDENCE_ACQUIRED"}, {"seq": 2, "action": "EVIDENCE_VERIFY_PASS"}]
            ),
            "COMMITTED_LEGACY",
        )
        self.assertEqual(
            _classify_raw_custody_sequence([{"seq": 1, "action": "EVIDENCE_VERIFY_PASS"}]),
            "ANOMALOUS",
        )
        self.assertEqual(
            _classify_raw_custody_sequence(
                [
                    {"seq": 1, "action": "EVIDENCE_VERIFY_PASS"},
                    {"seq": 2, "action": "EVIDENCE_VERIFY_DB_ONLY_PASS"},
                ]
            ),
            "ANOMALOUS",
        )
        for eid, actions in anomalous_sequences:
            ws_a, kp_a, st_a = self._new_case(f"case-{eid.lower()}")
            for act in actions:
                _append_signed(ws_a, kp_a, eid, act, {"image_format": "raw"})
            _assert_3x_idempotent(
                ws_a, kp_a, st_a, eid,
                CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE,
                "RAW_ANOMALOUS_CUSTODY_SEQUENCE",
                expect_inconsistent_exc=True,
            )

        # R-6(a): Real Step 10 failure with retained `.raw.incomplete` -> NOT_COMMITTED / NO_ACTION_NEEDED
        ws6a, kp6a, st6a = self._new_case("case-rec-r6a")
        src_img = self.tmp_dir / "rec_src.img"
        src_img.write_bytes(b"RECOVERY_PAYLOAD_DATA" * 256)

        def fail_at_1k(chunk: bytes, offset: int) -> None:
            if offset >= 1024:
                raise OSError(errno.ENOSPC, "Disk full")

        with self.assertRaises(OSError):
            acquire_into_case(
                ws6a, src_img, "EV-R6A", "Fail Partial", "Abdul Haadi",
                chunk_size=1024, write_chunk_hook=fail_at_1k,
            )
        _assert_3x_idempotent(
            ws6a, kp6a, st6a, "EV-R6A",
            CommitOutcome.NOT_COMMITTED, RecoveryAction.NO_ACTION_NEEDED, None,
        )

        # R-7 (untrusted signer): untrusted trust store rejects R-6(a) reconciliation fail-closed
        empty_trust = TrustedKeyStore(self.tmp_dir / "empty_untrusted_store")
        _assert_3x_idempotent(
            ws6a, kp6a, empty_trust, "EV-R6A",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_TERMINAL_FAILURE_MISMATCH",
            expect_inconsistent_exc=True,
        )

        # R-7: Tampering `.raw.incomplete` bytes flips R-6(a) -> INDETERMINATE / RAW_TERMINAL_FAILURE_MISMATCH
        inc_p = ws6a.evidence_dir / "EV-R6A.raw.incomplete"
        raw_b = bytearray(inc_p.read_bytes())
        raw_b[0] ^= 0xFF
        inc_p.write_bytes(bytes(raw_b))
        _assert_3x_idempotent(
            ws6a, kp6a, st6a, "EV-R6A",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_TERMINAL_FAILURE_MISMATCH",
            expect_inconsistent_exc=True,
        )

        # R-6(b): Real Step 10 0-byte failure (0 files, 0 DB item rows) -> NOT_COMMITTED / NO_ACTION_NEEDED
        ws6b, kp6b, st6b = self._new_case("case-rec-r6b-fail")

        def fail_at_0(chunk: bytes, offset: int) -> None:
            raise OSError("Immediate failure")

        with self.assertRaises(OSError):
            acquire_into_case(
                ws6b, src_img, "EV-R6B-F", "Fail Zero", "Abdul Haadi",
                chunk_size=1024, write_chunk_hook=fail_at_0,
            )
        _assert_3x_idempotent(
            ws6b, kp6b, st6b, "EV-R6B-F",
            CommitOutcome.NOT_COMMITTED, RecoveryAction.NO_ACTION_NEEDED, None,
        )
        # Unexpected artifact appearing on disk for 0-byte failure -> R-7
        (ws6b.evidence_dir / "EV-R6B-F.raw.incomplete").write_bytes(b"UNEXPECTED")
        _assert_3x_idempotent(
            ws6b, kp6b, st6b, "EV-R6B-F",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_TERMINAL_FAILURE_MISMATCH",
            expect_inconsistent_exc=True,
        )

        # R-6b(a): Consistent terminal raw EVIDENCE_ACQUISITION_INTERRUPTED with retained `.raw.incomplete`
        ws_ia, kp_ia, st_ia = self._new_case("case-rec-r6ba")
        qfile = ws_ia.evidence_dir / "EV-R6BA.raw.incomplete"
        qfile.write_bytes(b"INTERRUPTED_PARTIAL_BYTES" * 32)
        qh = hash_file(qfile)
        _append_signed(
            ws_ia, kp_ia, "EV-R6BA", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R6BA.raw.part"},
        )
        with ws_ia.connect() as conn:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state,
                    acquired_at, started_at, completed_at, acquisition_tool,
                    kernel_release, verified_at, verification_status,
                    image_format, container_relpath, compression_level,
                    segment_count, total_container_bytes,
                    acquired_stream_sha256, acquired_stream_blake2b, read_error_assurance
                ) VALUES (?, 'Int Partial', '/src', ?, ?, ?, ?, 'offline', 'FILE_IMAGE_SOURCE',
                          '2026-06-01T12:00:00Z', '2026-06-01T11:59:00Z', '2026-06-01T12:00:00Z',
                          'vestara-raw-streamer', '6.12', NULL, 'INCOMPLETE_FAILED',
                          'raw', 'evidence/EV-R6BA.raw.incomplete', 'none', 0, ?, ?, ?, 'INCOMPLETE_OR_FAILED')
                """,
                ("EV-R6BA", str(qfile), qh.size_bytes, qh.sha256, qh.blake2b, qh.size_bytes, qh.sha256, qh.blake2b),
            )
        _append_signed(
            ws_ia, kp_ia, "EV-R6BA", "EVIDENCE_ACQUISITION_INTERRUPTED",
            {
                "image_format": "raw",
                "disk_artifact_present": True,
                "retained_incomplete_relpath": "evidence/EV-R6BA.raw.incomplete",
                "retained_incomplete_path": str(qfile),
                "retained_size_bytes": qh.size_bytes,
                "retained_sha256": qh.sha256,
                "retained_blake2b": qh.blake2b,
            },
        )
        _assert_3x_idempotent(
            ws_ia, kp_ia, st_ia, "EV-R6BA",
            CommitOutcome.NOT_COMMITTED, RecoveryAction.NO_ACTION_NEEDED, None,
        )

        # R-6b(b): Exact zero-artifact terminal raw EVIDENCE_ACQUISITION_INTERRUPTED -> NOT_COMMITTED / NO_ACTION_NEEDED
        ws_ib, kp_ib, st_ib = self._new_case("case-rec-r6bb")
        _append_signed(
            ws_ib, kp_ib, "EV-R6BB", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R6BB.raw.part"},
        )
        with ws_ib.connect() as conn:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state,
                    acquired_at, started_at, completed_at, acquisition_tool,
                    kernel_release, verified_at, verification_status,
                    image_format, container_relpath, compression_level,
                    segment_count, total_container_bytes,
                    source_stream_sha256, source_stream_blake2b,
                    acquired_stream_sha256, acquired_stream_blake2b, read_error_assurance
                ) VALUES ('EV-R6BB', 'Int Zero', '/src', '', 0, '', '', 'offline', 'FILE_IMAGE_SOURCE',
                          '2026-06-01T12:00:00Z', '2026-06-01T11:59:00Z', '2026-06-01T12:00:00Z',
                          'vestara-raw-streamer', '6.12', NULL, 'INCOMPLETE_FAILED',
                          'raw', '', 'none', 0, 0, NULL, NULL, '', '', 'INCOMPLETE_OR_FAILED')
                """
            )
        _append_signed(
            ws_ib, kp_ib, "EV-R6BB", "EVIDENCE_ACQUISITION_INTERRUPTED",
            {
                "image_format": "raw",
                "disk_artifact_present": False,
                "retained_incomplete_relpath": None,
                "retained_incomplete_path": None,
                "retained_size_bytes": 0,
                "retained_sha256": None,
                "retained_blake2b": None,
            },
        )
        _assert_3x_idempotent(
            ws_ib, kp_ib, st_ib, "EV-R6BB",
            CommitOutcome.NOT_COMMITTED, RecoveryAction.NO_ACTION_NEEDED, None,
        )

        # R-7b: Every deviation from R-6b(b) (e.g., missing DB row, non-zero size, missing disk_artifact_present) -> INDETERMINATE
        ws_7b1, kp_7b1, st_7b1 = self._new_case("case-rec-r7b-norow")
        _append_signed(
            ws_7b1, kp_7b1, "EV-R7B1", "EVIDENCE_ACQUISITION_STARTED",
            {"image_format": "raw", "staging_relpath": "evidence/EV-R7B1.raw.part"},
        )
        _append_signed(
            ws_7b1, kp_7b1, "EV-R7B1", "EVIDENCE_ACQUISITION_INTERRUPTED",
            {
                "image_format": "raw",
                "disk_artifact_present": False,
                "retained_incomplete_relpath": None,
                "retained_incomplete_path": None,
                "retained_size_bytes": 0,
                "retained_sha256": None,
                "retained_blake2b": None,
            },
        )
        _assert_3x_idempotent(
            ws_7b1, kp_7b1, st_7b1, "EV-R7B1",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE,
            "RAW_TERMINAL_INTERRUPTION_MISMATCH",
            expect_inconsistent_exc=True,
        )

        # Non-zero size_bytes on R-6b(b) DB row -> R-7b
        with ws_ib.connect() as conn:
            conn.execute("UPDATE evidence_items SET size_bytes = 512 WHERE evidence_id = 'EV-R6BB'")
        _assert_3x_idempotent(
            ws_ib, kp_ib, st_ib, "EV-R6BB",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE,
            "RAW_TERMINAL_INTERRUPTION_MISMATCH",
            expect_inconsistent_exc=True,
        )

        # R-8: Unsafe raw artifact type (directory named `<id>.raw.part` + POSIX symlink) -> RAW_ARTIFACT_UNSAFE_TYPE
        ws8, kp8, st8 = self._new_case("case-rec-r8")
        (ws8.evidence_dir / "EV-R8.raw.part").mkdir()
        _assert_3x_idempotent(
            ws8, kp8, st8, "EV-R8",
            CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_ARTIFACT_UNSAFE_TYPE",
        )
        if os.name == "posix":
            sym_target = self.tmp_dir / "outside_r8_target.bin"
            sym_target.write_bytes(b"OUTSIDE_SYMLINK_TARGET")
            os.symlink(sym_target, ws8.evidence_dir / "EV-R8-SYM.raw.part")
            _assert_3x_idempotent(
                ws8, kp8, st8, "EV-R8-SYM",
                CommitOutcome.INDETERMINATE, RecoveryAction.PRESERVED_INDETERMINATE, "RAW_ARTIFACT_UNSAFE_TYPE",
            )

        # R-8b: Unreadable/corrupt DB with `.raw.part` -> DB_UNAVAILABLE
        ws8b, kp8b, st8b = self._new_case("case-rec-r8b")
        (ws8b.evidence_dir / "EV-R8B.raw.part").write_bytes(b"PART_CORRUPT_DB")
        ws8b.db_path.write_bytes(b"NOT_A_VALID_SQLITE_DATABASE")
        rep8b = recover_interrupted_acquisitions(
            ws8b.root_dir, actor="Abdul Haadi", keypair=kp8b, trusted_key_store=st8b
        )
        self.assertEqual(len(rep8b.items), 1)
        self.assertEqual(rep8b.items[0].outcome, CommitOutcome.INDETERMINATE)
        self.assertEqual(rep8b.items[0].error_code, "DB_UNAVAILABLE")

        # R-9: Clean committed raw evidence untouched + non-conforming filenames ignored
        ws9, kp9, st9 = self._new_case("case-rec-r9")
        acquire_into_case(ws9, src_img, "EV-R9-OK", "Clean Committed", "Abdul Haadi")
        (ws9.evidence_dir / ".hidden.raw").write_bytes(b"IGNORED_NONCONFORMING")
        (ws9.evidence_dir / "bad id.raw.part").write_bytes(b"IGNORED_SPACE")
        (ws9.evidence_dir / "foo..raw").write_bytes(b"IGNORED_DOTDOT")
        _assert_3x_idempotent(ws9, kp9, st9, "EV-R9-OK", None, None, None)
        rep9 = recover_interrupted_acquisitions(
            ws9.root_dir, actor="Abdul Haadi", keypair=kp9, trusted_key_store=st9
        )
        self.assertEqual(rep9.items, ())

    # ---- Stable-read concurrent modification detection in R-6 and R-6b ------
    def test_f4_stable_read_detects_concurrent_modification_in_r6_and_r6b(self) -> None:
        from vestara.common.hashing import hash_fd as real_hash_fd, hash_file
        from vestara.evidence import commit_recovery as cr_mod
        from vestara.evidence.commit_recovery import (
            CommitOutcome,
            RecoveryAction,
            recover_interrupted_acquisitions,
        )

        # 1. R-6(a) concurrent append during hash_fd -> INDETERMINATE / RAW_ARTIFACT_UNSTABLE_READ
        ws, kp, store = self._new_case("case-f4-unstable")
        src_img = self.tmp_dir / "unstable_src.img"
        src_img.write_bytes(b"STABLE_READ_PAYLOAD" * 256)

        def fail_at_1k(chunk: bytes, offset: int) -> None:
            if offset >= 1024:
                raise OSError(errno.ENOSPC, "Disk full")

        with self.assertRaises(OSError):
            acquire_into_case(
                ws, src_img, "EV-UNST-F", "Unstable Fail", "Abdul Haadi",
                chunk_size=1024, write_chunk_hook=fail_at_1k,
            )
        target_f = ws.evidence_dir / "EV-UNST-F.raw.incomplete"

        def mutating_hash_fd(fd: int):
            res = real_hash_fd(fd)
            # Mutate the underlying file between pre-fstat and post-fstat!
            with open(target_f, "ab") as fh:
                fh.write(b"CONCURRENT_WRITER_APPEND")
            return res

        with patch.object(cr_mod, "hash_fd", side_effect=mutating_hash_fd):
            rep = recover_interrupted_acquisitions(
                ws.root_dir, actor="Abdul Haadi", keypair=kp, trusted_key_store=store
            )
        matched = [it for it in rep.items if it.evidence_id == "EV-UNST-F"]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].outcome, CommitOutcome.INDETERMINATE)
        self.assertEqual(matched[0].action, RecoveryAction.PRESERVED_INDETERMINATE)
        self.assertEqual(matched[0].error_code, "RAW_ARTIFACT_UNSTABLE_READ")
        self.assertTrue(target_f.exists())

        # 2. R-6b(a) concurrent modification during hash_fd -> INDETERMINATE / RAW_ARTIFACT_UNSTABLE_READ
        ws2, kp2, store2 = self._new_case("case-f4-unstable-int")
        qf = ws2.evidence_dir / "EV-UNST-I.raw.incomplete"
        qf.write_bytes(b"STABLE_INT_BYTES" * 32)
        qh = hash_file(qf)
        ts = "2026-06-01T12:00:00Z"
        with ws2.connect() as conn:
            ch = CustodyChain(conn)
            ch.append_entry(
                "Abdul Haadi",
                "EVIDENCE_ACQUISITION_STARTED",
                evidence_id="EV-UNST-I",
                details={"image_format": "raw", "staging_relpath": "evidence/EV-UNST-I.raw.part"},
                timestamp=ts,
            )
            ch.create_checkpoint(kp2, timestamp=ts)
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state,
                    acquired_at, started_at, completed_at, acquisition_tool,
                    kernel_release, verified_at, verification_status,
                    image_format, container_relpath, compression_level,
                    segment_count, total_container_bytes,
                    acquired_stream_sha256, acquired_stream_blake2b, read_error_assurance
                ) VALUES ('EV-UNST-I', 'Int', '/src', ?, ?, ?, ?, 'offline', 'FILE_IMAGE_SOURCE',
                          ?, ?, ?, 'vestara-raw-streamer', '6.12', NULL, 'INCOMPLETE_FAILED',
                          'raw', 'evidence/EV-UNST-I.raw.incomplete', 'none', 0, ?, ?, ?, 'INCOMPLETE_OR_FAILED')
                """,
                (str(qf), qh.size_bytes, qh.sha256, qh.blake2b, ts, ts, ts, qh.size_bytes, qh.sha256, qh.blake2b),
            )
            ch.append_entry(
                "Abdul Haadi",
                "EVIDENCE_ACQUISITION_INTERRUPTED",
                evidence_id="EV-UNST-I",
                details={
                    "image_format": "raw",
                    "disk_artifact_present": True,
                    "retained_incomplete_relpath": "evidence/EV-UNST-I.raw.incomplete",
                    "retained_incomplete_path": str(qf),
                    "retained_size_bytes": qh.size_bytes,
                    "retained_sha256": qh.sha256,
                    "retained_blake2b": qh.blake2b,
                },
                timestamp=ts,
            )
            ch.create_checkpoint(kp2, timestamp=ts)

        def mutating_hash_fd_2(fd: int):
            res = real_hash_fd(fd)
            with open(qf, "ab") as fh:
                fh.write(b"CONCURRENT_MUTATION_INT")
            return res

        with patch.object(cr_mod, "hash_fd", side_effect=mutating_hash_fd_2):
            rep2 = recover_interrupted_acquisitions(
                ws2.root_dir, actor="Abdul Haadi", keypair=kp2, trusted_key_store=store2
            )
        matched2 = [it for it in rep2.items if it.evidence_id == "EV-UNST-I"]
        self.assertEqual(len(matched2), 1)
        self.assertEqual(matched2[0].outcome, CommitOutcome.INDETERMINATE)
        self.assertEqual(matched2[0].action, RecoveryAction.PRESERVED_INDETERMINATE)
        self.assertEqual(matched2[0].error_code, "RAW_ARTIFACT_UNSTABLE_READ")
        self.assertTrue(qf.exists())

    # ---- Native Debian 13 privileged loopback (whole disk + partition) ------
    @unittest.skipUnless(
        os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
        "Requires native Linux root for losetup/mknod block-device verification",
    )
    def test_f4_native_linux_privileged_loopback_whole_disk_and_partition_symlink_and_mknod(self) -> None:
        import shutil
        import struct
        from vestara.evidence.protection import (
            EvidenceProtectionError,
            check_device_protection,
        )

        losetup = shutil.which("losetup")
        blockdev = shutil.which("blockdev")
        if not losetup or not blockdev:
            self.skipTest("losetup and blockdev are required for native loopback block test")

        # Create a 2 MiB disposable raw disk with a valid 1-partition MBR table (sector 2048..4095)
        backing = self.tmp_dir / "loop_backing.img"
        buf = bytearray(2 * 1024 * 1024)
        # MBR partition entry 1 at offset 446: type 0x83 (Linux), LBA start=2048, sectors=2048
        buf[446:462] = struct.pack("<BBBBBBBBII", 0x00, 0, 0, 0, 0x83, 0, 0, 0, 2048, 2048)
        buf[510:512] = b"\x55\xaa"
        # Fill partition payload with deterministic non-zero bytes
        part_off = 2048 * 512
        buf[part_off : part_off + 4096] = b"VESTARA_PART_DATA_" * 227 + b"XXXXXXXXXX"
        backing.write_bytes(bytes(buf))

        # On VESTARA kernel, `vestara_protected=1` latches irreversibly on a gendisk across
        # detach/reattach until reboot. Advance past any previously latched /dev/loopN slot.
        placeholders: list[str] = []
        dummy_img = self.tmp_dir / "dummy_hold.img"
        dummy_img.write_bytes(b"\x00" * 65536)
        loop_dev: str | None = None
        try:
            for _ in range(16):
                cand = subprocess.check_output(
                    [losetup, "--find", "--show", "--partscan", str(backing)], text=True
                ).strip()
                st_prot = check_device_protection(cand)
                if not st_prot.kernel_evidence_locked and not st_prot.disk_ro:
                    loop_dev = cand
                    break
                subprocess.run([losetup, "-d", cand], check=False)
                hold = subprocess.check_output(
                    [losetup, "--find", "--show", "--read-only", str(dummy_img)], text=True
                ).strip()
                placeholders.append(hold)
        finally:
            for h in placeholders:
                subprocess.run([losetup, "-d", h], check=False)

        if loop_dev is None:
            self.fail("Could not allocate an unlatched RW /dev/loopN device after 16 attempts")

        try:
            loop_name = Path(loop_dev).name
            part_dev = f"{loop_dev}p1"
            # Wait briefly for kernel/udev to expose partition node if partitionable
            deadline = time.monotonic() + 3.0
            while not Path(part_dev).exists() and time.monotonic() < deadline:
                time.sleep(0.05)

            ws, _, _ = self._new_case("case-f4-native-loop")

            # Create mknod device nodes outside /dev/ on a non-nodev filesystem (/var/tmp)
            # because /tmp is often mounted with `nodev` (returning EACCES before fstat).
            mknod_base = Path("/var/tmp") if Path("/var/tmp").is_dir() else self.tmp_dir
            with tempfile.TemporaryDirectory(dir=mknod_base, prefix="vestara-f4-mknod-") as mknod_tmp:
                mknod_dir = Path(mknod_tmp)
                disk_symlink = self.tmp_dir / "outside_disk_link"
                os.symlink(loop_dev, disk_symlink)
                st_disk = os.stat(loop_dev)
                disk_mknod = mknod_dir / "outside_disk_mknod"
                os.mknod(disk_mknod, stat.S_IFBLK | 0o600, st_disk.st_rdev)

                # 1. RW loopback disk accessed via non-/dev/ symlink AND mknod MUST be rejected!
                self.assertFalse(check_device_protection(loop_dev).disk_ro)
                for bad_path, eid in ((disk_symlink, "EV-RW-SYM"), (disk_mknod, "EV-RW-MKNOD")):
                    with self.assertRaises(EvidenceProtectionError):
                        acquire_into_case(
                            ws, bad_path, eid, "RW Loop", "Abdul Haadi",
                            require_block_protection=False,
                            allow_standard_ro_fallback=True,
                        )

                # 2. Set whole disk RO: without fallback still fails (no vestara_protected latch);
                #    with allow_standard_ro_fallback=True succeeds via custom mknod -> canonical /dev/loopX.
                subprocess.check_call([blockdev, "--setro", loop_dev])
                with self.assertRaises(EvidenceProtectionError):
                    acquire_into_case(
                        ws,
                        disk_mknod,
                        "EV-RO-NOFB-MKNOD",
                        "RO Without Latch",
                        "Abdul Haadi",
                        allow_standard_ro_fallback=False,
                    )
                rec_disk = acquire_into_case(
                    ws,
                    disk_mknod,
                    "EV-RO-MKNOD-DISK",
                    "RO Loop Whole Disk",
                    "Abdul Haadi",
                    allow_standard_ro_fallback=True,
                )
                self.assertEqual(rec_disk.source_path, f"/dev/{loop_name}")
                self.assertEqual(rec_disk.size_bytes, 2 * 1024 * 1024)

                # 3. Partition test (if kernel exposed /dev/loopXp1): test non-/dev/ symlink & mknod on partition
                if Path(part_dev).exists():
                    part_symlink = self.tmp_dir / "outside_part_link"
                    os.symlink(part_dev, part_symlink)
                    st_part = os.stat(part_dev)
                    part_mknod = mknod_dir / "outside_part_mknod"
                    os.mknod(part_mknod, stat.S_IFBLK | 0o600, st_part.st_rdev)

                    # If kernel kept partition ro=0 while parent loopX has ro=1, prove partition check rejects it!
                    part_ro_sysfs = Path(f"/sys/block/{loop_name}/{loop_name}p1/ro")
                    if part_ro_sysfs.is_file() and part_ro_sysfs.read_text(encoding="utf-8").strip() == "0":
                        with self.assertRaises(EvidenceProtectionError):
                            acquire_into_case(
                                ws,
                                part_symlink,
                                "EV-RW-PART-UNDER-RO-DISK",
                                "RW Part Under RO Disk",
                                "Abdul Haadi",
                                allow_standard_ro_fallback=True,
                            )

                    subprocess.check_call([blockdev, "--setro", part_dev])
                    rec_part = acquire_into_case(
                        ws,
                        part_symlink,
                        "EV-RO-SYM-PART",
                        "RO Loop Partition Symlink",
                        "Abdul Haadi",
                        allow_standard_ro_fallback=True,
                    )
                    self.assertEqual(rec_part.source_path, f"/dev/{loop_name}p1")
                    self.assertEqual(rec_part.size_bytes, 2048 * 512)

                    rec_part_mknod = acquire_into_case(
                        ws,
                        part_mknod,
                        "EV-RO-MKNOD-PART",
                        "RO Loop Partition Mknod",
                        "Abdul Haadi",
                        allow_standard_ro_fallback=True,
                    )
                    self.assertEqual(rec_part_mknod.source_path, f"/dev/{loop_name}p1")
                    self.assertEqual(rec_part_mknod.size_bytes, 2048 * 512)
        finally:
            subprocess.run([losetup, "-d", loop_dev], check=False)


if __name__ == "__main__":
    unittest.main()
