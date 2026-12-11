# SPDX-License-Identifier: GPL-3.0-or-later
"""Comprehensive regression tests for VESTARA OS v0.2.0 HOLD findings F3, F5, F6, F7, F8, and F9."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import errno
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from vestara.case import db as case_db_mod
from vestara.case.db import CaseWorkspace
from vestara.cli.main import main
from vestara.common import ed25519 as ed25519_mod
from vestara.common.ed25519 import (
    PrivateKeyPublicationError,
    SigningKeyPair,
    TrustedKeyStore,
    sign_bytes,
    verify_signature,
)
from vestara.common.hashing import hash_file
from vestara.common.time import utc_now_iso
from vestara.diagnostics.doctor import run_system_diagnostics
from vestara.evidence.custody import CustodyChain
from vestara.evidence.e01_verify import (
    AuditPersistenceOutcome,
    E01VerifyOutcome,
    _open_readonly_sqlite,
    verify_e01_evidence,
)
from vestara.evidence.ewf_verify_snapshot import IsolatedVerificationResult
from vestara.evidence.manifest import export_signed_manifest
from vestara.evidence.verify import (
    STATUS_CUSTODY_TRUST_FAILURE,
    acquire_into_case,
    verify_evidence_image,
)
from vestara.reporting.report import build_case_summary_dict

REPO_ROOT = Path(__file__).resolve().parents[3]


class TestRemediationF3F5F6F7F8F9(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="vestara-rem-f3f9-"))
        self.keystore_dir = self.tmp_dir / "isolated-keystore"
        self._prev_ks = os.environ.get("VESTARA_KEY_STORE")
        os.environ["VESTARA_KEY_STORE"] = str(self.keystore_dir)

    def tearDown(self) -> None:
        if self._prev_ks is None:
            os.environ.pop("VESTARA_KEY_STORE", None)
        else:
            os.environ["VESTARA_KEY_STORE"] = self._prev_ks
        # Restore write permissions before cleanup on Windows/POSIX
        for root, dirs, files in os.walk(self.tmp_dir, topdown=False):
            for name in files:
                p = Path(root) / name
                try:
                    os.chmod(p, 0o644)
                except OSError:
                    pass
            for name in dirs:
                p = Path(root) / name
                try:
                    os.chmod(p, 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # ---- F3: Hotplug Protection Accuracy & Doctor Reporting -----------------
    def test_f3_hotplug_docs_udev_and_doctor_accuracy(self) -> None:
        udev_file = (
            REPO_ROOT
            / "live-build"
            / "config"
            / "includes.chroot"
            / "etc"
            / "udev"
            / "rules.d"
            / "99-vestara-evidence-guard.rules"
        )
        udev_text = udev_file.read_text(encoding="utf-8")
        self.assertIn('ENV{UDISKS_AUTO}="0"', udev_text)
        self.assertIn('ENV{UDISKS_IGNORE}="1"', udev_text)
        self.assertIn("/usr/share/doc/vestara-tools/limitations.md", udev_text)
        self.assertNotIn("/usr/share/doc/vestara/limitations.md", udev_text)

        lim_text = (REPO_ROOT / "docs" / "limitations.md").read_text(encoding="utf-8")
        self.assertIn("UDisks2 automounting", lim_text)
        self.assertIn("does **not** auto-lock hotplugged block devices", lim_text)

        lb_readme = (REPO_ROOT / "live-build" / "README.md").read_text(encoding="utf-8")
        self.assertIn("does not auto-lock hotplugged block devices", lb_readme)

        sysfs = self.tmp_dir / "sys"
        (sysfs / "block" / "sda").mkdir(parents=True)
        (sysfs / "block" / "sda" / "ro").write_text("1\n", encoding="utf-8")
        (sysfs / "block" / "sda" / "vestara_protected").write_text("1\n", encoding="utf-8")
        ap_file = sysfs / "module" / "block" / "parameters" / "autoprotect"
        ap_file.parent.mkdir(parents=True)
        ap_file.write_text("N\n", encoding="utf-8")
        proc = self.tmp_dir / "proc"
        proc.mkdir()
        (proc / "swaps").write_text("Filename\tType\tSize\tUsed\tPriority\n", encoding="utf-8")

        diag_off = run_system_diagnostics(
            sysfs_root=sysfs, proc_root=proc, udev_rules_path=udev_file
        )
        self.assertFalse(diag_off.kernel_autoprotect_enabled)
        self.assertEqual(diag_off.udev_guard_policy, "UDISKS_AUTOMOUNT_SUPPRESSION_ONLY")
        self.assertEqual(
            diag_off.to_dict()["udev_guard_policy"], "UDISKS_AUTOMOUNT_SUPPRESSION_ONLY"
        )
        self.assertIs(diag_off.to_dict()["kernel_autoprotect_enabled"], False)

        ap_file.write_text("Y\n", encoding="utf-8")
        diag_on = run_system_diagnostics(
            sysfs_root=sysfs, proc_root=proc, udev_rules_path=udev_file
        )
        self.assertTrue(diag_on.kernel_autoprotect_enabled)

        diag_missing = run_system_diagnostics(
            sysfs_root=sysfs, proc_root=proc, udev_rules_path=self.tmp_dir / "nonexistent.rules"
        )
        self.assertEqual(diag_missing.udev_guard_policy, "MISSING")

    # ---- F5: Fail-Closed Untrusted Signer Semantics -------------------------
    def test_f5_untrusted_signer_fails_closed_across_raw_custody_and_manifest(self) -> None:
        case_dir = self.tmp_dir / "case-f5-strict"
        ws, kp = CaseWorkspace.initialize(
            root_dir=case_dir,
            case_id="CASE-F5-STRICT",
            examiner="Examiner Jane",
        )
        src = self.tmp_dir / "disk.img"
        src.write_bytes(b"F5_STRICT_TRUST_PAYLOAD_" * 128)
        acquire_into_case(ws, src, "EV-F5-01", "Suspect Disk", "Examiner Jane")

        manifest_path = self.tmp_dir / "f5-manifest.json"
        export_signed_manifest(ws, manifest_path)

        with ws.connect_readonly() as conn:
            seq_before = len(CustodyChain(conn).list_entries())

        # 1. Raw verify_evidence_image() fails closed with ZERO DB/custody mutation
        rep = verify_evidence_image(ws, "EV-F5-01", actor="Examiner Jane")
        self.assertFalse(rep.passed)
        self.assertEqual(rep.verification_status, STATUS_CUSTODY_TRUST_FAILURE)
        self.assertFalse(rep.authenticated_custody)
        self.assertFalse(rep.custody_mutated)
        self.assertIsNone(rep.custody_seq)

        with ws.connect_readonly() as conn:
            self.assertEqual(len(CustodyChain(conn).list_entries()), seq_before)
        self.assertEqual(ws.get_evidence("EV-F5-01").verification_status, "VERIFIED_AT_ACQUISITION")

        # 2. CLI evidence verify, custody verify, manifest verify ALL fail closed for untrusted key
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["evidence", "verify", str(case_dir), "EV-F5-01"]), 4)
            self.assertEqual(main(["custody", "verify", str(case_dir)]), 4)
            self.assertEqual(main(["manifest", "verify", str(manifest_path)]), 5)

            # Explicit --allow-untrusted-key opt-in returns 0 for cryptographically intact journals/manifests
            self.assertEqual(
                main(["custody", "verify", str(case_dir), "--allow-untrusted-key"]), 0
            )
            self.assertEqual(
                main(["manifest", "verify", str(manifest_path), "--allow-untrusted-key"]), 0
            )

        # 3. Trusting the key (via CLI trust add) enables clean exit 0 across all three
        pub_file = ws.keys_dir / f"{kp.key_id}.ed25519.pub"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["trust", "add", str(pub_file), "--label", "Jane"]), 0)
            self.assertEqual(main(["custody", "verify", str(case_dir)]), 0)
            self.assertEqual(main(["manifest", "verify", str(manifest_path)]), 0)
            self.assertEqual(main(["evidence", "verify", str(case_dir), "EV-F5-01"]), 0)

        # 4. Revoking the key makes all three fail closed again
        TrustedKeyStore(self.keystore_dir).revoke_key(kp.public_key_hex)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["custody", "verify", str(case_dir)]), 4)
            self.assertEqual(main(["manifest", "verify", str(manifest_path)]), 5)
            self.assertEqual(main(["evidence", "verify", str(case_dir), "EV-F5-01"]), 4)

    # ---- F6: PR_SET_PDEATHSIG(SIGKILL) After Privilege Drop -----------------
    def test_f6_launcher_reapplies_and_verifies_pdeathsig_after_privilege_drop(self) -> None:
        launcher_c = (
            REPO_ROOT
            / "vestara"
            / "src"
            / "vestara"
            / "evidence"
            / "_native"
            / "_ewf_sandbox_launcher.c"
        )
        src = launcher_c.read_text(encoding="utf-8")
        idx_setresuid = src.index("setresuid(tu, tu, tu)")
        idx_lockdown = src.index("clear_caps_and_lockdown();", idx_setresuid)
        idx_pdeath_set = src.index(
            "prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL", idx_lockdown
        )
        idx_pdeath_get = src.index("prctl(PR_GET_PDEATHSIG", idx_pdeath_set)
        idx_execve = src.index("execve(VESTARA_PYTHON_BIN", idx_pdeath_get)
        self.assertLess(idx_setresuid, idx_lockdown)
        self.assertLess(idx_lockdown, idx_pdeath_set)
        self.assertLess(idx_pdeath_set, idx_pdeath_get)
        self.assertLess(idx_pdeath_get, idx_execve)

    # ---- F7: openssh-server Removal & Live Credential Disclosure ------------
    def test_f7_openssh_server_removed_ssh_masked_and_live_credentials_documented(self) -> None:
        base_pkg = (
            REPO_ROOT / "live-build" / "config" / "package-lists" / "vestara-base.list.chroot"
        )
        pkgs = [
            ln.strip()
            for ln in base_pkg.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertNotIn("openssh-server", pkgs)
        self.assertIn("openssh-client", pkgs)
        # Preserve critical user-setup ordering
        self.assertEqual(pkgs[pkgs.index("live-config-systemd") + 1], "user-setup")

        hook_text = (
            REPO_ROOT
            / "live-build"
            / "config"
            / "hooks"
            / "live"
            / "0050-vestara-forensic-policy.hook.chroot"
        ).read_text(encoding="utf-8")
        self.assertIn("systemctl mask ssh.service ssh.socket", hook_text)

        lim_text = (REPO_ROOT / "docs" / "limitations.md").read_text(encoding="utf-8")
        self.assertIn("investigator", lim_text)
        self.assertIn("NOPASSWD: ALL", lim_text)
        self.assertIn("openssh-server", lim_text)

    # ---- F8: True Read-Only SQLite & Peer Verification Without Private Key --
    def test_f8_readonly_sqlite_non_mutation_and_peer_verify_without_private_key(self) -> None:
        case_dir = self.tmp_dir / "case-f8-ro"
        ws, kp = CaseWorkspace.initialize(
            root_dir=case_dir,
            case_id="CASE-F8-RO",
            examiner="Examiner Bob",
        )
        src = self.tmp_dir / "disk_f8.img"
        src.write_bytes(b"F8_READONLY_PEER_VERIFY_" * 256)
        acquire_into_case(ws, src, "EV-F8-01", "Peer Evidence", "Examiner Bob")
        pub_file = ws.keys_dir / f"{kp.key_id}.ed25519.pub"

        # Checkpoint WAL into main file and switch to DELETE journal mode so no -wal/-shm remain
        conn_cp = sqlite3.connect(str(ws.db_path))
        conn_cp.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn_cp.execute("PRAGMA journal_mode = DELETE;")
        conn_cp.close()
        self.assertFalse((case_dir / "case.sqlite-wal").exists())
        self.assertFalse((case_dir / "case.sqlite-shm").exists())

        # Remove private key completely to simulate peer-review workstation with public key only!
        priv_file = self.keystore_dir / f"{kp.key_id}.ed25519.key"
        self.assertTrue(priv_file.is_file())
        priv_file.unlink()
        self.assertFalse(priv_file.exists())

        # Mark case.sqlite read-only (0444) and snapshot exact bytes
        db_bytes_before = ws.db_path.read_bytes()
        os.chmod(ws.db_path, 0o444)

        # Read-only operations MUST succeed without creating -wal/-shm or altering case.sqlite
        meta = ws.load_metadata(read_only=True)
        self.assertEqual(meta.case_id, "CASE-F8-RO")
        summary = build_case_summary_dict(ws)
        self.assertEqual(summary["case"]["case_id"], "CASE-F8-RO")
        self.assertEqual(len(summary["evidence"]), 1)

        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["case", "info", str(case_dir)]), 0)
            self.assertEqual(
                main(["custody", "verify", str(case_dir), "--trusted-pubkey", str(pub_file)]),
                0,
            )
            self.assertEqual(
                main(
                    [
                        "evidence",
                        "verify",
                        str(case_dir),
                        "EV-F8-01",
                        "--read-only",
                        "--trusted-pubkey",
                        str(pub_file),
                    ]
                ),
                0,
            )

        ro_rep = verify_evidence_image(
            ws,
            "EV-F8-01",
            actor="Peer Reviewer",
            trusted_pubkey=pub_file,
            read_only=True,
        )
        self.assertTrue(ro_rep.passed)
        self.assertTrue(ro_rep.authenticated_custody)
        self.assertFalse(ro_rep.custody_mutated)
        self.assertIsNone(ro_rep.custody_seq)
        self.assertEqual(ro_rep.audit_persistence, "READ_ONLY_SKIPPED")

        # Confirm zero sidecars created and case.sqlite is byte-for-byte identical
        self.assertFalse((case_dir / "case.sqlite-wal").exists())
        self.assertFalse((case_dir / "case.sqlite-shm").exists())
        self.assertEqual(ws.db_path.read_bytes(), db_bytes_before)

    # ---- F9: revoke_key(pub_hex/path), Atomic Key Perms, & Doc Fixes --------
    def test_f9_revoke_key_by_hex_and_path_and_doc_fixes(self) -> None:
        store = TrustedKeyStore(self.keystore_dir)
        kp1 = SigningKeyPair.generate()
        kp2 = SigningKeyPair.generate()
        pub_dir = self.tmp_dir / "pubs"
        pub2_path = kp2.save_public_key_file(pub_dir)

        store.add_key(kp1.public_key_hex, label="Key 1")
        store.add_key(kp2.public_key_hex, label="Key 2")

        # Revoke by 64-char public_key_hex
        rev1 = store.revoke_key(kp1.public_key_hex)
        self.assertEqual(rev1["key_id"], kp1.key_id)
        self.assertEqual(rev1["status"], "REVOKED")

        # Revoke by .ed25519.pub file path
        rev2 = store.revoke_key(pub2_path)
        self.assertEqual(rev2["key_id"], kp2.key_id)
        self.assertEqual(rev2["status"], "REVOKED")

        # Save private key and verify permissions on POSIX
        priv_path = kp1.save_private_key_file(self.keystore_dir / "perm-test")
        self.assertTrue(priv_path.is_file())
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(priv_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(priv_path.parent.stat().st_mode), 0o700)

        # Verify doc & MOTD accuracy fixes
        ops_guide = (REPO_ROOT / "docs" / "e01-operations-guide.md").read_text(encoding="utf-8")
        self.assertIn(".vestara_case.lock", ops_guide)
        self.assertNotIn("holds `case.lock`", ops_guide)

        motd = (
            REPO_ROOT / "live-build" / "config" / "includes.chroot" / "etc" / "motd"
        ).read_text(encoding="utf-8")
        self.assertIn("export VESTARA_KEY_STORE=", motd)
        self.assertIn("sudo -E vestara trust add", motd)

        kdoc = (REPO_ROOT / "docs" / "kernel-evidence-protection.md").read_text(encoding="utf-8")
        self.assertIn("QUEUE_FLAG_VESTARA_PROTECTED", kdoc)
        self.assertIn("/dev/bsg/*", kdoc)
        self.assertNotIn("Not in block layer", kdoc)

    # ---- F8 Regression: Writable Legacy v1 DB Never Auto-Migrated in Read-Only Mode ----
    def test_f8_readonly_verify_never_migrates_writable_legacy_v1_db(self) -> None:
        case_dir = self.tmp_dir / "case-f8-legacy-v1"
        (case_dir / "evidence").mkdir(parents=True)
        (case_dir / "keys").mkdir(parents=True)

        kp = SigningKeyPair.generate()
        kp.save_private_key_file(self.keystore_dir)
        pub_file = kp.save_public_key_file(case_dir / "keys")
        TrustedKeyStore(self.keystore_dir).add_key(kp.public_key_hex, label="Legacy Key")

        img_path = case_dir / "evidence" / "EV-LEG-01.raw"
        img_path.write_bytes(b"LEGACY_V1_EVIDENCE_BYTES_" * 128)
        hashes = hash_file(img_path)
        created_at = utc_now_iso()

        # Construct a genuine writable Schema v1 SQLite database (no schema_migrations, no evidence_segments)
        db_path = case_dir / "case.sqlite"
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            conn.executescript(
                """
                PRAGMA journal_mode = DELETE;
                CREATE TABLE case_metadata (
                    case_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    examiner TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_key_hex TEXT NOT NULL
                );
                CREATE TABLE evidence_items (
                    evidence_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    image_path TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    blake2b TEXT NOT NULL,
                    acquisition_mode TEXT NOT NULL,
                    protection_state TEXT NOT NULL,
                    acquired_at TEXT NOT NULL,
                    verified_at TEXT,
                    verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED'
                );
                CREATE TABLE custody_journal (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    evidence_id TEXT,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL UNIQUE
                );
                CREATE TABLE custody_checkpoints (
                    checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    up_to_seq INTEGER NOT NULL,
                    entry_hash TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_key_hex TEXT NOT NULL,
                    signature_hex TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "INSERT INTO case_metadata VALUES (?, ?, ?, '', ?, ?, ?)",
                ("CASE-LEG-V1", "Legacy v1 Case", "Examiner Legacy", created_at, kp.key_id, kp.public_key_hex),
            )
            conn.execute(
                "INSERT INTO evidence_items VALUES (?, ?, ?, ?, ?, ?, ?, 'offline', 'FILE_IMAGE_SOURCE', ?, ?, 'VERIFIED_AT_ACQUISITION')",
                (
                    "EV-LEG-01",
                    "Legacy Disk",
                    "/dev/sdb",
                    "evidence/EV-LEG-01.raw",
                    hashes.size_bytes,
                    hashes.sha256,
                    hashes.blake2b,
                    created_at,
                    created_at,
                ),
            )
            chain = CustodyChain(conn)
            chain.append_entry(
                actor="Examiner Legacy",
                action="CASE_INIT",
                evidence_id=None,
                details={"case_id": "CASE-LEG-V1", "key_id": kp.key_id},
                timestamp=created_at,
            )
            chain.append_entry(
                actor="Examiner Legacy",
                action="EVIDENCE_ACQUIRED",
                evidence_id="EV-LEG-01",
                details={
                    "sha256": hashes.sha256,
                    "blake2b": hashes.blake2b,
                    "size_bytes": hashes.size_bytes,
                },
                timestamp=created_at,
            )
            chain.create_checkpoint(kp, timestamp=created_at)
            conn.commit()
        finally:
            conn.close()

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        self.assertEqual(ws.get_schema_version(), 1)
        db_bytes_before = db_path.read_bytes()

        def _forbid_writable(*_args, **_kwargs):
            raise AssertionError("Writable or auto-migrating DB accessor called during read_only=True!")

        with patch.object(CaseWorkspace, "connect", side_effect=_forbid_writable), patch.object(
            case_db_mod, "migrate_case_database_v3", side_effect=_forbid_writable
        ):
            ro_rep = verify_evidence_image(
                ws,
                "EV-LEG-01",
                actor="Peer Reviewer",
                trusted_pubkey=pub_file,
                read_only=True,
            )
            self.assertTrue(ro_rep.passed)
            self.assertFalse(ro_rep.custody_mutated)
            self.assertEqual(ro_rep.audit_persistence, "READ_ONLY_SKIPPED")

            # Also verify CLI `--read-only` WITHOUT `--actor` (exercises ws.load_metadata(read_only=True))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = main(
                    [
                        "evidence",
                        "verify",
                        str(case_dir),
                        "EV-LEG-01",
                        "--read-only",
                        "--trusted-pubkey",
                        str(pub_file),
                    ]
                )
            self.assertEqual(rc, 0)

        # DB must remain Schema v1, byte-for-byte identical, with zero WAL/SHM sidecars created
        self.assertEqual(ws.get_schema_version(), 1)
        self.assertEqual(db_path.read_bytes(), db_bytes_before)
        self.assertFalse((case_dir / "case.sqlite-wal").exists())
        self.assertFalse((case_dir / "case.sqlite-shm").exists())

    # ---- F8 Regression: Writable Legacy v2 DB Never Auto-Migrated in Read-Only Mode ----
    def test_f8_readonly_verify_never_migrates_writable_legacy_v2_db(self) -> None:
        case_dir = self.tmp_dir / "case-f8-legacy-v2"
        (case_dir / "evidence").mkdir(parents=True)
        (case_dir / "keys").mkdir(parents=True)

        kp = SigningKeyPair.generate()
        kp.save_private_key_file(self.keystore_dir)
        pub_file = kp.save_public_key_file(case_dir / "keys")
        TrustedKeyStore(self.keystore_dir).add_key(kp.public_key_hex, label="Legacy v2 Key")

        img_path = case_dir / "evidence" / "EV-LEG-02.raw"
        img_path.write_bytes(b"LEGACY_V2_EVIDENCE_BYTES_" * 128)
        hashes = hash_file(img_path)
        created_at = utc_now_iso()

        # Construct a genuine writable Schema v2 SQLite database (schema_migrations=2, v2 columns, no v3/evidence_segments)
        db_path = case_dir / "case.sqlite"
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            conn.executescript(
                """
                PRAGMA journal_mode = DELETE;
                CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                CREATE TABLE case_metadata (
                    case_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    examiner TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_key_hex TEXT NOT NULL
                );
                CREATE TABLE evidence_items (
                    evidence_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    image_path TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    blake2b TEXT NOT NULL,
                    acquisition_mode TEXT NOT NULL,
                    protection_state TEXT NOT NULL,
                    acquired_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    acquisition_tool TEXT NOT NULL DEFAULT 'vestara-raw-streamer',
                    kernel_release TEXT NOT NULL DEFAULT '',
                    source_metadata_json TEXT NOT NULL DEFAULT '{}',
                    verified_at TEXT,
                    verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED'
                );
                CREATE TABLE custody_journal (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    evidence_id TEXT,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL UNIQUE
                );
                CREATE TABLE custody_checkpoints (
                    checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    up_to_seq INTEGER NOT NULL,
                    entry_hash TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    public_key_hex TEXT NOT NULL,
                    signature_hex TEXT NOT NULL
                );
                """
            )
            conn.execute("INSERT INTO schema_migrations VALUES (2, ?)", (created_at,))
            conn.execute(
                "INSERT INTO case_metadata VALUES (?, ?, ?, '', ?, ?, ?)",
                ("CASE-LEG-V2", "Legacy v2 Case", "Examiner Legacy2", created_at, kp.key_id, kp.public_key_hex),
            )
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state, acquired_at,
                    started_at, completed_at, acquisition_tool, kernel_release,
                    source_metadata_json, verified_at, verification_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'offline', 'FILE_IMAGE_SOURCE', ?, ?, ?, 'vestara-raw-streamer', '6.12.0', '{}', ?, 'VERIFIED_AT_ACQUISITION')
                """,
                (
                    "EV-LEG-02",
                    "Legacy v2 Disk",
                    "/dev/sdc",
                    "evidence/EV-LEG-02.raw",
                    hashes.size_bytes,
                    hashes.sha256,
                    hashes.blake2b,
                    created_at,
                    created_at,
                    created_at,
                    created_at,
                ),
            )
            chain = CustodyChain(conn)
            chain.append_entry(
                actor="Examiner Legacy2",
                action="CASE_INIT",
                evidence_id=None,
                details={"case_id": "CASE-LEG-V2", "key_id": kp.key_id},
                timestamp=created_at,
            )
            chain.append_entry(
                actor="Examiner Legacy2",
                action="EVIDENCE_ACQUIRED",
                evidence_id="EV-LEG-02",
                details={
                    "sha256": hashes.sha256,
                    "blake2b": hashes.blake2b,
                    "size_bytes": hashes.size_bytes,
                },
                timestamp=created_at,
            )
            chain.create_checkpoint(kp, timestamp=created_at)
            conn.commit()
        finally:
            conn.close()

        ws = CaseWorkspace(case_dir, key_store_dir=self.keystore_dir)
        self.assertEqual(ws.get_schema_version(), 2)
        db_bytes_before = db_path.read_bytes()

        def _forbid_writable(*_args, **_kwargs):
            raise AssertionError("Writable or auto-migrating DB accessor called during read_only=True!")

        with patch.object(CaseWorkspace, "connect", side_effect=_forbid_writable), patch.object(
            case_db_mod, "migrate_case_database_v3", side_effect=_forbid_writable
        ):
            ro_rep = verify_evidence_image(
                ws,
                "EV-LEG-02",
                actor="Peer Reviewer",
                trusted_pubkey=pub_file,
                read_only=True,
            )
            self.assertTrue(ro_rep.passed)
            self.assertFalse(ro_rep.custody_mutated)
            self.assertEqual(ro_rep.audit_persistence, "READ_ONLY_SKIPPED")

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = main(
                    [
                        "evidence",
                        "verify",
                        str(case_dir),
                        "EV-LEG-02",
                        "--read-only",
                        "--trusted-pubkey",
                        str(pub_file),
                    ]
                )
            self.assertEqual(rc, 0)

        # DB must remain Schema v2, byte-for-byte identical, with zero WAL/SHM sidecars created
        self.assertEqual(ws.get_schema_version(), 2)
        self.assertEqual(db_path.read_bytes(), db_bytes_before)
        self.assertFalse((case_dir / "case.sqlite-wal").exists())
        self.assertFalse((case_dir / "case.sqlite-shm").exists())

    # ---- F8 Regression: WAL Visibility & Fail-Closed Snapshot Protection ----
    def test_f8_readonly_sqlite_preserves_wal_and_fails_closed_when_wal_unreadable(self) -> None:
        case_dir = self.tmp_dir / "case-f8-wal"
        ws, kp = CaseWorkspace.initialize(
            root_dir=case_dir,
            case_id="CASE-F8-WAL",
            examiner="Examiner WAL",
        )
        # Keep an open WAL writer that commits a row into case.sqlite-wal WITHOUT checkpointing
        writer = sqlite3.connect(str(ws.db_path), isolation_level=None)
        writer.execute("PRAGMA journal_mode = WAL;")
        writer.execute("PRAGMA wal_autocheckpoint = 0;")
        writer.execute("BEGIN IMMEDIATE;")
        writer.execute(
            """
            INSERT INTO evidence_items (
                evidence_id, label, source_path, image_path, size_bytes,
                sha256, blake2b, acquisition_mode, protection_state, acquired_at
            ) VALUES ('EV-WAL-UNCHECKPOINTED', 'Live WAL Row', '/dev/sdc',
                      'evidence/EV-WAL-UNCHECKPOINTED.raw', 16,
                      'a', 'b', 'offline', 'FILE_IMAGE_SOURCE', '2026-12-06T00:00:00Z')
            """
        )
        writer.execute("COMMIT;")

        wal_file = case_dir / "case.sqlite-wal"
        self.assertTrue(wal_file.is_file(), "Expected live uncheckpointed -wal file")
        self.assertGreater(wal_file.stat().st_size, 0, "Expected committed WAL frames in -wal")

        try:
            # 1. Normal read-only connections MUST read the committed WAL row (never ignore -wal!)
            with ws.connect_readonly() as ro_conn:
                row = ro_conn.execute(
                    "SELECT evidence_id FROM evidence_items WHERE evidence_id = 'EV-WAL-UNCHECKPOINTED'"
                ).fetchone()
                self.assertIsNotNone(row)

            e01_ro = _open_readonly_sqlite(ws.db_path, allow_immutable_fallback=True)
            try:
                row2 = e01_ro.execute(
                    "SELECT evidence_id FROM evidence_items WHERE evidence_id = 'EV-WAL-UNCHECKPOINTED'"
                ).fetchone()
                self.assertIsNotNone(row2)
            finally:
                e01_ro.close()

            # 2. If ?mode=ro fails while -wal is present, BOTH helpers MUST fail closed (never use immutable=1!)
            real_connect = sqlite3.connect

            def _fail_mode_ro_only(target, *args, **kwargs):
                if isinstance(target, str) and "?mode=ro" in target and "immutable=1" not in target:
                    raise sqlite3.OperationalError("attempt to write a readonly database")
                return real_connect(target, *args, **kwargs)

            with patch("vestara.case.db.sqlite3.connect", side_effect=_fail_mode_ro_only):
                with self.assertRaises(sqlite3.OperationalError) as ctx_ws:
                    with ws.connect_readonly():
                        pass
                self.assertIn("sidecar", str(ctx_ws.exception).lower())

                with self.assertRaises(sqlite3.OperationalError) as ctx_e01:
                    _open_readonly_sqlite(ws.db_path, allow_immutable_fallback=True)
                self.assertIn("sidecar", str(ctx_e01.exception).lower())
        finally:
            writer.close()

        # 3. Real POSIX non-root test: uncheckpointed -wal inside chmod 0555 directory MUST fail closed
        if os.name == "posix" and os.geteuid() != 0:
            ro_wal_dir = self.tmp_dir / "case-f8-wal-555"
            ws555, _ = CaseWorkspace.initialize(
                root_dir=ro_wal_dir,
                case_id="CASE-F8-WAL555",
                examiner="Examiner 555",
            )
            w555 = sqlite3.connect(str(ws555.db_path), isolation_level=None)
            w555.execute("PRAGMA journal_mode = WAL;")
            w555.execute("PRAGMA wal_autocheckpoint = 0;")
            w555.execute("BEGIN IMMEDIATE;")
            w555.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, label, source_path, image_path, size_bytes,
                    sha256, blake2b, acquisition_mode, protection_state, acquired_at
                ) VALUES ('EV-WAL-555', 'Uncheckpointed 555', '/dev/sdd',
                          'evidence/EV-WAL-555.raw', 16,
                          'a', 'b', 'offline', 'FILE_IMAGE_SOURCE', '2026-12-06T00:00:00Z')
                """
            )
            w555.execute("COMMIT;")
            # Copy main DB + non-empty -wal without -shm into a separate 0555 directory
            snap_dir = self.tmp_dir / "case-f8-wal-555-ro"
            snap_dir.mkdir()
            shutil.copy2(ws555.db_path, snap_dir / "case.sqlite")
            shutil.copy2(ro_wal_dir / "case.sqlite-wal", snap_dir / "case.sqlite-wal")
            w555.close()
            os.chmod(snap_dir / "case.sqlite", 0o444)
            os.chmod(snap_dir / "case.sqlite-wal", 0o444)
            os.chmod(snap_dir, 0o555)
            try:
                ws_snap = CaseWorkspace(snap_dir, key_store_dir=self.keystore_dir)
                with self.assertRaises(sqlite3.OperationalError) as ctx_555:
                    with ws_snap.connect_readonly():
                        pass
                self.assertIn("sidecar", str(ctx_555.exception).lower())
            finally:
                os.chmod(snap_dir, 0o755)

        # 4. Lock/busy error MUST NEVER fall back to immutable=1 even when zero sidecars exist
        cp_conn = sqlite3.connect(str(ws.db_path))
        cp_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        cp_conn.close()
        self.assertFalse((case_dir / "case.sqlite-wal").exists())
        self.assertFalse((case_dir / "case.sqlite-shm").exists())

        def _fail_busy(target, *args, **kwargs):
            if isinstance(target, str) and "immutable=1" in target:
                raise AssertionError("immutable=1 must NEVER be attempted on SQLITE_BUSY/locked")
            raise sqlite3.OperationalError("database is locked")

        with patch("vestara.case.db.sqlite3.connect", side_effect=_fail_busy):
            with self.assertRaises(sqlite3.OperationalError):
                with ws.connect_readonly():
                    pass

        # 5. allow_immutable_fallback=False (used by E01 audit persistence) MUST NEVER fall back
        def _fail_ro_no_imm(target, *args, **kwargs):
            if isinstance(target, str) and "immutable=1" in target:
                raise AssertionError("immutable=1 must NEVER be used when allow_immutable_fallback=False")
            raise sqlite3.OperationalError("attempt to write a readonly database")

        with patch("vestara.case.db.sqlite3.connect", side_effect=_fail_ro_no_imm):
            with self.assertRaises(sqlite3.OperationalError):
                _open_readonly_sqlite(ws.db_path, allow_immutable_fallback=False)

        # 6. Writable DB (0644) inside a non-writable (0555) directory MUST NOT qualify for immutable=1!
        #    (A process with write access to the DB file could still modify it in place.)
        if os.name == "posix" and os.geteuid() != 0:
            os.chmod(ws.db_path, 0o644)
            os.chmod(case_dir, 0o555)
            try:
                with self.assertRaises(sqlite3.OperationalError) as ctx_wdb:
                    with ws.connect_readonly():
                        pass
                self.assertIn("eligibility", str(ctx_wdb.exception).lower())
            finally:
                os.chmod(case_dir, 0o755)
                os.chmod(ws.db_path, 0o644)

        # Also verify cross-platform: mocked ?mode=ro failure on writable DB file refuses immutable=1
        def _fail_ro_writable_db(target, *args, **kwargs):
            if isinstance(target, str) and "immutable=1" in target:
                raise AssertionError("immutable=1 must NEVER be attempted when DB file is writable")
            raise sqlite3.OperationalError("attempt to write a readonly database")

        with patch("vestara.case.db.sqlite3.connect", side_effect=_fail_ro_writable_db):
            with self.assertRaises(sqlite3.OperationalError) as ctx_wdb2:
                with ws.connect_readonly():
                    pass
            self.assertIn("eligibility", str(ctx_wdb2.exception).lower())

        # 7. Cleanly checkpointed WAL-header DB (0444) inside chmod 0555 dir with ZERO sidecars works read-only
        if os.name == "posix" and os.geteuid() != 0:
            os.chmod(ws.db_path, 0o444)
            os.chmod(case_dir, 0o555)
            try:
                meta_555 = ws.load_metadata(read_only=True)
                self.assertEqual(meta_555.case_id, "CASE-F8-WAL")
                self.assertFalse((case_dir / "case.sqlite-wal").exists())
                self.assertFalse((case_dir / "case.sqlite-shm").exists())
            finally:
                os.chmod(case_dir, 0o755)
                os.chmod(ws.db_path, 0o644)

    # ---- F9 Regression: Atomic Exclusive Private-Key Creation & Failure Injection ----
    def test_f9_atomic_exclusive_private_key_write_and_failure_injection(self) -> None:
        kp = SigningKeyPair.generate()

        # 1. Existing regular file MUST NOT be truncated or overwritten
        dir_exist = self.keystore_dir / "f9-existing-file"
        dir_exist.mkdir(parents=True)
        existing_key = dir_exist / f"{kp.key_id}.ed25519.key"
        sentinel = b'{"sentinel":"DO_NOT_OVERWRITE"}\n'
        existing_key.write_bytes(sentinel)
        with self.assertRaises(FileExistsError):
            kp.save_private_key_file(dir_exist)
        self.assertEqual(existing_key.read_bytes(), sentinel)
        self.assertEqual(list(dir_exist.glob("*.tmp")), [])

        # 2. Existing symlink (live AND dangling) MUST be rejected without touching target
        dir_sym = self.keystore_dir / "f9-symlink-target"
        dir_sym.mkdir(parents=True)
        victim = self.tmp_dir / "victim.txt"
        victim.write_bytes(b"VICTIM_INTACT")
        sym_live = dir_sym / f"{kp.key_id}.ed25519.key"
        try:
            os.symlink(victim, sym_live)
            can_symlink = True
        except OSError:
            can_symlink = False

        if can_symlink:
            with self.assertRaises(FileExistsError):
                kp.save_private_key_file(dir_sym)
            self.assertEqual(victim.read_bytes(), b"VICTIM_INTACT")
            self.assertEqual(list(dir_sym.glob("*.tmp")), [])

            # Dangling symlink
            sym_live.unlink()
            missing_target = self.tmp_dir / "never_created.txt"
            os.symlink(missing_target, sym_live)
            with self.assertRaises(FileExistsError):
                kp.save_private_key_file(dir_sym)
            self.assertFalse(missing_target.exists())
            self.assertEqual(list(dir_sym.glob("*.tmp")), [])

            # Symlinked private key store directory
            real_store = self.keystore_dir / "f9-real-store"
            real_store.mkdir(parents=True)
            sym_store = self.keystore_dir / "f9-symlink-store"
            os.symlink(real_store, sym_store)
            with self.assertRaises(PermissionError):
                kp.save_private_key_file(sym_store)
            self.assertEqual(list(real_store.iterdir()), [])

        # 3. POSIX 0700 directory permission enforcement MUST fail closed
        if os.name == "posix":
            dir_perm_err = self.keystore_dir / "f9-fchmod-eperm"
            dir_perm_err.mkdir(mode=0o755, parents=True)
            with patch("vestara.common.ed25519.os.fchmod", side_effect=PermissionError(errno.EPERM, "denied")):
                with self.assertRaises(PermissionError):
                    kp.save_private_key_file(dir_perm_err)
            self.assertEqual(list(dir_perm_err.iterdir()), [])

            # Filesystem silently ignores fchmod leaving 0755 -> fstat check MUST fail closed
            dir_perm_noop = self.keystore_dir / "f9-fchmod-noop"
            dir_perm_noop.mkdir(mode=0o755, parents=True)
            os.chmod(dir_perm_noop, 0o755)
            with patch("vestara.common.ed25519.os.fchmod", return_value=None):
                with self.assertRaises(PermissionError):
                    kp.save_private_key_file(dir_perm_noop)
            self.assertEqual(list(dir_perm_noop.iterdir()), [])

        # 4. Crash / failure injection: os.write(), os.fsync(), and os.link() leave zero partial/tmp files
        dir_fail_w = self.keystore_dir / "f9-fail-write"
        with patch("vestara.common.ed25519.os.write", side_effect=OSError(errno.ENOSPC, "No space left")):
            with self.assertRaises(OSError):
                kp.save_private_key_file(dir_fail_w)
        self.assertFalse((dir_fail_w / f"{kp.key_id}.ed25519.key").exists())
        self.assertEqual(list(dir_fail_w.glob("*.tmp")), [])

        dir_fail_s = self.keystore_dir / "f9-fail-fsync"
        with patch("vestara.common.ed25519.os.fsync", side_effect=OSError(errno.EIO, "I/O error")):
            with self.assertRaises(OSError):
                kp.save_private_key_file(dir_fail_s)
        self.assertFalse((dir_fail_s / f"{kp.key_id}.ed25519.key").exists())
        self.assertEqual(list(dir_fail_s.glob("*.tmp")), [])

        dir_fail_l = self.keystore_dir / "f9-fail-link"
        pub_fn = "vestara.common.ed25519.os.link" if os.name == "posix" else "vestara.common.ed25519.os.rename"
        with patch(pub_fn, side_effect=FileExistsError(errno.EEXIST, "race")):
            with self.assertRaises(FileExistsError):
                kp.save_private_key_file(dir_fail_l)
        self.assertFalse((dir_fail_l / f"{kp.key_id}.ed25519.key").exists())
        self.assertEqual(list(dir_fail_l.glob("*.tmp")), [])

        # 5. Post-publication failure injection (POSIX):
        #    (a) os.unlink(tmp_name) fails AFTER os.link() published the final key ->
        #        raises PrivateKeyPublicationError(published=True, temp_removed=False, stage='post_publish_unlink')
        #        while preserving the published final key intact (0600).
        #    (b) os.fsync(dir_fd) fails AFTER os.link() and os.unlink(tmp_name) ->
        #        raises PrivateKeyPublicationError(published=True, temp_removed=True, stage='post_publish_dir_fsync')
        #        with zero temp leftovers and final key intact (0600).
        if os.name == "posix":
            dir_post_unlink = self.keystore_dir / "f9-post-publish-unlink-fail"
            with patch(
                "vestara.common.ed25519.os.unlink",
                side_effect=OSError(errno.EIO, "unlink failed after link"),
            ):
                with self.assertRaises(PrivateKeyPublicationError) as ctx_pu:
                    kp.save_private_key_file(dir_post_unlink)
            err_pu = ctx_pu.exception
            self.assertIsInstance(err_pu, OSError)
            self.assertTrue(err_pu.published)
            self.assertFalse(err_pu.temp_removed)
            self.assertEqual(err_pu.stage, "post_publish_unlink")
            self.assertEqual(err_pu.key_path, dir_post_unlink / f"{kp.key_id}.ed25519.key")
            self.assertTrue(err_pu.key_path.is_file())
            self.assertIsNotNone(err_pu.temp_path)
            self.assertTrue(err_pu.temp_path.is_file())
            self.assertEqual(stat.S_IMODE(err_pu.key_path.stat().st_mode), 0o600)
            self.assertEqual(SigningKeyPair.load_private_key_file(err_pu.key_path), kp)

            dir_post_fsync = self.keystore_dir / "f9-post-publish-dir-fsync-fail"
            real_fsync = os.fsync
            fsync_calls = {"n": 0}

            def _fail_second_fsync(fd_arg: int) -> None:
                fsync_calls["n"] += 1
                if fsync_calls["n"] == 2:
                    raise OSError(errno.EIO, "dir fsync failed")
                real_fsync(fd_arg)

            with patch("vestara.common.ed25519.os.fsync", side_effect=_fail_second_fsync):
                with self.assertRaises(PrivateKeyPublicationError) as ctx_pf:
                    kp.save_private_key_file(dir_post_fsync)
            err_pf = ctx_pf.exception
            self.assertIsInstance(err_pf, OSError)
            self.assertTrue(err_pf.published)
            self.assertTrue(err_pf.temp_removed)
            self.assertIsNone(err_pf.temp_path)
            self.assertEqual(err_pf.stage, "post_publish_dir_fsync")
            self.assertEqual(err_pf.key_path, dir_post_fsync / f"{kp.key_id}.ed25519.key")
            self.assertTrue(err_pf.key_path.is_file())
            self.assertEqual(list(dir_post_fsync.glob("*.tmp")), [])
            self.assertEqual(stat.S_IMODE(err_pf.key_path.stat().st_mode), 0o600)
            self.assertEqual(SigningKeyPair.load_private_key_file(err_pf.key_path), kp)

        # 6. Clean atomic publication succeeds with exact mode 0600 / 0700 and zero temp leftovers
        dir_ok = self.keystore_dir / "f9-clean-atomic"
        saved = kp.save_private_key_file(dir_ok)
        self.assertTrue(saved.is_file())
        self.assertEqual(list(dir_ok.glob("*.tmp")), [])
        loaded = SigningKeyPair.load_private_key_file(saved)
        self.assertEqual(loaded, kp)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(dir_ok.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)

    # ---- Test Hygiene: No Module-Level VESTARA_ALLOW_TEST_CRYPTO setdefault ----
    def test_hygiene_no_module_level_test_crypto_setdefault_and_prod_backend(self) -> None:
        import ast

        unit_dir = REPO_ROOT / "vestara" / "tests" / "unit"
        offenders: list[str] = []
        for test_file in sorted(unit_dir.glob("test_*.py")):
            tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr == "setdefault" and node.args:
                        arg0 = node.args[0]
                        if (
                            isinstance(arg0, ast.Constant)
                            and arg0.value == "VESTARA_ALLOW_TEST_CRYPTO"
                        ):
                            offenders.append(test_file.name)
                            break
        self.assertEqual(
            offenders,
            [],
            f"Test modules must not call os.environ.setdefault('VESTARA_ALLOW_TEST_CRYPTO', ...): {offenders}",
        )
        # When running with VESTARA_ALLOW_TEST_CRYPTO unset (including Debian 13 native validation),
        # the real production python3-cryptography backend must be active and verified.
        if os.environ.get("VESTARA_ALLOW_TEST_CRYPTO") != "1":
            self.assertTrue(
                ed25519_mod.HAS_CRYPTOGRAPHY,
                "Production python3-cryptography backend must be active when VESTARA_ALLOW_TEST_CRYPTO is unset",
            )
            kp = SigningKeyPair.generate()
            sig = sign_bytes(kp.private_seed_hex, b"vestara-prod-ed25519-check")
            self.assertTrue(verify_signature(kp.public_key_hex, b"vestara-prod-ed25519-check", sig))
            self.assertFalse(verify_signature(kp.public_key_hex, b"tampered", sig))


if __name__ == "__main__":
    unittest.main()
