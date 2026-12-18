# SPDX-License-Identifier: GPL-3.0-or-later
"""Comprehensive automated security and end-to-end API tests for the VESTARA Forensic Workstation GUI."""

from __future__ import annotations

from http.client import HTTPConnection
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from vestara.dashboard.jobs import JobCapacityError, JobManager
from vestara.dashboard.server import (
    _parse_linux_proc_net_tcp_peer_uid,
    create_workstation_server,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _load_synthetic_generator():
    script = REPO_ROOT / "testdata" / "scripts" / "make-synthetic-compromise.py"
    spec = importlib.util.spec_from_file_location("make_synthetic_compromise", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWorkstationGuiEndToEndAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="vestara-gui-test-"))
        self.cases_root = self.tmp_dir / "cases"
        self.cases_root.mkdir()
        self.keystore_dir = self.tmp_dir / "keystore"
        self._prev_ks = os.environ.get("VESTARA_KEY_STORE")
        os.environ["VESTARA_KEY_STORE"] = str(self.keystore_dir)

        # Fake sysfs with one unprotected disk (sdb) and one live system disk (sda)
        self.sysfs = self.tmp_dir / "sys"
        (self.sysfs / "block" / "sdb").mkdir(parents=True)
        (self.sysfs / "block" / "sdb" / "ro").write_text("1\n", encoding="utf-8")
        (self.sysfs / "block" / "sdb" / "vestara_protected").write_text("0\n", encoding="utf-8")
        (self.sysfs / "block" / "sdb" / "size").write_text("4096\n", encoding="utf-8")
        self.proc = self.tmp_dir / "proc"
        self.proc.mkdir()
        (self.proc / "swaps").write_text("Filename\tType\tSize\tUsed\tPriority\n", encoding="utf-8")

    def tearDown(self) -> None:
        if self._prev_ks is None:
            os.environ.pop("VESTARA_KEY_STORE", None)
        else:
            os.environ["VESTARA_KEY_STORE"] = self._prev_ks
        for root, dirs, files in os.walk(self.tmp_dir, topdown=False):
            for name in files:
                try:
                    os.chmod(Path(root) / name, 0o644)
                except OSError:
                    pass
            for name in dirs:
                try:
                    os.chmod(Path(root) / name, 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        req_headers = {"Host": f"127.0.0.1:{port}"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, resp_headers, data

    def _login(self, port: int, auth_token: str) -> dict[str, str]:
        """Authenticate via POST /api/auth/login and return session Cookie + per-session CSRF headers."""
        st, hdrs, raw = self._request(
            port,
            "POST",
            "/api/auth/login",
            body={"token": auth_token},
        )
        self.assertEqual(st, 200, f"Login failed ({st}): {raw!r}")
        data = json.loads(raw)
        self.assertTrue(data["authenticated"])
        csrf = data["csrf_token"]
        self.assertEqual(len(csrf), 64)
        set_cookie = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Strict", set_cookie)
        cookie_pair = set_cookie.split(";", 1)[0].strip()
        return {"Cookie": cookie_pair, "X-Vestara-Token": csrf}

    def test_01_loopback_only_bind_enforced(self) -> None:
        with self.assertRaises(ValueError):
            create_workstation_server(host="0.0.0.0", port=0, cases_root=self.cases_root)

    def test_02_full_workstation_workflow_and_security_controls(self) -> None:
        token_dir = self.tmp_dir / "ws-tokens"
        srv = create_workstation_server(
            case_dir=None,
            cases_root=self.cases_root,
            host="127.0.0.1",
            port=0,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=token_dir,
        )
        port = srv.server_address[1]
        auth_token = srv.vestara_state.auth_token
        token_file = srv.vestara_state.auth_token_file
        assert token_file is not None and token_file.is_file()
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(token_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(token_file.stat().st_mode), 0o600)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Unauthenticated GET / serves login shell with EMPTY csrf meta tag (zero token leaked!)
            st, hdrs, html_bytes = self._request(port, "GET", "/")
            self.assertEqual(st, 200)
            self.assertEqual(hdrs["x-frame-options"], "DENY")
            self.assertEqual(hdrs["x-content-type-options"], "nosniff")
            self.assertIn("default-src 'none'", hdrs["content-security-policy"])
            html_text = html_bytes.decode("utf-8")
            self.assertIn('<meta name="vestara-csrf" content=""', html_text)
            self.assertNotIn(auth_token, html_text)

            st_css, _, css_bytes = self._request(port, "GET", "/static/workstation.css")
            self.assertEqual(st_css, 200)
            self.assertIn(b"--bg-base", css_bytes)

            st_js, _, js_bytes = self._request(port, "GET", "/static/workstation.js")
            self.assertEqual(st_js, 200)
            self.assertIn(b"X-Vestara-Token", js_bytes)

            # 2. Security checks: spoofed Host/Origin, unauthenticated API (401), missing/bad CSRF (403), path traversal
            st_host, _, _ = self._request(
                port, "GET", "/api/bootstrap", headers={"Host": "attacker.example"}
            )
            self.assertEqual(st_host, 403)

            st_orig, _, _ = self._request(
                port, "GET", "/api/bootstrap", headers={"Origin": "http://attacker.example"}
            )
            self.assertEqual(st_orig, 403)

            st_unauth_get, _, _ = self._request(port, "GET", "/api/bootstrap")
            self.assertEqual(st_unauth_get, 401)

            st_unauth_post, _, _ = self._request(
                port, "POST", "/api/cases/create", body={"case_id": "X", "examiner": "Y"}
            )
            self.assertEqual(st_unauth_post, 401)

            # Authenticate via POST /api/auth/login (establishes HttpOnly SameSite=Strict cookie + session CSRF)
            auth_hdr = self._login(port, auth_token)
            cookie_only = {"Cookie": auth_hdr["Cookie"]}

            st_nocsrf, _, _ = self._request(
                port,
                "POST",
                "/api/cases/create",
                body={"case_id": "X", "examiner": "Y"},
                headers=cookie_only,
            )
            self.assertEqual(st_nocsrf, 403)

            st_badcsrf, _, _ = self._request(
                port,
                "POST",
                "/api/cases/create",
                body={"case_id": "X", "examiner": "Y"},
                headers={"Cookie": auth_hdr["Cookie"], "X-Vestara-Token": "0" * 64},
            )
            self.assertEqual(st_badcsrf, 403)

            st_trav, _, _ = self._request(port, "GET", "/static/../server.py", headers=auth_hdr)
            self.assertEqual(st_trav, 400)

            # 3. Bootstrap with no case open yet
            st_boot, _, raw_boot = self._request(port, "GET", "/api/bootstrap", headers=auth_hdr)
            self.assertEqual(st_boot, 200)
            boot = json.loads(raw_boot)
            self.assertIsNone(boot["summary"])
            self.assertGreaterEqual(len(boot["playbooks"]), 1)

            # 4. Protect device requires confirm=true
            st_p0, _, _ = self._request(
                port, "POST", "/api/devices/protect", body={"device": "/dev/sdb"}, headers=auth_hdr
            )
            self.assertEqual(st_p0, 400)
            st_p1, _, raw_p1 = self._request(
                port,
                "POST",
                "/api/devices/protect",
                body={"device": "/dev/sdb", "confirm": True},
                headers=auth_hdr,
            )
            self.assertEqual(st_p1, 200)
            self.assertEqual(json.loads(raw_p1)["protection_state"], "KERNEL_EVIDENCE_LOCKED_RO")

            # 5. Create new case (with auto_trust=True)
            st_cc, _, raw_cc = self._request(
                port,
                "POST",
                "/api/cases/create",
                body={
                    "case_id": "CASE-GUI-001",
                    "examiner": "Lead Investigator",
                    "title": "GUI End-to-End Test Case",
                    "auto_trust": True,
                },
                headers=auth_hdr,
            )
            self.assertEqual(st_cc, 201)
            cc_data = json.loads(raw_cc)
            case_dir = Path(cc_data["case_dir"])
            key_id = cc_data["key_id"]
            self.assertTrue(cc_data["auto_trusted"])

            # 6. Acquire real raw evidence via async background job
            src_img = self.tmp_dir / "suspect_disk.img"
            src_img.write_bytes(b"VESTARA_GUI_FORENSIC_EVIDENCE_" * 256)
            st_acq, _, raw_acq = self._request(
                port,
                "POST",
                "/api/evidence/acquire",
                body={
                    "source": str(src_img),
                    "evidence_id": "EV-GUI-01",
                    "label": "Suspect Disk Image",
                    "format": "raw",
                    "async": True,
                },
                headers=auth_hdr,
            )
            self.assertEqual(st_acq, 202)
            job_id = json.loads(raw_acq)["job_id"]

            job_data = None
            for _ in range(50):
                st_j, _, raw_j = self._request(port, "GET", f"/api/jobs/{job_id}", headers=auth_hdr)
                self.assertEqual(st_j, 200)
                job_data = json.loads(raw_j)
                if job_data["status"] in ("COMPLETED", "FAILED"):
                    break
                time.sleep(0.05)
            assert job_data is not None
            self.assertEqual(job_data["status"], "COMPLETED", msg=f"Job failed: {job_data}")

            # 7. Peer Verify (read-only) & Audited Verify
            st_vro, _, raw_vro = self._request(
                port,
                "POST",
                "/api/evidence/verify",
                body={"evidence_id": "EV-GUI-01", "read_only": True, "async": False},
                headers=auth_hdr,
            )
            self.assertEqual(st_vro, 200)
            vro = json.loads(raw_vro)
            self.assertTrue(vro["passed"])
            self.assertTrue(vro["authenticated_custody"])
            self.assertFalse(vro["custody_mutated"])
            self.assertEqual(vro["audit_persistence"], "READ_ONLY_SKIPPED")

            st_vrw, _, raw_vrw = self._request(
                port,
                "POST",
                "/api/evidence/verify",
                body={"evidence_id": "EV-GUI-01", "read_only": False, "async": False},
                headers=auth_hdr,
            )
            self.assertEqual(st_vrw, 200)
            vrw = json.loads(raw_vrw)
            self.assertTrue(vrw["passed"])
            self.assertTrue(vrw["custody_mutated"])

            # 8. Custody verify & Trust revoke / re-add
            st_cv, _, raw_cv = self._request(
                port, "POST", "/api/custody/verify", body={}, headers=auth_hdr
            )
            self.assertEqual(st_cv, 200)
            self.assertEqual(json.loads(raw_cv)["status"], "VALID_AND_TRUSTED")

            st_rev, _, _ = self._request(
                port, "POST", "/api/trust/revoke", body={"key_id": key_id}, headers=auth_hdr
            )
            self.assertEqual(st_rev, 200)
            st_cv2, _, raw_cv2 = self._request(
                port, "POST", "/api/custody/verify", body={}, headers=auth_hdr
            )
            self.assertEqual(st_cv2, 200)
            self.assertFalse(json.loads(raw_cv2)["valid"])

            pub_file = case_dir / "keys" / f"{key_id}.ed25519.pub"
            st_readd, _, _ = self._request(
                port,
                "POST",
                "/api/trust/add",
                body={"pubkey": str(pub_file), "label": "Re-Trusted"},
                headers=auth_hdr,
            )
            self.assertEqual(st_readd, 201)

            # 9. Run offline playbook on synthetic compromised root + correlate ATT&CK findings
            synth_mod = _load_synthetic_generator()
            mounted_root = self.tmp_dir / "synthetic_root"
            synth_mod.populate_synthetic_root(mounted_root)
            offline_pb = REPO_ROOT / "vestara" / "playbooks" / "disk-image-offline.yaml"

            st_pb, _, raw_pb = self._request(
                port,
                "POST",
                "/api/playbook/run-offline",
                body={"playbook": str(offline_pb), "mounted_root": str(mounted_root)},
                headers=auth_hdr,
            )
            self.assertEqual(st_pb, 200)
            self.assertGreaterEqual(len(json.loads(raw_pb)["artifacts_collected"]), 4)

            st_corr, _, raw_corr = self._request(
                port, "POST", "/api/correlate", body={}, headers=auth_hdr
            )
            self.assertEqual(st_corr, 200)
            corr = json.loads(raw_corr)
            self.assertGreater(corr["timeline_events_count"], 5)
            self.assertGreaterEqual(corr["findings_count"], 4)

            # 10. Recovery, Manifest export/verify, and Report package export
            st_rec, _, raw_rec = self._request(
                port, "POST", "/api/case/recover", body={}, headers=auth_hdr
            )
            self.assertEqual(st_rec, 200)
            self.assertEqual(json.loads(raw_rec)["items"], [])

            st_me, _, raw_me = self._request(
                port, "POST", "/api/manifest/export", body={}, headers=auth_hdr
            )
            self.assertEqual(st_me, 200)
            man_out = json.loads(raw_me)["output"]
            st_mv, _, raw_mv = self._request(
                port,
                "POST",
                "/api/manifest/verify",
                body={"manifest_path": man_out},
                headers=auth_hdr,
            )
            self.assertEqual(st_mv, 200)
            self.assertEqual(json.loads(raw_mv)["status"], "VALID_AND_TRUSTED")

            st_rep, _, raw_rep = self._request(
                port, "POST", "/api/report/export", body={}, headers=auth_hdr
            )
            self.assertEqual(st_rep, 200)
            rep_files = json.loads(raw_rep)["files"]
            self.assertTrue(Path(rep_files["report_html"]).is_file())
            self.assertTrue(Path(rep_files["summary_json"]).is_file())
            self.assertTrue(Path(rep_files["manifest_json"]).is_file())

            st_rhtml, _, rhtml = self._request(port, "GET", "/report.html", headers=auth_hdr)
            self.assertEqual(st_rhtml, 200)
            self.assertIn(b"CASE-GUI-001", rhtml)

            # 11. System audit log endpoint returns structured honest status
            st_aud, _, raw_aud = self._request(port, "GET", "/api/system/audit-log", headers=auth_hdr)
            self.assertEqual(st_aud, 200)
            self.assertIn("available", json.loads(raw_aud))
        finally:
            srv.shutdown()
            srv.server_close()
        # Token file must be automatically cleaned up on server_close()
        self.assertFalse(token_file.exists())

        # 12. Start a second server in strict --read-only peer mode against the same case (0444 DB!)
        db_path = case_dir / "case.sqlite"
        c_cp = sqlite3.connect(str(db_path))
        c_cp.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        c_cp.execute("PRAGMA journal_mode = DELETE;")
        c_cp.close()
        os.chmod(db_path, 0o444)

        ro_srv = create_workstation_server(
            case_dir=case_dir,
            host="127.0.0.1",
            port=0,
            read_only=True,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=token_dir,
        )
        ro_port = ro_srv.server_address[1]
        t_ro = threading.Thread(target=ro_srv.serve_forever, daemon=True)
        t_ro.start()
        try:
            ro_hdr = self._login(ro_port, ro_srv.vestara_state.auth_token)

            # Mutating POST is blocked with 403 in --read-only mode
            st_blk, _, _ = self._request(
                ro_port, "POST", "/api/correlate", body={}, headers=ro_hdr
            )
            self.assertEqual(st_blk, 403)

            # Audited verify (read_only=False) is blocked with 403
            st_blk2, _, _ = self._request(
                ro_port,
                "POST",
                "/api/evidence/verify",
                body={"evidence_id": "EV-GUI-01", "read_only": False},
                headers=ro_hdr,
            )
            self.assertEqual(st_blk2, 403)

            # Read-only peer verify succeeds with zero SQLite sidecar creation!
            st_ok, _, raw_ok = self._request(
                ro_port,
                "POST",
                "/api/evidence/verify",
                body={"evidence_id": "EV-GUI-01", "read_only": True},
                headers=ro_hdr,
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(json.loads(raw_ok)["passed"])
            self.assertFalse((case_dir / "case.sqlite-wal").exists())
            self.assertFalse((case_dir / "case.sqlite-shm").exists())
        finally:
            ro_srv.shutdown()
            ro_srv.server_close()

    def test_03_strict_json_boolean_validation_rejects_non_booleans(self) -> None:
        from unittest.mock import patch

        srv = create_workstation_server(
            cases_root=self.cases_root,
            host="127.0.0.1",
            port=0,
            read_only=False,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=self.tmp_dir / "ws-tokens-bool",
        )
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            hdr = self._login(port, srv.vestara_state.auth_token)

            # Create an active case with an untrusted key (auto_trust=False) and acquire raw evidence
            st_c, _, raw_c = self._request(
                port,
                "POST",
                "/api/cases/create",
                body={
                    "case_id": "CASE-BOOL-01",
                    "examiner": "Bool Examiner",
                    "auto_trust": False,
                },
                headers=hdr,
            )
            self.assertEqual(st_c, 201, raw_c.decode())
            src_img = self.tmp_dir / "bool_src.img"
            src_img.write_bytes(b"BOOL_TEST_DATA_" * 64)
            st_a, _, raw_a = self._request(
                port,
                "POST",
                "/api/evidence/acquire",
                body={
                    "source": str(src_img),
                    "evidence_id": "EV-BOOL-01",
                    "label": "Bool Disk",
                    "format": "raw",
                    "async": False,
                },
                headers=hdr,
            )
            self.assertEqual(st_a, 200, raw_a.decode())

            invalid_bools = ["false", "true", 0, 1, None]

            # 1. /api/devices/protect: confirm MUST reject non-booleans, False, and missing
            with patch(
                "vestara.dashboard.server.designate_device_protected",
                side_effect=AssertionError("designate_device_protected must not be called for invalid confirm"),
            ):
                for bad in invalid_bools + [False]:
                    st, _, raw = self._request(
                        port,
                        "POST",
                        "/api/devices/protect",
                        body={"device": "/dev/sdb", "confirm": bad},
                        headers=hdr,
                    )
                    self.assertEqual(st, 400, f"confirm={bad!r} should return 400, got {st}: {raw!r}")
                st_miss, _, _ = self._request(
                    port,
                    "POST",
                    "/api/devices/protect",
                    body={"device": "/dev/sdb"},
                    headers=hdr,
                )
                self.assertEqual(st_miss, 400)

            # 2. /api/evidence/verify: allow_untrusted_key, read_only, async MUST reject non-booleans
            for field in ("allow_untrusted_key", "read_only", "async"):
                for bad in invalid_bools:
                    st, _, raw = self._request(
                        port,
                        "POST",
                        "/api/evidence/verify",
                        body={"evidence_id": "EV-BOOL-01", field: bad},
                        headers=hdr,
                    )
                    self.assertEqual(
                        st, 400, f"/api/evidence/verify {field}={bad!r} should return 400, got {st}: {raw!r}"
                    )
                    self.assertIn("JSON boolean", raw.decode("utf-8"))

            # Confirm literal boolean allow_untrusted_key=False still fails closed for untrusted key
            st_vf, _, raw_vf = self._request(
                port,
                "POST",
                "/api/evidence/verify",
                body={
                    "evidence_id": "EV-BOOL-01",
                    "read_only": True,
                    "allow_untrusted_key": False,
                    "async": False,
                },
                headers=hdr,
            )
            self.assertEqual(st_vf, 200)
            self.assertFalse(json.loads(raw_vf)["passed"])
            self.assertEqual(json.loads(raw_vf)["verification_status"], "CUSTODY_TRUST_FAILURE")

            # 3. /api/cases/create: auto_trust MUST reject non-booleans
            for bad in invalid_bools:
                st, _, raw = self._request(
                    port,
                    "POST",
                    "/api/cases/create",
                    body={"case_id": "CASE-BOOL-BAD", "examiner": "Ex", "auto_trust": bad},
                    headers=hdr,
                )
                self.assertEqual(st, 400, f"auto_trust={bad!r} should return 400, got {st}: {raw!r}")

            # 4. /api/evidence/acquire: require_block_protection, allow_volatile_destination, async
            for field in ("require_block_protection", "allow_volatile_destination", "async"):
                for bad in invalid_bools:
                    st, _, raw = self._request(
                        port,
                        "POST",
                        "/api/evidence/acquire",
                        body={
                            "source": str(src_img),
                            "evidence_id": "EV-BOOL-02",
                            "label": "Bad Bool",
                            "format": "raw",
                            field: bad,
                        },
                        headers=hdr,
                    )
                    self.assertEqual(
                        st, 400, f"/api/evidence/acquire {field}={bad!r} should return 400, got {st}: {raw!r}"
                    )

            # 5. /api/case/recover: verify_segment_digests MUST reject non-booleans
            for bad in invalid_bools:
                st, _, raw = self._request(
                    port,
                    "POST",
                    "/api/case/recover",
                    body={"verify_segment_digests": bad},
                    headers=hdr,
                )
                self.assertEqual(
                    st, 400, f"/api/case/recover verify_segment_digests={bad!r} should return 400, got {st}: {raw!r}"
                )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_04_local_user_authorization_boundary_and_unprivileged_client_denial(self) -> None:
        """Prove loopback alone grants zero API access; verify both token auth & peer-UID denial."""
        token_dir = self.tmp_dir / "ws-tokens-auth"
        srv = create_workstation_server(
            cases_root=self.cases_root,
            host="127.0.0.1",
            port=0,
            read_only=False,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=token_dir,
        )
        port = srv.server_address[1]
        auth_token = srv.vestara_state.auth_token
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Unauthenticated GET / leaks ZERO tokens (empty csrf meta tag)
            st_root, _, html_raw = self._request(port, "GET", "/")
            self.assertEqual(st_root, 200)
            html_str = html_raw.decode("utf-8")
            self.assertIn('<meta name="vestara-csrf" content=""', html_str)
            self.assertNotIn(auth_token, html_str)

            # 2. /api/auth/status reports unauthenticated with zero secrets
            st_as, _, raw_as = self._request(port, "GET", "/api/auth/status")
            self.assertEqual(st_as, 200)
            self.assertEqual(json.loads(raw_as), {"authenticated": False})

            # 3. Every unauthenticated GET & POST API endpoint fails closed with 401
            for ep in ("/api/bootstrap", "/api/system", "/api/devices", "/api/cases", "/api/trust", "/api/jobs", "/report.html"):
                st, _, _ = self._request(port, "GET", ep)
                self.assertEqual(st, 401, f"Unauthenticated GET {ep} must return 401, got {st}")

            for ep, payload in (
                ("/api/cases/create", {"case_id": "UNAUTH", "examiner": "Mallory"}),
                ("/api/devices/protect", {"device": "/dev/sdb", "confirm": True}),
                ("/api/trust/add", {"pubkey": "0" * 64}),
                ("/api/trust/revoke", {"key_id": "deadbeefdeadbeef"}),
                ("/api/evidence/acquire", {"source": "/tmp/x", "evidence_id": "EV-1", "label": "X"}),
            ):
                st, _, _ = self._request(port, "POST", ep, body=payload)
                self.assertEqual(st, 401, f"Unauthenticated POST {ep} must return 401, got {st}")

            # 4. Invalid credentials rejected with 401; URL query-string tokens strictly rejected (400, zero cookie!)
            st_bad_login, _, _ = self._request(port, "POST", "/api/auth/login", body={"token": "0" * 64})
            self.assertEqual(st_bad_login, 401)
            st_bad_qs, hdrs_bad_qs, _ = self._request(port, "GET", "/?token=" + ("a" * 64))
            self.assertEqual(st_bad_qs, 400)
            self.assertNotIn("set-cookie", hdrs_bad_qs)
            st_valid_qs, hdrs_valid_qs, _ = self._request(port, "GET", f"/?token={auth_token}")
            self.assertEqual(st_valid_qs, 400)
            self.assertNotIn("set-cookie", hdrs_valid_qs)
            st_bad_bearer, _, _ = self._request(
                port, "GET", "/api/bootstrap", headers={"Authorization": f"Bearer {'b' * 64}"}
            )
            self.assertEqual(st_bad_bearer, 401)

            # 5. Authenticate strictly via POST /api/auth/login -> HttpOnly SameSite=Strict cookie
            login_hdr = self._login(port, auth_token)
            cookie_hdr = login_hdr["Cookie"]
            sess_csrf = login_hdr["X-Vestara-Token"]
            self.assertNotEqual(sess_csrf, auth_token)

            # Subsequent GET / with session cookie injects ONLY per-session CSRF (NEVER master auth_token!)
            st_authed_home, _, authed_html = self._request(
                port, "GET", "/", headers={"Cookie": cookie_hdr}
            )
            self.assertEqual(st_authed_home, 200)
            authed_text = authed_html.decode("utf-8")
            self.assertNotIn(auth_token, authed_text)
            m = re.search(r'<meta name="vestara-csrf" content="([0-9a-f]{64})"', authed_text)
            self.assertIsNotNone(m)
            assert m is not None
            self.assertEqual(m.group(1), sess_csrf)

            # Case path containment: opening/creating outside cases_root is forbidden (403)
            outside_dir = self.tmp_dir / "outside-cases-root"
            outside_dir.mkdir(exist_ok=True)
            st_out_create, _, _ = self._request(
                port,
                "POST",
                "/api/cases/create",
                body={
                    "case_dir": str(outside_dir / "escape"),
                    "case_id": "CASE-ESC",
                    "examiner": "Ex",
                },
                headers={"Cookie": cookie_hdr, "X-Vestara-Token": sess_csrf},
            )
            self.assertEqual(st_out_create, 403)
            st_out_open, _, _ = self._request(
                port,
                "POST",
                "/api/cases/open",
                body={"case_dir": str(outside_dir)},
                headers={"Cookie": cookie_hdr, "X-Vestara-Token": sess_csrf},
            )
            self.assertEqual(st_out_open, 403)

            # Logout invalidates session cookie cleanly
            st_lo, _, _ = self._request(
                port,
                "POST",
                "/api/auth/logout",
                body={},
                headers={"Cookie": cookie_hdr, "X-Vestara-Token": sess_csrf},
            )
            self.assertEqual(st_lo, 200)
            st_after_lo, _, _ = self._request(
                port, "GET", "/api/bootstrap", headers={"Cookie": cookie_hdr}
            )
            self.assertEqual(st_after_lo, 401)
        finally:
            srv.shutdown()
            srv.server_close()

        # 6. OS-level local peer-UID boundary: unprivileged local user (uid=65534) blocked even with Bearer token!
        srv_uid = create_workstation_server(
            cases_root=self.cases_root,
            host="127.0.0.1",
            port=0,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=self.tmp_dir / "ws-tokens-uid",
            allowed_client_uids=frozenset({0}),
            _peer_uid_resolver=lambda _c, _s: 65534,
        )
        uport = srv_uid.server_address[1]
        utok = srv_uid.vestara_state.auth_token
        tu = threading.Thread(target=srv_uid.serve_forever, daemon=True)
        tu.start()
        try:
            st_u1, _, _ = self._request(uport, "GET", "/")
            self.assertEqual(st_u1, 403)
            st_u2, _, _ = self._request(
                uport, "GET", "/api/bootstrap", headers={"Authorization": f"Bearer {utok}"}
            )
            self.assertEqual(st_u2, 403)
            st_u3, _, _ = self._request(
                uport,
                "POST",
                "/api/devices/protect",
                body={"device": "/dev/sdb", "confirm": True},
                headers={"Authorization": f"Bearer {utok}"},
            )
            self.assertEqual(st_u3, 403)
        finally:
            srv_uid.shutdown()
            srv_uid.server_close()

        # Unresolvable peer UID fails closed with 403
        srv_none = create_workstation_server(
            cases_root=self.cases_root,
            host="127.0.0.1",
            port=0,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=self.tmp_dir / "ws-tokens-none",
            allowed_client_uids=frozenset({0}),
            _peer_uid_resolver=lambda _c, _s: None,
        )
        nport = srv_none.server_address[1]
        tn = threading.Thread(target=srv_none.serve_forever, daemon=True)
        tn.start()
        try:
            st_n, _, _ = self._request(nport, "GET", "/")
            self.assertEqual(st_n, 403)
        finally:
            srv_none.shutdown()
            srv_none.server_close()

        # 7. JobManager concurrency cap & non-eviction of active running jobs
        gate = threading.Event()
        started = threading.Event()
        jm = JobManager(max_history=2, max_concurrent=2)

        def _hold_job(_cb):
            started.set()
            gate.wait(timeout=5.0)
            return {"ok": True}

        j1 = jm.submit(kind="verify", title="J1", fn=_hold_job)
        started.wait(timeout=2.0)
        j2 = jm.submit(kind="verify", title="J2", fn=_hold_job)
        with self.assertRaises(JobCapacityError):
            jm.submit(kind="verify", title="J3", fn=_hold_job)
        # Both active jobs remain visible in list_jobs()
        active_ids = {j["job_id"] for j in jm.list_jobs()}
        self.assertIn(j1.job_id, active_ids)
        self.assertIn(j2.job_id, active_ids)
        gate.set()
        for _ in range(50):
            if jm.get(j1.job_id)["status"] == "COMPLETED" and jm.get(j2.job_id)["status"] == "COMPLETED":
                break
            time.sleep(0.02)

    @unittest.skipUnless(
        os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0,
        "Requires native Linux root for real multi-user UID 65534 (nobody) isolation proof",
    )
    def test_05_privileged_linux_root_server_blocks_real_nobody_uid_65534_client(self) -> None:
        """Real multi-user Linux proof: root-run workstation blocks actual UID 65534 (nobody) process."""
        # Use a dedicated root-owned 0700 token directory and strict allowed_client_uids={0} (real /proc/net/tcp)
        tok_dir = self.tmp_dir / "root-ws-tokens"
        srv = create_workstation_server(
            cases_root=self.cases_root,
            host="127.0.0.1",
            port=0,
            read_only=False,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=tok_dir,
            allowed_client_uids=frozenset({0}),
        )
        port = srv.server_address[1]
        auth_token = srv.vestara_state.auth_token
        token_file = srv.vestara_state.auth_token_file
        assert token_file is not None
        self.assertEqual(stat.S_IMODE(tok_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(token_file.stat().st_mode), 0o600)

        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Authorized root client (uid=0) fails closed without token (401) and succeeds with Bearer token (200)
            st_r_unauth, _, _ = self._request(port, "GET", "/api/bootstrap")
            self.assertEqual(st_r_unauth, 401)
            st_r_auth, _, _ = self._request(
                port, "GET", "/api/bootstrap", headers={"Authorization": f"Bearer {auth_token}"}
            )
            self.assertEqual(st_r_auth, 200)

            # 2. Spawn an actual unprivileged UID 65534 (nobody) subprocess connecting over real 127.0.0.1 TCP
            probe_code = f"""
import json, os
from http.client import HTTPConnection

os.setgroups([])
os.setresgid(65534, 65534, 65534)
os.setresuid(65534, 65534, 65534)
assert os.geteuid() == 65534 and os.getuid() == 65534

out = {{}}
try:
    open({str(token_file)!r}, "r").read()
    out["token_file_read"] = "ALLOWED"
except PermissionError:
    out["token_file_read"] = "EACCES"

def req(method, path, body=None, headers=None):
    c = HTTPConnection("127.0.0.1", {port}, timeout=5)
    h = {{"Host": "127.0.0.1:{port}"}}
    if headers:
        h.update(headers)
    b = None
    if body is not None:
        b = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    c.request(method, path, body=b, headers=h)
    r = c.getresponse()
    r.read()
    st = r.status
    c.close()
    return st

out["get_root"] = req("GET", "/")
out["get_bootstrap_no_tok"] = req("GET", "/api/bootstrap")
out["post_protect_no_tok"] = req("POST", "/api/devices/protect", {{"device": "/dev/sdb", "confirm": True}})
out["get_bootstrap_with_leaked_tok"] = req("GET", "/api/bootstrap", headers={{"Authorization": "Bearer {auth_token}"}})
out["post_protect_with_leaked_tok"] = req("POST", "/api/devices/protect", {{"device": "/dev/sdb", "confirm": True}}, headers={{"Authorization": "Bearer {auth_token}"}})
print(json.dumps(out))
"""
            proc = subprocess.run(
                [sys.executable, "-c", probe_code],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            res = json.loads(proc.stdout.strip())
            self.assertEqual(res["token_file_read"], "EACCES")
            self.assertEqual(res["get_root"], 403)
            self.assertEqual(res["get_bootstrap_no_tok"], 403)
            self.assertEqual(res["post_protect_no_tok"], 403)
            self.assertEqual(res["get_bootstrap_with_leaked_tok"], 403)
            self.assertEqual(res["post_protect_with_leaked_tok"], 403)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_06_tcp_peer_uid_parser_rejects_stale_non_established_and_ambiguous_sockets(self) -> None:
        """Prove /proc/net/tcp peer-UID parser requires ESTABLISHED (01), inode correlation, and zero ambiguity."""
        header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        cli = "0100007F:C350"
        srv = "0100007F:2124"

        def row(sl: int, local: str, rem: str, st: str, uid: int, inode: int) -> str:
            return f"  {sl}: {local} {rem} {st} 00000000:00000000 00:00000000 00000000 {uid:5d} 0 {inode} 1 0000000000000000\n"

        # 1. Non-established states (TIME_WAIT=06, FIN_WAIT1=04, FIN_WAIT2=05, CLOSE_WAIT=08, LISTEN=0A) MUST be rejected
        for non_est_state in ("02", "03", "04", "05", "06", "07", "08", "09", "0A", "0B"):
            table = header + row(0, srv, cli, "01", 0, 9001) + row(1, cli, srv, non_est_state, 0, 9002)
            self.assertIsNone(
                _parse_linux_proc_net_tcp_peer_uid(table, cli, srv, server_inode=9001),
                f"TCP state {non_est_state} must never be accepted as established peer",
            )

        # 2. Stale TIME_WAIT (06) owned by uid=0 BEFORE live ESTABLISHED (01) owned by uid=65534 ->
        #    MUST ignore TIME_WAIT and return 65534 (never spoofed as uid=0!)
        table_stale_before = (
            header
            + row(0, cli, srv, "06", 0, 8001)       # stale TIME_WAIT from root
            + row(1, srv, cli, "01", 0, 9001)       # accepted server socket (inode 9001)
            + row(2, cli, srv, "01", 65534, 9002)   # live ESTABLISHED from nobody (65534)
        )
        self.assertEqual(
            _parse_linux_proc_net_tcp_peer_uid(table_stale_before, cli, srv, server_inode=9001),
            65534,
        )

        # 3. Ambiguous duplicate ESTABLISHED (01) client rows -> fail closed (None)
        table_ambiguous = (
            header
            + row(0, srv, cli, "01", 0, 9001)
            + row(1, cli, srv, "01", 0, 9002)
            + row(2, cli, srv, "01", 65534, 9003)
        )
        self.assertIsNone(
            _parse_linux_proc_net_tcp_peer_uid(table_ambiguous, cli, srv, server_inode=9001)
        )

        # 4. Missing or mismatched server_inode correlation -> fail closed (None)
        table_wrong_inode = (
            header
            + row(0, srv, cli, "01", 0, 9999)
            + row(1, cli, srv, "01", 1000, 9002)
        )
        self.assertIsNone(
            _parse_linux_proc_net_tcp_peer_uid(table_wrong_inode, cli, srv, server_inode=9001)
        )

        # 5. Server socket in TIME_WAIT (not ESTABLISHED) -> fail closed (None)
        table_srv_tw = (
            header
            + row(0, srv, cli, "06", 0, 9001)
            + row(1, cli, srv, "01", 1000, 9002)
        )
        self.assertIsNone(
            _parse_linux_proc_net_tcp_peer_uid(table_srv_tw, cli, srv, server_inode=9001)
        )

        # 6. Clean single ESTABLISHED client row with exact correlated server inode -> returns exact UID
        table_clean = (
            header
            + row(0, srv, "00000000:0000", "0A", 0, 7000)
            + row(1, srv, cli, "01", 0, 9001)
            + row(2, cli, srv, "01", 1000, 9002)
        )
        self.assertEqual(
            _parse_linux_proc_net_tcp_peer_uid(table_clean, cli, srv, server_inode=9001),
            1000,
        )

    def test_07_session_idle_timeout_and_max_lifetime_expiry(self) -> None:
        """Prove authenticated sessions expire cleanly on both idle timeout and absolute max lifetime."""
        # 1. Idle timeout expiry
        srv_idle = create_workstation_server(
            cases_root=self.cases_root,
            host="127.0.0.1",
            port=0,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=self.tmp_dir / "ws-tokens-idle",
            session_idle_timeout_seconds=0.15,
            session_max_lifetime_seconds=10.0,
        )
        port_idle = srv_idle.server_address[1]
        t1 = threading.Thread(target=srv_idle.serve_forever, daemon=True)
        t1.start()
        try:
            hdr = self._login(port_idle, srv_idle.vestara_state.auth_token)
            st1, _, _ = self._request(port_idle, "GET", "/api/bootstrap", headers=hdr)
            self.assertEqual(st1, 200)
            time.sleep(0.25)
            st2, _, _ = self._request(port_idle, "GET", "/api/bootstrap", headers=hdr)
            self.assertEqual(st2, 401)
        finally:
            srv_idle.shutdown()
            srv_idle.server_close()

        # 2. Absolute max lifetime expiry (even with continuous activity refreshing idle timer)
        srv_max = create_workstation_server(
            cases_root=self.cases_root,
            host="127.0.0.1",
            port=0,
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            key_store_dir=self.keystore_dir,
            auth_token_dir=self.tmp_dir / "ws-tokens-max",
            session_idle_timeout_seconds=10.0,
            session_max_lifetime_seconds=0.60,
        )
        port_max = srv_max.server_address[1]
        t2 = threading.Thread(target=srv_max.serve_forever, daemon=True)
        t2.start()
        try:
            hdr2 = self._login(port_max, srv_max.vestara_state.auth_token)
            st_a, _, _ = self._request(port_max, "GET", "/api/bootstrap", headers=hdr2)
            self.assertEqual(st_a, 200)
            time.sleep(0.12)
            st_b, _, _ = self._request(port_max, "GET", "/api/bootstrap", headers=hdr2)
            self.assertEqual(st_b, 200)
            time.sleep(0.55)
            st_c, _, _ = self._request(port_max, "GET", "/api/bootstrap", headers=hdr2)
            self.assertEqual(st_c, 401)
        finally:
            srv_max.shutdown()
            srv_max.server_close()

        # 3. Non-finite (NaN / +inf / -inf), zero, negative, and boolean timeout values MUST be rejected
        for bad_timeout in (float("nan"), float("inf"), float("-inf"), 10**400, -(10**400), 0, -5.0, True, False):
            with self.assertRaises(ValueError, msg=f"idle timeout={bad_timeout!r} must raise ValueError"):
                create_workstation_server(
                    cases_root=self.cases_root,
                    host="127.0.0.1",
                    port=0,
                    session_idle_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
                )
            with self.assertRaises(ValueError, msg=f"max lifetime={bad_timeout!r} must raise ValueError"):
                create_workstation_server(
                    cases_root=self.cases_root,
                    host="127.0.0.1",
                    port=0,
                    session_max_lifetime_seconds=bad_timeout,  # type: ignore[arg-type]
                )

        # 4. Explicit cases_root MUST reject an initial case_dir outside cases_root at server creation
        outside_case = self.tmp_dir / "outside-initial-case"
        outside_case.mkdir(parents=True, exist_ok=True)
        with self.assertRaises(ValueError):
            create_workstation_server(
                case_dir=outside_case,
                cases_root=self.cases_root,
                host="127.0.0.1",
                port=0,
                key_store_dir=self.keystore_dir,
            )


        # 5. CLI --no-print-token suppresses raw 64-hex token from stdout while printing the 0600 file path
        from unittest import mock
        import io
        from vestara.cli import main as cli_main

        captured = io.StringIO()
        real_create = create_workstation_server
        created_tokens: list[str] = []

        def _fake_create(*args, **kwargs):
            kwargs.setdefault("auth_token_dir", self.tmp_dir / "cli-quiet-tok")
            srv = real_create(*args, **kwargs)
            created_tokens.append(srv.vestara_state.auth_token)
            srv.serve_forever = lambda: (_ for _ in ()).throw(KeyboardInterrupt())  # type: ignore[method-assign]
            return srv

        with (
            mock.patch.object(cli_main, "create_workstation_server", side_effect=_fake_create),
            mock.patch("sys.stdout", captured),
        ):
            rc = cli_main.main(
                ["workstation", "--cases-root", str(self.cases_root), "--port", "0", "--no-print-token"]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(created_tokens), 1)
        out_text = captured.getvalue()
        self.assertIn("Session token file (0600):", out_text)
        self.assertNotIn(created_tokens[0], out_text)


if __name__ == "__main__":
    unittest.main()
