# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit and native Debian 13 kernel sandbox tests for Phase 4b Mechanism B."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from vestara.evidence._native import build_sandbox_launcher as bsl
from vestara.evidence._native import build_shim
from vestara.evidence import ewf_seccomp as sec
from vestara.evidence import ewf_shim
from vestara.evidence import ewf_verify_snapshot as snap
from vestara.evidence import ewf_verify_worker as worker
from vestara.evidence.durability import UnsafeEvidencePathError


# ---------------------------------------------------------------------------
# Cross-Platform Unit Tests (Windows + Debian 13)
# ---------------------------------------------------------------------------


class TestSandboxLauncherElfGates(unittest.TestCase):
    """Cross-platform ELF build-gate parser and validator tests for `_ewf_sandbox_launcher`."""

    VALID_READELF_D = (
        " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"
        " 0x000000000000001e (FLAGS)              BIND_NOW\n"
        " 0x000000006ffffffb (FLAGS_1)            Flags: NOW PIE\n"
    )
    VALID_READELF_H = "ELF Header:\n  Class:                             ELF64\n  Type:                              DYN (Position-Independent Executable file)\n"
    VALID_READELF_LW = (
        "Program Headers:\n"
        "  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align\n"
        "  INTERP         0x000318 0x0000000000000318 0x0000000000000318 0x00001c 0x00001c R   0x1\n"
        "  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RW  0x10\n"
        "  GNU_RELRO      0x003d90 0x0000000000004d90 0x0000000000004d90 0x000270 0x000270 R   0x1\n"
    )

    def test_01_valid_launcher_elf_passes(self) -> None:
        dt_needed = bsl.parse_readelf_needed(self.VALID_READELF_D)
        has_bind_now = bsl.parse_readelf_has_bind_now(self.VALID_READELF_D)
        is_et_dyn = bsl.parse_readelf_is_et_dyn(self.VALID_READELF_H)
        has_interp, has_relro, has_nx = bsl.parse_readelf_launcher_program_headers(
            self.VALID_READELF_LW
        )
        self.assertEqual(dt_needed, ("libc.so.6",))
        self.assertTrue(has_bind_now)
        self.assertTrue(is_et_dyn)
        self.assertTrue(has_interp)
        self.assertTrue(has_relro)
        self.assertTrue(has_nx)
        bsl.validate_launcher_elf_metadata(
            dt_needed=dt_needed,
            is_et_dyn=is_et_dyn,
            has_interp=has_interp,
            has_gnu_relro=has_relro,
            has_bind_now=has_bind_now,
            has_nx_stack=has_nx,
        )

    def test_02_rejects_extra_dt_needed_and_missing_hardening(self) -> None:
        # Extra library linked (libewf / libcap / libseccomp)
        for bad_needed in (
            ("libc.so.6", "libewf.so.2"),
            ("libc.so.6", "libcap.so.2"),
            ("libc.so.6", "libseccomp.so.2"),
            (),
        ):
            with self.assertRaises(bsl.SandboxLauncherBuildError):
                bsl.validate_launcher_elf_metadata(
                    dt_needed=bad_needed,
                    is_et_dyn=True,
                    has_interp=True,
                    has_gnu_relro=True,
                    has_bind_now=True,
                    has_nx_stack=True,
                )

        # Non-PIE (EXEC) or missing PT_INTERP
        with self.assertRaises(bsl.SandboxLauncherBuildError):
            bsl.validate_launcher_elf_metadata(
                dt_needed=("libc.so.6",),
                is_et_dyn=False,
                has_interp=True,
                has_gnu_relro=True,
                has_bind_now=True,
                has_nx_stack=True,
            )
        with self.assertRaises(bsl.SandboxLauncherBuildError):
            bsl.validate_launcher_elf_metadata(
                dt_needed=("libc.so.6",),
                is_et_dyn=True,
                has_interp=False,
                has_gnu_relro=True,
                has_bind_now=True,
                has_nx_stack=True,
            )

        # Missing Full RELRO or executable stack
        with self.assertRaises(bsl.SandboxLauncherBuildError):
            bsl.validate_launcher_elf_metadata(
                dt_needed=("libc.so.6",),
                is_et_dyn=True,
                has_interp=True,
                has_gnu_relro=True,
                has_bind_now=False,
                has_nx_stack=True,
            )
        with self.assertRaises(bsl.SandboxLauncherBuildError):
            bsl.validate_launcher_elf_metadata(
                dt_needed=("libc.so.6",),
                is_et_dyn=True,
                has_interp=True,
                has_gnu_relro=True,
                has_bind_now=True,
                has_nx_stack=False,
            )

        rwe_lw = self.VALID_READELF_LW.replace("RW  0x10", "RWE 0x10")
        _, _, has_nx = bsl.parse_readelf_launcher_program_headers(rwe_lw)
        self.assertFalse(has_nx)


class TestSeccompBpfPolicyAndTsync(unittest.TestCase):
    """Cross-platform cBPF evaluation and TSYNC fail-closed installation tests."""

    def setUp(self) -> None:
        self.prog = sec.compile_ewf_verify_seccomp_bpf()

    def test_01_arch_and_x32_guards(self) -> None:
        # Wrong arch (e.g., i386 0x40000003) -> KILL_PROCESS even on read(0)
        self.assertEqual(
            sec.evaluate_seccomp_bpf(self.prog, nr=sec.NR_READ, arch=0x40000003),
            sec.SECCOMP_RET_KILL_PROCESS,
        )
        # x32 syscall bit -> KILL_PROCESS even on read(0)
        self.assertEqual(
            sec.evaluate_seccomp_bpf(self.prog, nr=sec.NR_READ | sec.X32_SYSCALL_BIT),
            sec.SECCOMP_RET_KILL_PROCESS,
        )

    def test_02_unconditional_allow_and_default_kill(self) -> None:
        for nr in sec.UNCONDITIONAL_ALLOW_SYSCALLS:
            self.assertEqual(
                sec.evaluate_seccomp_bpf(self.prog, nr=nr),
                sec.SECCOMP_RET_ALLOW,
                msg=f"expected ALLOW for syscall {nr}",
            )

        # Forbidden syscalls must all default to SECCOMP_RET_KILL_PROCESS
        forbidden = (
            2,    # open
            18,   # pwrite64
            41,   # socket
            56,   # clone
            57,   # fork
            59,   # execve
            72,   # fcntl
            101,  # ptrace
            137,  # statfs
            155,  # pivot_root
            165,  # mount
            217,  # getdents64
            272,  # unshare
            296,  # pwritev
            317,  # seccomp
            318,  # getrandom
            319,  # memfd_create
            322,  # execveat
            435,  # clone3
            437,  # openat2
        )
        for nr in forbidden:
            self.assertEqual(
                sec.evaluate_seccomp_bpf(self.prog, nr=nr),
                sec.SECCOMP_RET_KILL_PROCESS,
                msg=f"expected KILL_PROCESS for forbidden syscall {nr}",
            )

    def test_03_openat_mmap_mprotect_ioctl_and_write_writev_filtering(self) -> None:
        # openat: RO flags allowed; write/create/trunc/append/tmpfile or hi32!=0 killed
        for ok_flags in (0, 0x80000, 0x80800):
            self.assertEqual(
                sec.evaluate_seccomp_bpf(self.prog, nr=sec.NR_OPENAT, args=(0, 0, ok_flags)),
                sec.SECCOMP_RET_ALLOW,
            )
        for bad_flags in (
            sec.O_WRONLY_LINUX,
            sec.O_RDWR_LINUX,
            sec.O_CREAT_LINUX,
            sec.O_TRUNC_LINUX,
            sec.O_APPEND_LINUX,
            sec.O_TMPFILE_BIT_LINUX,
            (1 << 32) | 0x80000,
        ):
            self.assertEqual(
                sec.evaluate_seccomp_bpf(self.prog, nr=sec.NR_OPENAT, args=(0, 0, bad_flags)),
                sec.SECCOMP_RET_KILL_PROCESS,
            )

        # mmap & mprotect: RW allowed; PROT_EXEC or hi32!=0 killed
        for nr in (sec.NR_MMAP, sec.NR_MPROTECT):
            self.assertEqual(
                sec.evaluate_seccomp_bpf(self.prog, nr=nr, args=(0, 4096, 0x3)),
                sec.SECCOMP_RET_ALLOW,
            )
            for bad_prot in (0x4, 0x5, 0x7, (1 << 32) | 0x3):
                self.assertEqual(
                    sec.evaluate_seccomp_bpf(self.prog, nr=nr, args=(0, 4096, bad_prot)),
                    sec.SECCOMP_RET_KILL_PROCESS,
                )

        # ioctl: TCGETS -> ENOTTY; other cmd or hi32!=0 -> KILL_PROCESS
        self.assertEqual(
            sec.evaluate_seccomp_bpf(self.prog, nr=sec.NR_IOCTL, args=(1, sec.TCGETS_IOCTL)),
            sec.SECCOMP_RET_ERRNO | sec.ENOTTY_LINUX,
        )
        for bad_cmd in (0x5402, 0x5412, (1 << 32) | sec.TCGETS_IOCTL):
            self.assertEqual(
                sec.evaluate_seccomp_bpf(self.prog, nr=sec.NR_IOCTL, args=(1, bad_cmd)),
                sec.SECCOMP_RET_KILL_PROCESS,
            )

        # write & writev: ONLY fd in {1, 2, 3} with hi32==0 allowed; fd 0, >=4, hi32!=0 killed
        for nr in (sec.NR_WRITE, sec.NR_WRITEV):
            for ok_fd in (1, 2, 3):
                self.assertEqual(
                    sec.evaluate_seccomp_bpf(self.prog, nr=nr, args=(ok_fd, 0, 1)),
                    sec.SECCOMP_RET_ALLOW,
                )
            for bad_fd in (0, 4, 5, 99, (1 << 32) | 1, (1 << 32) | 3, 0xFFFFFFFF):
                self.assertEqual(
                    sec.evaluate_seccomp_bpf(self.prog, nr=nr, args=(bad_fd, 0, 1)),
                    sec.SECCOMP_RET_KILL_PROCESS,
                    msg=f"expected KILL_PROCESS for nr={nr} fd={bad_fd:#x}",
                )

    def test_04_tsync_installer_fails_closed_without_fallback(self) -> None:
        calls: list[tuple[int, int, int]] = []

        def ok_prctl(opt: int, a2: int, a3: int, a4: int, a5: int) -> int:
            return 0

        def failing_seccomp(nr: ctypes.c_long, op: ctypes.c_uint, flags: ctypes.c_uint, _p: object) -> int:
            calls.append((int(nr.value), int(op.value), int(flags.value)))
            return -1

        with self.assertRaises(sec.SeccompInstallError):
            sec.install_ewf_verify_seccomp(
                _prctl_fn=ok_prctl,
                _seccomp_syscall_fn=failing_seccomp,
                _get_errno_fn=lambda: errno.ESRCH,
            )

        # Must have attempted SECCOMP_FILTER_FLAG_TSYNC exactly once and NEVER fallen back
        self.assertEqual(
            calls,
            [(sec.SYS_SECCOMP_X86_64, sec.SECCOMP_SET_MODE_FILTER, sec.SECCOMP_FILTER_FLAG_TSYNC)],
        )

        # Also fail closed if PR_SET_NO_NEW_PRIVS fails
        with self.assertRaises(sec.SeccompInstallError):
            sec.install_ewf_verify_seccomp(
                _prctl_fn=lambda *_: -1,
                _seccomp_syscall_fn=failing_seccomp,
                _get_errno_fn=lambda: errno.EPERM,
            )


class TestWorkerValidationAndWxGuards(unittest.TestCase):
    """Cross-platform W^X `/proc/self/maps`, single-thread, and request schema tests."""

    CLEAN_MAPS = (
        "00420000-00740000 r-xp 00020000 08:01 100 /usr/bin/python3.13\n"
        "7f0000001000-7f0000002000 rw-p 00000000 00:00 0 [heap]\n"
        "7f0000003000-7f0000004000 r-xp 00000000 00:00 0 \n"
    )

    def test_01_wx_parser_accepts_rx_and_rejects_any_rwx(self) -> None:
        exec_cnt, rwx_cnt = worker.assert_no_rwx_mappings(self.CLEAN_MAPS, stage="unit")
        self.assertEqual(exec_cnt, 2)
        self.assertEqual(rwx_cnt, 0)

        for bad_perm in ("rwxp", "rwx-", "-wxp", "rwxs"):
            bad_maps = (
                self.CLEAN_MAPS
                + f"7f0000009000-7f000000a000 {bad_perm} 00000000 00:00 0 \n"
            )
            with self.assertRaises(worker.SandboxWxeViolationError):
                worker.assert_no_rwx_mappings(bad_maps, stage="unit_bad")

    def test_02_single_thread_check_enforced(self) -> None:
        self.assertEqual(worker.assert_single_threaded("Name:\tpython3\nThreads:\t1\n"), 1)
        with self.assertRaises(worker.SandboxWorkerError):
            worker.assert_single_threaded("Name:\tpython3\nThreads:\t2\n")
        with self.assertRaises(worker.SandboxWorkerError):
            worker.assert_single_threaded("Name:\tpython3\n")

    def test_03_worker_request_path_and_schema_validation(self) -> None:
        good = {
            "schema_version": 1,
            "shim_path": worker.SANDBOX_SHIM_PATH,
            "shim_sha256": "a" * 64,
            "segment_paths": ["/snap/ev01.E01", "/snap/ev01.E02"],
        }
        req = worker.parse_worker_request(json.dumps(good).encode("utf-8"))
        self.assertEqual(req.segment_paths, ("/snap/ev01.E01", "/snap/ev01.E02"))

        for bad_seg in (
            "/etc/passwd",
            "/snap/../etc/passwd",
            "/snap/sub/ev01.E01",
            "/snap/ev..01.E01",
            "/snap/.hidden.E01",
        ):
            bad = dict(good, segment_paths=[bad_seg])
            with self.assertRaises(worker.SandboxRequestValidationError):
                worker.parse_worker_request(json.dumps(bad).encode("utf-8"))

        # Wrong shim path or unknown key
        with self.assertRaises(worker.SandboxRequestValidationError):
            worker.parse_worker_request(
                json.dumps(dict(good, shim_path="/tmp/evil.so")).encode("utf-8")
            )
        with self.assertRaises(worker.SandboxRequestValidationError):
            worker.parse_worker_request(
                json.dumps(dict(good, extra_key=1)).encode("utf-8")
            )


class TestSnapshotOrchestratorContracts(unittest.TestCase):
    """Cross-platform fail-closed production policy, scratch-space, and response tests."""

    def test_01_production_fail_closed_policy_and_zero_env_bypass(self) -> None:
        # Non-Linux always fails closed
        with self.assertRaises(snap.SandboxUnavailableError):
            snap.resolve_isolation_mode(
                platform_name="win32",
                euid=0,
                allow_unprivileged_userns_test_mode=False,
            )

        # Non-root production call fails closed (no Mode 2 or non-namespace fallback)
        with self.assertRaises(snap.SandboxUnavailableError):
            snap.resolve_isolation_mode(
                platform_name="linux",
                euid=1000,
                allow_unprivileged_userns_test_mode=False,
            )

        # Root + test-only userns flag unconditionally refused
        with self.assertRaises(snap.SandboxUnavailableError):
            snap.resolve_isolation_mode(
                platform_name="linux",
                euid=0,
                allow_unprivileged_userns_test_mode=True,
            )

        # Root production -> Mode 1
        mode, prod, arg = snap.resolve_isolation_mode(
            platform_name="linux",
            euid=0,
            allow_unprivileged_userns_test_mode=False,
        )
        self.assertEqual(mode, snap.ISOLATION_MODE_PRIVILEGED)
        self.assertTrue(prod)
        self.assertEqual(arg, "privileged")

        # Non-root test-only -> explicitly non-production
        mode_t, prod_t, arg_t = snap.resolve_isolation_mode(
            platform_name="linux",
            euid=1000,
            allow_unprivileged_userns_test_mode=True,
        )
        self.assertEqual(mode_t, snap.ISOLATION_MODE_TEST_USERNS)
        self.assertFalse(prod_t)
        self.assertEqual(arg_t, "userns-test")

        # Zero os.environ / os.getenv bypass references in ewf_verify_snapshot.py
        src = inspect.getsource(snap)
        self.assertNotIn("os.environ", src)
        self.assertNotIn("os.getenv", src)

    def test_02_scratch_space_and_response_attestation_validation(self) -> None:
        margin = snap.DEFAULT_SCRATCH_MARGIN_BYTES
        self.assertEqual(snap.check_scratch_space_bytes(margin + 1024, 1024), margin + 1024)
        with self.assertRaises(snap.InsufficientScratchSpaceError):
            snap.check_scratch_space_bytes(margin + 1023, 1024)

        # Malformed or failing W^X attestation in worker response rejected
        bad_resp = {
            "schema_version": 1,
            "ok": True,
            "segment_paths": ["/snap/ev.E01"],
            "worker_security_attestation": {
                "pre_seccomp_rwx_count": 0,
                "pre_call_rwx_count": 0,
                "at_parse_start_rwx_count": 1,
                "post_parse_rwx_count": 0,
                "seccomp_tsync_enforced": True,
                "threads_before_hardening": 1,
            },
        }
        with self.assertRaises(snap.SandboxWorkerExecutionError):
            snap.parse_worker_response_payload(
                json.dumps(bad_resp).encode("utf-8"),
                expected_segment_paths=["/snap/ev.E01"],
                compute_readable_extents_v1=False,
            )


# ---------------------------------------------------------------------------
# Native Debian 13 Linux Kernel Sandbox & Adversarial Regression Tests
# ---------------------------------------------------------------------------


def _sha256_blake2b_file(path: Path) -> tuple[int, str, str]:
    s_h = hashlib.sha256()
    b_h = hashlib.blake2b(digest_size=32)
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(131072)
            if not chunk:
                break
            total += len(chunk)
            s_h.update(chunk)
            b_h.update(chunk)
    return total, s_h.hexdigest(), b_h.hexdigest()


@unittest.skipUnless(sys.platform == "linux", "Native Linux kernel sandbox tests require Linux")
class TestNativeLinuxSandbox(unittest.TestCase):
    """Live kernel namespace, pivot_root, allowlist /proc, W^X, seccomp, and Mode 1 tests."""

    _tmp_root: Path
    _launcher_res: bsl.LauncherBuildResult
    _shim_res: build_shim.ShimBuildResult
    _repo_src: Path
    _euid: int

    @classmethod
    def setUpClass(cls) -> None:
        cls._euid = os.geteuid()
        cls._repo_src = Path(__file__).resolve().parents[2] / "src"
        cls._tmp_root = Path(tempfile.mkdtemp(prefix="vestara_p4b_test_"))
        os.chmod(cls._tmp_root, 0o755)
        # In privileged Mode 1 (euid == 0), Phase 4a/4b production root-anchored binary
        # checks forbid world-writable ancestors such as /tmp (0o1777), and /run is
        # mounted noexec on Debian 13. Place the tiny compiled launcher & shim binaries
        # (~30 KiB) under root-owned executable 0o755 /var/cache while keeping large
        # E01 test fixtures in _tmp_root.
        if cls._euid == 0 and os.path.isdir("/var/cache"):
            cls._bin_root = Path(tempfile.mkdtemp(prefix="vestara_p4b_bin_", dir="/var/cache"))
            os.chmod(cls._bin_root, 0o755)
        else:
            cls._bin_root = cls._tmp_root
        cls._launcher_dir = cls._bin_root / "launcher_bin"
        cls._shim_dir = cls._bin_root / "shim_dir"
        cls._launcher_dir.mkdir(mode=0o755)
        cls._shim_dir.mkdir(mode=0o755)

        # In privileged Mode 1, production policy requires the entire python_src tree
        # (and all ancestors from '/') to be root-owned (uid 0) with zero group/world
        # write bits (0o022) and zero symlinks. Developer checkouts live under a user
        # home directory; stage a clean root-owned 0o755/0o644 copy inside _bin_root
        # when running under sudo so production trust enforcement remains strict.
        cls._staged_python_src: Path | None = None
        if cls._euid == 0:
            staged = cls._bin_root / "python_src"
            shutil.copytree(
                cls._repo_src,
                staged,
                symlinks=False,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            os.chown(staged, 0, 0)
            os.chmod(staged, 0o755)
            for p in staged.rglob("*"):
                os.chown(p, 0, 0)
                os.chmod(p, 0o755 if p.is_dir() else 0o644)
            cls._staged_python_src = staged

        cls._launcher_res = bsl.build_sandbox_launcher(
            output_path=cls._launcher_dir / bsl.DEFAULT_LAUNCHER_BIN_NAME
        )
        cls._shim_res = build_shim.build_ewf_shim(
            output_path=cls._shim_dir / build_shim.DEFAULT_SHIM_SO_NAME
        )
        os.chmod(cls._launcher_dir, 0o555)
        os.chmod(cls._shim_dir, 0o555)

    @classmethod
    def tearDownClass(cls) -> None:
        for d in (cls._launcher_dir, cls._shim_dir, cls._bin_root, cls._tmp_root):
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
        if cls._bin_root != cls._tmp_root:
            shutil.rmtree(cls._bin_root, ignore_errors=True)
        shutil.rmtree(cls._tmp_root, ignore_errors=True)

    def _mode_kwargs(self, *, custom_python_src: Path | None = None) -> dict[str, object]:
        kw: dict[str, object] = {}
        if self._euid != 0:
            kw["_allow_unprivileged_userns_test_mode"] = True
        if custom_python_src is not None:
            kw["_python_src_override"] = custom_python_src
        elif self._staged_python_src is not None:
            kw["_python_src_override"] = self._staged_python_src
        return kw

    def _create_e01_image(
        self,
        dest_dir: Path,
        *,
        total_mb: int,
        max_segment_bytes: int,
        bad_range: tuple[int, int] | None = None,
    ) -> tuple[list[snap.SegmentManifestEntry], dict[str, object]]:
        """Create an E01 image in a clean subprocess so test process stays unpolluted by libewf."""
        dest_dir.mkdir(parents=True, exist_ok=True)
        script = (
            "import hashlib, json, os, sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from vestara.evidence import ewf_shim\n"
            "shim_path, shim_sha, out_dir, total_mb_s, seg_b_s, bad_s = sys.argv[2:8]\n"
            "allow_test = (os.geteuid() != 0)\n"
            "shim = ewf_shim.load_ewf_shim(shim_path, expected_sha256=shim_sha, _allow_unprivileged_test_owner=allow_test)\n"
            "total_mb = int(total_mb_s)\n"
            "seg_b = int(seg_b_s)\n"
            "d = Path(out_dir)\n"
            "cfg = ewf_shim.EwfWriterConfig(\n"
            "    base_path=str(d / 'evimg'),\n"
            "    media_size_bytes=total_mb * 1024 * 1024,\n"
            "    max_segment_bytes=seg_b,\n"
            "    bytes_per_sector=512,\n"
            "    sectors_per_chunk=64,\n"
            "    compression_level=0,\n"
            "    compression_flags=0,\n"
            "    case_number='CASE-P4B',\n"
            "    examiner_name='VESTARA-TEST',\n"
            ")\n"
            "w = ewf_shim.EwfWriter(shim, cfg)\n"
            "md5_h = hashlib.md5(); sha1_h = hashlib.sha1()\n"
            "base_page = bytes([(i * 31 + 7) & 0xFF for i in range(4096)])\n"
            "for mb in range(total_mb):\n"
            "    blk = bytes([b ^ (mb & 0xFF) for b in base_page]) * 256\n"
            "    w.write_chunk(blk)\n"
            "    md5_h.update(blk); sha1_h.update(blk)\n"
            "if bad_s != 'none':\n"
            "    st, cnt = [int(x) for x in bad_s.split(',')]\n"
            "    w.add_acquiry_error(st, cnt)\n"
            "w.finalize_and_close(md5_h.hexdigest(), sha1_h.hexdigest())\n"
            "segs = sorted(str(p) for p in d.iterdir() if p.is_file())\n"
            "ref = ewf_shim.EwfReader(shim).stream_and_verify(segs)\n"
            "print(json.dumps({\n"
            "    'segment_filenames': [Path(s).name for s in segs],\n"
            "    'media_size_bytes': ref.media_size_bytes,\n"
            "    'sha256': ref.computed_acquired_sha256,\n"
            "    'blake2b': ref.computed_acquired_blake2b,\n"
            "    'md5': ref.computed_md5_hex,\n"
            "    'sha1': ref.computed_sha1_hex,\n"
            "    'v1_sha256': ref.readable_extents_v1.readable_extents_sha256,\n"
            "    'logical_bytes_consumed': ref.readable_extents_v1.logical_bytes_consumed,\n"
            "    'readable_bytes_hashed': ref.readable_extents_v1.readable_bytes_hashed,\n"
            "    'expected_readable_bytes': ref.readable_extents_v1.expected_readable_bytes,\n"
            "    'extent_count': ref.readable_extents_v1.extent_count,\n"
            "    'bad_ranges': [[r.start_sector, r.sector_count] for r in ref.bad_sector_ranges],\n"
            "}))\n"
        )
        bad_arg = "none" if bad_range is None else f"{bad_range[0]},{bad_range[1]}"
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                str(self._repo_src),
                self._shim_res.output_path,
                self._shim_res.sha256,
                str(dest_dir),
                str(total_mb),
                str(max_segment_bytes),
                bad_arg,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"E01 fixture helper failed: {proc.stderr}")
        ref = json.loads(proc.stdout)
        manifest: list[snap.SegmentManifestEntry] = []
        for fname in ref["segment_filenames"]:
            sz, s256, b2b = _sha256_blake2b_file(dest_dir / fname)
            manifest.append(
                snap.SegmentManifestEntry(
                    segment_filename=fname,
                    expected_size_bytes=sz,
                    expected_sha256=s256,
                    expected_blake2b=b2b,
                )
            )
        return manifest, ref

    def _run_probe_worker_through_launcher(
        self,
        probe_worker_code: str,
        *,
        snap_dir: Path,
        request_bytes: bytes = b"{}",
        rlimit_as: int = snap.DEFAULT_RLIMIT_AS_BYTES,
        rlimit_cpu: int = 30,
        rlimit_nofile: int = 64,
        extra_pass_fds: tuple[int, ...] = (),
        timeout: float = 15.0,
    ) -> tuple[int, bytes, bytes]:
        """Run a custom probe worker through the REAL compiled `_ewf_sandbox_launcher` binary."""
        stage_dir = Path(tempfile.mkdtemp(prefix="vestara_probe_", dir=self._bin_root))
        os.chmod(stage_dir, 0o755)
        try:
            fake_src = stage_dir / "src"
            # Expose real vestara modules by copying vestara/evidence/{__init__,ewf_seccomp,...}
            pkg_dir = fake_src / "vestara" / "evidence"
            pkg_dir.mkdir(parents=True, mode=0o755)
            (fake_src / "vestara" / "__init__.py").write_text("", encoding="utf-8")
            (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
            shutil.copy2(
                self._repo_src / "vestara" / "evidence" / "ewf_seccomp.py",
                pkg_dir / "ewf_seccomp.py",
            )
            (pkg_dir / "ewf_verify_worker.py").write_text(probe_worker_code, encoding="utf-8")
            if self._euid == 0:
                os.chown(stage_dir, 0, 0)
                os.chown(fake_src, 0, 0)
            os.chmod(fake_src, 0o755)
            for p in fake_src.rglob("*"):
                if self._euid == 0:
                    os.chown(p, 0, 0)
                os.chmod(p, 0o755 if p.is_dir() else 0o644)

            dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            snap_fd = snap._ensure_min_fd(os.open(str(snap_dir), dir_flags), min_fd=4)
            shim_fd = snap._ensure_min_fd(os.open(str(self._shim_dir), dir_flags), min_fd=4)
            py_fd = snap._ensure_min_fd(os.open(str(fake_src), dir_flags), min_fd=4)
            snap_st = os.fstat(snap_fd)
            shim_st = os.fstat(shim_fd)
            py_st = os.fstat(py_fd)

            req_r, req_w = os.pipe()
            err_r, err_w = os.pipe()
            resp_r, resp_w = os.pipe()
            mode_arg = "privileged" if self._euid == 0 else "userns-test"
            argv = [
                self._launcher_res.output_path,
                "--snap-fd",
                str(snap_fd),
                "--snap-dev",
                str(snap_st.st_dev),
                "--snap-ino",
                str(snap_st.st_ino),
                "--shim-fd",
                str(shim_fd),
                "--shim-dev",
                str(shim_st.st_dev),
                "--shim-ino",
                str(shim_st.st_ino),
                "--python-src-fd",
                str(py_fd),
                "--python-src-dev",
                str(py_st.st_dev),
                "--python-src-ino",
                str(py_st.st_ino),
                "--rlimit-as",
                str(rlimit_as),
                "--rlimit-cpu",
                str(rlimit_cpu),
                "--rlimit-nofile",
                str(rlimit_nofile),
                "--mode",
                mode_arg,
                "--response-fd",
                str(resp_w),
            ]
            if self._euid == 0:
                argv.extend(["--uid", "65534", "--gid", "65534"])

            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=req_r,
                    stdout=subprocess.DEVNULL,
                    stderr=err_w,
                    pass_fds=(resp_w, snap_fd, shim_fd, py_fd, *extra_pass_fds),
                    close_fds=True,
                    start_new_session=True,
                    env={},
                )
            finally:
                os.close(req_r)
                os.close(err_w)
                os.close(resp_w)
                os.close(snap_fd)
                os.close(shim_fd)
                os.close(py_fd)
            resp_b, err_b, rc = snap._stream_and_drain_worker(
                proc,
                req_w=req_w,
                err_r=err_r,
                resp_r=resp_r,
                request_payload=request_bytes,
                max_stderr_bytes=snap.DEFAULT_MAX_STDERR_BYTES,
                max_response_bytes=snap.DEFAULT_MAX_RESPONSE_BYTES,
                timeout_seconds=timeout,
            )
            return rc, resp_b, err_b
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)

    def test_01_launcher_build_and_elf_gates(self) -> None:
        self.assertEqual(self._launcher_res.dt_needed, ("libc.so.6",))
        self.assertTrue(self._launcher_res.is_pie)
        self.assertTrue(self._launcher_res.has_full_relro)
        self.assertTrue(self._launcher_res.has_nx_stack)
        self.assertEqual(self._launcher_res.file_mode, 0o555)
        actual_mode = stat.S_IMODE(os.lstat(self._launcher_res.output_path).st_mode)
        self.assertEqual(actual_mode & 0o222, 0)

    def test_02_end_to_end_multiseq_error2_eaa106_ws1t8c_and_wx_regression(self) -> None:
        # 1. 4-segment 3 MiB error2 E01
        d4 = self._tmp_root / "ev_err4"
        manifest4, ref4 = self._create_e01_image(
            d4, total_mb=3, max_segment_bytes=1024 * 1024, bad_range=(100, 16)
        )
        self.assertGreaterEqual(len(manifest4), 4)

        res4 = snap.verify_e01_snapshot_isolated(
            evidence_id="ev-err4",
            evidence_dir=d4,
            segments=manifest4,
            launcher_path=self._launcher_res.output_path,
            shim_path=self._shim_res.output_path,
            expected_launcher_sha256=self._launcher_res.sha256,
            expected_shim_sha256=self._shim_res.sha256,
            expected_media_size_bytes=ref4["media_size_bytes"],
            expected_acquired_sha256=ref4["sha256"],
            expected_acquired_blake2b=ref4["blake2b"],
            expected_md5_hex=ref4["md5"],
            expected_sha1_hex=ref4["sha1"],
            expected_bad_sector_ranges=[(100, 16)],
            **self._mode_kwargs(),
        )
        self.assertTrue(res4.snapshot_authenticated_pre_parse)
        self.assertTrue(res4.post_parse_snapshot_rehash_matched)
        self.assertFalse(res4.concurrent_evidence_mutation_detected)
        self.assertIsNone(res4.concurrent_mutation_flag)
        self.assertEqual(res4.computed_acquired_sha256, ref4["sha256"])
        self.assertEqual(res4.computed_acquired_blake2b, ref4["blake2b"])
        self.assertEqual(res4.readable_extents_v1.readable_extents_sha256, ref4["v1_sha256"])
        self.assertEqual(res4.readable_extents_v1.logical_bytes_consumed, ref4["logical_bytes_consumed"])
        self.assertEqual(res4.readable_extents_v1.readable_bytes_hashed, ref4["readable_bytes_hashed"])
        self.assertEqual(res4.readable_extents_v1.expected_readable_bytes, ref4["expected_readable_bytes"])
        self.assertEqual(res4.readable_extents_v1.extent_count, ref4["extent_count"])
        self.assertEqual(res4.headers["case_number"], "CASE-P4B")

        # Mandatory W^X regression assertions at pre-seccomp, pre-call, parse-start, and post-parse
        att = res4.worker_security_attestation
        self.assertEqual(att["pid"], 1)
        self.assertEqual(att["threads_before_hardening"], 1)
        self.assertGreaterEqual(att["transitioned_rwx_count"], 1)
        self.assertEqual(att["pre_seccomp_rwx_count"], 0)
        self.assertEqual(att["pre_call_rwx_count"], 0)
        self.assertEqual(att["at_parse_start_rwx_count"], 0)
        self.assertEqual(att["post_parse_rwx_count"], 0)
        self.assertGreater(att["at_parse_start_exec_map_count"], 10)
        self.assertTrue(att["seccomp_tsync_enforced"])

        if self._euid == 0:
            self.assertEqual(res4.isolation_mode, snap.ISOLATION_MODE_PRIVILEGED)
            self.assertTrue(res4.production_grade_immutability)
            self.assertEqual(att["uid"], 65534)
            self.assertEqual(att["euid"], 65534)
            self.assertEqual(att["gid"], 65534)
            self.assertEqual(att["egid"], 65534)
        else:
            self.assertEqual(res4.isolation_mode, snap.ISOLATION_MODE_TEST_USERNS)
            self.assertFalse(res4.production_grade_immutability)

        # WS1-T8c incomplete-segment manifest rejection inside sandbox
        # Case A: dropping final footer/error2 segment fails closed against expected metadata/ranges
        with self.assertRaises(snap.SandboxWorkerExecutionError):
            snap.verify_e01_snapshot_isolated(
                evidence_id="ev-err4-incomplete-footer",
                evidence_dir=d4,
                segments=manifest4[:-1],
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                expected_media_size_bytes=ref4["media_size_bytes"],
                expected_acquired_sha256=ref4["sha256"],
                expected_bad_sector_ranges=[(100, 16)],
                **self._mode_kwargs(),
            )
        # Case B: dropping data segments (manifest4[:-2]) fails closed on stream/digest mismatch
        with self.assertRaises(snap.SandboxWorkerExecutionError):
            snap.verify_e01_snapshot_isolated(
                evidence_id="ev-err4-incomplete-data",
                evidence_dir=d4,
                segments=manifest4[:-2],
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                expected_media_size_bytes=ref4["media_size_bytes"],
                expected_acquired_sha256=ref4["sha256"],
                **self._mode_kwargs(),
            )

        # 2. 106-segment 102 MiB .EAA E01 under RLIMIT_AS = 1 GiB + live TSYNC seccomp
        d106 = self._tmp_root / "ev_eaa106"
        manifest106, ref106 = self._create_e01_image(
            d106, total_mb=102, max_segment_bytes=1024 * 1024, bad_range=None
        )
        self.assertGreaterEqual(len(manifest106), 100)
        self.assertTrue(any(m.segment_filename.endswith(".EAA") for m in manifest106))

        res106 = snap.verify_e01_snapshot_isolated(
            evidence_id="ev-eaa106",
            evidence_dir=d106,
            segments=manifest106,
            launcher_path=self._launcher_res.output_path,
            shim_path=self._shim_res.output_path,
            expected_launcher_sha256=self._launcher_res.sha256,
            expected_shim_sha256=self._shim_res.sha256,
            expected_acquired_sha256=ref106["sha256"],
            expected_acquired_blake2b=ref106["blake2b"],
            **self._mode_kwargs(),
        )
        self.assertEqual(res106.readable_extents_v1.readable_extents_sha256, ref106["v1_sha256"])
        self.assertEqual(res106.worker_security_attestation["at_parse_start_rwx_count"], 0)

        # Verify zero leftover `.verify.*` directories
        leftovers = [p.name for p in self._tmp_root.iterdir() if p.name.startswith(".verify.")]
        self.assertEqual(leftovers, [])

    def test_03_production_fail_closed_and_mode1_nonroot_snapshot_protection(self) -> None:
        d = self._tmp_root / "ev_pol"
        manifest, _ = self._create_e01_image(d, total_mb=1, max_segment_bytes=1024 * 1024)

        if self._euid != 0:
            # Non-root production call MUST fail closed (no Mode 2 or non-namespace fallback)
            with self.assertRaises(snap.SandboxUnavailableError):
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-pol-deny",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                )
        else:
            # Root + test-only userns flag MUST fail closed
            with self.assertRaises(snap.SandboxUnavailableError):
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-pol-root-deny-userns",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    _allow_unprivileged_userns_test_mode=True,
                )

            # Mode 1 runtime proof: root-owned 0o700 `.verify.*` returns EACCES to non-root UID 65534
            probe_errnos: list[int] = []

            def _attempt_nonroot_snapshot_access(_ev_dir: Path, verify_dir: Path, _wpid: int) -> None:
                target = verify_dir / "snap" / manifest[0].segment_filename
                r_fd, w_fd = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.close(r_fd)
                    try:
                        os.setgroups([])
                        os.setresgid(65534, 65534, 65534)
                        os.setresuid(65534, 65534, 65534)
                        try:
                            fd = os.open(str(target), os.O_RDWR)
                            os.close(fd)
                            os.write(w_fd, b"0")
                        except OSError as exc:
                            os.write(w_fd, str(exc.errno).encode("ascii"))
                    finally:
                        os.close(w_fd)
                        os._exit(0)
                os.close(w_fd)
                raw = os.read(r_fd, 64)
                os.close(r_fd)
                os.waitpid(pid, 0)
                probe_errnos.append(int(raw.decode("ascii")))

            res = snap.verify_e01_snapshot_isolated(
                evidence_id="ev-pol-mode1-eacces",
                evidence_dir=d,
                segments=manifest,
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                _during_worker_hook=_attempt_nonroot_snapshot_access,
                **self._mode_kwargs(),
            )
            self.assertEqual(res.isolation_mode, snap.ISOLATION_MODE_PRIVILEGED)
            self.assertTrue(res.production_grade_immutability)
            self.assertEqual(probe_errnos, [errno.EACCES])

    def test_04_worker_descriptors_and_parent_output_caps(self) -> None:
        snap_dir = self._tmp_root / "fd_snap"
        snap_dir.mkdir(mode=0o555, exist_ok=True)

        # Open a parent secret canary fd and pass it deliberately to verify launcher closes it via close_range(4, ~0U, 0)
        canary_fd = os.open("/dev/null", os.O_RDONLY)
        if canary_fd < 10:
            canary_fd = os.dup2(canary_fd, 10)
        try:
            probe_code = (
                "import errno, fcntl, json, os, stat, sys\n"
                "open_4_to_255 = []\n"
                "for cand_fd in range(4, 256):\n"
                "    try:\n"
                "        os.fstat(cand_fd)\n"
                "        open_4_to_255.append(cand_fd)\n"
                "    except OSError:\n"
                "        pass\n"
                "listdir_fds = sorted(os.listdir('/proc/self/fd'))\n"
                "fd4_closed_after = False\n"
                "try:\n"
                "    os.fstat(4)\n"
                "except OSError as exc:\n"
                "    fd4_closed_after = (exc.errno == errno.EBADF)\n"
                "st1 = os.fstat(1)\n"
                "st_null = os.stat('/dev/null')\n"
                "fl0 = fcntl.fcntl(0, fcntl.F_GETFL) & os.O_ACCMODE\n"
                "canary_closed = False\n"
                "try:\n"
                "    os.fstat(" + str(canary_fd) + ")\n"
                "except OSError:\n"
                "    canary_closed = True\n"
                "out = {\n"
                "    'open_4_to_255': open_4_to_255,\n"
                "    'listdir_fds': listdir_fds,\n"
                "    'fd4_closed_after': fd4_closed_after,\n"
                "    'fd1_is_devnull': (stat.S_ISCHR(st1.st_mode) and st1.st_rdev == st_null.st_rdev),\n"
                "    'fd0_rdonly': (fl0 == os.O_RDONLY),\n"
                "    'canary_closed': canary_closed,\n"
                "}\n"
                "os.write(3, json.dumps(out).encode('utf-8'))\n"
                "os._exit(0)\n"
            )
            rc, resp_b, err_b = self._run_probe_worker_through_launcher(
                probe_code,
                snap_dir=snap_dir,
                extra_pass_fds=(canary_fd,),
            )
            self.assertEqual(rc, 0, msg=f"fd probe failed: {err_b!r}")
            info = json.loads(resp_b.decode("utf-8"))
            self.assertEqual(info["open_4_to_255"], [])
            # listdir('/proc/self/fd') transiently opens fd 4 for opendir itself; verified closed right after
            self.assertEqual(info["listdir_fds"], ["0", "1", "2", "3", "4"])
            self.assertTrue(info["fd4_closed_after"])
            self.assertTrue(info["fd1_is_devnull"])
            self.assertTrue(info["fd0_rdonly"])
            self.assertTrue(info["canary_closed"])
        finally:
            os.close(canary_fd)

        # Parent hard-cap termination & cleanup on stderr > 64 KiB and response > cap
        d = self._tmp_root / "ev_caps"
        manifest, _ = self._create_e01_image(d, total_mb=1, max_segment_bytes=1024 * 1024)

        for channel, payload_code, cap_kw in (
            (
                "stderr",
                "import os\nfor _ in range(100): os.write(2, b'E' * 4096)\nos._exit(0)\n",
                {"max_stderr_bytes": snap.DEFAULT_MAX_STDERR_BYTES},
            ),
            (
                "response",
                "import os\nfor _ in range(100): os.write(3, b'R' * 4096)\nos._exit(0)\n",
                {"max_response_bytes": 65536},
            ),
        ):
            fake_src = self._bin_root / f"cap_src_{channel}"
            pkg = fake_src / "vestara" / "evidence"
            pkg.mkdir(parents=True, exist_ok=True)
            (fake_src / "vestara" / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "ewf_verify_worker.py").write_text(payload_code, encoding="utf-8")
            if self._euid == 0:
                os.chown(fake_src, 0, 0)
            os.chmod(fake_src, 0o755)
            for p in fake_src.rglob("*"):
                if self._euid == 0:
                    os.chown(p, 0, 0)
                os.chmod(p, 0o755 if p.is_dir() else 0o644)
            try:
                with self.assertRaises(snap.WorkerOutputLimitExceededError):
                    snap.verify_e01_snapshot_isolated(
                        evidence_id=f"ev-cap-{channel}",
                        evidence_dir=d,
                        segments=manifest,
                        launcher_path=self._launcher_res.output_path,
                        shim_path=self._shim_res.output_path,
                        expected_launcher_sha256=self._launcher_res.sha256,
                        expected_shim_sha256=self._shim_res.sha256,
                        **cap_kw,
                        **self._mode_kwargs(custom_python_src=fake_src),
                    )
                leftovers = [p.name for p in self._tmp_root.iterdir() if p.name.startswith(".verify.")]
                self.assertEqual(leftovers, [])
            finally:
                shutil.rmtree(fake_src, ignore_errors=True)

    def test_05_live_seccomp_kills_forbidden_syscalls_and_write_writev_fd_filter(self) -> None:
        snap_dir = self._tmp_root / "sec_snap"
        snap_dir.mkdir(mode=0o555, exist_ok=True)

        # Each case runs inside the REAL sandboxed worker AFTER install_ewf_verify_seccomp()
        kill_cases: list[tuple[str, str]] = [
            ("openat_rdwr", "os.open('/snap', os.O_RDWR)"),
            ("openat_creat", "os.open('/snap/x', os.O_CREAT | os.O_WRONLY, 0o600)"),
            ("openat2", "libc.syscall(437, -100, b'/snap', 0, 24)"),
            ("mmap_rwx", "libc.syscall(9, 0, 4096, 7, 0x22, -1, 0)"),
            ("mprotect_rx", "libc.syscall(10, 0, 4096, 5)"),
            ("write_fd0", "libc.syscall(1, ctypes.c_uint64(0), b'x', 1)"),
            ("write_fd4", "libc.syscall(1, ctypes.c_uint64(4), b'x', 1)"),
            ("write_hi32_spoof", "libc.syscall(1, ctypes.c_uint64((1 << 32) | 1), b'x', 1)"),
            ("writev_fd4", "libc.syscall(20, ctypes.c_uint64(4), 0, 0)"),
            ("writev_hi32_spoof", "libc.syscall(20, ctypes.c_uint64((1 << 32) | 3), 0, 0)"),
            ("ioctl_non_tcgets", "libc.syscall(16, 1, 0x5402, 0)"),
            ("fcntl_dupfd", "libc.syscall(72, 0, 0, 10)"),
            ("socket", "libc.syscall(41, 2, 1, 0)"),
            ("clone_fork", "os.fork()"),
            ("execve", "os.execve('/usr/bin/python3', ['/usr/bin/python3'], {})"),
            ("mount", "libc.syscall(165, 0, 0, 0, 0, 0)"),
            ("unshare", "libc.syscall(272, 0x10000000)"),
            ("ptrace", "libc.syscall(101, 0, 0, 0, 0)"),
            ("memfd_create", "libc.syscall(319, b'x', 0)"),
        ]

        for label, stmt in kill_cases:
            code = (
                "import ctypes, os, sys\n"
                "sys.path.insert(0, '/opt/vestara/src')\n"
                "from vestara.evidence.ewf_seccomp import install_ewf_verify_seccomp\n"
                "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
                "libc.syscall.restype = ctypes.c_long\n"
                "install_ewf_verify_seccomp()\n"
                f"{stmt}\n"
                "os._exit(0)\n"
            )
            rc, _, err_b = self._run_probe_worker_through_launcher(code, snap_dir=snap_dir)
            self.assertEqual(
                rc,
                -signal.SIGSYS,
                msg=f"Seccomp probe {label!r} expected -SIGSYS (-31), got rc={rc}, stderr={err_b!r}",
            )

        # Positive check: ioctl(1, TCGETS) returns ENOTTY rather than killing process
        tcgets_code = (
            "import ctypes, errno, json, os, sys\n"
            "sys.path.insert(0, '/opt/vestara/src')\n"
            "from vestara.evidence.ewf_seccomp import install_ewf_verify_seccomp, TCGETS_IOCTL\n"
            "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
            "buf = ctypes.create_string_buffer(64)\n"
            "install_ewf_verify_seccomp()\n"
            "res = libc.ioctl(1, TCGETS_IOCTL, buf)\n"
            "err = ctypes.get_errno()\n"
            "os.write(3, json.dumps({'res': res, 'errno': err}).encode('utf-8'))\n"
            "os._exit(0)\n"
        )
        rc, resp_b, err_b = self._run_probe_worker_through_launcher(tcgets_code, snap_dir=snap_dir)
        self.assertEqual(rc, 0, msg=f"TCGETS probe failed: {err_b!r}")
        data = json.loads(resp_b.decode("utf-8"))
        self.assertEqual(data["res"], -1)
        self.assertEqual(data["errno"], errno.ENOTTY)

    def test_06_adversarial_escape_probes_allowlist_proc_and_rlimits(self) -> None:
        snap_dir = self._tmp_root / "esc_snap"
        snap_dir.mkdir(mode=0o755, exist_ok=True)
        (snap_dir / "seg.E01").write_bytes(b"EVF\x09\x0d\x0a\xff\x00test")
        os.chmod(snap_dir / "seg.E01", 0o444)
        os.chmod(snap_dir, 0o555)

        host_canary = self._tmp_root / "host_secret.txt"
        host_canary.write_text("TOP_SECRET_CANARY", encoding="utf-8")

        probe_code = (
            "import errno, json, os, resource\n"
            "from pathlib import Path\n"
            "def try_err(fn):\n"
            "    try:\n"
            "        fn()\n"
            "        return 0\n"
            "    except OSError as exc:\n"
            "        return exc.errno\n"
            "status = {}\n"
            "for line in Path('/proc/self/status').read_text(encoding='utf-8').splitlines():\n"
            "    if line.startswith(('Uid:', 'Gid:', 'Groups:', 'CapInh:', 'CapPrm:', 'CapEff:', 'CapBnd:', 'CapAmb:', 'NoNewPrivs:')):\n"
            "        k, v = line.split(':', 1)\n"
            "        status[k] = v.strip()\n"
            "host_meta = [\n"
            "    '/proc/cmdline', '/proc/modules', '/proc/partitions', '/proc/diskstats',\n"
            "    '/proc/swaps', '/proc/kallsyms', '/proc/cpuinfo', '/proc/meminfo',\n"
            "    '/proc/version', '/proc/mounts', '/proc/sys', '/proc/2',\n"
            "]\n"
            "meta_res = {p: try_err(lambda p=p: os.listdir(p) if os.path.isdir(p) else Path(p).read_bytes()) for p in host_meta}\n"
            "out = {\n"
            "    'pid': os.getpid(),\n"
            "    'uid': os.getuid(), 'euid': os.geteuid(), 'gid': os.getgid(), 'egid': os.getegid(),\n"
            "    'groups': os.getgroups(),\n"
            "    'hostname': os.uname().nodename,\n"
            "    'proc_entries': sorted(os.listdir('/proc')),\n"
            "    'meta_res': meta_res,\n"
            "    'status': status,\n"
            "    'snap_write_err': try_err(lambda: os.open('/snap/seg.E01', os.O_WRONLY)),\n"
            "    'snap_create_err': try_err(lambda: os.open('/snap/new.E01', os.O_CREAT | os.O_WRONLY, 0o600)),\n"
            "    'root_create_err': try_err(lambda: os.open('/pwn', os.O_CREAT | os.O_WRONLY, 0o600)),\n"
            "    'host_canary_err': try_err(lambda: Path(" + repr(str(host_canary)) + ").read_bytes()),\n"
            "    'etc_passwd_err': try_err(lambda: Path('/etc/passwd').read_bytes()),\n"
            "    'rlimit_fsize': list(resource.getrlimit(resource.RLIMIT_FSIZE)),\n"
            "    'rlimit_core': list(resource.getrlimit(resource.RLIMIT_CORE)),\n"
            "    'rlimit_as': list(resource.getrlimit(resource.RLIMIT_AS)),\n"
            "    'rlimit_cpu': list(resource.getrlimit(resource.RLIMIT_CPU)),\n"
            "}\n"
            "os.write(3, json.dumps(out).encode('utf-8'))\n"
            "os._exit(0)\n"
        )
        rc, resp_b, err_b = self._run_probe_worker_through_launcher(
            probe_code,
            snap_dir=snap_dir,
            rlimit_as=512 * 1024 * 1024,
            rlimit_cpu=45,
        )
        self.assertEqual(rc, 0, msg=f"escape probe failed: {err_b!r}")
        out = json.loads(resp_b.decode("utf-8"))
        self.assertEqual(out["pid"], 1)
        self.assertEqual(out["hostname"], "vestara-verify")
        self.assertEqual(out["proc_entries"], ["1", "self"])
        for p, code in out["meta_res"].items():
            self.assertEqual(code, errno.ENOENT, msg=f"Expected ENOENT for {p}, got {code}")
        self.assertIn(out["snap_write_err"], (errno.EROFS, errno.EACCES))
        self.assertIn(out["snap_create_err"], (errno.EROFS, errno.EACCES))
        self.assertIn(out["root_create_err"], (errno.EROFS, errno.EACCES))
        self.assertEqual(out["host_canary_err"], errno.ENOENT)
        self.assertEqual(out["etc_passwd_err"], errno.ENOENT)
        self.assertEqual(out["rlimit_fsize"], [0, 0])
        self.assertEqual(out["rlimit_core"], [0, 0])
        self.assertEqual(out["rlimit_as"], [512 * 1024 * 1024, 512 * 1024 * 1024])
        self.assertEqual(out["rlimit_cpu"], [45, 45])
        for cap_key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            self.assertEqual(out["status"][cap_key], "0000000000000000")
        self.assertEqual(out["status"]["NoNewPrivs"], "1")
        if self._euid == 0:
            self.assertEqual(out["uid"], 65534)
            self.assertEqual(out["euid"], 65534)
            self.assertEqual(out["gid"], 65534)
            self.assertEqual(out["egid"], 65534)
            self.assertEqual(out["groups"], [])

    def test_07_pre_spawn_tamper_and_mid_parse_mutate_then_restore(self) -> None:
        d = self._tmp_root / "ev_mut"
        manifest, ref = self._create_e01_image(d, total_mb=3, max_segment_bytes=1024 * 1024)
        seg0 = d / manifest[0].segment_filename
        orig_bytes = seg0.read_bytes()

        # 1. Pre-spawn tamper MUST abort in Stage 3 before any worker runs
        tampered = bytearray(orig_bytes)
        tampered[-1] ^= 0xFF
        seg0.write_bytes(bytes(tampered))
        with self.assertRaises(snap.SnapshotIntegrityError):
            snap.verify_e01_snapshot_isolated(
                evidence_id="ev-tamper-pre",
                evidence_dir=d,
                segments=manifest,
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                **self._mode_kwargs(),
            )
        self.assertEqual([p for p in self._tmp_root.iterdir() if p.name.startswith(".verify.")], [])
        seg0.write_bytes(orig_bytes)

        # 2. Mid-parse original-evidence mutate-then-restore (exact same bytes restored!)
        def _mutate_and_restore_orig(ev_dir: Path, _verify_dir: Path, _wpid: int) -> None:
            target = ev_dir / manifest[0].segment_filename
            bad = bytearray(orig_bytes)
            bad[0] ^= 0xAA
            target.write_bytes(bytes(bad))
            # Restore exact original bytes via atomic rename (new inode + new ctime)
            tmp_restore = ev_dir / ".restore_tmp"
            tmp_restore.write_bytes(orig_bytes)
            os.replace(tmp_restore, target)

        res = snap.verify_e01_snapshot_isolated(
            evidence_id="ev-mut-restore",
            evidence_dir=d,
            segments=manifest,
            launcher_path=self._launcher_res.output_path,
            shim_path=self._shim_res.output_path,
            expected_launcher_sha256=self._launcher_res.sha256,
            expected_shim_sha256=self._shim_res.sha256,
            expected_acquired_sha256=ref["sha256"],
            _during_worker_hook=_mutate_and_restore_orig,
            **self._mode_kwargs(),
        )
        # Worker consumed unaffected /snap/<seg> bytes and matched digests bit-exactly
        self.assertEqual(res.computed_acquired_sha256, ref["sha256"])
        # Stage 5b STILL caught the mid-parse mutate-then-restore
        self.assertTrue(res.concurrent_evidence_mutation_detected)
        self.assertEqual(res.concurrent_mutation_flag, snap.CONCURRENT_MUTATION_FLAG)
        self.assertGreater(len(res.concurrent_mutation_details), 0)

    def test_08_worker_crash_timeout_and_zero_orphan_cleanup(self) -> None:
        d = self._tmp_root / "ev_crash"
        manifest, _ = self._create_e01_image(d, total_mb=1, max_segment_bytes=1024 * 1024)
        fds_before = set(os.listdir("/proc/self/fd"))

        for label, code, exc_type, timeout_s in (
            (
                "sigsegv",
                "import ctypes\nctypes.string_at(0, 1)\n",
                snap.SandboxWorkerExecutionError,
                15.0,
            ),
            (
                "timeout",
                "import time\ntime.sleep(30)\n",
                snap.SandboxTimeoutError,
                1.0,
            ),
        ):
            fake_src = self._bin_root / f"crash_src_{label}"
            pkg = fake_src / "vestara" / "evidence"
            pkg.mkdir(parents=True, exist_ok=True)
            (fake_src / "vestara" / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "ewf_verify_worker.py").write_text(code, encoding="utf-8")
            if self._euid == 0:
                os.chown(fake_src, 0, 0)
            os.chmod(fake_src, 0o755)
            for p in fake_src.rglob("*"):
                if self._euid == 0:
                    os.chown(p, 0, 0)
                os.chmod(p, 0o755 if p.is_dir() else 0o644)
            try:
                with self.assertRaises(exc_type):
                    snap.verify_e01_snapshot_isolated(
                        evidence_id=f"ev-{label}",
                        evidence_dir=d,
                        segments=manifest,
                        launcher_path=self._launcher_res.output_path,
                        shim_path=self._shim_res.output_path,
                        expected_launcher_sha256=self._launcher_res.sha256,
                        expected_shim_sha256=self._shim_res.sha256,
                        timeout_seconds=timeout_s,
                        **self._mode_kwargs(custom_python_src=fake_src),
                    )
                self.assertEqual(
                    [p for p in self._tmp_root.iterdir() if p.name.startswith(".verify.")],
                    [],
                )
            finally:
                shutil.rmtree(fake_src, ignore_errors=True)

        fds_after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(fds_before, fds_after)

    def test_09_adversarial_parent_rename_and_replace_after_snapshot_auth(self) -> None:
        """Revision 2 P1 regression: non-root rename + replacement of `.verify.*` through a
        world-writable non-sticky scratch parent AFTER Stage 3 snapshot authentication MUST
        NOT redirect the launcher/worker to poisoned snapshot contents and MUST NOT cause
        cleanup to delete the replacement directory.
        """
        # 1. Create a world-writable, non-sticky (0o777) scratch parent directory
        writable_parent = self._tmp_root / "writable_scratch_parent"
        writable_parent.mkdir(mode=0o777)
        os.chmod(writable_parent, 0o777)

        # 2. Build original authentic E01 AND a distinct poisoned replacement E01
        d_orig = self._tmp_root / "ev_rename_orig"
        manifest_orig, ref_orig = self._create_e01_image(
            d_orig, total_mb=3, max_segment_bytes=1024 * 1024, bad_range=(50, 8)
        )
        d_poison = self._tmp_root / "ev_rename_poison"
        # Use a different bad-sector range + different media size so poisoned E01 has distinct digests
        manifest_poison, ref_poison = self._create_e01_image(
            d_poison, total_mb=2, max_segment_bytes=1024 * 1024, bad_range=None
        )
        os.chmod(d_poison, 0o755)
        for pf in d_poison.iterdir():
            os.chmod(pf, 0o644)
        self.assertNotEqual(ref_orig["sha256"], ref_poison["sha256"])

        moved_path = writable_parent / ".attacker_moved_verify"
        captured_verify_path: list[Path] = []
        attacker_rc_box: list[int] = []

        def _attacker_rename_and_replace(verify_dir: Path, _snap_dir: Path) -> None:
            captured_verify_path.append(verify_dir)
            pid = os.fork()
            if pid == 0:
                try:
                    # In Mode 1 (sudo / root), drop completely to non-root UID 65534:65534
                    # to prove even an unprivileged attacker can rename root-owned 0o700
                    # `.verify.*` through a non-sticky 0o777 parent — yet descriptor-anchored
                    # mounting defeats the substitution completely!
                    if os.geteuid() == 0:
                        os.setgroups([])
                        os.setresgid(65534, 65534, 65534)
                        os.setresuid(65534, 65534, 65534)
                    os.rename(verify_dir, moved_path)
                    # Plant poisoned replacement directory at the original `.verify.*` pathname
                    verify_dir.mkdir(mode=0o755)
                    fake_snap = verify_dir / "snap"
                    fake_snap.mkdir(mode=0o755)
                    for idx, orig_seg in enumerate(manifest_orig):
                        src_seg = d_poison / manifest_poison[min(idx, len(manifest_poison) - 1)].segment_filename
                        dst_seg = fake_snap / orig_seg.segment_filename
                        shutil.copyfile(src_seg, dst_seg)
                        os.chmod(dst_seg, 0o444)
                    os.chmod(fake_snap, 0o555)
                    (verify_dir / "attacker_sentinel.txt").write_text("DO_NOT_DELETE", encoding="utf-8")
                    os._exit(0)
                except BaseException as exc:
                    sys.stderr.write(f"ATTACKER_ERR: {exc}\n")
                    sys.stderr.flush()
                    os._exit(42)
            _, st = os.waitpid(pid, 0)
            attacker_rc_box.append(os.WEXITSTATUS(st) if os.WIFEXITED(st) else -1)

        try:
            res = snap.verify_e01_snapshot_isolated(
                evidence_id="ev-rename-p1",
                evidence_dir=d_orig,
                segments=manifest_orig,
                scratch_parent_dir=writable_parent,
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                expected_media_size_bytes=ref_orig["media_size_bytes"],
                expected_acquired_sha256=ref_orig["sha256"],
                expected_acquired_blake2b=ref_orig["blake2b"],
                expected_bad_sector_ranges=[(50, 8)],
                _after_snapshot_auth_hook=_attacker_rename_and_replace,
                **self._mode_kwargs(),
            )
            # Confirm the rename + replacement actually succeeded before launcher spawn
            self.assertEqual(attacker_rc_box, [0])
            self.assertEqual(len(captured_verify_path), 1)
            replaced_path = captured_verify_path[0]

            # 1. Worker MUST have mounted & parsed ONLY the original authenticated snap_dir_fd
            self.assertEqual(res.computed_acquired_sha256, ref_orig["sha256"])
            self.assertEqual(res.computed_acquired_blake2b, ref_orig["blake2b"])
            self.assertEqual(res.readable_extents_v1.readable_extents_sha256, ref_orig["v1_sha256"])
            self.assertNotEqual(res.computed_acquired_sha256, ref_poison["sha256"])

            # 2. Descriptor-anchored cleanup MUST have wiped snap/ and all copied segments inside
            #    the moved original directory via snap_dir_fd & verify_dir_fd
            self.assertTrue(moved_path.is_dir())
            self.assertEqual(list(moved_path.iterdir()), [])

            # 3. Descriptor-anchored cleanup MUST NOT have deleted or modified the attacker's
            #    replacement directory at the original pathname (st_ino guard)
            self.assertTrue(replaced_path.is_dir())
            self.assertEqual(
                (replaced_path / "attacker_sentinel.txt").read_text(encoding="utf-8"),
                "DO_NOT_DELETE",
            )

            # 4. Launcher itself MUST fail closed if supplied mismatched --snap-ino
            dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            d_check = self._tmp_root / "ino_check_snap"
            d_check.mkdir(mode=0o555, exist_ok=True)
            s_fd = snap._ensure_min_fd(os.open(str(d_check), dir_flags), min_fd=4)
            sh_fd = snap._ensure_min_fd(os.open(str(self._shim_dir), dir_flags), min_fd=4)
            py_src_dir = self._staged_python_src or self._repo_src
            py_fd = snap._ensure_min_fd(os.open(str(py_src_dir), dir_flags), min_fd=4)
            s_st = os.fstat(s_fd)
            sh_st = os.fstat(sh_fd)
            py_st = os.fstat(py_fd)
            req_r, req_w = os.pipe()
            resp_r, resp_w = os.pipe()
            try:
                bad_argv = [
                    self._launcher_res.output_path,
                    "--snap-fd", str(s_fd),
                    "--snap-dev", str(s_st.st_dev),
                    "--snap-ino", str(s_st.st_ino + 1),  # Deliberate inode mismatch
                    "--shim-fd", str(sh_fd),
                    "--shim-dev", str(sh_st.st_dev),
                    "--shim-ino", str(sh_st.st_ino),
                    "--python-src-fd", str(py_fd),
                    "--python-src-dev", str(py_st.st_dev),
                    "--python-src-ino", str(py_st.st_ino),
                    "--rlimit-as", str(snap.DEFAULT_RLIMIT_AS_BYTES),
                    "--rlimit-cpu", "30",
                    "--rlimit-nofile", "64",
                    "--mode", "privileged" if self._euid == 0 else "userns-test",
                    "--response-fd", str(resp_w),
                ]
                proc_bad = subprocess.run(
                    bad_argv,
                    stdin=req_r,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    pass_fds=(resp_w, s_fd, sh_fd, py_fd),
                    close_fds=True,
                    env={},
                    check=False,
                )
                self.assertEqual(proc_bad.returncode, 125)
                self.assertIn(b"identity mismatch", proc_bad.stderr)
            finally:
                for fd_c in (s_fd, sh_fd, py_fd, req_r, req_w, resp_r, resp_w):
                    os.close(fd_c)
        finally:
            for p in writable_parent.rglob("*"):
                try:
                    os.chmod(p, 0o700 if p.is_dir() else 0o600)
                except OSError:
                    pass
            shutil.rmtree(writable_parent, ignore_errors=True)

    def _run_launcher_direct_for_pysrc(
        self,
        snap_dir: Path,
        py_src_dir: Path,
        *,
        override_py_ino: int | None = None,
    ) -> tuple[int, bytes]:
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        s_fd = snap._ensure_min_fd(os.open(str(snap_dir), dir_flags), min_fd=4)
        sh_fd = snap._ensure_min_fd(os.open(str(self._shim_dir), dir_flags), min_fd=4)
        py_fd = snap._ensure_min_fd(os.open(str(py_src_dir), dir_flags), min_fd=4)
        s_st = os.fstat(s_fd)
        sh_st = os.fstat(sh_fd)
        py_st = os.fstat(py_fd)
        req_r, req_w = os.pipe()
        resp_r, resp_w = os.pipe()
        try:
            argv = [
                self._launcher_res.output_path,
                "--snap-fd", str(s_fd),
                "--snap-dev", str(s_st.st_dev),
                "--snap-ino", str(s_st.st_ino),
                "--shim-fd", str(sh_fd),
                "--shim-dev", str(sh_st.st_dev),
                "--shim-ino", str(sh_st.st_ino),
                "--python-src-fd", str(py_fd),
                "--python-src-dev", str(py_st.st_dev),
                "--python-src-ino", str(override_py_ino if override_py_ino is not None else py_st.st_ino),
                "--rlimit-as", str(snap.DEFAULT_RLIMIT_AS_BYTES),
                "--rlimit-cpu", "30",
                "--rlimit-nofile", "64",
                "--mode", "privileged" if self._euid == 0 else "userns-test",
                "--response-fd", str(resp_w),
            ]
            if self._euid == 0:
                argv.extend(["--uid", "65534", "--gid", "65534"])
            proc = subprocess.run(
                argv,
                stdin=req_r,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                pass_fds=(resp_w, s_fd, sh_fd, py_fd),
                close_fds=True,
                env={},
                check=False,
            )
            return proc.returncode, proc.stderr
        finally:
            for fd_c in (s_fd, sh_fd, py_fd, req_r, req_w, resp_r, resp_w):
                os.close(fd_c)

    def _stage_clean_src_copy(self, dest: Path) -> Path:
        shutil.copytree(
            self._repo_src,
            dest,
            symlinks=False,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        if self._euid == 0:
            os.chown(dest, 0, 0)
        os.chmod(dest, 0o755)
        for p in dest.rglob("*"):
            if self._euid == 0:
                os.chown(p, 0, 0)
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        return dest

    def test_10_trusted_python_src_tree_enforcement(self) -> None:
        """Revision 3 P1 regression: enforce root-owned, non-writable, symlink-free
        Python worker source tree validation in BOTH parent orchestrator AND C launcher.
        """
        d = self._tmp_root / "ev_pysrc_trust"
        manifest, ref = self._create_e01_image(d, total_mb=1, max_segment_bytes=1024 * 1024)
        dummy_snap = self._tmp_root / "pysrc_dummy_snap"
        dummy_snap.mkdir(mode=0o555, exist_ok=True)
        os.chmod(dummy_snap, 0o555)

        stage_root = Path(tempfile.mkdtemp(prefix="vestara_pysrc_cases_", dir=self._bin_root))
        os.chmod(stage_root, 0o755)
        if self._euid == 0:
            os.chown(stage_root, 0, 0)

        try:
            if self._euid == 0:
                # 1. User-owned 0o755 source tree MUST be rejected in Mode 1 (parent + launcher)
                user_owned = self._stage_clean_src_copy(stage_root / "user_owned_0755")
                os.chown(user_owned, 65534, 65534)
                for p in user_owned.rglob("*"):
                    os.chown(p, 65534, 65534)
                with self.assertRaises(snap.LauncherValidationError):
                    snap.verify_e01_snapshot_isolated(
                        evidence_id="ev-pysrc-user-owned",
                        evidence_dir=d,
                        segments=manifest,
                        launcher_path=self._launcher_res.output_path,
                        shim_path=self._shim_res.output_path,
                        expected_launcher_sha256=self._launcher_res.sha256,
                        expected_shim_sha256=self._shim_res.sha256,
                        **self._mode_kwargs(custom_python_src=user_owned),
                    )
                rc, err = self._run_launcher_direct_for_pysrc(dummy_snap, user_owned)
                self.assertEqual(rc, 125)
                self.assertIn(b"requires uid 0", err)

                # 2. Root-owned source dir containing user-owned worker module MUST be rejected
                mixed_owner = self._stage_clean_src_copy(stage_root / "root_dir_user_worker")
                worker_file = mixed_owner / "vestara" / "evidence" / "ewf_verify_worker.py"
                os.chown(worker_file, 65534, 65534)
                os.chmod(worker_file, 0o644)
                with self.assertRaises(snap.LauncherValidationError):
                    snap.verify_e01_snapshot_isolated(
                        evidence_id="ev-pysrc-user-worker",
                        evidence_dir=d,
                        segments=manifest,
                        launcher_path=self._launcher_res.output_path,
                        shim_path=self._shim_res.output_path,
                        expected_launcher_sha256=self._launcher_res.sha256,
                        expected_shim_sha256=self._shim_res.sha256,
                        **self._mode_kwargs(custom_python_src=mixed_owner),
                    )
                rc, err = self._run_launcher_direct_for_pysrc(dummy_snap, mixed_owner)
                self.assertEqual(rc, 125)
                self.assertIn(b"requires uid 0", err)

                # 3. Root-owned source dir containing group-writable (0o664) worker module MUST be rejected
                group_writable = self._stage_clean_src_copy(stage_root / "root_dir_gwrite_worker")
                gw_worker = group_writable / "vestara" / "evidence" / "ewf_verify_worker.py"
                os.chmod(gw_worker, 0o664)
                with self.assertRaises(snap.LauncherValidationError):
                    snap.verify_e01_snapshot_isolated(
                        evidence_id="ev-pysrc-group-writable",
                        evidence_dir=d,
                        segments=manifest,
                        launcher_path=self._launcher_res.output_path,
                        shim_path=self._shim_res.output_path,
                        expected_launcher_sha256=self._launcher_res.sha256,
                        expected_shim_sha256=self._shim_res.sha256,
                        **self._mode_kwargs(custom_python_src=group_writable),
                    )
                rc, err = self._run_launcher_direct_for_pysrc(dummy_snap, group_writable)
                self.assertEqual(rc, 125)
                self.assertIn(b"forbidden group/world write bits", err)

                # 4. Root-owned source tree under untrusted /tmp ancestor MUST be rejected
                tmp_src = self._stage_clean_src_copy(self._tmp_root / "pysrc_under_tmp")
                try:
                    with self.assertRaises(snap.LauncherValidationError):
                        snap.verify_e01_snapshot_isolated(
                            evidence_id="ev-pysrc-tmp-ancestor",
                            evidence_dir=d,
                            segments=manifest,
                            launcher_path=self._launcher_res.output_path,
                            shim_path=self._shim_res.output_path,
                            expected_launcher_sha256=self._launcher_res.sha256,
                            expected_shim_sha256=self._shim_res.sha256,
                            **self._mode_kwargs(custom_python_src=tmp_src),
                        )
                finally:
                    shutil.rmtree(tmp_src, ignore_errors=True)

            # 5. World-writable worker module MUST be rejected in ALL modes (parent + launcher)
            world_writable = self._stage_clean_src_copy(stage_root / "world_writable_worker")
            ww_worker = world_writable / "vestara" / "evidence" / "ewf_verify_worker.py"
            os.chmod(ww_worker, 0o666)
            with self.assertRaises(snap.LauncherValidationError):
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-pysrc-world-writable",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    **self._mode_kwargs(custom_python_src=world_writable),
                )
            rc, err = self._run_launcher_direct_for_pysrc(dummy_snap, world_writable)
            self.assertEqual(rc, 125)
            self.assertIn(b"write bit", err)

            # 6. Symlink inside python_src tree MUST be rejected in ALL modes (parent + launcher)
            with_symlink = self._stage_clean_src_copy(stage_root / "symlink_in_src")
            os.symlink("/etc/hostname", with_symlink / "vestara" / "evidence" / "evil_link.py")
            with self.assertRaises(snap.UnsafeEvidencePathError):
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-pysrc-symlink",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    **self._mode_kwargs(custom_python_src=with_symlink),
                )
            rc, err = self._run_launcher_direct_for_pysrc(dummy_snap, with_symlink)
            self.assertEqual(rc, 125)
            self.assertIn(b"symlink rejected", err)

            # 7. Missing worker module MUST be rejected (parent + launcher)
            missing_worker = self._stage_clean_src_copy(stage_root / "missing_worker_src")
            (missing_worker / "vestara" / "evidence" / "ewf_verify_worker.py").unlink()
            with self.assertRaises(snap.LauncherValidationError):
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-pysrc-missing-worker",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    **self._mode_kwargs(custom_python_src=missing_worker),
                )
            rc, err = self._run_launcher_direct_for_pysrc(dummy_snap, missing_worker)
            self.assertEqual(rc, 125)
            self.assertIn(b"missing required worker script", err)

            # 8. Trusted source tree MUST pass end-to-end and reject --python-src-ino mismatch
            trusted_src = self._stage_clean_src_copy(stage_root / "trusted_clean_src")
            rc_ino, err_ino = self._run_launcher_direct_for_pysrc(
                dummy_snap,
                trusted_src,
                override_py_ino=os.stat(trusted_src).st_ino + 1,
            )
            self.assertEqual(rc_ino, 125)
            self.assertIn(b"identity mismatch", err_ino)

            res = snap.verify_e01_snapshot_isolated(
                evidence_id="ev-pysrc-trusted-ok",
                evidence_dir=d,
                segments=manifest,
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                expected_acquired_sha256=ref["sha256"],
                **self._mode_kwargs(custom_python_src=trusted_src),
            )
            self.assertEqual(res.computed_acquired_sha256, ref["sha256"])
            if self._euid == 0:
                self.assertTrue(res.production_grade_immutability)
            self.assertEqual([p for p in self._tmp_root.iterdir() if p.name.startswith(".verify.")], [])
        finally:
            try:
                os.chmod(dummy_snap, 0o700)
            except OSError:
                pass
            shutil.rmtree(stage_root, ignore_errors=True)
            shutil.rmtree(dummy_snap, ignore_errors=True)

    def test_11_adversarial_orig_segment_replaced_between_open_and_lstat(self) -> None:
        """Revision 3 P1 regression: replacing, symlinking, or unlinking an original
        evidence segment directory entry between os.open() and os.lstat() MUST abort
        fail-closed before snapshot copying or worker launch (never reporting
        concurrent_evidence_mutation_detected=False).
        """
        d = self._tmp_root / "ev_orig_bind_race"
        manifest, ref = self._create_e01_image(d, total_mb=2, max_segment_bytes=1024 * 1024)
        target_seg = manifest[0].segment_filename
        orig_bytes = (d / target_seg).read_bytes()

        # Case A: Replace directory entry with a distinct inode (identical bytes!) between open & lstat
        swapped_a: list[str] = []

        def _replace_with_new_inode(ev_dir: Path, seg_name: str) -> None:
            if seg_name != target_seg:
                return
            replacement = ev_dir / ".attacker_inode_b"
            replacement.write_bytes(orig_bytes)
            os.replace(replacement, ev_dir / seg_name)
            swapped_a.append(seg_name)

        with self.assertRaises(snap.SnapshotIntegrityError) as ctx_a:
            snap.verify_e01_snapshot_isolated(
                evidence_id="ev-bind-race-inode",
                evidence_dir=d,
                segments=manifest,
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                expected_acquired_sha256=ref["sha256"],
                _after_orig_open_hook=_replace_with_new_inode,
                **self._mode_kwargs(),
            )
        self.assertEqual(swapped_a, [target_seg])
        self.assertIn("changed between open() and lstat()", str(ctx_a.exception))
        self.assertEqual([p for p in self._tmp_root.iterdir() if p.name.startswith(".verify.")], [])

        # Case B: Replace directory entry with a symlink between open & lstat
        swapped_b: list[str] = []
        moved_real = d / ".moved_real_seg"

        def _replace_with_symlink(ev_dir: Path, seg_name: str) -> None:
            if seg_name != target_seg:
                return
            os.replace(ev_dir / seg_name, moved_real)
            os.symlink(moved_real.name, ev_dir / seg_name)
            swapped_b.append(seg_name)

        try:
            with self.assertRaises(snap.UnsafeEvidencePathError):
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-bind-race-symlink",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    expected_acquired_sha256=ref["sha256"],
                    _after_orig_open_hook=_replace_with_symlink,
                    **self._mode_kwargs(),
                )
            self.assertEqual(swapped_b, [target_seg])
            self.assertEqual([p for p in self._tmp_root.iterdir() if p.name.startswith(".verify.")], [])
        finally:
            if (d / target_seg).is_symlink():
                (d / target_seg).unlink()
            if moved_real.exists():
                os.replace(moved_real, d / target_seg)

        # Case C: Unlink directory entry completely between open & lstat
        swapped_c: list[str] = []

        def _unlink_after_open(ev_dir: Path, seg_name: str) -> None:
            if seg_name != target_seg:
                return
            (ev_dir / seg_name).unlink()
            swapped_c.append(seg_name)

        try:
            with self.assertRaises(snap.SnapshotIntegrityError) as ctx_c:
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-bind-race-unlink",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    expected_acquired_sha256=ref["sha256"],
                    _after_orig_open_hook=_unlink_after_open,
                    **self._mode_kwargs(),
                )
            self.assertEqual(
                ctx_c.exception.reason_code,
                snap.SNAPSHOT_REASON_CONCURRENT_OPEN_LSTAT_MUTATION,
            )
            self.assertEqual(swapped_c, [target_seg])
            self.assertEqual([p for p in self._tmp_root.iterdir() if p.name.startswith(".verify.")], [])
        finally:
            (d / target_seg).write_bytes(orig_bytes)

    def test_14_f1_native_stage5a_snapshot_failures_and_stage3_separation(self) -> None:
        """Native Linux proof: Stage 5a private-snapshot failures are operational; Stage 3 source failures are typed integrity."""
        d = self._tmp_root / "ev_f1_native"
        manifest, ref = self._create_e01_image(d, total_mb=1, max_segment_bytes=1024 * 1024)
        seg_name = manifest[0].segment_filename

        # 1. Stage 5a private-snapshot digest mismatch -> SnapshotArtifactIntegrityError (NOT SnapshotIntegrityError)
        real_parse = snap.parse_worker_response_payload

        def _mutate_private_snap_before_stage5a(raw_bytes: bytes, **kw):
            parsed = real_parse(raw_bytes, **kw)
            for vdir in self._tmp_root.glob(".verify.ev-f1-5a-digest.*"):
                sdir = vdir / "snap"
                sfile = sdir / seg_name
                os.chmod(sdir, 0o700)
                os.chmod(sfile, 0o600)
                data = bytearray(sfile.read_bytes())
                data[-1] ^= 0xFF
                sfile.write_bytes(bytes(data))
                os.chmod(sfile, 0o444)
                os.chmod(sdir, 0o555)
            return parsed

        with mock.patch.object(
            snap, "parse_worker_response_payload", side_effect=_mutate_private_snap_before_stage5a
        ):
            with self.assertRaises(snap.SnapshotArtifactIntegrityError) as ctx_5a_dig:
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-f1-5a-digest",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    expected_acquired_sha256=ref["sha256"],
                    scratch_parent_dir=self._tmp_root,
                    **self._mode_kwargs(),
                )
        self.assertNotIsInstance(ctx_5a_dig.exception, snap.SnapshotIntegrityError)
        self.assertEqual(ctx_5a_dig.exception.reason_code, "SNAPSHOT_POST_PARSE_REHASH_MISMATCH")

        # 2. Stage 5a private-snapshot disappearance -> SnapshotIsolationError (NOT SnapshotIntegrityError)
        def _unlink_private_snap_before_stage5a(raw_bytes: bytes, **kw):
            parsed = real_parse(raw_bytes, **kw)
            for vdir in self._tmp_root.glob(".verify.ev-f1-5a-gone.*"):
                sdir = vdir / "snap"
                os.chmod(sdir, 0o700)
                (sdir / seg_name).unlink()
                os.chmod(sdir, 0o555)
            return parsed

        with mock.patch.object(
            snap, "parse_worker_response_payload", side_effect=_unlink_private_snap_before_stage5a
        ):
            with self.assertRaises(snap.SnapshotIsolationError) as ctx_5a_gone:
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-f1-5a-gone",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    expected_acquired_sha256=ref["sha256"],
                    scratch_parent_dir=self._tmp_root,
                    **self._mode_kwargs(),
                )
        self.assertNotIsInstance(ctx_5a_gone.exception, snap.SnapshotIntegrityError)
        self.assertEqual(ctx_5a_gone.exception.reason_code, "SNAPSHOT_DISAPPEARED_DURING_VERIFICATION")

        # 3. Missing scratch parent directory -> SnapshotOperationalIOError (NOT SnapshotIntegrityError / FileNotFoundError)
        with self.assertRaises(snap.SnapshotOperationalIOError):
            snap.verify_e01_snapshot_isolated(
                evidence_id="ev-f1-no-scratch",
                evidence_dir=d,
                segments=manifest,
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                scratch_parent_dir=self._tmp_root / "nonexistent_scratch_dir",
                **self._mode_kwargs(),
            )

        # 4. Missing authoritative manifest segment -> SnapshotIntegrityError(MANIFEST_SEGMENT_MISSING)
        seg_path = d / seg_name
        orig_bytes = seg_path.read_bytes()
        seg_path.unlink()
        try:
            with self.assertRaises(snap.SnapshotIntegrityError) as ctx_miss:
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-f1-miss-seg",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    **self._mode_kwargs(),
                )
            self.assertEqual(
                ctx_miss.exception.reason_code,
                snap.SNAPSHOT_REASON_MANIFEST_SEGMENT_MISSING,
            )
        finally:
            seg_path.write_bytes(orig_bytes)

        # 5. Truncated authoritative manifest segment -> SnapshotIntegrityError(PRE_PARSE_SIZE_MISMATCH)
        seg_path.write_bytes(orig_bytes[:-128])
        try:
            with self.assertRaises(snap.SnapshotIntegrityError) as ctx_trunc:
                snap.verify_e01_snapshot_isolated(
                    evidence_id="ev-f1-trunc-seg",
                    evidence_dir=d,
                    segments=manifest,
                    launcher_path=self._launcher_res.output_path,
                    shim_path=self._shim_res.output_path,
                    expected_launcher_sha256=self._launcher_res.sha256,
                    expected_shim_sha256=self._shim_res.sha256,
                    **self._mode_kwargs(),
                )
            self.assertEqual(
                ctx_trunc.exception.reason_code,
                snap.SNAPSHOT_REASON_PRE_PARSE_SIZE_MISMATCH,
            )
        finally:
            seg_path.write_bytes(orig_bytes)

        # 6. Live SIGSEGV worker crash -> SandboxWorkerOperationalError(WORKER_SIGNAL_TERMINATED)
        # Note: ctypes.string_at(1, 1) dereferences non-NULL unmapped page 0 (0x1), guaranteeing
        # a real hardware SIGSEGV rather than CPython's PyBytes_FromStringAndSize(NULL, 1) alloc.
        crash_src = self._bin_root / "f1_sigsegv_src"
        pkg = crash_src / "vestara" / "evidence"
        pkg.mkdir(parents=True, exist_ok=True)
        (crash_src / "vestara" / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "ewf_verify_worker.py").write_text("import ctypes\nctypes.string_at(1, 1)\n", encoding="utf-8")
        if self._euid == 0:
            os.chown(crash_src, 0, 0)
        os.chmod(crash_src, 0o755)
        for p in crash_src.rglob("*"):
            if self._euid == 0:
                os.chown(p, 0, 0)
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
        with self.assertRaises(snap.SandboxWorkerOperationalError) as ctx_sig:
            snap.verify_e01_snapshot_isolated(
                evidence_id="ev-f1-sigsegv",
                evidence_dir=d,
                segments=manifest,
                launcher_path=self._launcher_res.output_path,
                shim_path=self._shim_res.output_path,
                expected_launcher_sha256=self._launcher_res.sha256,
                expected_shim_sha256=self._shim_res.sha256,
                timeout_seconds=15.0,
                **self._mode_kwargs(custom_python_src=crash_src),
            )
        self.assertNotIsInstance(ctx_sig.exception, snap.SandboxContainerIntegrityError)
        self.assertEqual(ctx_sig.exception.error_code, "WORKER_SIGNAL_TERMINATED")
        self.assertIsNotNone(ctx_sig.exception.returncode)
        self.assertLess(ctx_sig.exception.returncode, 0)

    def test_15_f1_native_c_shim_stream_overrun_truncation_and_overflow(self) -> None:
        """Native C-shim proof compiling production `_ewf_shim.c` directly:
        - Overrun + clean EOF -> -11 (excess bytes not forwarded to callback)
        - Overrun + subsequent read error (EIO / ENOMEM / errno==0) -> -5 / -3 / -8 (NEVER -11)
        - Short stream + clean EOF -> -11
        - uint64_t counter overflow -> -9 (NEVER -11)
        - Exact stream + clean EOF -> 0
        """
        shim_c = Path(build_shim.__file__).resolve().parent / "_ewf_shim.c"
        self.assertTrue(shim_c.is_file(), f"Missing _ewf_shim.c at {shim_c}")

        harness_c = self._tmp_root / "test_f1_c_shim_read_loop.c"
        harness_bin = self._tmp_root / "test_f1_c_shim_read_loop"
        harness_src = (
            f'#include "{shim_c}"\n'
            r"""
#include <assert.h>

typedef struct {
    const ssize_t *steps;
    const int *errnos;
    size_t step_count;
    size_t idx;
} mock_stream_t;

static ssize_t mock_read_fn(
    void *reader_ctx,
    uint8_t *buf,
    size_t buf_size,
    char *err_buf,
    size_t err_buf_size,
    int *out_saved_errno
) {
    (void)buf;
    (void)buf_size;
    mock_stream_t *ms = (mock_stream_t *)reader_ctx;
    if (ms->idx >= ms->step_count) {
        return 0;
    }
    ssize_t val = ms->steps[ms->idx];
    int err = ms->errnos[ms->idx];
    ms->idx += 1U;
    if (val < 0) {
        if (out_saved_errno != NULL) {
            *out_saved_errno = err;
        }
        set_err(err_buf, err_buf_size, "mock read failure errno=%d", err);
        return -1;
    }
    return val;
}

static int count_cb(const uint8_t *data, size_t len, void *user_ctx) {
    (void)data;
    uint64_t *cb_bytes = (uint64_t *)user_ctx;
    *cb_bytes += (uint64_t)len;
    return 0;
}

int main(void) {
    uint8_t buf[4096];
    memset(buf, 0, sizeof(buf));
    char err_buf[512];
    uint64_t total_out = 0ULL;
    uint64_t cb_bytes = 0ULL;

    /* 1. Stream exceeds media_size, then clean EOF -> -11 (excess not forwarded) */
    {
        const ssize_t steps[] = { 4096, 512, 0 };
        const int errs[] = { 0, 0, 0 };
        mock_stream_t ms = { steps, errs, 3U, 0U };
        cb_bytes = 0ULL;
        total_out = 0ULL;
        err_buf[0] = '\0';
        int rc = stream_logical_read_loop(
            mock_read_fn, &ms, buf, sizeof(buf), 4096ULL,
            count_cb, &cb_bytes, &total_out, err_buf, sizeof(err_buf)
        );
        assert(rc == VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH);
        assert(ms.idx == 3U);
        assert(cb_bytes == 4096ULL);
    }

    /* 2a. Stream exceeds media_size, then read fails with EIO -> -5 (NEVER -11) */
    {
        const ssize_t steps[] = { 4096, 512, -1 };
        const int errs[] = { 0, 0, EIO };
        mock_stream_t ms = { steps, errs, 3U, 0U };
        cb_bytes = 0ULL;
        err_buf[0] = '\0';
        int rc = stream_logical_read_loop(
            mock_read_fn, &ms, buf, sizeof(buf), 4096ULL,
            count_cb, &cb_bytes, &total_out, err_buf, sizeof(err_buf)
        );
        assert(rc == VESTARA_EWF_RC_ERR_IO_OR_OS);
        assert(ms.idx == 3U);
        assert(cb_bytes == 4096ULL);
    }

    /* 2b. Stream exceeds media_size, then read fails with ENOMEM -> -3 (NEVER -11) */
    {
        const ssize_t steps[] = { 4096, 512, -1 };
        const int errs[] = { 0, 0, ENOMEM };
        mock_stream_t ms = { steps, errs, 3U, 0U };
        cb_bytes = 0ULL;
        int rc = stream_logical_read_loop(
            mock_read_fn, &ms, buf, sizeof(buf), 4096ULL,
            count_cb, &cb_bytes, &total_out, err_buf, sizeof(err_buf)
        );
        assert(rc == VESTARA_EWF_RC_ERR_OOM);
        assert(ms.idx == 3U);
    }

    /* 2c. Stream exceeds media_size, then opaque libewf error (errno==0) -> -8 (NEVER -11) */
    {
        const ssize_t steps[] = { 4096, 512, -1 };
        const int errs[] = { 0, 0, 0 };
        mock_stream_t ms = { steps, errs, 3U, 0U };
        cb_bytes = 0ULL;
        int rc = stream_logical_read_loop(
            mock_read_fn, &ms, buf, sizeof(buf), 4096ULL,
            count_cb, &cb_bytes, &total_out, err_buf, sizeof(err_buf)
        );
        assert(rc == VESTARA_EWF_RC_ERR_LIBEWF_UNCLASSIFIED);
        assert(ms.idx == 3U);
    }

    /* 3. Stream shorter than media_size, then clean EOF -> -11 */
    {
        const ssize_t steps[] = { 2048, 0 };
        const int errs[] = { 0, 0 };
        mock_stream_t ms = { steps, errs, 2U, 0U };
        cb_bytes = 0ULL;
        int rc = stream_logical_read_loop(
            mock_read_fn, &ms, buf, sizeof(buf), 4096ULL,
            count_cb, &cb_bytes, &total_out, err_buf, sizeof(err_buf)
        );
        assert(rc == VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH);
        assert(ms.idx == 2U);
        assert(cb_bytes == 2048ULL);
    }

    /* 4. uint64_t byte counter overflow -> -9 (NEVER -11) */
    {
        const ssize_t steps[] = { SSIZE_MAX, SSIZE_MAX, 2, 0 };
        const int errs[] = { 0, 0, 0, 0 };
        mock_stream_t ms = { steps, errs, 4U, 0U };
        cb_bytes = 0ULL;
        int rc = stream_logical_read_loop(
            mock_read_fn, &ms, buf, sizeof(buf), 4096ULL,
            count_cb, &cb_bytes, &total_out, err_buf, sizeof(err_buf)
        );
        assert(rc == VESTARA_EWF_RC_ERR_INTERNAL_BOOKKEEPING);
        assert(ms.idx == 3U);
        assert(cb_bytes == 0ULL);
    }

    /* 5. Exact match + clean EOF -> 0 */
    {
        const ssize_t steps[] = { 2048, 2048, 0 };
        const int errs[] = { 0, 0, 0 };
        mock_stream_t ms = { steps, errs, 3U, 0U };
        cb_bytes = 0ULL;
        total_out = 0ULL;
        int rc = stream_logical_read_loop(
            mock_read_fn, &ms, buf, sizeof(buf), 4096ULL,
            count_cb, &cb_bytes, &total_out, err_buf, sizeof(err_buf)
        );
        assert(rc == VESTARA_EWF_RC_OK);
        assert(ms.idx == 3U);
        assert(total_out == 4096ULL);
        assert(cb_bytes == 4096ULL);
    }

    printf("C_SHIM_READ_LOOP_TESTS_OK\n");
    return 0;
}
"""
        )
        harness_c.write_text(harness_src, encoding="utf-8")
        comp = subprocess.run(
            [
                "gcc",
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wconversion",
                "-Wformat=2",
                "-Wstrict-prototypes",
                str(harness_c),
                "-lewf",
                "-o",
                str(harness_bin),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(comp.returncode, 0, msg=comp.stdout + comp.stderr)
        run = subprocess.run([str(harness_bin)], capture_output=True, text=True, check=False)
        self.assertEqual(run.returncode, 0, msg=run.stdout + run.stderr)
        self.assertIn("C_SHIM_READ_LOOP_TESTS_OK", run.stdout)


class TestF1WorkerErrorContractAndBadSectorValidation(unittest.TestCase):
    """Cross-platform F1 tests: structured envelopes, C-shim rc mapping, and coalesced uint32 boundaries."""

    def test_f1_01_worker_envelope_strict_class_and_code_validation(self) -> None:
        # 1. Every allowlisted CONTAINER_INTEGRITY_ERROR code -> SandboxContainerIntegrityError
        for code in sorted(worker.CONTAINER_INTEGRITY_ERROR_CODES):
            payload = json.dumps(
                {
                    "schema_version": 1,
                    "ok": False,
                    "error_class": worker.ERROR_CLASS_CONTAINER_INTEGRITY,
                    "error_code": code,
                    "error_type": "ContainerIntegrityError",
                    "error_message": "integrity detail",
                }
            ).encode("utf-8")
            with self.assertRaises(snap.SandboxContainerIntegrityError) as ctx:
                snap.parse_worker_response_payload(
                    payload,
                    expected_segment_paths=["/snap/ev.E01"],
                    compute_readable_extents_v1=True,
                )
            self.assertEqual(ctx.exception.error_class, worker.ERROR_CLASS_CONTAINER_INTEGRITY)
            self.assertEqual(ctx.exception.error_code, code)

        # 2. Every allowlisted OPERATIONAL_ERROR code (even with adversarial tamper keywords!) -> operational
        for code in sorted(worker.OPERATIONAL_ERROR_CODES):
            payload = json.dumps(
                {
                    "schema_version": 1,
                    "ok": False,
                    "error_class": worker.ERROR_CLASS_OPERATIONAL,
                    "error_code": code,
                    "error_type": "EwfReadError",
                    "error_message": "libewf ewf sha256 mismatch digest mismatch corrupt truncated",
                }
            ).encode("utf-8")
            with self.assertRaises(snap.SandboxWorkerOperationalError) as ctx:
                snap.parse_worker_response_payload(
                    payload,
                    expected_segment_paths=["/snap/ev.E01"],
                    compute_readable_extents_v1=True,
                )
            self.assertNotIsInstance(ctx.exception, snap.SandboxContainerIntegrityError)
            self.assertEqual(ctx.exception.error_code, code)

        # 3. Missing, unknown, or cross-class mismatched envelopes -> WORKER_MALFORMED_ERROR_ENVELOPE
        bad_envelopes = [
            {"schema_version": 1, "ok": False, "error_type": "EwfReadError", "error_message": "ewf corrupt"},
            {
                "schema_version": 1,
                "ok": False,
                "error_class": worker.ERROR_CLASS_CONTAINER_INTEGRITY,
                "error_code": "RESOURCE_EXHAUSTION",
                "error_type": "MemoryError",
                "error_message": "swapped class/code",
            },
            {
                "schema_version": 1,
                "ok": False,
                "error_class": worker.ERROR_CLASS_OPERATIONAL,
                "error_code": "CONTAINER_ACQUIRED_SHA256_MISMATCH",
                "error_type": "ContainerIntegrityError",
                "error_message": "swapped class/code",
            },
            {
                "schema_version": 1,
                "ok": False,
                "error_class": worker.ERROR_CLASS_CONTAINER_INTEGRITY,
                "error_code": "UNREGISTERED_CODE",
                "error_type": "ContainerIntegrityError",
                "error_message": "unknown code",
            },
            {
                "schema_version": 1,
                "ok": False,
                "error_class": 123,
                "error_code": "CONTAINER_STORED_MD5_MISMATCH",
                "error_type": "ContainerIntegrityError",
                "error_message": "non-string class",
            },
        ]
        for env in bad_envelopes:
            with self.assertRaises(snap.SandboxWorkerOperationalError) as ctx:
                snap.parse_worker_response_payload(
                    json.dumps(env).encode("utf-8"),
                    expected_segment_paths=["/snap/ev.E01"],
                    compute_readable_extents_v1=True,
                )
            self.assertNotIsInstance(ctx.exception, snap.SandboxContainerIntegrityError)
            self.assertEqual(ctx.exception.error_code, "WORKER_MALFORMED_ERROR_ENVELOPE")

    def test_f1_02_validate_container_bad_sector_metadata_uint32_coalesced_overflow_and_bools(self) -> None:
        u32 = ewf_shim.UINT32_MAX
        media_2p32 = (u32 + 1) * 512  # exact 2^32 sectors of 512 bytes

        # Valid exact UINT32_MAX endpoint single range
        self.assertEqual(
            worker.validate_container_bad_sector_metadata(
                [(u32, 1)],
                media_size_bytes=media_2p32,
                bytes_per_sector=512,
                max_error_ranges=64,
            ),
            ((u32, 1),),
        )
        # Valid adjacent ranges coalescing to count == UINT32_MAX (last sector UINT32_MAX - 1)
        self.assertEqual(
            worker.validate_container_bad_sector_metadata(
                [(0, 0x80000000), (0x80000000, 0x7FFFFFFF)],
                media_size_bytes=media_2p32,
                bytes_per_sector=512,
                max_error_ranges=64,
            ),
            ((0, u32),),
        )
        # Valid adjacent ranges coalescing to count == UINT32_MAX ending at exact UINT32_MAX
        self.assertEqual(
            worker.validate_container_bad_sector_metadata(
                [(1, 0x80000000), (0x80000001, 0x7FFFFFFF)],
                media_size_bytes=media_2p32,
                bytes_per_sector=512,
                max_error_ranges=64,
            ),
            ((1, u32),),
        )

        # Two adjacent INDIVIDUALLY VALID ranges whose combined count is UINT32_MAX + 1 -> InvalidContainerBadSectorMetadataError
        with self.assertRaises(worker.InvalidContainerBadSectorMetadataError):
            worker.validate_container_bad_sector_metadata(
                [(0, 0x80000000), (0x80000000, 0x80000000)],
                media_size_bytes=media_2p32,
                bytes_per_sector=512,
                max_error_ranges=64,
            )

        # Adjacent ranges whose combined endpoint overflows UINT32_MAX -> InvalidContainerBadSectorMetadataError
        with self.assertRaises(worker.InvalidContainerBadSectorMetadataError):
            worker.validate_container_bad_sector_metadata(
                [(10, 5), (15, u32 - 5)],
                media_size_bytes=(u32 + 100) * 512,
                bytes_per_sector=512,
                max_error_ranges=64,
            )

        # Single range overflowing UINT32_MAX endpoint -> InvalidContainerBadSectorMetadataError
        with self.assertRaises(worker.InvalidContainerBadSectorMetadataError):
            worker.validate_container_bad_sector_metadata(
                [(u32, 2)],
                media_size_bytes=(u32 + 10) * 512,
                bytes_per_sector=512,
                max_error_ranges=64,
            )

        # Other established container format violations -> InvalidContainerBadSectorMetadataError
        for bad_kwargs in (
            dict(raw_ranges=[(0, 0)], media_size_bytes=4096, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[(-1, 1)], media_size_bytes=4096, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[(8, 1)], media_size_bytes=4096, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[(2, 3), (4, 1)], media_size_bytes=8192, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[(5, 1), (2, 1)], media_size_bytes=8192, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[], media_size_bytes=4096, bytes_per_sector=1024, max_error_ranges=64),
            dict(raw_ranges=[], media_size_bytes=0, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[], media_size_bytes=513, bytes_per_sector=512, max_error_ranges=64),
        ):
            with self.assertRaises(worker.InvalidContainerBadSectorMetadataError):
                worker.validate_container_bad_sector_metadata(**bad_kwargs)

        # Strict boolean rejection -> OperationalWorkerError("SHIM_INVALID_ARGUMENT"), NEVER tampering
        for bool_kwargs in (
            dict(raw_ranges=[], media_size_bytes=True, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[], media_size_bytes=4096, bytes_per_sector=True, max_error_ranges=64),
            dict(raw_ranges=[], media_size_bytes=4096, bytes_per_sector=512, max_error_ranges=True),
            dict(raw_ranges=[(True, 1)], media_size_bytes=4096, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[(0, True)], media_size_bytes=4096, bytes_per_sector=512, max_error_ranges=64),
            dict(raw_ranges=[(False, 1)], media_size_bytes=4096, bytes_per_sector=512, max_error_ranges=64),
        ):
            with self.assertRaises(worker.OperationalWorkerError) as ctx_b:
                worker.validate_container_bad_sector_metadata(**bool_kwargs)
            self.assertEqual(ctx_b.exception.error_code, "SHIM_INVALID_ARGUMENT")

        # Exceeding caller max_error_ranges -> OperationalWorkerError("SHIM_CAPACITY_EXCEEDED"), NEVER tampering
        with self.assertRaises(worker.OperationalWorkerError) as ctx_cap:
            worker.validate_container_bad_sector_metadata(
                [(0, 1), (2, 1)],
                media_size_bytes=4096,
                bytes_per_sector=512,
                max_error_ranges=1,
            )
        self.assertEqual(ctx_cap.exception.error_code, "SHIM_CAPACITY_EXCEEDED")

    def test_f1_03_shim_rc_mapping_and_callback_exception_preservation(self) -> None:
        req = worker.WorkerVerifyRequest(
            shim_path=worker.SANDBOX_SHIM_PATH,
            shim_sha256="a" * 64,
            segment_paths=("/snap/ev.E01",),
            expected_media_size_bytes=4096,
            expected_acquired_sha256=None,
            expected_acquired_blake2b=None,
            expected_md5_hex=None,
            expected_sha1_hex=None,
            expected_bad_sector_ranges=None,
            compute_readable_extents_v1=True,
            max_error_ranges=64,
            read_chunk_bytes=4096,
        )
        ident = {"pid": 1, "uid": 65534, "euid": 65534, "gid": 65534, "egid": 65534}

        def _make_fake_shim(rc_val: int, invoke_cb_exc: BaseException | None = None) -> Any:
            def _reader(
                _paths, _cnt, _chunk_sz, cb, _ctx, meta_ptr, _err_ranges, _max_err, err_buf, _err_sz
            ):
                if invoke_cb_exc is not None:
                    meta = ctypes.cast(meta_ptr, ctypes.POINTER(ewf_shim._CReadMetadata)).contents
                    meta.media_size = 4096
                    meta.bytes_per_sector = 512
                    meta.error_ranges_copied = 0
                    buf = ctypes.create_string_buffer(b"\x00" * 4096)
                    cb(ctypes.cast(buf, ctypes.c_void_p), 4096, None)
                    return ewf_shim.VESTARA_EWF_RC_ERR_CALLBACK
                msg = b"libewf ewf sha256 mismatch digest mismatch corrupt truncated EwfReadError"
                ctypes.memmove(err_buf, msg, len(msg))
                return rc_val

            return SimpleNamespace(
                cdll=SimpleNamespace(vestara_ewf_reader_stream_logical=_reader),
                libewf_version="20140816",
            )

        op_cases = (
            (ewf_shim.VESTARA_EWF_RC_ERR_GENERIC, "WORKER_INTERNAL_ERROR"),
            (ewf_shim.VESTARA_EWF_RC_ERR_INVALID_ARG, "SHIM_INVALID_ARGUMENT"),
            (ewf_shim.VESTARA_EWF_RC_ERR_OOM, "RESOURCE_EXHAUSTION"),
            (ewf_shim.VESTARA_EWF_RC_ERR_PARSER_INIT, "SHIM_PARSER_INIT_FAILED"),
            (ewf_shim.VESTARA_EWF_RC_ERR_IO_OR_OS, "SHIM_IO_OR_OS_ERROR"),
            (ewf_shim.VESTARA_EWF_RC_ERR_CAPACITY, "SHIM_CAPACITY_EXCEEDED"),
            (ewf_shim.VESTARA_EWF_RC_ERR_LIBEWF_UNCLASSIFIED, "SHIM_LIBEWF_UNCLASSIFIED_ERROR"),
            (ewf_shim.VESTARA_EWF_RC_ERR_INTERNAL_BOOKKEEPING, "WORKER_INTERNAL_ERROR"),
            (-99, "WORKER_INTERNAL_ERROR"),
        )
        with (
            mock.patch.object(worker, "assert_ewf_runtime_isolation", return_value=None),
            mock.patch.object(worker, "assert_no_rwx_mappings", return_value=(4, 0)),
        ):
            for rc_val, exp_code in op_cases:
                with self.subTest(rc=rc_val):
                    with self.assertRaises(worker.OperationalWorkerError) as ctx:
                        worker.execute_sandboxed_stream_verification(
                            _make_fake_shim(rc_val),
                            lambda d, n, c: worker._static_chunk_dispatch(d, n, c),
                            req,
                            worker_identity=ident,
                            pre_seccomp_exec_map_count=4,
                            transitioned_rwx_count=0,
                            seccomp_instruction_count=10,
                        )
                    self.assertEqual(ctx.exception.error_code, exp_code)
                    self.assertEqual(
                        worker._classify_worker_exception(ctx.exception),
                        (worker.ERROR_CLASS_OPERATIONAL, exp_code),
                    )

            # -11 clean-read stream-length mismatch -> ContainerIntegrityError
            with self.assertRaises(worker.ContainerIntegrityError) as ctx_len:
                worker.execute_sandboxed_stream_verification(
                    _make_fake_shim(ewf_shim.VESTARA_EWF_RC_ERR_STREAM_LENGTH_MISMATCH),
                    lambda d, n, c: worker._static_chunk_dispatch(d, n, c),
                    req,
                    worker_identity=ident,
                    pre_seccomp_exec_map_count=4,
                    transitioned_rwx_count=0,
                    seccomp_instruction_count=10,
                )
            self.assertEqual(ctx_len.exception.error_code, "CONTAINER_STREAM_LENGTH_MISMATCH")

            # Internal ValueError inside ReadableExtentsV1Hasher -> NOT wrapped as ContainerIntegrityError!
            with mock.patch.object(
                worker, "ReadableExtentsV1Hasher", side_effect=ValueError("internal programming bug")
            ):
                with self.assertRaises(ValueError) as ctx_ve:
                    worker.execute_sandboxed_stream_verification(
                        _make_fake_shim(0, invoke_cb_exc=ValueError("boom")),
                        lambda d, n, c: worker._static_chunk_dispatch(d, n, c),
                        req,
                        worker_identity=ident,
                        pre_seccomp_exec_map_count=4,
                        transitioned_rwx_count=0,
                        seccomp_instruction_count=10,
                    )
                self.assertNotIsInstance(ctx_ve.exception, worker.ContainerIntegrityError)
                self.assertEqual(
                    worker._classify_worker_exception(ctx_ve.exception),
                    (worker.ERROR_CLASS_OPERATIONAL, "WORKER_INTERNAL_ERROR"),
                )

            # MemoryError & OSError(EIO) inside callback stay operational
            for exc_obj, exp_code in (
                (MemoryError("oom ewf corrupt"), "RESOURCE_EXHAUSTION"),
                (OSError(errno.EIO, "io failure ewf"), "SHIM_IO_OR_OS_ERROR"),
                (UnsafeEvidencePathError("unsafe path"), "SHIM_LOAD_FAILED"),
            ):
                with mock.patch.object(worker, "ReadableExtentsV1Hasher", side_effect=exc_obj):
                    with self.assertRaises(type(exc_obj)) as ctx_cb:
                        worker.execute_sandboxed_stream_verification(
                            _make_fake_shim(0, invoke_cb_exc=exc_obj),
                            lambda d, n, c: worker._static_chunk_dispatch(d, n, c),
                            req,
                            worker_identity=ident,
                            pre_seccomp_exec_map_count=4,
                            transitioned_rwx_count=0,
                            seccomp_instruction_count=10,
                        )
                    self.assertEqual(
                        worker._classify_worker_exception(ctx_cb.exception),
                        (worker.ERROR_CLASS_OPERATIONAL, exp_code),
                    )


if __name__ == "__main__":
    unittest.main()
