# SPDX-License-Identifier: GPL-3.0-or-later
"""Local-only (127.0.0.1) VESTARA Forensic Workstation & DFIR Web Dashboard.

Threat Model & Local-User Authorization Boundary (Multi-User Linux Hosts):
- Loopback binding (`127.0.0.1`) + `Host`/`Origin` validation defend against remote
  attackers and DNS rebinding, NOT against other local OS users on the same host.
- When `vestara workstation` runs (including elevated as `root` via `sudo`), unprivileged
  local OS users MUST NOT be able to inspect cases, read credentials, lock devices, or
  trigger acquisitions/verifications.
- Defense-in-depth local authorization enforces TWO independent boundaries:
  1. OS-enforced local peer-UID authorization (Linux `/proc/net/tcp` & `/proc/net/tcp6`):
     every loopback connection's kernel socket UID must belong to `allowed_client_uids`
     (default: `{geteuid()}` plus invoking `SUDO_UID` when `geteuid() == 0`). Any other
     local OS user (or unresolvable socket) fails closed with `403 Forbidden`.
  2. Out-of-band 256-bit cryptographic session authentication (`auth_token`):
     stored atomically (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`) inside a `0700`
     directory owned by `geteuid()`, NEVER embedded in unauthenticated `GET /` HTML.
     All `/api/*` data and mutating endpoints (plus `/report.html`) fail closed with
     `401 Unauthorized` unless authenticated via an `HttpOnly; SameSite=Strict` session
     cookie (plus per-session `X-Vestara-Token` CSRF header on POST) or explicit
     `Authorization: Bearer <auth_token>`.
"""

from __future__ import annotations

import atexit
from dataclasses import dataclass, field
import errno
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import platform
import secrets
import shutil
import socket
import stat as stat_mod
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from vestara import __version__
from vestara.case.db import CaseWorkspace
from vestara.common.ed25519 import TrustedKeyStore, get_default_key_store_dir
from vestara.common.hashing import canonical_json_bytes
from vestara.correlation.engine import CorrelationEngine
from vestara.dashboard.jobs import JobCapacityError, JobManager
from vestara.diagnostics.doctor import run_system_diagnostics
from vestara.evidence.commit_recovery import recover_interrupted_acquisitions
from vestara.evidence.custody import CustodyChain
from vestara.evidence.devices import discover_block_devices
from vestara.evidence.e01_acquire import E01AcquisitionConfig, acquire_e01_into_case
from vestara.evidence.manifest import export_signed_manifest, verify_signed_manifest
from vestara.evidence.protection import designate_device_protected
from vestara.evidence.verify import acquire_into_case, verify_evidence_image
from vestara.orchestrator.playbook import load_playbook
from vestara.orchestrator.runner import PlaybookRunner
from vestara.reporting.report import (
    build_case_summary_dict,
    export_case_report_package,
    render_html_report,
)

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})

CSP_HEADER = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_JSON_BODY_BYTES = 1024 * 1024  # 1 MiB ceiling for API POST payloads
MAX_ACTIVE_SESSIONS = 16
DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS = 1800.0   # 30 minutes sliding idle expiry
DEFAULT_SESSION_MAX_LIFETIME_SECONDS = 28800.0  # 8 hours absolute session expiry
SESSION_COOKIE_NAME = "vestara_session"
_TCP_STATE_ESTABLISHED = "01"


def _default_allowed_client_uids() -> frozenset[int] | None:
    """Return kernel-enforced allowed local client UIDs on Linux (None on non-Linux hosts)."""
    if os.name != "posix" or platform.system().lower() != "linux":
        return None
    euid = os.geteuid()
    allowed = {euid}
    if euid == 0:
        sudo_uid_raw = os.environ.get("SUDO_UID", "").strip()
        if sudo_uid_raw.isdigit():
            allowed.add(int(sudo_uid_raw))
    return frozenset(allowed)


def _format_proc_net_tcp_addr(ip: str, port: int) -> tuple[str, bool]:
    """Encode `(ip, port)` into Linux `/proc/net/tcp` (IPv4) or `/proc/net/tcp6` (IPv6) hex."""
    if ":" in ip:
        if ip.lower().startswith("::ffff:") and "." in ip:
            ipv4 = ip.rsplit(":", 1)[-1]
            val = struct.unpack("=I", socket.inet_aton(ipv4))[0]
            return f"{val:08X}:{port:04X}", False
        words = struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, ip))
        hex_ip = "".join(f"{w:08X}" for w in words)
        return f"{hex_ip}:{port:04X}", True
    val = struct.unpack("=I", socket.inet_aton(ip))[0]
    return f"{val:08X}:{port:04X}", False


def _parse_linux_proc_net_tcp_peer_uid(
    table_text: str,
    cli_hex: str,
    srv_hex: str,
    *,
    server_inode: int | None = None,
) -> int | None:
    """Parse Linux `/proc/net/tcp[6]` strictly requiring ESTABLISHED (`01`) and zero ambiguity.

    Security invariants:
    - Only TCP state `01` (`TCP_ESTABLISHED`) is accepted; `TIME_WAIT` (`06`), `LISTEN` (`0A`),
      `FIN_WAIT*`, `CLOSE_WAIT`, etc. are strictly ignored.
    - When `server_inode` (from `os.fstat(accepted_sock.fileno()).st_ino`) is supplied, verifies
      that the exact accepted server socket row (`local == srv_hex`, `rem == cli_hex`,
      `st == "01"`, `inode == server_inode`) is present in the same `/proc/net/tcp[6]` read.
    - Collects ALL matching client `ESTABLISHED` (`01`) rows (`local == cli_hex`,
      `rem == srv_hex`, distinct from `server_inode`) and fails closed (`None`) unless
      EXACTLY ONE unambiguous matching client row exists.
    """
    server_inode_str = str(server_inode) if server_inode is not None else None
    server_row_confirmed = server_inode_str is None
    client_uids: list[int] = []

    for line in table_text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        local_addr, rem_addr, state, uid_str, inode_str = (
            parts[1],
            parts[2],
            parts[3],
            parts[7],
            parts[9],
        )
        if state != _TCP_STATE_ESTABLISHED:
            continue
        if (
            server_inode_str is not None
            and local_addr == srv_hex
            and rem_addr == cli_hex
            and inode_str == server_inode_str
        ):
            server_row_confirmed = True
            continue
        if local_addr == cli_hex and rem_addr == srv_hex:
            if server_inode_str is not None and inode_str == server_inode_str:
                continue
            try:
                client_uids.append(int(uid_str))
            except ValueError:
                return None

    if not server_row_confirmed:
        return None
    if len(client_uids) != 1:
        return None
    return client_uids[0]


def _resolve_linux_loopback_peer_uid(
    client_addr: tuple[str, int],
    server_addr: tuple[str, int],
    *,
    server_inode: int | None = None,
) -> int | None:
    """Resolve the kernel-recorded owner UID of an ESTABLISHED local loopback TCP peer."""
    if os.name != "posix" or platform.system().lower() != "linux":
        return None
    try:
        cli_hex, cli_v6 = _format_proc_net_tcp_addr(client_addr[0], int(client_addr[1]))
        srv_hex, srv_v6 = _format_proc_net_tcp_addr(server_addr[0], int(server_addr[1]))
    except OSError:
        return None

    proc_file = Path("/proc/net/tcp6") if (cli_v6 or srv_v6) else Path("/proc/net/tcp")
    try:
        table_text = proc_file.read_text(encoding="ascii", errors="replace")
    except OSError:
        return None

    return _parse_linux_proc_net_tcp_peer_uid(
        table_text,
        cli_hex,
        srv_hex,
        server_inode=server_inode,
    )


def _write_secure_auth_token_file(
    auth_token: str,
    token_dir: Path | None = None,
) -> Path:
    """Atomically create a `0600` session token file inside a `0700` `euid`-owned directory."""
    if token_dir is not None:
        base_dir = Path(token_dir)
    elif os.name == "posix":
        euid = os.geteuid()
        run_dir = Path("/run")
        xdg_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if euid == 0 and run_dir.is_dir() and os.access(run_dir, os.W_OK):
            base_dir = run_dir / "vestara-workstation"
        elif xdg_dir and Path(xdg_dir).is_dir() and os.access(xdg_dir, os.W_OK):
            base_dir = Path(xdg_dir) / "vestara-workstation"
        else:
            base_dir = Path(tempfile.gettempdir()) / f"vestara-workstation-{euid}"
    else:
        base_dir = Path(tempfile.gettempdir()) / "vestara-workstation"

    encoded = (auth_token + "\n").encode("ascii")
    token_name = f"workstation-{os.getpid()}-{secrets.token_hex(8)}.token"
    token_path = base_dir / token_name

    if os.name == "posix":
        try:
            pre_st = os.lstat(base_dir)
        except FileNotFoundError:
            pre_st = None
        if pre_st is not None:
            if stat_mod.S_ISLNK(pre_st.st_mode):
                raise PermissionError(f"Refusing symlinked workstation token directory: {base_dir}")
            if not stat_mod.S_ISDIR(pre_st.st_mode):
                raise NotADirectoryError(f"Workstation token path is not a directory: {base_dir}")
        base_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dir_flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        dir_fd = os.open(str(base_dir), dir_flags)
        try:
            dir_st = os.fstat(dir_fd)
            if dir_st.st_uid != os.geteuid():
                raise PermissionError(
                    f"Workstation token directory {base_dir} owned by uid {dir_st.st_uid}, "
                    f"expected current euid {os.geteuid()}"
                )
            os.fchmod(dir_fd, 0o700)
            dir_st2 = os.fstat(dir_fd)
            if stat_mod.S_IMODE(dir_st2.st_mode) != 0o700:
                raise PermissionError(
                    f"Failed to establish 0700 mode on workstation token directory {base_dir}"
                )
            t_flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            fd = os.open(token_name, t_flags, 0o600, dir_fd=dir_fd)
            try:
                os.fchmod(fd, 0o600)
                f_st = os.fstat(fd)
                if stat_mod.S_IMODE(f_st.st_mode) != 0o600:
                    raise PermissionError("Failed to establish 0600 mode on workstation token file")
                view = memoryview(encoded)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError(errno.EIO, "Short write creating workstation token file")
                    written += n
                os.fsync(fd)
            except BaseException:
                os.close(fd)
                try:
                    os.unlink(token_name, dir_fd=dir_fd)
                except OSError:
                    pass
                raise
            os.close(fd)
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    else:
        base_dir.mkdir(parents=True, exist_ok=True)
        t_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(str(token_path), t_flags, 0o600)
        try:
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)
    return token_path


def _is_valid_loopback_host_header(host_header: str | None) -> bool:
    """Validate Host header to prevent DNS-rebinding attacks against 127.0.0.1."""
    if not host_header:
        return False
    raw = host_header.strip().lower()
    if raw.startswith("["):
        host_part = raw.split("]", 1)[0] + "]"
    else:
        host_part = raw.split(":", 1)[0]
    return host_part in ALLOWED_LOOPBACK_HOSTS


def _is_valid_origin_header(origin_header: str | None) -> bool:
    """If Origin is present, ensure it is a loopback origin."""
    if not origin_header:
        return True
    parsed = urlparse(origin_header.strip().lower())
    return parsed.hostname in {"127.0.0.1", "localhost", "::1"}


def _require_strict_bool(
    payload: dict[str, Any],
    key: str,
    *,
    default: bool,
) -> bool:
    """Extract an optional JSON boolean strictly; reject strings, ints, null, or other types."""
    if key not in payload:
        return default
    val = payload[key]
    if type(val) is not bool:
        raise ValueError(
            f"Field {key!r} must be a JSON boolean (true or false), got {type(val).__name__}"
        )
    return val


def _discover_playbooks() -> list[dict[str, Any]]:
    """Discover installed or repository YAML playbooks without executing them."""
    candidates = [
        Path("/usr/share/vestara/playbooks"),
        Path(__file__).resolve().parents[3] / "playbooks",
        Path(__file__).resolve().parents[4] / "vestara" / "playbooks",
    ]
    seen: set[Path] = set()
    out: list[dict[str, Any]] = []
    for base in candidates:
        if not base.is_dir():
            continue
        for p in sorted(base.glob("*.yaml")):
            rp = p.resolve()
            if rp in seen:
                continue
            seen.add(rp)
            try:
                pb = load_playbook(rp)
                out.append(
                    {
                        "path": str(rp),
                        "filename": rp.name,
                        "playbook_id": pb.playbook_id,
                        "title": pb.title,
                        "acquisition_mode": pb.acquisition_mode,
                        "steps_count": len(pb.steps),
                    }
                )
            except Exception as exc:
                out.append(
                    {
                        "path": str(rp),
                        "filename": rp.name,
                        "playbook_id": rp.stem,
                        "title": f"(Unreadable playbook: {exc})",
                        "acquisition_mode": "unknown",
                        "steps_count": 0,
                    }
                )
    return out


def _read_vestara_kernel_audit_log(max_lines: int = 120) -> dict[str, Any]:
    """Read Linux dmesg entries filtered to VESTARA-EVIDENCE-PROTECT strictly read-only."""
    if os.name != "posix" or platform.system().lower() != "linux":
        return {
            "available": False,
            "reason": f"Kernel audit log (dmesg) is only available on Linux hosts (current OS: {platform.system()}).",
            "entries": [],
        }
    dmesg_bin = shutil.which("dmesg")
    if not dmesg_bin:
        return {
            "available": False,
            "reason": "dmesg executable not found in PATH.",
            "entries": [],
        }
    try:
        proc = subprocess.run(
            [dmesg_bin, "--ctime"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except Exception as exc:
        return {
            "available": False,
            "reason": f"Unable to invoke dmesg: {exc}",
            "entries": [],
        }
    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or f"dmesg exited with status {proc.returncode}"
        return {
            "available": False,
            "reason": f"Insufficient privilege or restricted dmesg ({err}). Run as root/sudo for live kernel logs.",
            "entries": [],
        }
    matched = [
        ln for ln in proc.stdout.splitlines() if "VESTARA-EVIDENCE-PROTECT" in ln
    ]
    return {
        "available": True,
        "reason": None,
        "total_matched": len(matched),
        "entries": matched[-max_lines:],
    }


@dataclass
class WorkstationState:
    """Mutable session state shared safely across HTTP worker threads."""

    workspace: CaseWorkspace | None = None
    cases_root: Path | None = None
    initial_case_dir: Path | None = None
    read_only: bool = False
    sysfs_root: Path = Path("/sys")
    proc_root: Path = Path("/proc")
    key_store_dir: Path | None = None
    auth_token: str = field(default_factory=lambda: secrets.token_hex(32))
    auth_token_file: Path | None = None
    allowed_client_uids: frozenset[int] | None = field(default_factory=_default_allowed_client_uids)
    peer_uid_resolver: Callable[[tuple[str, int], tuple[str, int]], int | None] | None = None
    session_idle_timeout_seconds: float = DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS
    session_max_lifetime_seconds: float = DEFAULT_SESSION_MAX_LIFETIME_SECONDS
    jobs: JobManager = field(default_factory=JobManager)
    _sessions: dict[str, dict[str, Any]] = field(default_factory=dict)
    _session_order: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def create_session(self) -> tuple[str, str]:
        """Create a new authenticated browser session returning `(session_id, csrf_token)`."""
        sid = secrets.token_hex(32)
        csrf = secrets.token_hex(32)
        now = time.monotonic()
        with self._lock:
            self._purge_expired_sessions_locked(now)
            self._sessions[sid] = {
                "csrf_token": csrf,
                "created_at": now,
                "last_seen": now,
            }
            self._session_order.append(sid)
            while len(self._session_order) > MAX_ACTIVE_SESSIONS:
                old_sid = self._session_order.pop(0)
                self._sessions.pop(old_sid, None)
        return sid, csrf

    def _purge_expired_sessions_locked(self, now: float) -> None:
        expired = [
            sid
            for sid, sess in self._sessions.items()
            if (now - float(sess["last_seen"])) > self.session_idle_timeout_seconds
            or (now - float(sess["created_at"])) > self.session_max_lifetime_seconds
        ]
        for sid in expired:
            self._sessions.pop(sid, None)
            if sid in self._session_order:
                self._session_order.remove(sid)

    def get_session(self, session_id: str | None) -> dict[str, str] | None:
        if not session_id:
            return None
        now = time.monotonic()
        with self._lock:
            self._purge_expired_sessions_locked(now)
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            sess["last_seen"] = now
            return {"csrf_token": str(sess["csrf_token"])}

    def revoke_session(self, session_id: str | None) -> None:
        if not session_id:
            return
        with self._lock:
            self._sessions.pop(session_id, None)
            if session_id in self._session_order:
                self._session_order.remove(session_id)

    def cleanup_auth_token_file(self) -> None:
        with self._lock:
            tf = self.auth_token_file
            self.auth_token_file = None
        if tf is not None:
            try:
                tf.unlink()
            except OSError:
                pass

    def is_case_path_allowed(self, candidate: Path) -> bool:
        """Enforce strict case workspace containment within `cases_root` when configured."""
        if self.cases_root is None:
            return True
        resolved = candidate.resolve()
        return resolved == self.cases_root or self.cases_root in resolved.parents

    def effective_key_store_dir(self) -> Path:
        if self.key_store_dir is not None:
            return self.key_store_dir.resolve()
        return get_default_key_store_dir()

    def get_workspace(self) -> CaseWorkspace | None:
        with self._lock:
            return self.workspace

    def set_workspace(self, ws: CaseWorkspace | None) -> None:
        with self._lock:
            self.workspace = ws

    def discover_cases(self) -> list[dict[str, Any]]:
        """Enumerate valid VESTARA case directories under `cases_root` plus the active workspace."""
        found_paths: list[Path] = []
        seen: set[Path] = set()

        active = self.get_workspace()
        if active is not None and active.db_path.is_file():
            rp = active.root_dir.resolve()
            seen.add(rp)
            found_paths.append(rp)

        roots_to_scan: list[Path] = []
        if self.cases_root is not None and self.cases_root.is_dir():
            roots_to_scan.append(self.cases_root)
        elif active is not None and active.root_dir.parent.is_dir():
            roots_to_scan.append(active.root_dir.parent)

        for scan_root in roots_to_scan:
            if (scan_root / "case.sqlite").is_file():
                rp = scan_root.resolve()
                if rp not in seen:
                    seen.add(rp)
                    found_paths.append(rp)
            try:
                children = sorted(scan_root.iterdir(), key=lambda p: p.name.lower())
            except OSError:
                children = []
            for child in children:
                if not child.is_dir():
                    continue
                if (child / "case.sqlite").is_file():
                    rp = child.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        found_paths.append(rp)

        cases: list[dict[str, Any]] = []
        ks = self.effective_key_store_dir()
        active_root = active.root_dir.resolve() if active is not None else None
        for p in found_paths:
            try:
                ws = CaseWorkspace(p, key_store_dir=ks)
                meta = ws.load_metadata(read_only=True)
                ev_count = len(ws.list_evidence(read_only=True))
                cases.append(
                    {
                        "case_dir": str(p),
                        "case_id": meta.case_id,
                        "title": meta.title,
                        "examiner": meta.examiner,
                        "created_at": meta.created_at,
                        "key_id": meta.key_id,
                        "evidence_count": ev_count,
                        "active": (active_root == p),
                    }
                )
            except Exception as exc:
                cases.append(
                    {
                        "case_dir": str(p),
                        "case_id": p.name,
                        "title": f"(Unreadable case: {exc})",
                        "examiner": "",
                        "created_at": "",
                        "key_id": "",
                        "evidence_count": 0,
                        "active": (active_root == p),
                    }
                )
        return cases


class _WorkstationHandler(BaseHTTPRequestHandler):
    state: WorkstationState

    # ---- Security Guards ----------------------------------------------------
    def _validate_request_origin(self) -> bool:
        host_hdr = self.headers.get("Host")
        if not _is_valid_loopback_host_header(host_hdr):
            self._send_json(
                {
                    "error": "Forbidden Host header (DNS rebinding defense)",
                    "host": host_hdr,
                },
                status=HTTPStatus.FORBIDDEN,
            )
            return False

        origin_hdr = self.headers.get("Origin")
        if not _is_valid_origin_header(origin_hdr):
            self._send_json(
                {
                    "error": "Forbidden Origin header",
                    "origin": origin_hdr,
                },
                status=HTTPStatus.FORBIDDEN,
            )
            return False
        return True

    def _validate_local_peer_uid(self) -> bool:
        """Enforce OS-level local peer-UID authorization on Linux loopback sockets (fail closed)."""
        allowed = self.state.allowed_client_uids
        if allowed is None:
            return True
        try:
            sock_addr = self.connection.getsockname()
            server_addr = (str(sock_addr[0]), int(sock_addr[1]))
            client_addr = (str(self.client_address[0]), int(self.client_address[1]))
            if self.state.peer_uid_resolver is not None:
                peer_uid = self.state.peer_uid_resolver(client_addr, server_addr)
            else:
                server_inode = os.fstat(self.connection.fileno()).st_ino
                peer_uid = _resolve_linux_loopback_peer_uid(
                    client_addr,
                    server_addr,
                    server_inode=server_inode,
                )
        except Exception:
            peer_uid = None
        if peer_uid is None:
            self._send_json(
                {
                    "error": (
                        "Forbidden: unable to verify local OS user identity for loopback "
                        "connection (fail-closed local-user authorization)"
                    )
                },
                status=HTTPStatus.FORBIDDEN,
            )
            return False
        if peer_uid not in allowed:
            self._send_json(
                {
                    "error": (
                        f"Forbidden: local OS user uid={peer_uid} is not authorized to access "
                        "this VESTARA workstation instance"
                    )
                },
                status=HTTPStatus.FORBIDDEN,
            )
            return False
        return True

    def _get_session_id_from_cookie(self) -> str | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value.strip() if morsel is not None and morsel.value else None

    def _authenticate_request(self, *, require_csrf_for_cookie: bool) -> bool:
        """Require valid local-user session auth (Bearer auth_token OR HttpOnly cookie + CSRF)."""
        auth_hdr = self.headers.get("Authorization", "").strip()
        if auth_hdr:
            parts = auth_hdr.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                candidate = parts[1].strip()
                if candidate and secrets.compare_digest(candidate, self.state.auth_token):
                    return True
            self._send_json(
                {"error": "Unauthorized: invalid Authorization Bearer token"},
                status=HTTPStatus.UNAUTHORIZED,
            )
            return False

        sid = self._get_session_id_from_cookie()
        session = self.state.get_session(sid)
        if session is not None:
            if require_csrf_for_cookie:
                csrf_hdr = self.headers.get("X-Vestara-Token", "").strip()
                if not csrf_hdr or not secrets.compare_digest(csrf_hdr, session["csrf_token"]):
                    self._send_json(
                        {"error": "Missing or invalid X-Vestara-Token CSRF header"},
                        status=HTTPStatus.FORBIDDEN,
                    )
                    return False
            return True

        self._send_json(
            {
                "error": (
                    "Authentication required: sign in with the workstation session token "
                    "or supply an Authorization: Bearer token"
                )
            },
            status=HTTPStatus.UNAUTHORIZED,
        )
        return False

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json({"error": "Invalid Content-Length header"}, status=HTTPStatus.BAD_REQUEST)
            return None
        if length < 0 or length > MAX_JSON_BODY_BYTES:
            self._send_json(
                {"error": f"Request body exceeds limit ({MAX_JSON_BODY_BYTES} bytes)"},
                status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return None
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json({"error": f"Malformed JSON body: {exc}"}, status=HTTPStatus.BAD_REQUEST)
            return None
        if not isinstance(parsed, dict):
            self._send_json({"error": "JSON payload must be an object"}, status=HTTPStatus.BAD_REQUEST)
            return None
        return parsed

    def _require_writable_mode(self) -> bool:
        if self.state.read_only:
            self._send_json(
                {
                    "error": "Workstation is running in --read-only peer verification mode; mutating operations are disabled."
                },
                status=HTTPStatus.FORBIDDEN,
            )
            return False
        return True

    def _require_workspace(self) -> CaseWorkspace | None:
        ws = self.state.get_workspace()
        if ws is None:
            self._send_json(
                {"error": "No active case workspace is open. Create or open a case first."},
                status=HTTPStatus.BAD_REQUEST,
            )
            return None
        return ws

    def _build_system_payload(self) -> dict[str, Any]:
        diag = run_system_diagnostics(
            sysfs_root=self.state.sysfs_root,
            proc_root=self.state.proc_root,
        )
        diag_dict = diag.to_dict()
        ks_dir = self.state.effective_key_store_dir()
        t_store = TrustedKeyStore(ks_dir)
        trusted_keys = t_store.list_keys()
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        devices = diag_dict["block_devices"]
        protected_count = sum(1 for d in devices if d.get("vestara_protected"))
        return {
            "vestara_version": __version__,
            "platform_system": platform.system(),
            "platform_machine": platform.machine(),
            "is_root": is_root,
            "read_only_mode": self.state.read_only,
            "key_store_dir": str(ks_dir),
            "trusted_keys": trusted_keys,
            "trusted_keys_active": sum(1 for k in trusted_keys if k.get("status") == "TRUSTED"),
            "trusted_keys_revoked": sum(1 for k in trusted_keys if k.get("status") == "REVOKED"),
            "protected_devices_count": protected_count,
            "total_devices_count": len(devices),
            "diagnostics": diag_dict,
        }

    def _build_active_summary(self) -> dict[str, Any] | None:
        ws = self.state.get_workspace()
        if ws is None:
            return None
        summary = build_case_summary_dict(ws)
        summary["case_dir"] = str(ws.root_dir)
        # Re-evaluate custody verification explicitly against configured key store
        t_store = TrustedKeyStore(self.state.effective_key_store_dir())
        with ws.connect_readonly() as conn:
            chain = CustodyChain(conn)
            summary["custody"]["verification"] = chain.verify_chain(
                trust_store=t_store
            ).to_dict()
        return summary

    # ---- HTTP GET -----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        if not self._validate_request_origin():
            return
        if not self._validate_local_peer_uid():
            return

        parsed = urlparse(self.path)
        raw_path = parsed.path
        if ".." in raw_path or "\\" in raw_path:
            self._send_json({"error": "Invalid request path"}, status=HTTPStatus.BAD_REQUEST)
            return

        route = raw_path.rstrip("/") or "/"

        try:
            # Public static UI assets (contain ZERO secrets and ZERO case data)
            if route == "/static/workstation.css":
                css_file = STATIC_DIR / "workstation.css"
                if not css_file.is_file():
                    self._send_json({"error": "Stylesheet not found"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send(HTTPStatus.OK, "text/css; charset=utf-8", css_file.read_bytes())
                return

            if route == "/static/workstation.js":
                js_file = STATIC_DIR / "workstation.js"
                if not js_file.is_file():
                    self._send_json({"error": "Script not found"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send(HTTPStatus.OK, "application/javascript; charset=utf-8", js_file.read_bytes())
                return

            # HTML shell (master auth token is NEVER accepted via URL query parameters)
            if route == "/":
                qs = parse_qs(parsed.query, keep_blank_values=True)
                if "token" in qs:
                    self._send_json(
                        {
                            "error": (
                                "Authentication tokens are not accepted in URL query parameters; "
                                "authenticate via POST /api/auth/login or Authorization: Bearer"
                            )
                        },
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return

                sid = self._get_session_id_from_cookie()
                session = self.state.get_session(sid)
                csrf_for_html = session["csrf_token"] if session is not None else ""
                index_file = STATIC_DIR / "index.html"
                if index_file.is_file():
                    # Unauthenticated GET / receives an EMPTY csrf meta tag (never a token).
                    html_text = index_file.read_text(encoding="utf-8").replace(
                        "__VESTARA_CSRF_TOKEN__", csrf_for_html
                    )
                    self._send(HTTPStatus.OK, "text/html; charset=utf-8", html_text.encode("utf-8"))
                    return
                if not self._authenticate_request(require_csrf_for_cookie=False):
                    return
                summary = self._build_active_summary()
                if summary is None:
                    self._send_json({"error": "UI assets missing and no active case"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", render_html_report(summary).encode("utf-8"))
                return

            if route == "/api/auth/status":
                sid = self._get_session_id_from_cookie()
                session = self.state.get_session(sid)
                if session is not None:
                    self._send_json(
                        {
                            "authenticated": True,
                            "csrf_token": session["csrf_token"],
                            "read_only": self.state.read_only,
                        }
                    )
                    return
                auth_hdr = self.headers.get("Authorization", "").strip()
                if auth_hdr:
                    parts = auth_hdr.split(None, 1)
                    if (
                        len(parts) == 2
                        and parts[0].lower() == "bearer"
                        and secrets.compare_digest(parts[1].strip(), self.state.auth_token)
                    ):
                        self._send_json(
                            {
                                "authenticated": True,
                                "csrf_token": "",
                                "read_only": self.state.read_only,
                            }
                        )
                        return
                self._send_json({"authenticated": False})
                return

            # ALL data endpoints & HTML report strictly require authenticated local user!
            if not self._authenticate_request(require_csrf_for_cookie=False):
                return

            if route == "/report.html":
                summary = self._build_active_summary()
                if summary is None:
                    self._send_json({"error": "No active case open"}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", render_html_report(summary).encode("utf-8"))
                return

            # Workstation API GET endpoints (strictly read-only)
            if route == "/api/bootstrap":
                self._send_json(
                    {
                        "system": self._build_system_payload(),
                        "cases": self.state.discover_cases(),
                        "cases_root": str(self.state.cases_root) if self.state.cases_root else "",
                        "playbooks": _discover_playbooks(),
                        "jobs": self.state.jobs.list_jobs(),
                        "summary": self._build_active_summary(),
                    }
                )
                return

            if route == "/api/system":
                self._send_json(self._build_system_payload())
                return

            if route == "/api/system/audit-log":
                self._send_json(_read_vestara_kernel_audit_log())
                return

            if route == "/api/devices":
                devices = [
                    d.to_dict() for d in discover_block_devices(sysfs_root=self.state.sysfs_root)
                ]
                self._send_json({"devices": devices, "sysfs_root": str(self.state.sysfs_root)})
                return

            if route == "/api/cases":
                self._send_json(
                    {
                        "cases": self.state.discover_cases(),
                        "cases_root": str(self.state.cases_root) if self.state.cases_root else "",
                    }
                )
                return

            if route == "/api/trust":
                ks_dir = self.state.effective_key_store_dir()
                t_store = TrustedKeyStore(ks_dir)
                self._send_json({"key_store_dir": str(ks_dir), "keys": t_store.list_keys()})
                return

            if route == "/api/playbooks":
                self._send_json({"playbooks": _discover_playbooks()})
                return

            if route == "/api/jobs":
                self._send_json({"jobs": self.state.jobs.list_jobs()})
                return

            if route.startswith("/api/jobs/"):
                job_id = route[len("/api/jobs/") :]
                job = self.state.jobs.get(job_id)
                if job is None:
                    self._send_json({"error": f"Job not found: {job_id}"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_json(job)
                return

            # Backward-compatible case summary GET routes
            if route in (
                "/api/summary",
                "/api/case",
                "/api/evidence",
                "/api/artifacts",
                "/api/findings",
                "/api/timeline",
                "/api/custody",
            ):
                summary = self._build_active_summary()
                if summary is None:
                    self._send_json({"error": "No active case open"}, status=HTTPStatus.BAD_REQUEST)
                    return
                if route == "/api/summary":
                    self._send_json(summary)
                elif route == "/api/case":
                    self._send_json(summary["case"])
                elif route == "/api/evidence":
                    self._send_json(summary["evidence"])
                elif route == "/api/artifacts":
                    self._send_json(summary["artifacts"])
                elif route == "/api/findings":
                    self._send_json(summary["findings"])
                elif route == "/api/timeline":
                    self._send_json(summary["timeline"])
                elif route == "/api/custody":
                    self._send_json(summary["custody"])
                return

            self._send_json({"error": "Not found", "path": route}, status=HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_json(
                {"error": f"{type(exc).__name__}: {exc}"},
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )

    # ---- HTTP POST ----------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        if not self._validate_request_origin():
            return
        if not self._validate_local_peer_uid():
            return

        parsed = urlparse(self.path)
        raw_path = parsed.path
        if ".." in raw_path or "\\" in raw_path:
            self._send_json({"error": "Invalid request path"}, status=HTTPStatus.BAD_REQUEST)
            return

        route = raw_path.rstrip("/") or "/"

        # Explicit token login endpoint (creates HttpOnly SameSite=Strict session cookie)
        if route == "/api/auth/login":
            payload = self._read_json_body()
            if payload is None:
                return
            token_val = payload.get("token")
            if type(token_val) is not str or not token_val.strip():
                self._send_json(
                    {"error": "Field 'token' must be a non-empty string"},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return
            if not secrets.compare_digest(token_val.strip(), self.state.auth_token):
                self._send_json(
                    {"error": "Unauthorized: invalid workstation session token"},
                    status=HTTPStatus.UNAUTHORIZED,
                )
                return
            sid, csrf = self.state.create_session()
            cookie_val = f"{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/"
            self._send_json(
                {
                    "authenticated": True,
                    "csrf_token": csrf,
                    "read_only": self.state.read_only,
                },
                status=HTTPStatus.OK,
                extra_headers={"Set-Cookie": cookie_val},
            )
            return

        # ALL other POST routes strictly require authenticated session (+ CSRF) or Bearer token
        if not self._authenticate_request(require_csrf_for_cookie=True):
            return

        if route == "/api/auth/logout":
            sid = self._get_session_id_from_cookie()
            self.state.revoke_session(sid)
            clear_cookie = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            self._send_json(
                {"authenticated": False, "status": "logged_out"},
                status=HTTPStatus.OK,
                extra_headers={"Set-Cookie": clear_cookie},
            )
            return

        payload = self._read_json_body()
        if payload is None:
            return

        try:
            # --- Read-only safe POST routes (allowed even in --read-only mode) ---
            if route == "/api/cases/open":
                case_dir_str = str(payload.get("case_dir", "")).strip()
                if not case_dir_str:
                    self._send_json({"error": "case_dir is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                case_dir_path = Path(case_dir_str)
                if not self.state.is_case_path_allowed(case_dir_path):
                    self._send_json(
                        {
                            "error": (
                                f"Forbidden: case_dir {case_dir_str!r} is outside configured "
                                f"cases_root ({self.state.cases_root})"
                            )
                        },
                        status=HTTPStatus.FORBIDDEN,
                    )
                    return
                ws = CaseWorkspace(case_dir_path, key_store_dir=self.state.effective_key_store_dir())
                if not ws.db_path.is_file():
                    self._send_json(
                        {"error": f"No VESTARA case.sqlite found at {case_dir_str}"},
                        status=HTTPStatus.NOT_FOUND,
                    )
                    return
                ws.load_metadata(read_only=True)
                self.state.set_workspace(ws)
                self._send_json(
                    {
                        "status": "opened",
                        "case_dir": str(ws.root_dir),
                        "summary": self._build_active_summary(),
                    }
                )
                return

            if route == "/api/custody/verify":
                ws = self._require_workspace()
                if ws is None:
                    return
                trusted_pubkey = payload.get("trusted_pubkey") or None
                t_store = TrustedKeyStore(self.state.effective_key_store_dir())
                with ws.connect_readonly() as conn:
                    res = CustodyChain(conn).verify_chain(
                        trusted_pubkey=trusted_pubkey,
                        trust_store=t_store,
                    )
                self._send_json(res.to_dict())
                return

            if route == "/api/manifest/verify":
                manifest_path = str(payload.get("manifest_path", "")).strip()
                if not manifest_path:
                    self._send_json({"error": "manifest_path is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                trusted_pubkey = payload.get("trusted_pubkey") or None
                t_store = TrustedKeyStore(self.state.effective_key_store_dir())
                res = verify_signed_manifest(
                    manifest_path,
                    trusted_pubkey=trusted_pubkey,
                    trust_store=t_store,
                )
                self._send_json(res.to_dict())
                return

            if route == "/api/evidence/verify":
                ws = self._require_workspace()
                if ws is None:
                    return
                evidence_id = str(payload.get("evidence_id", "")).strip()
                if not evidence_id:
                    self._send_json({"error": "evidence_id is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                read_only_req = _require_strict_bool(payload, "read_only", default=self.state.read_only)
                if not read_only_req and not self._require_writable_mode():
                    return
                actor = str(payload.get("actor", "")).strip() or ws.load_metadata(read_only=True).examiner
                trusted_pubkey = payload.get("trusted_pubkey") or None
                allow_untrusted = _require_strict_bool(payload, "allow_untrusted_key", default=False)
                run_async = _require_strict_bool(payload, "async", default=False)
                t_store = TrustedKeyStore(self.state.effective_key_store_dir())

                def _run_verify(progress_cb: Any) -> dict[str, Any]:
                    progress_cb(f"Verifying {evidence_id} ({'read-only' if read_only_req else 'audited'})...", None)
                    rep = verify_evidence_image(
                        workspace=ws,
                        evidence_id=evidence_id,
                        actor=actor,
                        trusted_pubkey=trusted_pubkey,
                        trust_store=t_store,
                        read_only=read_only_req,
                        allow_untrusted_key=allow_untrusted,
                    )
                    return rep.to_dict()

                if run_async:
                    job = self.state.jobs.submit(
                        kind="verify",
                        title=f"Verify {evidence_id}",
                        fn=_run_verify,
                    )
                    self._send_json(job.to_dict(), status=HTTPStatus.ACCEPTED)
                else:
                    res = _run_verify(lambda m, b: None)
                    self._send_json(res)
                return

            # --- Mutating POST routes (strictly blocked in --read-only mode) ---
            if not self._require_writable_mode():
                return

            if route == "/api/cases/create":
                case_dir_str = str(payload.get("case_dir", "")).strip()
                case_id = str(payload.get("case_id", "")).strip()
                examiner = str(payload.get("examiner", "")).strip()
                title = str(payload.get("title", "")).strip()
                description = str(payload.get("description", "")).strip()
                auto_trust = _require_strict_bool(payload, "auto_trust", default=True)
                if not case_id or not examiner:
                    self._send_json(
                        {"error": "case_id and examiner are required"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                if not case_dir_str:
                    if self.state.cases_root is None:
                        self._send_json(
                            {"error": "case_dir is required when cases_root is not configured"},
                            status=HTTPStatus.BAD_REQUEST,
                        )
                        return
                    # Prevent path traversal in derived case_id folder name
                    if "/" in case_id or "\\" in case_id or ".." in case_id:
                        self._send_json(
                            {"error": "case_id must not contain path separators or '..'"},
                            status=HTTPStatus.BAD_REQUEST,
                        )
                        return
                    case_dir_path = self.state.cases_root / case_id
                else:
                    case_dir_path = Path(case_dir_str)
                    if not self.state.is_case_path_allowed(case_dir_path):
                        self._send_json(
                            {
                                "error": (
                                    f"Forbidden: case_dir {case_dir_str!r} is outside configured "
                                    f"cases_root ({self.state.cases_root})"
                                )
                            },
                            status=HTTPStatus.FORBIDDEN,
                        )
                        return

                ks_dir = self.state.effective_key_store_dir()
                ws, kp = CaseWorkspace.initialize(
                    root_dir=case_dir_path,
                    case_id=case_id,
                    examiner=examiner,
                    title=title,
                    description=description,
                    key_store_dir=ks_dir,
                )
                trusted_entry = None
                if auto_trust:
                    trusted_entry = TrustedKeyStore(ks_dir).add_key(
                        kp.public_key_hex, label=f"{case_id} ({examiner})"
                    )
                self.state.set_workspace(ws)
                self._send_json(
                    {
                        "status": "created",
                        "case_dir": str(ws.root_dir),
                        "key_id": kp.key_id,
                        "auto_trusted": auto_trust,
                        "trusted_entry": trusted_entry,
                        "summary": self._build_active_summary(),
                    },
                    status=HTTPStatus.CREATED,
                )
                return

            if route == "/api/devices/protect":
                device = str(payload.get("device", "")).strip()
                confirm = _require_strict_bool(payload, "confirm", default=False)
                if not device:
                    self._send_json({"error": "device path is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                if confirm is not True:
                    self._send_json(
                        {"error": "Explicit boolean confirm=true is required to lock a block device read-only for the boot session"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                status_obj = designate_device_protected(device, sysfs_root=self.state.sysfs_root)
                self._send_json(status_obj.to_dict())
                return

            if route == "/api/trust/add":
                pubkey = str(payload.get("pubkey", "")).strip()
                label = str(payload.get("label", "")).strip()
                if not pubkey:
                    self._send_json({"error": "pubkey (.pub path or 64-char hex) is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                entry = TrustedKeyStore(self.state.effective_key_store_dir()).add_key(pubkey, label=label)
                self._send_json(entry, status=HTTPStatus.CREATED)
                return

            if route == "/api/trust/revoke":
                key_id = str(payload.get("key_id", "")).strip()
                if not key_id:
                    self._send_json({"error": "key_id or public key is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                entry = TrustedKeyStore(self.state.effective_key_store_dir()).revoke_key(key_id)
                self._send_json(entry)
                return

            if route == "/api/evidence/acquire":
                ws = self._require_workspace()
                if ws is None:
                    return
                source = str(payload.get("source", "")).strip()
                evidence_id = str(payload.get("evidence_id", "")).strip()
                label = str(payload.get("label", "")).strip()
                fmt = str(payload.get("format", "raw")).strip().lower()
                actor = str(payload.get("actor", "")).strip() or ws.load_metadata(read_only=True).examiner
                if not source or not evidence_id or not label:
                    self._send_json(
                        {"error": "source, evidence_id, and label are required"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                if fmt not in ("raw", "e01"):
                    self._send_json(
                        {"error": f"Unsupported format {fmt!r} (expected 'raw' or 'e01')"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                sysfs_root = self.state.sysfs_root
                req_blk_prot = _require_strict_bool(payload, "require_block_protection", default=False)
                compression = str(payload.get("compression", "fast")).strip().lower()
                error_policy = str(payload.get("error_policy", "abort")).strip().lower()
                allow_volatile = _require_strict_bool(payload, "allow_volatile_destination", default=False)
                run_async = _require_strict_bool(payload, "async", default=True)
                notes = payload.get("notes") or None

                def _run_acquire(progress_cb: Any) -> dict[str, Any]:
                    progress_cb(f"Acquiring {evidence_id} ({fmt.upper()}) from {source}...", 0)
                    if fmt == "raw":
                        rec = acquire_into_case(
                            workspace=ws,
                            source_path=source,
                            evidence_id=evidence_id,
                            label=label,
                            actor=actor,
                            require_block_protection=req_blk_prot,
                            sysfs_root=sysfs_root,
                        )
                        progress_cb(f"Acquired {evidence_id} ({rec.size_bytes} B)", rec.size_bytes)
                        return rec.to_dict()
                    cfg = E01AcquisitionConfig(
                        compression_level=compression,
                        error_policy=error_policy,
                        allow_volatile_destination=allow_volatile,
                        examiner_notes=notes,
                    )
                    res = acquire_e01_into_case(
                        workspace=ws,
                        source_path=source,
                        evidence_id=evidence_id,
                        label=label,
                        actor=actor,
                        config=cfg,
                        sysfs_root=sysfs_root,
                        require_block_protection=req_blk_prot,
                    )
                    return res.to_dict()

                if run_async:
                    job = self.state.jobs.submit(
                        kind="acquire",
                        title=f"Acquire {evidence_id} ({fmt.upper()})",
                        fn=_run_acquire,
                    )
                    self._send_json(job.to_dict(), status=HTTPStatus.ACCEPTED)
                else:
                    res = _run_acquire(lambda m, b: None)
                    self._send_json(res)
                return

            if route == "/api/manifest/export":
                ws = self._require_workspace()
                if ws is None:
                    return
                out_str = str(payload.get("output", "")).strip()
                out_path = Path(out_str) if out_str else (ws.exports_dir / "manifest.json")
                envelope = export_signed_manifest(ws, out_path)
                self._send_json(
                    {
                        "status": "exported",
                        "output": str(out_path.resolve()),
                        "manifest_sha256": envelope["integrity"]["manifest_sha256"],
                    }
                )
                return

            if route == "/api/case/recover":
                ws = self._require_workspace()
                if ws is None:
                    return
                actor = str(payload.get("actor", "")).strip() or ws.load_metadata(read_only=True).examiner
                verify_segs = _require_strict_bool(payload, "verify_segment_digests", default=False)
                kp = ws.load_signing_keypair()
                t_store = TrustedKeyStore(self.state.effective_key_store_dir())
                rep = recover_interrupted_acquisitions(
                    ws.root_dir,
                    actor=actor,
                    keypair=kp,
                    trusted_key_store=t_store,
                    verify_segment_digests=verify_segs,
                )
                self._send_json(
                    {
                        "case_dir": rep.case_dir,
                        "cleaned_temp_markers": list(rep.cleaned_temp_markers),
                        "items": [
                            {
                                "evidence_id": i.evidence_id,
                                "outcome": i.outcome.value,
                                "action": i.action.value,
                                "reason": i.reason,
                                "quarantined_relpaths": list(i.quarantined_relpaths),
                            }
                            for i in rep.items
                        ],
                    }
                )
                return

            if route == "/api/playbook/run-offline":
                ws = self._require_workspace()
                if ws is None:
                    return
                playbook_path = str(payload.get("playbook", "")).strip()
                mounted_root = str(payload.get("mounted_root", "")).strip()
                actor = str(payload.get("actor", "")).strip() or ws.load_metadata(read_only=True).examiner
                if not playbook_path or not mounted_root:
                    self._send_json(
                        {"error": "playbook and mounted_root are required"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                pb = load_playbook(playbook_path)
                runner = PlaybookRunner(ws)
                collected = runner.run_offline_playbook(pb, mounted_root, actor=actor)
                self._send_json(
                    {
                        "playbook_id": pb.playbook_id,
                        "acquisition_mode": pb.acquisition_mode,
                        "artifacts_collected": [c.to_dict() for c in collected],
                    }
                )
                return

            if route == "/api/correlate":
                ws = self._require_workspace()
                if ws is None:
                    return
                actor = str(payload.get("actor", "")).strip() or ws.load_metadata(read_only=True).examiner
                events, findings = CorrelationEngine(ws).run(actor=actor)
                self._send_json(
                    {
                        "timeline_events_count": len(events),
                        "findings_count": len(findings),
                        "findings": [f.to_dict() for f in findings],
                    }
                )
                return

            if route == "/api/report/export":
                ws = self._require_workspace()
                if ws is None:
                    return
                out_dir_str = str(payload.get("output_dir", "")).strip()
                out_dir = Path(out_dir_str) if out_dir_str else (ws.exports_dir / "report-package")
                actor = str(payload.get("actor", "")).strip() or ws.load_metadata(read_only=True).examiner
                paths = export_case_report_package(ws, out_dir, actor=actor)
                self._send_json(
                    {
                        "status": "report_exported",
                        "files": {k: str(v) for k, v in paths.items()},
                    }
                )
                return

            self._send_json({"error": "Not found", "path": route}, status=HTTPStatus.NOT_FOUND)
        except JobCapacityError as exc:
            self._send_json({"error": f"{type(exc).__name__}: {exc}"}, status=HTTPStatus.TOO_MANY_REQUESTS)
        except (ValueError, KeyError, FileNotFoundError, FileExistsError) as exc:
            self._send_json({"error": f"{type(exc).__name__}: {exc}"}, status=HTTPStatus.BAD_REQUEST)
        except PermissionError as exc:
            self._send_json({"error": f"{type(exc).__name__}: {exc}"}, status=HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json(
                {"error": f"{type(exc).__name__}: {exc}"},
                status=HTTPStatus.INTERNAL_SERVER_ERROR,
            )

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(
        self,
        payload: Any,
        status: HTTPStatus = HTTPStatus.OK,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send(
            status,
            "application/json; charset=utf-8",
            canonical_json_bytes(payload),
            extra_headers=extra_headers,
        )

    def _send(
        self,
        status: HTTPStatus,
        content_type: str,
        body: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


class _VestaraWorkstationHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that automatically cleans up the 0600 session token file on close."""

    vestara_state: WorkstationState

    def server_close(self) -> None:
        try:
            if hasattr(self, "vestara_state"):
                self.vestara_state.cleanup_auth_token_file()
        finally:
            super().server_close()


def _validate_positive_finite_timeout(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite positive number")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise ValueError(f"{field_name} must be a finite positive number") from exc
    if not math.isfinite(numeric) or numeric <= 0:
        raise ValueError(f"{field_name} must be a finite positive number")
    return numeric


def create_workstation_server(
    case_dir: Path | str | None = None,
    *,
    cases_root: Path | str | None = None,
    host: str = "127.0.0.1",
    port: int = 8484,
    read_only: bool = False,
    sysfs_root: Path | str = Path("/sys"),
    proc_root: Path | str = Path("/proc"),
    key_store_dir: Path | str | None = None,
    auth_token: str | None = None,
    auth_token_dir: Path | str | None = None,
    allowed_client_uids: frozenset[int] | set[int] | None = None,
    session_idle_timeout_seconds: float = DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS,
    session_max_lifetime_seconds: float = DEFAULT_SESSION_MAX_LIFETIME_SECONDS,
    _peer_uid_resolver: Callable[[tuple[str, int], tuple[str, int]], int | None] | None = None,
) -> ThreadingHTTPServer:
    """Create a hardened localhost-only ThreadingHTTPServer with local-user authorization.

    Note on path scoping: when `cases_root` is provided (or derived from `case_dir.parent`),
    `/api/cases/open` and `/api/cases/create` restrict case directories to `cases_root`.
    When launched with neither `cases_root` nor `case_dir`, no extra directory boundary is
    imposed beyond local-user authorization and OS permissions.
    """
    if type(read_only) is not bool:
        raise ValueError(f"read_only must be a bool, got {type(read_only).__name__}")
    idle_timeout = _validate_positive_finite_timeout(
        session_idle_timeout_seconds, "session_idle_timeout_seconds"
    )
    max_lifetime = _validate_positive_finite_timeout(
        session_max_lifetime_seconds, "session_max_lifetime_seconds"
    )
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(
            f"VESTARA workstation must bind only to loopback (127.0.0.1), refused host={host!r}"
        )

    eff_ks = Path(key_store_dir).resolve() if key_store_dir is not None else None
    eff_cases_root: Path | None = Path(cases_root).resolve() if cases_root is not None else None

    ws: CaseWorkspace | None = None
    initial_case_dir: Path | None = None
    if case_dir is not None:
        resolved_case_dir = Path(case_dir).resolve()
        if eff_cases_root is not None and not (
            resolved_case_dir == eff_cases_root or eff_cases_root in resolved_case_dir.parents
        ):
            raise ValueError(
                f"Initial case_dir ({resolved_case_dir}) must reside inside configured "
                f"cases_root ({eff_cases_root})"
            )
        ws = CaseWorkspace(resolved_case_dir, key_store_dir=eff_ks)
        ws.load_metadata(read_only=True)
        initial_case_dir = ws.root_dir.resolve()
        if eff_cases_root is None:
            eff_cases_root = initial_case_dir.parent.resolve()

    eff_token = auth_token if auth_token is not None else secrets.token_hex(32)
    if type(eff_token) is not str or len(eff_token) < 32:
        raise ValueError("auth_token must be a string of at least 32 characters")

    token_file = _write_secure_auth_token_file(
        eff_token,
        token_dir=Path(auth_token_dir) if auth_token_dir is not None else None,
    )

    eff_allowed_uids = (
        frozenset(allowed_client_uids)
        if allowed_client_uids is not None
        else _default_allowed_client_uids()
    )

    state = WorkstationState(
        workspace=ws,
        cases_root=eff_cases_root,
        initial_case_dir=initial_case_dir,
        read_only=bool(read_only),
        sysfs_root=Path(sysfs_root),
        proc_root=Path(proc_root),
        key_store_dir=eff_ks,
        auth_token=eff_token,
        auth_token_file=token_file,
        allowed_client_uids=eff_allowed_uids,
        peer_uid_resolver=_peer_uid_resolver,
        session_idle_timeout_seconds=idle_timeout,
        session_max_lifetime_seconds=max_lifetime,
    )
    atexit.register(state.cleanup_auth_token_file)

    handler_cls = type(
        "VestaraBoundWorkstationHandler",
        (_WorkstationHandler,),
        {"state": state},
    )
    try:
        server = _VestaraWorkstationHTTPServer((host, port), handler_cls)
    except BaseException:
        state.cleanup_auth_token_file()
        raise
    server.vestara_state = state
    return server


def create_dashboard_server(
    case_dir: Path | str,
    host: str = "127.0.0.1",
    port: int = 8484,
) -> HTTPServer:
    """Backward-compatible factory creating a localhost-bound server for a given case workspace."""
    return create_workstation_server(case_dir=case_dir, host=host, port=port)
