# SPDX-License-Identifier: GPL-3.0-or-later
"""Live remote-host SSH collector (ADR 0005, F8 hardened).

Collects volatile and semi-volatile forensic artefacts from a *running* target
host over SSH. Enforces:
- Strict SSH host-key verification (`StrictHostKeyChecking=yes`) with no silent
  fallback to Trust-On-First-Use (TOFU).
- Maximum execution duration (`timeout_seconds`) with deterministic child
  process termination (`terminate()` + `kill()` + `wait()`).
- Bounded `max_stdout_bytes` and `max_stderr_bytes` with explicit truncation
  recording in custody metadata.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import threading
import time
from typing import Any, Callable

from vestara.orchestrator.playbook import PlaybookStep

DEFAULT_SSH_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_STDOUT_BYTES = 4 * 1024 * 1024  # 4 MiB
DEFAULT_MAX_STDERR_BYTES = 64 * 1024  # 64 KiB

REMOTE_COMMANDS: dict[str, str] = {
    "live_processes": "ps auxww",
    "live_network_sockets": "ss -tulnp",
    "live_logged_in_users": "w -h || who",
    "live_auth_log": "cat /var/log/auth.log",
    "live_cron": "cat /etc/crontab /etc/cron.d/* 2>/dev/null || true",
    "live_ssh_keys": "cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null || true",
}


def _terminate_process_safely(proc: subprocess.Popen[bytes]) -> None:
    """Terminate and kill a child process and reap it so no zombie remains."""
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
            return
        except subprocess.TimeoutExpired:
            pass
        proc.kill()
        proc.wait(timeout=2.0)
    except OSError:
        pass


class LiveSshCollector:
    """Collects volatile state from a running remote host over SSH with strict safety bounds."""

    def __init__(
        self,
        ssh_target: str,
        ssh_port: int = 22,
        identity_file: Path | str | None = None,
        known_hosts_file: Path | str | None = None,
        strict_host_key_checking: bool = True,
        timeout_seconds: float = DEFAULT_SSH_TIMEOUT_SECONDS,
        max_stdout_bytes: int = DEFAULT_MAX_STDOUT_BYTES,
        max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
        command_runner: Callable[[str, str], bytes] | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_stdout_bytes <= 0 or max_stderr_bytes <= 0:
            raise ValueError("max_stdout_bytes and max_stderr_bytes must be positive")

        self.ssh_target = ssh_target.strip()
        self.ssh_port = ssh_port
        self.identity_file = Path(identity_file) if identity_file else None
        self.known_hosts_file = Path(known_hosts_file) if known_hosts_file else None
        self.strict_host_key_checking = strict_host_key_checking
        self.timeout_seconds = float(timeout_seconds)
        self.max_stdout_bytes = int(max_stdout_bytes)
        self.max_stderr_bytes = int(max_stderr_bytes)
        self._command_runner = command_runner
        self.last_collected_metadata: dict[str, Any] = {}

    def build_ssh_argv(self, remote_cmd: str) -> list[str]:
        """Construct the exact ssh command line without silent TOFU fallback."""
        host_key_opt = "yes" if self.strict_host_key_checking else "accept-new"
        argv = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"StrictHostKeyChecking={host_key_opt}",
            "-o",
            f"ConnectTimeout={max(1, int(self.timeout_seconds))}",
            "-p",
            str(self.ssh_port),
        ]
        if self.known_hosts_file is not None:
            argv.extend(["-o", f"UserKnownHostsFile={self.known_hosts_file}"])
        if self.identity_file is not None:
            argv.extend(["-i", str(self.identity_file)])
        argv.extend([self.ssh_target, remote_cmd])
        return argv

    def _run_ssh_command_bounded(
        self, collector_type: str, remote_cmd: str
    ) -> tuple[bytes, bool, bool, int]:
        argv = self.build_ssh_argv(remote_cmd)
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        stdout_len = 0
        stderr_len = 0
        stdout_truncated = False
        stderr_truncated = False

        def read_stdout() -> None:
            nonlocal stdout_len, stdout_truncated
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                remaining = self.max_stdout_bytes - stdout_len
                if len(chunk) > remaining:
                    if remaining > 0:
                        stdout_chunks.append(chunk[:remaining])
                        stdout_len += remaining
                    stdout_truncated = True
                    _terminate_process_safely(proc)
                    break
                stdout_chunks.append(chunk)
                stdout_len += len(chunk)

        def read_stderr() -> None:
            nonlocal stderr_len, stderr_truncated
            assert proc.stderr is not None
            while True:
                chunk = proc.stderr.read(16384)
                if not chunk:
                    break
                remaining = self.max_stderr_bytes - stderr_len
                if len(chunk) > remaining:
                    if remaining > 0:
                        stderr_chunks.append(chunk[:remaining])
                        stderr_len += remaining
                    stderr_truncated = True
                    break
                stderr_chunks.append(chunk)
                stderr_len += len(chunk)

        t_out = threading.Thread(target=read_stdout, daemon=True)
        t_err = threading.Thread(target=read_stderr, daemon=True)
        t_out.start()
        t_err.start()

        start_monotonic = time.monotonic()
        try:
            proc.wait(timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_safely(proc)
            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)
            raise TimeoutError(
                f"Live SSH command ({collector_type}) timed out after {self.timeout_seconds}s on {self.ssh_target}"
            ) from exc
        finally:
            _terminate_process_safely(proc)
            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        elapsed = time.monotonic() - start_monotonic
        if elapsed > self.timeout_seconds + 1.0:
            raise TimeoutError(
                f"Live SSH command ({collector_type}) exceeded max duration ({elapsed:.2f}s > {self.timeout_seconds}s)"
            )

        out_bytes = b"".join(stdout_chunks)
        err_bytes = b"".join(stderr_chunks)
        rc = proc.returncode if proc.returncode is not None else -1

        if rc != 0 and not stdout_truncated and not out_bytes:
            err_text = err_bytes.decode("utf-8", errors="replace").strip()
            raise RuntimeError(
                f"Live SSH collection ({collector_type}) failed on {self.ssh_target} "
                f"(exit={rc}): {err_text}"
            )

        return out_bytes, stdout_truncated, stderr_truncated, rc

    def collect_step(self, step: PlaybookStep) -> tuple[str, bytes]:
        remote_cmd = REMOTE_COMMANDS.get(step.collector)
        if remote_cmd is None:
            raise ValueError(f"Unsupported live SSH collector type: {step.collector!r}")

        if self._command_runner is not None:
            raw_bytes = self._command_runner(step.collector, remote_cmd)
            stdout_truncated = False
            stderr_truncated = False
            rc = 0
            if len(raw_bytes) > self.max_stdout_bytes:
                raw_bytes = raw_bytes[: self.max_stdout_bytes]
                stdout_truncated = True
        else:
            raw_bytes, stdout_truncated, stderr_truncated, rc = (
                self._run_ssh_command_bounded(step.collector, remote_cmd)
            )

        if stdout_truncated:
            notice = (
                f"\n# [VESTARA-TRUNCATED] stdout exceeded limit of "
                f"{self.max_stdout_bytes} bytes\n"
            ).encode("utf-8")
            raw_bytes = raw_bytes + notice

        host_key_policy = (
            "STRICT_KNOWN_HOSTS"
            if self.strict_host_key_checking
            else "INSECURE_TOFU_OVERRIDE"
        )
        self.last_collected_metadata = {
            "collector": step.collector,
            "remote_command": remote_cmd,
            "ssh_target": self.ssh_target,
            "ssh_port": self.ssh_port,
            "host_key_policy": host_key_policy,
            "timeout_seconds": self.timeout_seconds,
            "max_stdout_bytes": self.max_stdout_bytes,
            "max_stderr_bytes": self.max_stderr_bytes,
            "stdout_bytes_recorded": len(raw_bytes),
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated,
            "exit_code": rc,
        }
        origin = f"live_ssh://{self.ssh_target}:{self.ssh_port}/{step.collector}"
        return origin, raw_bytes
