# SPDX-License-Identifier: GPL-3.0-or-later
"""Live remote-host SSH collector (ADR 0005).

Collects volatile and semi-volatile forensic artefacts from a *running* target
host over SSH (or from a deterministic SSH response provider in tests/demos).
Every collected artefact is tagged `acquisition_mode = 'live'` so downstream
correlation and reports clearly mark it as untrusted live-host telemetry.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
from typing import Callable

from vestara.orchestrator.playbook import PlaybookStep

REMOTE_COMMANDS: dict[str, str] = {
    "live_processes": "ps auxww",
    "live_network_sockets": "ss -tulnp",
    "live_logged_in_users": "w -h || who",
    "live_auth_log": "cat /var/log/auth.log",
    "live_cron": "cat /etc/crontab /etc/cron.d/* 2>/dev/null || true",
    "live_ssh_keys": "cat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null || true",
}


class LiveSshCollector:
    """Collects volatile state from a running remote host over SSH."""

    def __init__(
        self,
        ssh_target: str,
        ssh_port: int = 22,
        identity_file: Path | str | None = None,
        command_runner: Callable[[str, str], bytes] | None = None,
    ) -> None:
        self.ssh_target = ssh_target.strip()
        self.ssh_port = ssh_port
        self.identity_file = Path(identity_file) if identity_file else None
        self._command_runner = command_runner or self._run_ssh_command

    def _run_ssh_command(self, collector_type: str, remote_cmd: str) -> bytes:
        argv = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-p",
            str(self.ssh_port),
        ]
        if self.identity_file is not None:
            argv.extend(["-i", str(self.identity_file)])
        argv.extend([self.ssh_target, remote_cmd])
        proc = subprocess.run(argv, capture_output=True, check=False, timeout=30)
        if proc.returncode != 0 and not proc.stdout:
            raise RuntimeError(
                f"Live SSH collection ({collector_type}) failed on {self.ssh_target}: "
                f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
        return proc.stdout

    def collect_step(self, step: PlaybookStep) -> tuple[str, bytes]:
        remote_cmd = REMOTE_COMMANDS.get(step.collector)
        if remote_cmd is None:
            raise ValueError(f"Unsupported live SSH collector type: {step.collector!r}")
        raw_bytes = self._command_runner(step.collector, remote_cmd)
        origin = f"live_ssh://{self.ssh_target}:{self.ssh_port}/{step.collector}"
        return origin, raw_bytes
