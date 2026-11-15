# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline disk/mounted-root forensic artefact collector (ADR 0005).

Operates strictly on mounted read-only filesystem trees or extracted disk
images on VESTARA. Never executes target binaries or queries the local host's
live processes/connections.
"""

from __future__ import annotations

from pathlib import Path

from vestara.orchestrator.playbook import OFFLINE_COLLECTOR_TYPES, PlaybookStep


class OfflineCollector:
    """Collects static forensic artefacts from an offline mounted filesystem root."""

    def __init__(self, mounted_root: Path | str) -> None:
        self.mounted_root = Path(mounted_root).resolve()
        if not self.mounted_root.is_dir():
            raise FileNotFoundError(
                f"Offline mounted root directory does not exist: {self.mounted_root}"
            )

    def collect_step(self, step: PlaybookStep) -> tuple[str, bytes]:
        """Collect raw bytes for a single offline playbook step and return (source_origin, content_bytes)."""
        if step.collector not in OFFLINE_COLLECTOR_TYPES:
            raise ValueError(f"Unsupported offline collector type: {step.collector!r}")
        rel = step.target.lstrip("/\\")
        target_path = (self.mounted_root / rel).resolve()
        # Prevent path traversal outside mounted_root
        if self.mounted_root not in target_path.parents and target_path != self.mounted_root:
            raise ValueError(
                f"Target path {step.target!r} escapes offline root {self.mounted_root}"
            )

        if target_path.is_file():
            return f"offline:{step.target}", target_path.read_bytes()

        if target_path.is_dir():
            chunks: list[bytes] = []
            for child in sorted(target_path.rglob("*")):
                if child.is_file():
                    rel_child = child.relative_to(self.mounted_root).as_posix()
                    header = f"# --- /{rel_child} ---\n".encode("utf-8")
                    chunks.append(header + child.read_bytes() + b"\n")
            return f"offline:{step.target}", b"".join(chunks)

        # Missing optional file on suspect disk is recorded explicitly as empty
        return f"offline:{step.target} (missing)", b""
