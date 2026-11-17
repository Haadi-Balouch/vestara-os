# SPDX-License-Identifier: GPL-3.0-or-later
"""Investigation Playbook execution engine.

Executes either an `offline` playbook (using `OfflineCollector`) or a `live`
playbook (using `LiveSshCollector`), hashes and stores every collected output
under `<case>/artifacts/<mode>/`, records it in SQLite, appends hash-linked
custody entries, and signs an Ed25519 checkpoint.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vestara.case.db import CaseWorkspace
from vestara.common.hashing import blake2b_256_hex, sha256_hex
from vestara.common.time import utc_now_iso
from vestara.evidence.custody import CustodyChain
from vestara.orchestrator.collectors.live_ssh.collector import LiveSshCollector
from vestara.orchestrator.collectors.offline.collector import OfflineCollector
from vestara.orchestrator.playbook import Playbook


@dataclass(frozen=True)
class CollectedArtifact:
    artifact_id: str
    playbook_id: str
    step_id: str
    acquisition_mode: str
    source_origin: str
    stored_path: str
    size_bytes: int
    sha256: str
    blake2b: str
    collected_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "playbook_id": self.playbook_id,
            "step_id": self.step_id,
            "acquisition_mode": self.acquisition_mode,
            "source_origin": self.source_origin,
            "stored_path": self.stored_path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "blake2b": self.blake2b,
            "collected_at": self.collected_at,
        }


class PlaybookRunner:
    """Runs a validated Playbook and records all artefacts with full chain of custody."""

    def __init__(self, workspace: CaseWorkspace) -> None:
        self.workspace = workspace

    def run_offline_playbook(
        self,
        playbook: Playbook,
        mounted_root: Path | str,
        actor: str,
    ) -> list[CollectedArtifact]:
        if playbook.acquisition_mode != "offline":
            raise ValueError(
                f"Playbook {playbook.playbook_id!r} has mode {playbook.acquisition_mode!r}, expected 'offline'"
            )
        collector = OfflineCollector(mounted_root)
        return self._execute(playbook, collector, actor)

    def run_live_ssh_playbook(
        self,
        playbook: Playbook,
        collector: LiveSshCollector,
        actor: str,
    ) -> list[CollectedArtifact]:
        if playbook.acquisition_mode != "live":
            raise ValueError(
                f"Playbook {playbook.playbook_id!r} has mode {playbook.acquisition_mode!r}, expected 'live'"
            )
        return self._execute(playbook, collector, actor)

    def _execute(
        self,
        playbook: Playbook,
        collector_obj: Any,
        actor: str,
    ) -> list[CollectedArtifact]:
        mode_dir = self.workspace.artifacts_dir / playbook.acquisition_mode / playbook.playbook_id
        mode_dir.mkdir(parents=True, exist_ok=True)
        kp = self.workspace.load_signing_keypair()
        collected: list[CollectedArtifact] = []

        with self.workspace.connect() as conn:
            chain = CustodyChain(conn)
            for step in playbook.steps:
                source_origin, data = collector_obj.collect_step(step)
                collected_at = utc_now_iso()
                sha = sha256_hex(data)
                b2b = blake2b_256_hex(data)
                artifact_id = f"ART-{playbook.playbook_id}-{step.step_id}"
                out_file = mode_dir / f"{step.step_id}.txt"
                out_file.write_bytes(data)

                conn.execute(
                    """
                    INSERT OR REPLACE INTO artifacts (
                        artifact_id, playbook_id, step_id, acquisition_mode,
                        source_origin, stored_path, size_bytes, sha256, blake2b, collected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        artifact_id,
                        playbook.playbook_id,
                        step.step_id,
                        playbook.acquisition_mode,
                        source_origin,
                        str(out_file),
                        len(data),
                        sha,
                        b2b,
                        collected_at,
                    ),
                )
                entry_details: dict[str, Any] = {
                    "artifact_id": artifact_id,
                    "playbook_id": playbook.playbook_id,
                    "step_id": step.step_id,
                    "acquisition_mode": playbook.acquisition_mode,
                    "source_origin": source_origin,
                    "size_bytes": len(data),
                    "sha256": sha,
                    "blake2b": b2b,
                }
                if hasattr(collector_obj, "last_collected_metadata"):
                    raw_meta = getattr(collector_obj, "last_collected_metadata")
                    if isinstance(raw_meta, list):
                        entry_details["entries_metadata"] = [
                            m.to_dict() if hasattr(m, "to_dict") else m for m in raw_meta
                        ]
                    elif isinstance(raw_meta, dict):
                        entry_details["collector_metadata"] = raw_meta

                chain.append_entry(
                    actor=actor,
                    action="ARTIFACT_COLLECTED",
                    evidence_id=None,
                    details=entry_details,
                    timestamp=collected_at,
                )
                collected.append(
                    CollectedArtifact(
                        artifact_id=artifact_id,
                        playbook_id=playbook.playbook_id,
                        step_id=step.step_id,
                        acquisition_mode=playbook.acquisition_mode,
                        source_origin=source_origin,
                        stored_path=str(out_file),
                        size_bytes=len(data),
                        sha256=sha,
                        blake2b=b2b,
                        collected_at=collected_at,
                    )
                )
            chain.create_checkpoint(kp)

        return collected
