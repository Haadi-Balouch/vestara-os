# SPDX-License-Identifier: GPL-3.0-or-later
"""Thread-safe background job runner for the VESTARA Forensic Workstation GUI."""

from __future__ import annotations

from dataclasses import dataclass, field
import secrets
import threading
from typing import Any, Callable

from vestara.common.time import utc_now_iso


@dataclass
class WorkstationJob:
    job_id: str
    kind: str
    title: str
    status: str = "QUEUED"  # QUEUED | RUNNING | COMPLETED | FAILED
    created_at: str = field(default_factory=utc_now_iso)
    started_at: str | None = None
    finished_at: str | None = None
    progress_bytes: int = 0
    progress_message: str = ""
    result: Any = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "kind": self.kind,
            "title": self.title,
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "progress_bytes": self.progress_bytes,
            "progress_message": self.progress_message,
            "result": self.result,
            "error": self.error,
        }


class JobCapacityError(RuntimeError):
    """Raised when the workstation concurrent background job limit is reached."""


class JobManager:
    """Manages asynchronous forensic workstation jobs (acquisition, verification, correlation)."""

    def __init__(self, max_history: int = 64, max_concurrent: int = 4) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, WorkstationJob] = {}
        self._order: list[str] = []
        self._max_history = max_history
        self._max_concurrent = max_concurrent

    def submit(
        self,
        *,
        kind: str,
        title: str,
        fn: Callable[[Callable[[str, int | None], None]], Any],
    ) -> WorkstationJob:
        job_id = f"job-{secrets.token_hex(6)}"
        job = WorkstationJob(job_id=job_id, kind=kind, title=title, status="QUEUED")
        with self._lock:
            active_count = sum(
                1 for j in self._jobs.values() if j.status in ("QUEUED", "RUNNING")
            )
            if active_count >= self._max_concurrent:
                raise JobCapacityError(
                    f"Concurrent background job limit reached ({self._max_concurrent} active jobs). "
                    "Wait for an active job to finish before submitting another."
                )
            self._jobs[job_id] = job
            self._order.append(job_id)
            # Evict ONLY oldest terminal (COMPLETED/FAILED) jobs; never drop active jobs from _order.
            while len(self._order) > self._max_history:
                evict_idx = next(
                    (
                        i
                        for i, jid in enumerate(self._order)
                        if self._jobs.get(jid) is not None
                        and self._jobs[jid].status in ("COMPLETED", "FAILED")
                    ),
                    None,
                )
                if evict_idx is None:
                    break
                old_id = self._order.pop(evict_idx)
                self._jobs.pop(old_id, None)

        def _update_progress(message: str, progress_bytes: int | None = None) -> None:
            with self._lock:
                job.progress_message = message
                if progress_bytes is not None:
                    job.progress_bytes = int(progress_bytes)

        def _runner() -> None:
            with self._lock:
                job.status = "RUNNING"
                job.started_at = utc_now_iso()
                job.progress_message = "Running..."
            try:
                res = fn(_update_progress)
            except Exception as exc:
                with self._lock:
                    job.status = "FAILED"
                    job.finished_at = utc_now_iso()
                    job.error = f"{type(exc).__name__}: {exc}"
                    job.progress_message = "Failed"
            else:
                with self._lock:
                    job.status = "COMPLETED"
                    job.finished_at = utc_now_iso()
                    job.result = res
                    job.progress_message = "Completed"

        thread = threading.Thread(target=_runner, name=f"vestara-{job_id}", daemon=True)
        thread.start()
        return job

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return job.to_dict() if job is not None else None

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                self._jobs[jid].to_dict()
                for jid in reversed(self._order)
                if jid in self._jobs
            ]
