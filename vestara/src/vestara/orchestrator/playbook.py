# SPDX-License-Identifier: GPL-3.0-or-later
"""Investigation Playbook schema, loader, and validator.

Enforces ADR 0005: `offline` disk-image playbooks and `live` remote-host SSH
playbooks are architecturally separate and cannot mix steps across modes.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

try:
    import yaml as _pyyaml

    HAS_PYYAML = True
except ImportError:  # pragma: no cover
    HAS_PYYAML = False

OFFLINE_COLLECTOR_TYPES = frozenset(
    {
        "offline_passwd",
        "offline_auth_log",
        "offline_cron",
        "offline_ssh_keys",
        "offline_bash_history",
    }
)

LIVE_SSH_COLLECTOR_TYPES = frozenset(
    {
        "live_processes",
        "live_network_sockets",
        "live_logged_in_users",
        "live_auth_log",
        "live_cron",
        "live_ssh_keys",
    }
)


class PlaybookValidationError(ValueError):
    """Raised when a playbook violates schema or mode-separation rules."""


@dataclass(frozen=True)
class PlaybookStep:
    step_id: str
    title: str
    collector: str
    target: str
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "title": self.title,
            "collector": self.collector,
            "target": self.target,
            "description": self.description,
        }


@dataclass(frozen=True)
class Playbook:
    playbook_id: str
    title: str
    acquisition_mode: str  # 'offline' or 'live'
    description: str
    steps: tuple[PlaybookStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "title": self.title,
            "acquisition_mode": self.acquisition_mode,
            "description": self.description,
            "steps": [s.to_dict() for s in self.steps],
        }


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse JSON-compatible or standard flat/list YAML playbooks without PyYAML."""
    stripped = text.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)

    result: dict[str, Any] = {}
    steps: list[dict[str, Any]] = []
    current_step: dict[str, Any] | None = None
    in_steps = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()

        if s == "steps:":
            in_steps = True
            result["steps"] = steps
            continue

        if not in_steps and indent == 0 and ":" in s:
            k, v = s.split(":", 1)
            result[k.strip()] = v.strip().strip('"').strip("'")
        elif in_steps:
            if s.startswith("- "):
                current_step = {}
                steps.append(current_step)
                rem = s[2:].strip()
                if ":" in rem:
                    k, v = rem.split(":", 1)
                    current_step[k.strip()] = v.strip().strip('"').strip("'")
            elif current_step is not None and ":" in s:
                k, v = s.split(":", 1)
                current_step[k.strip()] = v.strip().strip('"').strip("'")

    return result


def parse_playbook_dict(data: dict[str, Any]) -> Playbook:
    if not isinstance(data, dict):
        raise PlaybookValidationError("Playbook root must be a mapping")

    playbook_id = str(data.get("playbook_id", "")).strip()
    title = str(data.get("title", "")).strip()
    mode = str(data.get("acquisition_mode", "")).strip().lower()
    description = str(data.get("description", "")).strip()

    if not playbook_id or not title:
        raise PlaybookValidationError("playbook_id and title are required")
    if mode not in {"offline", "live"}:
        raise PlaybookValidationError(
            f"Invalid acquisition_mode {mode!r}; must be 'offline' or 'live'"
        )

    raw_steps = data.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise PlaybookValidationError("Playbook must define a non-empty 'steps' list")

    allowed_collectors = (
        OFFLINE_COLLECTOR_TYPES if mode == "offline" else LIVE_SSH_COLLECTOR_TYPES
    )
    seen_ids: set[str] = set()
    steps: list[PlaybookStep] = []

    for idx, item in enumerate(raw_steps, start=1):
        if not isinstance(item, dict):
            raise PlaybookValidationError(f"Step #{idx} must be a mapping")
        step_id = str(item.get("step_id", "")).strip()
        s_title = str(item.get("title", "")).strip()
        collector = str(item.get("collector", "")).strip()
        target = str(item.get("target", "")).strip()
        s_desc = str(item.get("description", "")).strip()

        if not step_id or not s_title or not collector or not target:
            raise PlaybookValidationError(
                f"Step #{idx} is missing step_id, title, collector, or target"
            )
        if step_id in seen_ids:
            raise PlaybookValidationError(f"Duplicate step_id {step_id!r} in playbook")
        seen_ids.add(step_id)

        if collector not in allowed_collectors:
            raise PlaybookValidationError(
                f"Step {step_id!r} uses collector {collector!r}, which is not allowed "
                f"in a {mode!r} playbook (ADR 0005 architectural separation)."
            )

        steps.append(
            PlaybookStep(
                step_id=step_id,
                title=s_title,
                collector=collector,
                target=target,
                description=s_desc,
            )
        )

    return Playbook(
        playbook_id=playbook_id,
        title=title,
        acquisition_mode=mode,
        description=description,
        steps=tuple(steps),
    )


def load_playbook(path: Path | str) -> Playbook:
    text = Path(path).read_text(encoding="utf-8")
    if HAS_PYYAML:
        data = _pyyaml.safe_load(text)
    else:
        data = _parse_simple_yaml(text)
    return parse_playbook_dict(data)
