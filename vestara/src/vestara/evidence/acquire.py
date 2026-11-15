# SPDX-License-Identifier: GPL-3.0-or-later
"""External forensic acquisition command builders (`dc3dd`, `ddrescue`, `ewfacquire`).

Every builder enforces `require_device_protected` on block-device sources before
constructing the command line so an unprotected device is never imaged.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vestara.evidence.protection import DeviceProtectionStatus, require_device_protected

SUPPORTED_IMAGER_TOOLS = ("dc3dd", "ddrescue", "ewfacquire")


@dataclass(frozen=True)
class AcquisitionCommandPlan:
    tool: str
    source_device: str
    output_path: str
    log_path: str
    argv: tuple[str, ...]
    protection_status: DeviceProtectionStatus

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "source_device": self.source_device,
            "output_path": self.output_path,
            "log_path": self.log_path,
            "argv": list(self.argv),
            "protection_status": self.protection_status.to_dict(),
        }


def build_acquisition_command(
    tool: str,
    source_device: str | Path,
    output_path: str | Path,
    log_path: str | Path,
    case_id: str = "",
    evidence_id: str = "",
    examiner: str = "",
    description: str = "",
    sysfs_root: Path = Path("/sys"),
    allow_standard_ro_fallback: bool = False,
) -> AcquisitionCommandPlan:
    """Verify kernel protection on `source_device` and build the imager command line."""
    tool_norm = tool.strip().lower()
    if tool_norm not in SUPPORTED_IMAGER_TOOLS:
        raise ValueError(
            f"Unsupported acquisition tool {tool!r}; choose from {SUPPORTED_IMAGER_TOOLS}"
        )

    src_str = str(source_device).strip()
    out_str = str(output_path).strip()
    log_str = str(log_path).strip()

    status = require_device_protected(
        src_str,
        sysfs_root=sysfs_root,
        allow_standard_ro_fallback=allow_standard_ro_fallback,
    )

    if tool_norm == "dc3dd":
        argv: tuple[str, ...] = (
            "dc3dd",
            f"if={src_str}",
            f"of={out_str}",
            "hash=sha256",
            f"log={log_str}",
            "rec=off",
        )
    elif tool_norm == "ddrescue":
        argv = (
            "ddrescue",
            "--force",
            "--idirect",
            src_str,
            out_str,
            log_str,
        )
    else:  # ewfacquire
        target_base = out_str[:-4] if out_str.lower().endswith(".e01") else out_str
        argv = (
            "ewfacquire",
            "-u",
            "-t",
            target_base,
            "-C",
            case_id or "VESTARA-CASE",
            "-E",
            evidence_id or "EV-001",
            "-e",
            examiner or "Investigator",
            "-D",
            description or "VESTARA evidence acquisition",
            "-f",
            "encase6",
            "-c",
            "fast",
            "-l",
            log_str,
            src_str,
        )

    return AcquisitionCommandPlan(
        tool=tool_norm,
        source_device=src_str,
        output_path=out_str,
        log_path=log_str,
        argv=argv,
        protection_status=status,
    )
