# SPDX-License-Identifier: GPL-3.0-or-later
"""Block-device Evidence Protection checker and controller.

Interacts with the VESTARA kernel Evidence Device Protection patch via sysfs
(`/sys/block/<disk>/vestara_protected` and `/sys/block/<disk>/ro`) and enforces
the rule that acquisition MUST abort if protection cannot be verified.

Note: This is a software control inside the VESTARA kernel, NOT a certified
hardware write blocker (see docs/limitations.md).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any


class EvidenceProtectionError(RuntimeError):
    """Raised when an evidence device is not protected or cannot be locked read-only."""


@dataclass(frozen=True)
class DeviceProtectionStatus:
    device_name: str
    parent_disk: str
    device_ro: bool
    disk_ro: bool
    kernel_evidence_locked: bool
    sysfs_path: str

    @property
    def is_fully_protected(self) -> bool:
        """True only when both block RO and VESTARA irreversible kernel lock are set."""
        return self.device_ro and self.disk_ro and self.kernel_evidence_locked

    @property
    def protection_state_label(self) -> str:
        if self.is_fully_protected:
            return "KERNEL_EVIDENCE_LOCKED_RO"
        if self.device_ro and self.disk_ro:
            return "STANDARD_BLOCK_RO_ONLY"
        return "UNPROTECTED_READ_WRITE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_name": self.device_name,
            "parent_disk": self.parent_disk,
            "device_ro": self.device_ro,
            "disk_ro": self.disk_ro,
            "kernel_evidence_locked": self.kernel_evidence_locked,
            "protection_state": self.protection_state_label,
            "sysfs_path": self.sysfs_path,
        }


def normalise_block_name(device: str | Path) -> str:
    """Normalise '/dev/sda1' or 'sda1' to the kernel block name 'sda1'."""
    raw = str(device).strip().replace("\\", "/")
    if raw.startswith("/dev/"):
        raw = raw[len("/dev/") :]
    if not raw or "/" in raw or raw in {".", ".."}:
        raise ValueError(f"Unsupported block device identifier: {device!r}")
    return raw


def infer_parent_disk_name(kname: str, sysfs_root: Path = Path("/sys")) -> str:
    """Resolve the whole-disk name for a block device or partition using sysfs or naming rules."""
    block_root = sysfs_root / "block"
    if (block_root / kname).is_dir():
        return kname
    if block_root.is_dir():
        for disk_dir in sorted(block_root.iterdir()):
            if disk_dir.is_dir() and (disk_dir / kname).is_dir():
                return disk_dir.name
    # Fallback heuristic for nvme0n1p1 / mmcblk0p1 / loop0p1 vs sda1 / vda1
    m_part = re.fullmatch(r"((?:nvme\d+n\d+|mmcblk\d+|loop\d+))p\d+", kname)
    if m_part:
        return m_part.group(1)
    m_sd = re.fullmatch(r"([a-z]+)([0-9]+)", kname)
    if m_sd:
        return m_sd.group(1)
    return kname


def _read_sysfs_flag(path: Path) -> bool:
    if not path.is_file():
        return False
    return path.read_text(encoding="utf-8").strip() == "1"


def check_device_protection(
    device: str | Path,
    sysfs_root: Path = Path("/sys"),
) -> DeviceProtectionStatus:
    """Inspect sysfs to determine the current read-only and VESTARA lock state of a device."""
    kname = normalise_block_name(device)
    parent = infer_parent_disk_name(kname, sysfs_root=sysfs_root)
    disk_dir = sysfs_root / "block" / parent
    if not disk_dir.is_dir():
        raise EvidenceProtectionError(
            f"Block device {kname!r} (parent disk {parent!r}) not found under {sysfs_root / 'block'}"
        )

    dev_dir = disk_dir if kname == parent else (disk_dir / kname)
    if not dev_dir.is_dir():
        raise EvidenceProtectionError(
            f"Partition {kname!r} not found under {disk_dir}"
        )

    disk_ro = _read_sysfs_flag(disk_dir / "ro")
    dev_ro = _read_sysfs_flag(dev_dir / "ro")
    kernel_locked = _read_sysfs_flag(disk_dir / "vestara_protected")

    return DeviceProtectionStatus(
        device_name=kname,
        parent_disk=parent,
        device_ro=dev_ro,
        disk_ro=disk_ro,
        kernel_evidence_locked=kernel_locked,
        sysfs_path=str(dev_dir),
    )


def designate_device_protected(
    device: str | Path,
    sysfs_root: Path = Path("/sys"),
) -> DeviceProtectionStatus:
    """Designate a disk as irreversible read-only evidence via the VESTARA kernel sysfs interface."""
    kname = normalise_block_name(device)
    parent = infer_parent_disk_name(kname, sysfs_root=sysfs_root)
    disk_dir = sysfs_root / "block" / parent
    if not disk_dir.is_dir():
        raise EvidenceProtectionError(
            f"Disk {parent!r} does not exist under {sysfs_root / 'block'}"
        )
    lock_file = disk_dir / "vestara_protected"
    if not lock_file.exists():
        raise EvidenceProtectionError(
            f"Kernel Evidence Device Protection interface ({lock_file}) is not present. "
            "Are you running the custom VESTARA kernel?"
        )
    try:
        lock_file.write_text("1\n", encoding="utf-8")
    except OSError as exc:
        raise EvidenceProtectionError(
            f"Failed to activate kernel evidence protection on {parent!r}: {exc}"
        ) from exc

    status = check_device_protection(device, sysfs_root=sysfs_root)
    if not status.is_fully_protected:
        raise EvidenceProtectionError(
            f"Post-designation verification failed for {kname!r}: {status.to_dict()}"
        )
    return status


def require_device_protected(
    device: str | Path,
    sysfs_root: Path = Path("/sys"),
    allow_standard_ro_fallback: bool = False,
) -> DeviceProtectionStatus:
    """Verify that a block device is protected before acquisition, or abort.

    By default, requires the VESTARA kernel `vestara_protected` lock plus read-only
    flags on both the device and its parent disk. If `allow_standard_ro_fallback`
    is True (used only on baseline stock kernels when explicitly requested),
    accepts `device_ro and disk_ro` while recording that the kernel lock was absent.
    """
    status = check_device_protection(device, sysfs_root=sysfs_root)
    if status.is_fully_protected:
        return status
    if allow_standard_ro_fallback and status.device_ro and status.disk_ro:
        return status
    raise EvidenceProtectionError(
        f"ABORTING ACQUISITION: Device {status.device_name!r} (disk {status.parent_disk!r}) "
        f"is not protected (state={status.protection_state_label}, "
        f"device_ro={status.device_ro}, disk_ro={status.disk_ro}, "
        f"kernel_evidence_locked={status.kernel_evidence_locked})."
    )
