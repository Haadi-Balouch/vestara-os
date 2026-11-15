# SPDX-License-Identifier: GPL-3.0-or-later
"""Safe forensic read-only mount option builder and command generator.

Mounting a dirty ext3/ext4, XFS, or Btrfs filesystem with only `-o ro` can still
trigger in-kernel journal recovery that modifies the underlying sectors unless
filesystem-specific no-recovery flags (`noload` / `norecovery`) and read-only
loop/block guards are applied.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vestara.evidence.protection import require_device_protected

BASE_FORENSIC_MOUNT_FLAGS = ("ro", "noatime", "nodev", "nosuid", "noexec")

FS_NORECOVERY_FLAGS: dict[str, tuple[str, ...]] = {
    "ext2": (),
    "ext3": ("noload",),
    "ext4": ("noload",),
    "xfs": ("norecovery",),
    "btrfs": ("norecovery",),
    "ntfs": (),
    "ntfs3": (),
    "vfat": (),
    "exfat": (),
    "iso9660": (),
}


@dataclass(frozen=True)
class ForensicMountPlan:
    source: str
    mountpoint: str
    fstype: str
    is_block_device: bool
    options: tuple[str, ...]
    mount_argv: tuple[str, ...]

    @property
    def options_csv(self) -> str:
        return ",".join(self.options)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "mountpoint": self.mountpoint,
            "fstype": self.fstype,
            "is_block_device": self.is_block_device,
            "options": list(self.options),
            "options_csv": self.options_csv,
            "mount_argv": list(self.mount_argv),
        }


def build_forensic_mount_plan(
    source: str | Path,
    mountpoint: str | Path,
    fstype: str,
    sysfs_root: Path = Path("/sys"),
    allow_standard_ro_fallback: bool = False,
) -> ForensicMountPlan:
    """Build and validate a safe read-only mount plan for an image or block device.

    If `source` is a `/dev/...` block device, verifies kernel evidence protection
    before returning the mount plan, aborting with `EvidenceProtectionError` if
    the device is not protected.
    """
    fs = fstype.strip().lower()
    if fs not in FS_NORECOVERY_FLAGS:
        raise ValueError(
            f"Unsupported or unverified forensic filesystem type {fstype!r}; "
            f"supported: {', '.join(sorted(FS_NORECOVERY_FLAGS))}"
        )

    src_str = str(source).strip()
    mnt_str = str(mountpoint).strip()
    is_block = src_str.replace("\\", "/").startswith("/dev/")

    if is_block:
        require_device_protected(
            src_str,
            sysfs_root=sysfs_root,
            allow_standard_ro_fallback=allow_standard_ro_fallback,
        )
        opts = BASE_FORENSIC_MOUNT_FLAGS + FS_NORECOVERY_FLAGS[fs]
    else:
        opts = BASE_FORENSIC_MOUNT_FLAGS + ("loop",) + FS_NORECOVERY_FLAGS[fs]

    opts_csv = ",".join(opts)
    argv = ("mount", "-t", fs, "-o", opts_csv, src_str, mnt_str)
    return ForensicMountPlan(
        source=src_str,
        mountpoint=mnt_str,
        fstype=fs,
        is_block_device=is_block,
        options=opts,
        mount_argv=argv,
    )
