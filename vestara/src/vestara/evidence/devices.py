# SPDX-License-Identifier: GPL-3.0-or-later
"""Block-device discovery and metadata inspection via sysfs and /proc/mounts."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

SECTOR_SIZE_BYTES = 512


@dataclass(frozen=True)
class PartitionInfo:
    name: str
    dev_path: str
    size_bytes: int
    ro: bool
    mountpoints: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "dev_path": self.dev_path,
            "size_bytes": self.size_bytes,
            "ro": self.ro,
            "mountpoints": self.mountpoints,
        }


@dataclass(frozen=True)
class BlockDeviceInfo:
    name: str
    dev_path: str
    size_bytes: int
    model: str
    vendor: str
    serial: str
    removable: bool
    ro: bool
    vestara_protected: bool
    partitions: list[PartitionInfo]
    mountpoints: list[str]
    is_live_system_disk: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "dev_path": self.dev_path,
            "size_bytes": self.size_bytes,
            "model": self.model,
            "vendor": self.vendor,
            "serial": self.serial,
            "removable": self.removable,
            "ro": self.ro,
            "vestara_protected": self.vestara_protected,
            "partitions": [p.to_dict() for p in self.partitions],
            "mountpoints": self.mountpoints,
            "is_live_system_disk": self.is_live_system_disk,
        }


def _read_trimmed(path: Path, default: str = "") -> str:
    if not path.is_file():
        return default
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def _read_int(path: Path, default: int = 0) -> int:
    raw = _read_trimmed(path, "")
    try:
        return int(raw)
    except ValueError:
        return default


def parse_proc_mounts(proc_mounts_path: Path = Path("/proc/mounts")) -> dict[str, list[str]]:
    """Return a mapping of device basename (e.g. 'sda1') to active mountpoints."""
    mounts: dict[str, list[str]] = {}
    if not proc_mounts_path.is_file():
        return mounts
    for line in proc_mounts_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        dev, mnt = parts[0], parts[1]
        if dev.startswith("/dev/"):
            kname = dev[len("/dev/") :]
            mounts.setdefault(kname, []).append(mnt)
    return mounts


def discover_block_devices(
    sysfs_root: Path = Path("/sys"),
    proc_mounts_path: Path = Path("/proc/mounts"),
    include_loop_and_ram: bool = False,
) -> list[BlockDeviceInfo]:
    """Enumerate block devices from `/sys/block` and correlate with `/proc/mounts`."""
    block_dir = sysfs_root / "block"
    if not block_dir.is_dir():
        return []

    mounts_map = parse_proc_mounts(proc_mounts_path)
    system_mountpoints = {"/", "/run/live/medium", "/lib/live/mount/medium"}
    devices: list[BlockDeviceInfo] = []

    for disk_dir in sorted(block_dir.iterdir(), key=lambda p: p.name):
        if not disk_dir.is_dir():
            continue
        name = disk_dir.name
        if not include_loop_and_ram and name.startswith(("loop", "ram", "zram")):
            continue

        sectors = _read_int(disk_dir / "size", 0)
        size_bytes = sectors * SECTOR_SIZE_BYTES
        ro = _read_int(disk_dir / "ro", 0) == 1
        removable = _read_int(disk_dir / "removable", 0) == 1
        vestara_protected = _read_int(disk_dir / "vestara_protected", 0) == 1

        dev_sub = disk_dir / "device"
        model = _read_trimmed(dev_sub / "model")
        vendor = _read_trimmed(dev_sub / "vendor")
        serial = _read_trimmed(dev_sub / "serial") or _read_trimmed(disk_dir / "serial")

        partitions: list[PartitionInfo] = []
        for sub in sorted(disk_dir.iterdir(), key=lambda p: p.name):
            if sub.is_dir() and sub.name.startswith(name) and (sub / "partition").is_file():
                p_sectors = _read_int(sub / "size", 0)
                p_ro = _read_int(sub / "ro", 0) == 1
                p_mounts = mounts_map.get(sub.name, [])
                partitions.append(
                    PartitionInfo(
                        name=sub.name,
                        dev_path=f"/dev/{sub.name}",
                        size_bytes=p_sectors * SECTOR_SIZE_BYTES,
                        ro=p_ro,
                        mountpoints=p_mounts,
                    )
                )

        disk_mounts = mounts_map.get(name, [])
        all_mounts = set(disk_mounts)
        for p in partitions:
            all_mounts.update(p.mountpoints)
        is_live_sys = bool(all_mounts & system_mountpoints)

        devices.append(
            BlockDeviceInfo(
                name=name,
                dev_path=f"/dev/{name}",
                size_bytes=size_bytes,
                model=model,
                vendor=vendor,
                serial=serial,
                removable=removable,
                ro=ro,
                vestara_protected=vestara_protected,
                partitions=partitions,
                mountpoints=disk_mounts,
                is_live_system_disk=is_live_sys,
            )
        )

    return devices
