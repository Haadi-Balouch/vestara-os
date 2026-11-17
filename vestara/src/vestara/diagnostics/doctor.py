# SPDX-License-Identifier: GPL-3.0-or-later
"""Non-destructive system and security posture diagnostics for VESTARA OS."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import platform
import shutil
import tempfile
from typing import Any

from vestara.common.ed25519 import (
    HAS_CRYPTOGRAPHY,
    TrustedKeyStore,
    get_default_key_store_dir,
)
from vestara.common.time import utc_now_iso
from vestara.evidence.devices import discover_block_devices


@dataclass(frozen=True)
class DiagnosticReport:
    timestamp: str
    kernel_release: str
    is_vestara_kernel: bool
    kernel_protection_sysfs_present: bool
    kernel_module_sig_enforced: bool
    kernel_lockdown_mode: str
    swap_disabled: bool
    udev_guard_rules_present: bool
    production_crypto_available: bool
    key_store_dir: str
    trusted_keys_count: int
    block_devices: list[dict[str, Any]]
    free_space_tmp_bytes: int
    warnings: list[str]

    @property
    def healthy(self) -> bool:
        return self.production_crypto_available and self.swap_disabled

    def to_dict(self) -> dict[str, Any]:
        return {
            "healthy": self.healthy,
            "timestamp": self.timestamp,
            "kernel_release": self.kernel_release,
            "is_vestara_kernel": self.is_vestara_kernel,
            "kernel_protection_sysfs_present": self.kernel_protection_sysfs_present,
            "kernel_module_sig_enforced": self.kernel_module_sig_enforced,
            "kernel_lockdown_mode": self.kernel_lockdown_mode,
            "swap_disabled": self.swap_disabled,
            "udev_guard_rules_present": self.udev_guard_rules_present,
            "production_crypto_available": self.production_crypto_available,
            "key_store_dir": self.key_store_dir,
            "trusted_keys_count": self.trusted_keys_count,
            "block_devices": self.block_devices,
            "free_space_tmp_bytes": self.free_space_tmp_bytes,
            "warnings": self.warnings,
        }


def run_system_diagnostics(
    sysfs_root: Path = Path("/sys"),
    proc_root: Path = Path("/proc"),
    udev_rules_path: Path = Path("/etc/udev/rules.d/99-vestara-evidence-guard.rules"),
) -> DiagnosticReport:
    """Inspect kernel, swap, crypto, and block-device posture without modifying any state."""
    warnings: list[str] = []
    krel = platform.release()
    is_vestara = "-vestara" in krel

    block_dir = sysfs_root / "block"
    prot_sysfs = False
    if block_dir.is_dir():
        prot_sysfs = any(
            (d / "vestara_protected").is_file()
            for d in block_dir.iterdir()
            if d.is_dir()
        )
    if not is_vestara or not prot_sysfs:
        warnings.append(
            "Custom VESTARA kernel Evidence Device Protection sysfs interface is not active on this host."
        )

    sig_enforce_file = sysfs_root / "module" / "module" / "parameters" / "sig_enforce"
    sig_enforced = (
        sig_enforce_file.is_file()
        and sig_enforce_file.read_text(encoding="utf-8", errors="replace").strip()
        in {"Y", "1"}
    )

    lockdown_file = sysfs_root / "kernel" / "security" / "lockdown"
    lockdown_mode = "unavailable"
    if lockdown_file.is_file():
        raw_ld = lockdown_file.read_text(encoding="utf-8", errors="replace").strip()
        for tok in raw_ld.split():
            if tok.startswith("[") and tok.endswith("]"):
                lockdown_mode = tok[1:-1]
                break

    swaps_file = proc_root / "swaps"
    swap_disabled = True
    if swaps_file.is_file():
        lines = [
            ln.strip()
            for ln in swaps_file.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip()
        ]
        # Header is line 0 ("Filename Type Size Used Priority")
        if len(lines) > 1:
            swap_disabled = False
            warnings.append("Active swap devices detected in /proc/swaps!")

    udev_present = udev_rules_path.is_file()
    if not HAS_CRYPTOGRAPHY:
        warnings.append(
            "python3-cryptography C backend is not installed; production signing will fail closed."
        )

    ks_dir = get_default_key_store_dir()
    t_store = TrustedKeyStore(ks_dir)
    devices = [d.to_dict() for d in discover_block_devices(sysfs_root=sysfs_root)]
    free_tmp = shutil.disk_usage(tempfile.gettempdir()).free

    return DiagnosticReport(
        timestamp=utc_now_iso(),
        kernel_release=krel,
        is_vestara_kernel=is_vestara,
        kernel_protection_sysfs_present=prot_sysfs,
        kernel_module_sig_enforced=sig_enforced,
        kernel_lockdown_mode=lockdown_mode,
        swap_disabled=swap_disabled,
        udev_guard_rules_present=udev_present,
        production_crypto_available=HAS_CRYPTOGRAPHY,
        key_store_dir=str(ks_dir),
        trusted_keys_count=len(t_store.list_keys()),
        block_devices=devices,
        free_space_tmp_bytes=free_tmp,
        warnings=warnings,
    )
