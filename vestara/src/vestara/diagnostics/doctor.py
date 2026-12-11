# SPDX-License-Identifier: GPL-3.0-or-later
"""Non-destructive system and security posture diagnostics for VESTARA OS."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat as stat_mod
import tempfile
from typing import Any, Callable

from vestara.common.ed25519 import (
    HAS_CRYPTOGRAPHY,
    TrustedKeyStore,
    get_default_key_store_dir,
)
from vestara.common.time import utc_now_iso
from vestara.evidence.devices import discover_block_devices

DEFAULT_NATIVE_DIR = Path("/usr/lib/vestara")
DEFAULT_NATIVE_MANIFEST_PATH = Path("/usr/share/vestara/native-artifacts.json")
DEFAULT_SHIM_NAME = "libvestara_ewf_shim.so"
DEFAULT_LAUNCHER_NAME = "vestara_ewf_sandbox_launcher"
DEFAULT_LEGACY_BIN_PATH = Path("/usr/local/bin/vestara")
DEFAULT_LEGACY_DIST_PKG_PATH = Path("/usr/lib/python3/dist-packages/vestara")

_SHARED_DIST_PACKAGES_PATHS = frozenset(
    {
        "/usr/lib/python3/dist-packages",
        "/usr/local/lib/python3/dist-packages",
    }
)
_MAX_PY_SRC_SCAN_ENTRIES = 8192
_MAX_PY_SRC_SCAN_DEPTH = 32
_ELF_MAGIC = b"\x7fELF"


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
    native_manifest_path: str = str(DEFAULT_NATIVE_MANIFEST_PATH)
    native_manifest_present: bool = False
    native_manifest_valid: bool = False
    native_manifest_trust_qualification: str | None = None
    native_manifest_libewf2_version: str | None = None
    native_manifest_error: str | None = None
    native_shim_status: dict[str, Any] = field(default_factory=dict)
    native_launcher_status: dict[str, Any] = field(default_factory=dict)
    python_src_root: str = ""
    python_src_isolated_ok: bool = False
    python_src_issues: list[str] = field(default_factory=list)
    ewf_tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    legacy_shadow_paths: list[str] = field(default_factory=list)
    e01_runtime_ready: bool = False
    kernel_autoprotect_enabled: bool | None = None
    udev_guard_policy: str = "MISSING"

    @property
    def healthy(self) -> bool:
        return self.production_crypto_available and self.swap_disabled

    def to_dict(self) -> dict[str, Any]:
        return {
            "healthy": self.healthy,
            "e01_runtime_ready": self.e01_runtime_ready,
            "timestamp": self.timestamp,
            "kernel_release": self.kernel_release,
            "is_vestara_kernel": self.is_vestara_kernel,
            "kernel_protection_sysfs_present": self.kernel_protection_sysfs_present,
            "kernel_autoprotect_enabled": self.kernel_autoprotect_enabled,
            "kernel_module_sig_enforced": self.kernel_module_sig_enforced,
            "kernel_lockdown_mode": self.kernel_lockdown_mode,
            "swap_disabled": self.swap_disabled,
            "udev_guard_rules_present": self.udev_guard_rules_present,
            "udev_guard_policy": self.udev_guard_policy,
            "production_crypto_available": self.production_crypto_available,
            "key_store_dir": self.key_store_dir,
            "trusted_keys_count": self.trusted_keys_count,
            "block_devices": self.block_devices,
            "free_space_tmp_bytes": self.free_space_tmp_bytes,
            "native_manifest_path": self.native_manifest_path,
            "native_manifest_present": self.native_manifest_present,
            "native_manifest_valid": self.native_manifest_valid,
            "native_manifest_trust_qualification": self.native_manifest_trust_qualification,
            "native_manifest_libewf2_version": self.native_manifest_libewf2_version,
            "native_manifest_error": self.native_manifest_error,
            "native_shim_status": self.native_shim_status,
            "native_launcher_status": self.native_launcher_status,
            "python_src_root": self.python_src_root,
            "python_src_isolated_ok": self.python_src_isolated_ok,
            "python_src_issues": self.python_src_issues,
            "ewf_tools": self.ewf_tools,
            "legacy_shadow_paths": self.legacy_shadow_paths,
            "warnings": self.warnings,
        }


def _read_file_nofollow_bytes(path: Path, *, max_bytes: int = 32 * 1024 * 1024) -> bytes:
    """Read a regular file strictly without following symlinks on POSIX."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat_mod.S_ISREG(st.st_mode):
            raise OSError(f"Not a regular file: {path}")
        if st.st_size > max_bytes:
            raise OSError(f"File exceeds diagnostic size limit ({st.st_size} > {max_bytes}): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise OSError(f"File read exceeded limit ({max_bytes}): {path}")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_native_manifest(
    manifest_path: Path,
) -> tuple[bool, bool, dict[str, Any] | None, str | None]:
    """Read and validate `/usr/share/vestara/native-artifacts.json` strictly read-only.

    Returns `(present, valid, parsed_dict, error_message)`.
    """
    try:
        st = os.lstat(manifest_path)
    except FileNotFoundError:
        return False, False, None, None
    except OSError as exc:
        return True, False, None, f"Unable to stat manifest: {exc}"

    if stat_mod.S_ISLNK(st.st_mode) or not stat_mod.S_ISREG(st.st_mode):
        return True, False, None, "Native artifact manifest is a symlink or non-regular file"

    try:
        raw = _read_file_nofollow_bytes(manifest_path, max_bytes=1024 * 1024)
        parsed = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return True, False, None, f"Malformed native artifact manifest: {exc}"

    if not isinstance(parsed, dict):
        return True, False, None, "Native artifact manifest root must be a JSON object"
    if parsed.get("schema_version") != 1:
        return True, False, None, f"Unsupported manifest schema_version: {parsed.get('schema_version')!r}"
    artifacts = parsed.get("artifacts")
    if not isinstance(artifacts, dict):
        return True, False, None, "Manifest missing 'artifacts' object"

    for req_name in (DEFAULT_SHIM_NAME, DEFAULT_LAUNCHER_NAME):
        entry = artifacts.get(req_name)
        if not isinstance(entry, dict):
            return True, False, None, f"Manifest missing artifact entry {req_name!r}"
        sha = entry.get("sha256")
        if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            return True, False, None, f"Manifest has invalid sha256 for {req_name!r}"

    return True, True, parsed, None


def _inspect_native_artifact(
    artifact_path: Path,
    *,
    expected_sha256: str | None,
    require_root_owner: bool,
) -> dict[str, Any]:
    """Inspect a single native ELF artifact strictly read-only."""
    issues: list[str] = []
    result: dict[str, Any] = {
        "path": str(artifact_path),
        "exists": False,
        "is_regular_file": False,
        "is_symlink": False,
        "uid": None,
        "root_owned": None,
        "mode": None,
        "non_writable": None,
        "elf_magic_ok": False,
        "sha256": None,
        "expected_sha256": expected_sha256,
        "manifest_sha256_match": None,
        "ok": False,
        "issues": issues,
    }

    try:
        st = os.lstat(artifact_path)
    except FileNotFoundError:
        issues.append(f"Native artifact missing: {artifact_path}")
        return result
    except OSError as exc:
        issues.append(f"Unable to lstat native artifact {artifact_path}: {exc}")
        return result

    result["exists"] = True
    is_link = stat_mod.S_ISLNK(st.st_mode)
    is_reg = stat_mod.S_ISREG(st.st_mode)
    result["is_symlink"] = is_link
    result["is_regular_file"] = is_reg

    if is_link:
        issues.append(f"Native artifact must not be a symlink: {artifact_path}")
        return result
    if not is_reg:
        issues.append(f"Native artifact is not a regular file: {artifact_path}")
        return result

    mode = stat_mod.S_IMODE(st.st_mode)
    result["mode"] = oct(mode)
    if os.name == "posix":
        uid = int(st.st_uid)
        root_owned = uid == 0
        non_writable = (mode & 0o222) == 0
        result["uid"] = uid
        result["root_owned"] = root_owned
        result["non_writable"] = non_writable
        if require_root_owner and not root_owned:
            issues.append(f"Native artifact {artifact_path} is not root-owned (uid={uid})")
        if not non_writable:
            issues.append(f"Native artifact {artifact_path} has write bits set (mode={oct(mode)})")
    else:
        non_writable = (mode & 0o222) == 0
        result["non_writable"] = non_writable

    try:
        data = _read_file_nofollow_bytes(artifact_path)
    except OSError as exc:
        issues.append(f"Unable to read native artifact {artifact_path}: {exc}")
        return result

    elf_ok = data[:4] == _ELF_MAGIC
    result["elf_magic_ok"] = elf_ok
    if not elf_ok:
        issues.append(f"Native artifact {artifact_path} does not begin with ELF magic")

    digest = hashlib.sha256(data).hexdigest()
    result["sha256"] = digest
    if expected_sha256 is not None:
        matched = digest == expected_sha256
        result["manifest_sha256_match"] = matched
        if not matched:
            issues.append(
                f"Native artifact {artifact_path} SHA-256 mismatch against manifest "
                f"(actual={digest}, expected={expected_sha256})"
            )

    result["ok"] = len(issues) == 0
    return result


def _inspect_python_src_tree(
    python_src_root: Path,
    *,
    require_root_owner: bool,
) -> tuple[bool, list[str]]:
    """Verify the active Python source tree is isolated, symlink-free, and non-group/world-writable."""
    issues: list[str] = []
    try:
        resolved_str = str(python_src_root.resolve())
    except OSError as exc:
        return False, [f"Unable to resolve python_src_root {python_src_root}: {exc}"]

    if resolved_str.replace("\\", "/") in _SHARED_DIST_PACKAGES_PATHS:
        issues.append(
            f"Python source root {resolved_str} is shared dist-packages rather than an isolated tree"
        )

    try:
        root_st = os.lstat(python_src_root)
    except OSError as exc:
        issues.append(f"Unable to lstat python_src_root {python_src_root}: {exc}")
        return False, issues

    if stat_mod.S_ISLNK(root_st.st_mode) or not stat_mod.S_ISDIR(root_st.st_mode):
        issues.append(f"python_src_root is a symlink or non-directory: {python_src_root}")
        return False, issues

    if os.name == "posix":
        if require_root_owner and int(root_st.st_uid) != 0:
            issues.append(f"python_src_root is not root-owned (uid={root_st.st_uid})")
        if (stat_mod.S_IMODE(root_st.st_mode) & 0o022) != 0:
            issues.append(
                f"python_src_root has group/world write bits (mode={oct(stat_mod.S_IMODE(root_st.st_mode))})"
            )

    worker_rel = os.path.join("vestara", "evidence", "ewf_verify_worker.py")
    found_worker = False
    entries = 0
    root_depth = len(python_src_root.parts)

    for dirpath, dirnames, filenames in os.walk(python_src_root, followlinks=False):
        cur_depth = len(Path(dirpath).parts) - root_depth
        if cur_depth > _MAX_PY_SRC_SCAN_DEPTH:
            issues.append(f"python_src_root exceeds maximum depth ({_MAX_PY_SRC_SCAN_DEPTH})")
            break
        dirnames.sort()
        filenames.sort()
        for name in dirnames + filenames:
            entries += 1
            if entries > _MAX_PY_SRC_SCAN_ENTRIES:
                issues.append(f"python_src_root exceeds maximum entry count ({_MAX_PY_SRC_SCAN_ENTRIES})")
                return False, issues
            fp = os.path.join(dirpath, name)
            try:
                st = os.lstat(fp)
            except OSError as exc:
                issues.append(f"Unable to lstat {fp}: {exc}")
                continue
            if stat_mod.S_ISLNK(st.st_mode):
                issues.append(f"Forbidden symlink inside python_src_root: {fp}")
                continue
            if not (stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISDIR(st.st_mode)):
                issues.append(f"Non-regular/non-directory entry inside python_src_root: {fp}")
                continue
            if os.name == "posix":
                if require_root_owner and int(st.st_uid) != 0:
                    issues.append(f"Non-root entry inside python_src_root: {fp} (uid={st.st_uid})")
                if (stat_mod.S_IMODE(st.st_mode) & 0o022) != 0:
                    issues.append(
                        f"Group/world-writable entry inside python_src_root: {fp} "
                        f"(mode={oct(stat_mod.S_IMODE(st.st_mode))})"
                    )
            if stat_mod.S_ISREG(st.st_mode) and os.path.relpath(fp, python_src_root) == worker_rel:
                found_worker = True

    if not found_worker:
        issues.append(f"Required worker script missing under python_src_root: {worker_rel}")

    return len(issues) == 0, issues


def _inspect_ewf_tools(
    which_fn: Callable[[str], str | None],
) -> dict[str, dict[str, Any]]:
    """Inspect external EWF, FUSE, and DM executables without executing them."""
    tools: dict[str, dict[str, Any]] = {}
    for tool_name in ("ewfverify", "ewfinfo", "ewfmount", "fusermount", "fusermount3", "dmsetup"):
        found_path = which_fn(tool_name)
        if not found_path:
            tools[tool_name] = {
                "found": False,
                "path": None,
                "is_symlink": False,
                "symlink_target": None,
                "resolved_path": None,
            }
            continue
        p = Path(found_path)
        is_link = False
        target: str | None = None
        resolved: str | None = str(p)
        try:
            st = os.lstat(p)
            is_link = stat_mod.S_ISLNK(st.st_mode)
            if is_link:
                target = os.readlink(p)
            resolved = str(p.resolve())
        except OSError:
            pass
        tools[tool_name] = {
            "found": True,
            "path": str(p),
            "is_symlink": is_link,
            "symlink_target": target,
            "resolved_path": resolved,
        }
    return tools


def run_system_diagnostics(
    sysfs_root: Path = Path("/sys"),
    proc_root: Path = Path("/proc"),
    udev_rules_path: Path = Path("/etc/udev/rules.d/99-vestara-evidence-guard.rules"),
    *,
    native_dir: Path = DEFAULT_NATIVE_DIR,
    manifest_path: Path = DEFAULT_NATIVE_MANIFEST_PATH,
    python_src_root: Path | None = None,
    legacy_bin_path: Path = DEFAULT_LEGACY_BIN_PATH,
    legacy_dist_pkg_path: Path = DEFAULT_LEGACY_DIST_PKG_PATH,
    which_fn: Callable[[str], str | None] | None = None,
    require_root_owner: bool | None = None,
) -> DiagnosticReport:
    """Inspect kernel, swap, crypto, native E01 artifacts, and block-device posture without modifying state."""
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

    autoprotect_file = sysfs_root / "module" / "block" / "parameters" / "autoprotect"
    kernel_autoprotect_enabled: bool | None = None
    if autoprotect_file.is_file():
        raw_ap = autoprotect_file.read_text(encoding="utf-8", errors="replace").strip()
        if raw_ap in {"Y", "y", "1"}:
            kernel_autoprotect_enabled = True
        elif raw_ap in {"N", "n", "0"}:
            kernel_autoprotect_enabled = False

    udev_present = udev_rules_path.is_file()
    udev_guard_policy = "MISSING"
    if udev_present:
        udev_text = udev_rules_path.read_text(encoding="utf-8", errors="replace")
        has_udisks = "UDISKS_AUTO" in udev_text or "UDISKS_IGNORE" in udev_text
        has_kernel_lock = "vestara_protected" in udev_text and (
            "ATTR{vestara_protected}" in udev_text or "RUN+=" in udev_text
        )
        if has_kernel_lock:
            udev_guard_policy = "UDISKS_AND_KERNEL_AUTOLOCK"
        elif has_udisks:
            udev_guard_policy = "UDISKS_AUTOMOUNT_SUPPRESSION_ONLY"
        else:
            udev_guard_policy = "CUSTOM"
    if not HAS_CRYPTOGRAPHY:
        warnings.append(
            "python3-cryptography C backend is not installed; production signing will fail closed."
        )

    # Native artifact manifest and read-only binary inspection
    manifest_present, manifest_valid, manifest_data, manifest_err = _load_native_manifest(manifest_path)
    trust_qual: str | None = None
    libewf2_ver: str | None = None
    expected_shim_sha: str | None = None
    expected_launcher_sha: str | None = None
    if manifest_valid and manifest_data is not None:
        trust_qual = str(manifest_data.get("trust_qualification") or "")
        libewf2_ver = str(manifest_data.get("libewf2_dpkg_version") or "")
        expected_shim_sha = manifest_data["artifacts"][DEFAULT_SHIM_NAME]["sha256"]
        expected_launcher_sha = manifest_data["artifacts"][DEFAULT_LAUNCHER_NAME]["sha256"]
    elif manifest_present and manifest_err is not None:
        warnings.append(f"Native artifact manifest invalid ({manifest_path}): {manifest_err}")
    elif not manifest_present:
        warnings.append(f"Native artifact manifest not found at {manifest_path}.")

    enforce_root = (os.name == "posix") if require_root_owner is None else require_root_owner
    shim_status = _inspect_native_artifact(
        native_dir / DEFAULT_SHIM_NAME,
        expected_sha256=expected_shim_sha,
        require_root_owner=enforce_root,
    )
    launcher_status = _inspect_native_artifact(
        native_dir / DEFAULT_LAUNCHER_NAME,
        expected_sha256=expected_launcher_sha,
        require_root_owner=enforce_root,
    )
    for issue in shim_status["issues"] + launcher_status["issues"]:
        warnings.append(issue)

    # Isolated Python source tree check
    active_py_root = python_src_root if python_src_root is not None else Path(__file__).resolve().parents[2]
    py_enforce_root = (
        enforce_root
        and os.name == "posix"
        and str(active_py_root.resolve()).startswith("/usr/share/vestara/python")
    )
    py_isolated_ok, py_issues = _inspect_python_src_tree(
        active_py_root,
        require_root_owner=py_enforce_root,
    )
    for issue in py_issues:
        warnings.append(issue)

    # External EWF / FUSE / DM tools inspection
    tools_info = _inspect_ewf_tools(which_fn or shutil.which)
    if not tools_info["ewfverify"]["found"]:
        warnings.append("ewfverify executable not found in PATH (install ewf-tools).")
    if not tools_info["ewfmount"]["found"]:
        warnings.append("ewfmount executable not found in PATH (install ewf-tools).")
    if not (tools_info["fusermount"]["found"] or tools_info["fusermount3"]["found"]):
        warnings.append("Neither fusermount nor fusermount3 found in PATH (install fuse3).")

    # Legacy shadow path detection (strictly warning-only; never deletes user files)
    legacy_shadows: list[str] = []
    for legacy_p in (legacy_bin_path, legacy_dist_pkg_path):
        if os.path.lexists(legacy_p):
            legacy_shadows.append(str(legacy_p))
            warnings.append(
                f"Legacy installation path detected at {legacy_p}; remove manually if no longer needed."
            )

    manifest_ok_for_runtime = (not manifest_present) or manifest_valid
    e01_ready = bool(
        HAS_CRYPTOGRAPHY
        and manifest_ok_for_runtime
        and shim_status["ok"]
        and launcher_status["ok"]
        and py_isolated_ok
        and tools_info["ewfverify"]["found"]
        and tools_info["ewfmount"]["found"]
        and (tools_info["fusermount"]["found"] or tools_info["fusermount3"]["found"])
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
        native_manifest_path=str(manifest_path),
        native_manifest_present=manifest_present,
        native_manifest_valid=manifest_valid,
        native_manifest_trust_qualification=trust_qual,
        native_manifest_libewf2_version=libewf2_ver,
        native_manifest_error=manifest_err,
        native_shim_status=shim_status,
        native_launcher_status=launcher_status,
        python_src_root=str(active_py_root.resolve()),
        python_src_isolated_ok=py_isolated_ok,
        python_src_issues=py_issues,
        ewf_tools=tools_info,
        legacy_shadow_paths=legacy_shadows,
        e01_runtime_ready=e01_ready,
        kernel_autoprotect_enabled=kernel_autoprotect_enabled,
        udev_guard_policy=udev_guard_policy,
    )
