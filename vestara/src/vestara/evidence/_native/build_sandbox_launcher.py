# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic build and ELF security verification gate for `_ewf_sandbox_launcher.c` (Phase 4b).

Compiles `_ewf_sandbox_launcher.c` as a hardened C11 PIE executable and enforces
every Phase 4b ELF security invariant before publishing with mode `0o555`:

1. `readelf -d` `DT_NEEDED` strictly equals `{"libc.so.6"}` (zero `libewf`,
   zero `libbfio`, zero `libcap`, zero `libseccomp`, zero SleuthKit linkage).
2. `readelf -h` + `readelf -lW` confirm Position-Independent Executable
   (`ET_DYN` + `PT_INTERP`).
3. `readelf -lW` + `readelf -d` confirm Full RELRO (`GNU_RELRO` + `BIND_NOW`)
   and non-executable stack (`GNU_STACK` without `E`).
4. Publishes atomically with mode `0o555` (zero write bits) and returns verified
   SHA-256 metadata.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from typing import Sequence


LAUNCHER_SOURCE_FILENAME = "_ewf_sandbox_launcher.c"
DEFAULT_LAUNCHER_BIN_NAME = "vestara_ewf_sandbox_launcher"
LAUNCHER_OUTPUT_MODE = 0o555

ALLOWED_LAUNCHER_DT_NEEDED: frozenset[str] = frozenset({"libc.so.6"})

HARDENED_LAUNCHER_GCC_FLAGS: tuple[str, ...] = (
    "-std=c11",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wconversion",
    "-Wformat=2",
    "-Wstrict-prototypes",
    "-fPIE",
    "-pie",
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=2",
    "-Wl,-z,relro,-z,now",
    "-Wl,-z,noexecstack",
)

_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
_ELF_TYPE_RE = re.compile(r"^\s*Type:\s+(\S+)", re.MULTILINE)


class SandboxLauncherBuildError(RuntimeError):
    """Raised when compiling or ELF-verifying `_ewf_sandbox_launcher.c` fails."""


@dataclass(frozen=True)
class LauncherBuildResult:
    """Verified metadata produced by `build_sandbox_launcher()`."""

    output_path: str
    sha256: str
    file_mode: int
    dt_needed: tuple[str, ...]
    is_pie: bool
    has_full_relro: bool
    has_nx_stack: bool
    compiler_cmd: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "output_path": self.output_path,
            "sha256": self.sha256,
            "file_mode": oct(self.file_mode),
            "dt_needed": list(self.dt_needed),
            "is_pie": self.is_pie,
            "has_full_relro": self.has_full_relro,
            "has_nx_stack": self.has_nx_stack,
            "compiler_cmd": list(self.compiler_cmd),
        }


# ---------------------------------------------------------------------------
# Pure ELF Tool Output Parsers & Validators (Cross-Platform Testable)
# ---------------------------------------------------------------------------


def parse_readelf_needed(readelf_d_output: str) -> tuple[str, ...]:
    """Extract ordered `DT_NEEDED` library names from `readelf -d` output."""
    return tuple(_NEEDED_RE.findall(readelf_d_output))


def parse_readelf_has_bind_now(readelf_d_output: str) -> bool:
    """Return True iff `readelf -d` shows immediate binding (`BIND_NOW` / `FLAGS_1: NOW`)."""
    for line in readelf_d_output.splitlines():
        if "(BIND_NOW)" in line:
            return True
        if "(FLAGS)" in line and "BIND_NOW" in line:
            return True
        if "(FLAGS_1)" in line and re.search(r"\bNOW\b", line):
            return True
    return False


def parse_readelf_is_et_dyn(readelf_h_output: str) -> bool:
    """Return True iff `readelf -h` reports `Type: DYN` (required for PIE)."""
    match = _ELF_TYPE_RE.search(readelf_h_output)
    return bool(match and match.group(1) == "DYN")


def parse_readelf_launcher_program_headers(readelf_lw_output: str) -> tuple[bool, bool, bool]:
    """Parse `readelf -lW` output and return `(has_interp, has_gnu_relro, has_nx_gnu_stack)`."""
    has_interp = False
    has_gnu_relro = False
    has_gnu_stack = False
    stack_is_nx = False
    for line in readelf_lw_output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        tokens = stripped.split()
        if not tokens:
            continue
        seg_type = tokens[0]
        if seg_type == "INTERP":
            has_interp = True
        elif seg_type == "GNU_RELRO":
            has_gnu_relro = True
        elif seg_type == "GNU_STACK":
            has_gnu_stack = True
            if len(tokens) >= 2:
                flags_token = tokens[-2]
                stack_is_nx = ("E" not in flags_token) and ("R" in flags_token)
    return has_interp, has_gnu_relro, (has_gnu_stack and stack_is_nx)


def validate_launcher_elf_metadata(
    *,
    dt_needed: Sequence[str],
    is_et_dyn: bool,
    has_interp: bool,
    has_gnu_relro: bool,
    has_bind_now: bool,
    has_nx_stack: bool,
) -> None:
    """Enforce all Phase 4b build-time ELF security gates on the sandbox launcher."""
    needed_set = frozenset(dt_needed)
    if needed_set != ALLOWED_LAUNCHER_DT_NEEDED:
        raise SandboxLauncherBuildError(
            f"Sandbox launcher DT_NEEDED mismatch: expected strictly "
            f"{sorted(ALLOWED_LAUNCHER_DT_NEEDED)}, got {sorted(needed_set)}"
        )

    if not (is_et_dyn and has_interp):
        raise SandboxLauncherBuildError(
            f"Sandbox launcher is not a PIE dynamic executable: "
            f"ET_DYN={is_et_dyn}, PT_INTERP={has_interp}"
        )

    if not (has_gnu_relro and has_bind_now):
        raise SandboxLauncherBuildError(
            f"Sandbox launcher missing Full RELRO hardening: "
            f"GNU_RELRO={has_gnu_relro}, BIND_NOW={has_bind_now}"
        )

    if not has_nx_stack:
        raise SandboxLauncherBuildError(
            "Sandbox launcher missing non-executable GNU_STACK (NX) hardening"
        )


# ---------------------------------------------------------------------------
# Linux Build & Verification Execution
# ---------------------------------------------------------------------------


def _run_tool(cmd: Sequence[str], *, desc: str) -> str:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise SandboxLauncherBuildError(f"Failed to execute {desc} ({cmd[0]}): {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise SandboxLauncherBuildError(
            f"{desc} failed with exit code {proc.returncode}: {detail}"
        )
    return proc.stdout


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_compiled_launcher(
    bin_path: Path,
    *,
    readelf: str = "readelf",
) -> tuple[tuple[str, ...], bool, bool, bool]:
    """Run `readelf -d`, `readelf -h`, and `readelf -lW` and enforce all ELF gates."""
    readelf_d = _run_tool([readelf, "-d", str(bin_path)], desc="readelf -d")
    dt_needed = parse_readelf_needed(readelf_d)
    has_bind_now = parse_readelf_has_bind_now(readelf_d)

    readelf_h = _run_tool([readelf, "-h", str(bin_path)], desc="readelf -h")
    is_et_dyn = parse_readelf_is_et_dyn(readelf_h)

    readelf_lw = _run_tool([readelf, "-lW", str(bin_path)], desc="readelf -lW")
    has_interp, has_gnu_relro, has_nx_stack = parse_readelf_launcher_program_headers(readelf_lw)

    validate_launcher_elf_metadata(
        dt_needed=dt_needed,
        is_et_dyn=is_et_dyn,
        has_interp=has_interp,
        has_gnu_relro=has_gnu_relro,
        has_bind_now=has_bind_now,
        has_nx_stack=has_nx_stack,
    )
    return dt_needed, (is_et_dyn and has_interp), (has_gnu_relro and has_bind_now), has_nx_stack


def build_sandbox_launcher(
    *,
    output_path: str | os.PathLike[str],
    source_path: str | os.PathLike[str] | None = None,
    cc: str = "gcc",
    readelf: str = "readelf",
) -> LauncherBuildResult:
    """Compile `_ewf_sandbox_launcher.c`, enforce ELF gates, and publish with mode `0o555`."""
    if sys.platform != "linux":
        raise SandboxLauncherBuildError(
            f"Building _ewf_sandbox_launcher.c requires Linux (current platform: {sys.platform})"
        )

    src = (
        Path(source_path)
        if source_path is not None
        else Path(__file__).resolve().parent / LAUNCHER_SOURCE_FILENAME
    )
    if not src.is_file():
        raise SandboxLauncherBuildError(f"Sandbox launcher C source not found: {src}")

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out.parent / f".{out.name}.tmp.{os.getpid()}"

    cmd: tuple[str, ...] = (
        cc,
        *HARDENED_LAUNCHER_GCC_FLAGS,
        str(src),
        "-o",
        str(tmp_out),
    )

    try:
        _run_tool(cmd, desc="gcc sandbox launcher compile")
        dt_needed, is_pie, has_full_relro, has_nx_stack = verify_compiled_launcher(
            tmp_out,
            readelf=readelf,
        )
        os.chmod(tmp_out, LAUNCHER_OUTPUT_MODE)
        actual_mode = stat.S_IMODE(os.lstat(tmp_out).st_mode)
        if actual_mode & 0o222:
            raise SandboxLauncherBuildError(
                f"Failed to strip write bits from {tmp_out}: mode={oct(actual_mode)}"
            )
        digest = _sha256_file(tmp_out)
        os.replace(tmp_out, out)
    except Exception:
        try:
            if tmp_out.exists():
                tmp_out.unlink()
        except OSError:
            pass
        raise

    return LauncherBuildResult(
        output_path=str(out),
        sha256=digest,
        file_mode=actual_mode,
        dt_needed=dt_needed,
        is_pie=is_pie,
        has_full_relro=has_full_relro,
        has_nx_stack=has_nx_stack,
        compiler_cmd=cmd,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compile and ELF-verify the VESTARA OS Phase 4b sandbox launcher."
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Destination path for the verified sandbox launcher binary.",
    )
    parser.add_argument(
        "--source",
        default=None,
        help="Optional path to _ewf_sandbox_launcher.c.",
    )
    parser.add_argument("--cc", default=shutil.which("gcc") or "gcc")
    parser.add_argument("--readelf", default=shutil.which("readelf") or "readelf")
    args = parser.parse_args(argv)

    res = build_sandbox_launcher(
        output_path=args.output,
        source_path=args.source,
        cc=args.cc,
        readelf=args.readelf,
    )
    print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
