# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic build and ELF security verification gate for `_ewf_shim.c` (Phase 4a).

Compiles `_ewf_shim.c` with hardened C11 / ELF flags and verifies every artifact
against the Phase 4a Revision 4 security contract before publishing it with
mode `0o555` (zero write bits):

1. `readelf -d` `DT_NEEDED` strictly equals `{"libewf.so.2", "libc.so.6"}` (zero
   direct linkage to `libbfio`, `libtsk`, `libvmdk`, `libvhdi`, or `libafflib`).
2. `nm -D --defined-only` exported dynamic symbols strictly match the 7
   authorized `vestara_ewf_*` ABI functions (`-fvisibility=hidden`).
3. `readelf -lW` + `readelf -d` confirm Full RELRO (`GNU_RELRO` + `BIND_NOW`)
   and non-executable stack (`GNU_STACK` without `E`).
4. Inspects the resolved `libewf.so.2` binary's own `DT_NEEDED` entries and
   records `libewf_declares_libbfio` (`False` on Debian 13 `20140816-1+b1`).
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


SHIM_SOURCE_FILENAME = "_ewf_shim.c"
DEFAULT_SHIM_SO_NAME = "libvestara_ewf_shim.so"
SHIM_OUTPUT_MODE = 0o555

ALLOWED_DIRECT_DT_NEEDED: frozenset[str] = frozenset(
    {
        "libewf.so.2",
        "libc.so.6",
    }
)

FORBIDDEN_SHIM_NEEDED_PREFIXES: tuple[str, ...] = (
    "libbfio.so",
    "libtsk.so",
    "libvmdk.so",
    "libvhdi.so",
    "libafflib.so",
)

EXPECTED_EXPORTED_SYMBOLS: frozenset[str] = frozenset(
    {
        "vestara_ewf_get_version",
        "vestara_ewf_writer_create",
        "vestara_ewf_writer_write_chunk",
        "vestara_ewf_writer_add_acquiry_error",
        "vestara_ewf_writer_finalize_and_close",
        "vestara_ewf_writer_abort_and_free",
        "vestara_ewf_reader_stream_logical",
    }
)

HARDENED_GCC_FLAGS: tuple[str, ...] = (
    "-std=c11",
    "-O2",
    "-fPIC",
    "-shared",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wconversion",
    "-Wformat=2",
    "-Wstrict-prototypes",
    "-fvisibility=hidden",
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=2",
    "-Wl,-z,relro,-z,now",
    "-Wl,-z,noexecstack",
)

_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
_LDD_LIBEWF_RE = re.compile(r"^\s*libewf\.so\.2\s+=>\s+(\S+)\s+\(0x", re.MULTILINE)


class EwfShimBuildError(RuntimeError):
    """Raised when compiling or ELF-verifying `_ewf_shim.c` fails."""


@dataclass(frozen=True)
class ShimBuildResult:
    """Verified metadata produced by `build_ewf_shim()`."""

    output_path: str
    sha256: str
    file_mode: int
    dt_needed: tuple[str, ...]
    exported_symbols: tuple[str, ...]
    has_full_relro: bool
    has_nx_stack: bool
    libewf_so_path: str
    libewf_dt_needed: tuple[str, ...]
    libewf_declares_libbfio: bool
    compiler_cmd: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "output_path": self.output_path,
            "sha256": self.sha256,
            "file_mode": oct(self.file_mode),
            "dt_needed": list(self.dt_needed),
            "exported_symbols": list(self.exported_symbols),
            "has_full_relro": self.has_full_relro,
            "has_nx_stack": self.has_nx_stack,
            "libewf_so_path": self.libewf_so_path,
            "libewf_dt_needed": list(self.libewf_dt_needed),
            "libewf_declares_libbfio": self.libewf_declares_libbfio,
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


def parse_readelf_program_headers_security(readelf_lw_output: str) -> tuple[bool, bool]:
    """Parse `readelf -lW` output and return `(has_gnu_relro, has_nx_gnu_stack)`."""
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
        if seg_type == "GNU_RELRO":
            has_gnu_relro = True
        elif seg_type == "GNU_STACK":
            has_gnu_stack = True
            # readelf -lW format:
            # GNU_STACK 0x000000 0x... 0x... 0x000000 0x000000 RW 0x10
            # Flags token is the penultimate token (R, RW, RWE, etc.).
            if len(tokens) >= 2:
                flags_token = tokens[-2]
                stack_is_nx = ("E" not in flags_token) and ("R" in flags_token)
    return has_gnu_relro, (has_gnu_stack and stack_is_nx)


def parse_nm_defined_dynamic_symbols(nm_output: str) -> frozenset[str]:
    """Parse `nm -D --defined-only` output into defined dynamic symbol names."""
    symbols: set[str] = set()
    for raw_line in nm_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        # Standard nm format: "<addr> <type> <name>" (3 tokens); handle version suffix if any.
        if len(parts) < 3:
            raise EwfShimBuildError(f"Unexpected nm -D output line: {raw_line!r}")
        sym_name = parts[2].split("@@", 1)[0].split("@", 1)[0]
        symbols.add(sym_name)
    return frozenset(symbols)


def validate_shim_elf_metadata(
    *,
    dt_needed: Sequence[str],
    exported_symbols: frozenset[str],
    has_gnu_relro: bool,
    has_bind_now: bool,
    has_nx_stack: bool,
) -> None:
    """Enforce all Phase 4a Revision 4 build-time ELF security gates."""
    needed_set = frozenset(dt_needed)
    for lib in dt_needed:
        if any(lib == pref or lib.startswith(pref + ".") for pref in FORBIDDEN_SHIM_NEEDED_PREFIXES):
            raise EwfShimBuildError(
                f"Forbidden direct DT_NEEDED library linked into shim: {lib!r} "
                f"(all DT_NEEDED: {list(dt_needed)})"
            )
    if needed_set != ALLOWED_DIRECT_DT_NEEDED:
        raise EwfShimBuildError(
            f"Shim DT_NEEDED mismatch: expected strictly {sorted(ALLOWED_DIRECT_DT_NEEDED)}, "
            f"got {sorted(needed_set)}"
        )

    if exported_symbols != EXPECTED_EXPORTED_SYMBOLS:
        extra = sorted(exported_symbols - EXPECTED_EXPORTED_SYMBOLS)
        missing = sorted(EXPECTED_EXPORTED_SYMBOLS - exported_symbols)
        raise EwfShimBuildError(
            f"Shim exported symbol allowlist violation: extra={extra}, missing={missing}"
        )

    if not (has_gnu_relro and has_bind_now):
        raise EwfShimBuildError(
            f"Shim missing Full RELRO hardening: GNU_RELRO={has_gnu_relro}, BIND_NOW={has_bind_now}"
        )

    if not has_nx_stack:
        raise EwfShimBuildError("Shim missing non-executable GNU_STACK (NX) hardening")


def libewf_needed_declares_libbfio(libewf_dt_needed: Sequence[str]) -> bool:
    """Return True iff `libewf.so.2`'s own `DT_NEEDED` declares `libbfio.so*`."""
    return any(lib == "libbfio.so" or lib.startswith("libbfio.so.") for lib in libewf_dt_needed)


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
        raise EwfShimBuildError(f"Failed to execute {desc} ({cmd[0]}): {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise EwfShimBuildError(
            f"{desc} failed with exit code {proc.returncode}: {detail}"
        )
    return proc.stdout


def _resolve_libewf_so_path(compiled_so: Path, *, ldd: str = "ldd") -> Path:
    ldd_out = _run_tool([ldd, str(compiled_so)], desc="ldd libewf resolution")
    match = _LDD_LIBEWF_RE.search(ldd_out)
    if match:
        candidate = Path(match.group(1))
        if candidate.is_file():
            return candidate
    fallback = Path("/usr/lib/x86_64-linux-gnu/libewf.so.2")
    if fallback.is_file():
        return fallback
    raise EwfShimBuildError(
        f"Unable to locate resolved libewf.so.2 from ldd output:\n{ldd_out}"
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_compiled_shim(
    so_path: Path,
    *,
    readelf: str = "readelf",
    nm: str = "nm",
    ldd: str = "ldd",
) -> tuple[tuple[str, ...], tuple[str, ...], bool, bool, str, tuple[str, ...], bool]:
    """Run `readelf -d`, `nm -D --defined-only`, `readelf -lW`, and `libewf.so.2` inspection."""
    readelf_d = _run_tool([readelf, "-d", str(so_path)], desc="readelf -d")
    dt_needed = parse_readelf_needed(readelf_d)
    has_bind_now = parse_readelf_has_bind_now(readelf_d)

    readelf_lw = _run_tool([readelf, "-lW", str(so_path)], desc="readelf -lW")
    has_gnu_relro, has_nx_stack = parse_readelf_program_headers_security(readelf_lw)

    nm_out = _run_tool([nm, "-D", "--defined-only", str(so_path)], desc="nm -D --defined-only")
    exported_symbols = parse_nm_defined_dynamic_symbols(nm_out)

    validate_shim_elf_metadata(
        dt_needed=dt_needed,
        exported_symbols=exported_symbols,
        has_gnu_relro=has_gnu_relro,
        has_bind_now=has_bind_now,
        has_nx_stack=has_nx_stack,
    )

    libewf_path = _resolve_libewf_so_path(so_path, ldd=ldd)
    libewf_readelf_d = _run_tool([readelf, "-d", str(libewf_path)], desc="readelf -d libewf.so.2")
    libewf_needed = parse_readelf_needed(libewf_readelf_d)
    declares_bfio = libewf_needed_declares_libbfio(libewf_needed)

    return (
        dt_needed,
        tuple(sorted(exported_symbols)),
        bool(has_gnu_relro and has_bind_now),
        has_nx_stack,
        str(libewf_path),
        libewf_needed,
        declares_bfio,
    )


def default_source_path() -> Path:
    """Return the path to `_ewf_shim.c` adjacent to this module."""
    return Path(__file__).resolve().parent / SHIM_SOURCE_FILENAME


def build_ewf_shim(
    output_path: str | os.PathLike[str],
    *,
    source_path: str | os.PathLike[str] | None = None,
    compiler: str = "gcc",
    readelf: str = "readelf",
    nm: str = "nm",
    ldd: str = "ldd",
) -> ShimBuildResult:
    """Compile `_ewf_shim.c`, verify ELF gates, chmod `0o555`, and publish atomically."""
    if sys.platform != "linux":
        raise EwfShimBuildError(
            f"Building libvestara_ewf_shim.so requires Linux (current platform: {sys.platform})"
        )

    for tool_name, binary in (
        ("compiler", compiler),
        ("readelf", readelf),
        ("nm", nm),
        ("ldd", ldd),
    ):
        if shutil.which(binary) is None:
            raise EwfShimBuildError(f"Required build tool {tool_name!r} ({binary!r}) not found in PATH")

    src = Path(source_path) if source_path is not None else default_source_path()
    if not src.is_file():
        raise EwfShimBuildError(f"C shim source file not found: {src}")

    out = Path(output_path)
    if not out.is_absolute():
        raise EwfShimBuildError(f"output_path must be an absolute path: {out}")
    if out.exists() and out.is_dir():
        raise EwfShimBuildError(f"output_path must not be a directory: {out}")

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out.parent / f".{out.name}.build.{os.getpid()}.tmp"

    compiler_cmd: tuple[str, ...] = (
        compiler,
        *HARDENED_GCC_FLAGS,
        str(src),
        "-lewf",
        "-o",
        str(tmp_out),
    )

    try:
        if tmp_out.exists():
            tmp_out.unlink()
        _run_tool(compiler_cmd, desc="gcc compile/link _ewf_shim.c")
        (
            dt_needed,
            exported_symbols,
            has_full_relro,
            has_nx_stack,
            libewf_so_path,
            libewf_dt_needed,
            libewf_declares_libbfio,
        ) = verify_compiled_shim(tmp_out, readelf=readelf, nm=nm, ldd=ldd)

        os.chmod(tmp_out, SHIM_OUTPUT_MODE)
        st = os.stat(tmp_out)
        actual_mode = stat.S_IMODE(st.st_mode)
        if actual_mode & 0o222:
            raise EwfShimBuildError(
                f"Failed to strip write bits from compiled shim (mode={oct(actual_mode)})"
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

    return ShimBuildResult(
        output_path=str(out),
        sha256=digest,
        file_mode=actual_mode,
        dt_needed=dt_needed,
        exported_symbols=exported_symbols,
        has_full_relro=has_full_relro,
        has_nx_stack=has_nx_stack,
        libewf_so_path=libewf_so_path,
        libewf_dt_needed=libewf_dt_needed,
        libewf_declares_libbfio=libewf_declares_libbfio,
        compiler_cmd=compiler_cmd,
    )


def _main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compile and ELF-verify VESTARA OS libewf C11 shim."
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Absolute output path for compiled libvestara_ewf_shim.so.",
    )
    parser.add_argument(
        "--source",
        default=None,
        help="Optional explicit path to _ewf_shim.c.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print build verification metadata as JSON.",
    )
    args = parser.parse_args(argv)
    result = build_ewf_shim(args.output, source_path=args.source)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(
            f"Built {result.output_path} (mode={oct(result.file_mode)}, "
            f"sha256={result.sha256}, dt_needed={list(result.dt_needed)}, "
            f"symbols={len(result.exported_symbols)}, "
            f"libewf_declares_libbfio={result.libewf_declares_libbfio})"
        )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
