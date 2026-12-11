# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit and native Debian 13 integration tests for Phase 4a `libewf` shim & loader."""

from __future__ import annotations

import ctypes
import hashlib
import inspect
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from vestara.evidence._native import build_shim
from vestara.evidence.durability import UnsafeEvidencePathError
from vestara.evidence.ewf_hashing import (
    AcquisitionStreamHasher,
    BadSectorRange,
    READABLE_EXTENTS_V1_DOMAIN,
)
from vestara.evidence import ewf_shim
from vestara.evidence.ewf_shim import (
    EWF_COMPRESSION_FAST,
    EWF_COMPRESSION_NONE,
    EWF_FORMAT_ENCASE6,
    EWF_MEDIA_FLAG_PHYSICAL,
    EWF_MEDIA_TYPE_FIXED,
    Elf64DynamicInfo,
    EwfIsolationError,
    EwfReadError,
    EwfReader,
    EwfShimLoadError,
    EwfWriteError,
    EwfWriter,
    EwfWriterConfig,
    LoadedEwfShim,
    MappedFileEntry,
    UINT32_MAX,
    UINT64_MAX,
    load_ewf_shim,
    parse_elf64_dt_needed_bytes,
    parse_elf64_dynamic_info_bytes,
    parse_elf64_dynamic_info_from_fd,
    parse_proc_maps,
    validate_initial_ewf_role_maps,
    validate_post_load_maps,
    validate_runtime_ewf_maps,
)


def _make_synthetic_elf64_pt_dynamic(
    needed_sonames: list[str],
    *,
    soname: str | None = None,
    include_section_headers: bool = True,
    vaddr_base: int = 0x1000,
    include_pt_dynamic: bool = True,
    include_dt_null: bool = True,
    include_strtab: bool = True,
    include_strsz: bool = True,
    corrupt_needed_offset: int | None = None,
    corrupt_soname_offset: int | None = None,
    corrupt_strtab_vaddr: int | None = None,
    unterminated_dynstr: bool = False,
) -> bytes:
    """Build a valid (or deliberately malformed) ELF64 binary with `PT_LOAD` and `PT_DYNAMIC`.

    Supports both normal ELFs (with section headers) and stripped ELFs
    (`include_section_headers=False`, `e_shoff=0, e_shnum=0`).
    """
    dynstr = bytearray(b"\x00")
    needed_offsets: list[int] = []
    for name in needed_sonames:
        needed_offsets.append(len(dynstr))
        dynstr.extend(name.encode("utf-8"))
        if not unterminated_dynstr:
            dynstr.append(0)
    soname_off: int | None = None
    if soname is not None:
        soname_off = len(dynstr)
        dynstr.extend(soname.encode("utf-8"))
        if not unterminated_dynstr:
            dynstr.append(0)
    if corrupt_needed_offset is not None:
        needed_offsets.append(corrupt_needed_offset)
    if corrupt_soname_offset is not None:
        soname_off = corrupt_soname_offset

    dynstr_size = len(dynstr)
    while len(dynstr) % 8 != 0:
        dynstr.append(0)

    ehdr_size = 64
    phentsize = 56
    phnum = 2 if include_pt_dynamic else 1
    phoff = ehdr_size
    dynstr_file_off = phoff + phnum * phentsize
    dynstr_vaddr = (
        corrupt_strtab_vaddr
        if corrupt_strtab_vaddr is not None
        else (vaddr_base + dynstr_file_off)
    )

    dynamic = bytearray()
    for off in needed_offsets:
        dynamic.extend(struct.pack("<qQ", 1, off))  # DT_NEEDED
    if soname_off is not None:
        dynamic.extend(struct.pack("<qQ", 14, soname_off))  # DT_SONAME
    if include_strtab:
        dynamic.extend(struct.pack("<qQ", 5, dynstr_vaddr))  # DT_STRTAB
    if include_strsz:
        dynamic.extend(struct.pack("<qQ", 10, dynstr_size))  # DT_STRSZ
    if include_dt_null:
        dynamic.extend(struct.pack("<qQ", 0, 0))  # DT_NULL

    dynamic_file_off = dynstr_file_off + len(dynstr)
    load_filesz = dynamic_file_off + len(dynamic)

    if include_section_headers:
        shoff = load_filesz
        shentsize = 64
        shnum = 3
    else:
        shoff = 0
        shentsize = 0
        shnum = 0

    e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), 2, 1, 1]) + bytes(9)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,  # ET_DYN
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0,
        phoff,
        shoff,
        0,
        ehdr_size,
        phentsize,
        phnum,
        shentsize,
        shnum,
        0,
    )

    # PT_LOAD covering [0, load_filesz) mapped at vaddr_base
    ph_load = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        4 | 1,  # PF_R | PF_X
        0,
        vaddr_base,
        vaddr_base,
        load_filesz,
        load_filesz,
        0x1000,
    )
    ph_dyn = (
        struct.pack(
            "<IIQQQQQQ",
            2,  # PT_DYNAMIC
            4 | 2,  # PF_R | PF_W
            dynamic_file_off,
            vaddr_base + dynamic_file_off,
            vaddr_base + dynamic_file_off,
            len(dynamic),
            len(dynamic),
            8,
        )
        if include_pt_dynamic
        else b""
    )

    sh_bytes = b""
    if include_section_headers:
        sh0 = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        sh1 = struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, dynstr_file_off, dynstr_size, 0, 0, 1, 0)
        sh2 = struct.pack("<IIQQQQIIQQ", 0, 6, 0, 0, dynamic_file_off, len(dynamic), 1, 0, 8, 16)
        sh_bytes = sh0 + sh1 + sh2

    return ehdr + ph_load + ph_dyn + bytes(dynstr) + bytes(dynamic) + sh_bytes


def _fake_stat(*, mode: int, uid: int, size: int = 4096) -> os.stat_result:
    return os.stat_result((mode, 100, 1, 1, uid, uid, size, 0, 0, 0))


# ---------------------------------------------------------------------------
# Cross-Platform Unit Tests (Windows + Debian 13)
# ---------------------------------------------------------------------------


class TestBuildShimElfGatesUnit(unittest.TestCase):
    """Cross-platform unit tests for `build_shim.py` ELF verification gates."""

    def test_valid_elf_outputs_pass_all_gates(self) -> None:
        readelf_d = """
 0x0000000000000001 (NEEDED)             Shared library: [libewf.so.2]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x000000000000001e (FLAGS)              BIND_NOW
 0x000000006ffffffb (FLAGS_1)            Flags: NOW
"""
        readelf_lw = """
  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RW  0x10
  GNU_RELRO      0x002d58 0x0000000000003d58 0x0000000000003d58 0x0002a8 0x0002a8 R   0x1
"""
        nm_out = "\n".join(
            f"0000000000001{i:03x} T {sym}"
            for i, sym in enumerate(sorted(build_shim.EXPECTED_EXPORTED_SYMBOLS))
        )

        needed = build_shim.parse_readelf_needed(readelf_d)
        self.assertEqual(needed, ("libewf.so.2", "libc.so.6"))
        bind_now = build_shim.parse_readelf_has_bind_now(readelf_d)
        self.assertTrue(bind_now)
        relro, nx = build_shim.parse_readelf_program_headers_security(readelf_lw)
        self.assertTrue(relro)
        self.assertTrue(nx)
        syms = build_shim.parse_nm_defined_dynamic_symbols(nm_out)
        self.assertEqual(syms, build_shim.EXPECTED_EXPORTED_SYMBOLS)

        build_shim.validate_shim_elf_metadata(
            dt_needed=needed,
            exported_symbols=syms,
            has_gnu_relro=relro,
            has_bind_now=bind_now,
            has_nx_stack=nx,
        )

    def test_rejects_forbidden_needed_extra_symbols_and_missing_hardening(self) -> None:
        valid_syms = build_shim.EXPECTED_EXPORTED_SYMBOLS
        for forbidden in ("libbfio.so.1", "libtsk.so.19", "libvmdk.so.1", "libvhdi.so.1", "libafflib.so.0"):
            with self.assertRaises(build_shim.EwfShimBuildError):
                build_shim.validate_shim_elf_metadata(
                    dt_needed=("libewf.so.2", "libc.so.6", forbidden),
                    exported_symbols=valid_syms,
                    has_gnu_relro=True,
                    has_bind_now=True,
                    has_nx_stack=True,
                )

        # Extra non-allowed DT_NEEDED
        with self.assertRaises(build_shim.EwfShimBuildError):
            build_shim.validate_shim_elf_metadata(
                dt_needed=("libewf.so.2", "libc.so.6", "libz.so.1"),
                exported_symbols=valid_syms,
                has_gnu_relro=True,
                has_bind_now=True,
                has_nx_stack=True,
            )

        # Extra exported symbol
        with self.assertRaises(build_shim.EwfShimBuildError):
            build_shim.validate_shim_elf_metadata(
                dt_needed=("libewf.so.2", "libc.so.6"),
                exported_symbols=valid_syms | {"leaked_helper"},
                has_gnu_relro=True,
                has_bind_now=True,
                has_nx_stack=True,
            )

        # Missing Full RELRO (no BIND_NOW or no GNU_RELRO)
        with self.assertRaises(build_shim.EwfShimBuildError):
            build_shim.validate_shim_elf_metadata(
                dt_needed=("libewf.so.2", "libc.so.6"),
                exported_symbols=valid_syms,
                has_gnu_relro=True,
                has_bind_now=False,
                has_nx_stack=True,
            )

        # Executable stack (RWE)
        relro, nx = build_shim.parse_readelf_program_headers_security(
            "  GNU_STACK 0x0 0x0 0x0 0x0 0x0 RWE 0x10\n  GNU_RELRO 0x0 0x0 0x0 0x0 0x0 R 0x1\n"
        )
        self.assertTrue(relro)
        self.assertFalse(nx)
        with self.assertRaises(build_shim.EwfShimBuildError):
            build_shim.validate_shim_elf_metadata(
                dt_needed=("libewf.so.2", "libc.so.6"),
                exported_symbols=valid_syms,
                has_gnu_relro=relro,
                has_bind_now=True,
                has_nx_stack=nx,
            )

    def test_libewf_declares_libbfio_helper(self) -> None:
        self.assertFalse(build_shim.libewf_needed_declares_libbfio(("libz.so.1", "libc.so.6")))
        self.assertTrue(
            build_shim.libewf_needed_declares_libbfio(("libbfio.so.1", "libz.so.1", "libc.so.6"))
        )


class TestElf64PtDynamicParserAndSonameIsolationUnit(unittest.TestCase):
    """Cross-platform tests for `PT_DYNAMIC` ELF parser (incl. stripped ELFs) & `DT_SONAME` isolation."""

    def test_pt_dynamic_parses_normal_and_stripped_elf_without_section_headers(self) -> None:
        # 1. Normal ELF with section headers
        normal_elf = _make_synthetic_elf64_pt_dynamic(
            ["libz.so.1", "libc.so.6"],
            soname="libewf.so.2",
            include_section_headers=True,
        )
        info_norm = parse_elf64_dynamic_info_bytes(normal_elf)
        self.assertEqual(info_norm.soname, "libewf.so.2")
        self.assertEqual(info_norm.dt_needed, ("libz.so.1", "libc.so.6"))
        self.assertEqual(parse_elf64_dt_needed_bytes(normal_elf), ("libz.so.1", "libc.so.6"))

        # 2. Stripped ELF with section headers completely removed (e_shoff == 0, e_shnum == 0)
        stripped_elf = _make_synthetic_elf64_pt_dynamic(
            ["libbfio.so.1", "libz.so.1", "libc.so.6"],
            soname="libewf.so.2",
            include_section_headers=False,
            vaddr_base=0x20000,
        )
        self.assertEqual(struct.unpack_from("<Q", stripped_elf, 40)[0], 0)  # e_shoff == 0
        self.assertEqual(struct.unpack_from("<H", stripped_elf, 60)[0], 0)  # e_shnum == 0
        info_stripped = parse_elf64_dynamic_info_bytes(stripped_elf)
        self.assertEqual(info_stripped.soname, "libewf.so.2")
        self.assertEqual(info_stripped.dt_needed, ("libbfio.so.1", "libz.so.1", "libc.so.6"))

    def test_pt_dynamic_fails_closed_on_malformed_headers_offsets_and_missing_dynamic(self) -> None:
        # Non-ELF
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(b"NOT_AN_ELF")

        # Missing PT_DYNAMIC
        no_dyn = _make_synthetic_elf64_pt_dynamic(["libc.so.6"], include_pt_dynamic=False)
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(no_dyn)

        # Missing DT_NULL terminator
        no_null = _make_synthetic_elf64_pt_dynamic(["libc.so.6"], include_dt_null=False)
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(no_null)

        # Missing DT_STRTAB / DT_STRSZ
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(
                _make_synthetic_elf64_pt_dynamic(["libc.so.6"], include_strtab=False)
            )
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(
                _make_synthetic_elf64_pt_dynamic(["libc.so.6"], include_strsz=False)
            )

        # Unmapped DT_STRTAB vaddr (outside PT_LOAD)
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(
                _make_synthetic_elf64_pt_dynamic(
                    ["libc.so.6"], corrupt_strtab_vaddr=0xDEADBEEF
                )
            )

        # Invalid DT_NEEDED / DT_SONAME string offsets
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(
                _make_synthetic_elf64_pt_dynamic(["libc.so.6"], corrupt_needed_offset=99999)
            )
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(
                _make_synthetic_elf64_pt_dynamic(["libc.so.6"], corrupt_soname_offset=99999)
            )

        # Unterminated string in DT_STRTAB
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(
                _make_synthetic_elf64_pt_dynamic(["libc.so.6"], unterminated_dynstr=True)
            )

        # Malformed program header offset (e_phoff beyond EOF)
        bad_phoff = bytearray(_make_synthetic_elf64_pt_dynamic(["libc.so.6"]))
        struct.pack_into("<Q", bad_phoff, 32, 0xFFFF0000)
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(bytes(bad_phoff))

    def test_pt_dynamic_rejects_vaddr_offset_mismatch_memsz_mismatch_and_overlapping_loads(self) -> None:
        """Revision 6 P1 regression: reject PT_DYNAMIC file-offset vs PT_LOAD vaddr disagreement."""
        # 1. Dual-table attack: benign PT_DYNAMIC at p_offset, different table at PT_LOAD-mapped p_vaddr
        base = bytearray(
            _make_synthetic_elf64_pt_dynamic(
                ["libc.so.6"], soname="libbenign.so.1", include_section_headers=False, vaddr_base=0x1000
            )
        )
        # Program header 1 (index 1) is PT_DYNAMIC at offset 64 + 56 = 120
        ph_dyn_off = 64 + 56
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", base, ph_dyn_off
        )
        self.assertEqual(p_type, 2)

        # Shift p_vaddr by -16 bytes (still inside PT_LOAD file range, so vaddr resolves to p_offset - 16 != p_offset)
        mismatch_elf = bytearray(base)
        struct.pack_into(
            "<IIQQQQQQ",
            mismatch_elf,
            ph_dyn_off,
            p_type,
            p_flags,
            p_offset,
            p_vaddr - 16,
            p_paddr,
            p_filesz,
            p_memsz,
            p_align,
        )
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(bytes(mismatch_elf))

        # 2. PT_DYNAMIC p_vaddr completely outside PT_LOAD
        unmapped_dyn = bytearray(base)
        struct.pack_into(
            "<IIQQQQQQ",
            unmapped_dyn,
            ph_dyn_off,
            p_type,
            p_flags,
            p_offset,
            0x99990000,
            p_paddr,
            p_filesz,
            p_memsz,
            p_align,
        )
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(bytes(unmapped_dyn))

        # 3. PT_DYNAMIC p_memsz != p_filesz
        bad_memsz = bytearray(base)
        struct.pack_into(
            "<IIQQQQQQ",
            bad_memsz,
            ph_dyn_off,
            p_type,
            p_flags,
            p_offset,
            p_vaddr,
            p_paddr,
            p_filesz,
            p_memsz + 16,
            p_align,
        )
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(bytes(bad_memsz))

        # 4. Overlapping PT_LOAD virtual-address ranges (ambiguous vaddr translation)
        # Rebuild with two overlapping PT_LOAD segments + PT_DYNAMIC
        ehdr_size = 64
        phentsize = 56
        phnum = 3
        phoff = ehdr_size
        dynstr = b"\x00libc.so.6\x00\x00\x00\x00\x00\x00"
        dynstr_off = phoff + phnum * phentsize
        dyn_off = dynstr_off + len(dynstr)
        vaddr_base = 0x1000
        dynamic = (
            struct.pack("<qQ", 1, 1)  # DT_NEEDED
            + struct.pack("<qQ", 5, vaddr_base + dynstr_off)  # DT_STRTAB
            + struct.pack("<qQ", 10, len(dynstr))  # DT_STRSZ
            + struct.pack("<qQ", 0, 0)  # DT_NULL
        )
        total = dyn_off + len(dynamic)
        e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), 2, 1, 1]) + bytes(9)
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            e_ident, 3, 62, 1, 0, phoff, 0, 0, ehdr_size, phentsize, phnum, 0, 0, 0,
        )
        ph_load1 = struct.pack("<IIQQQQQQ", 1, 5, 0, vaddr_base, vaddr_base, total, total, 0x1000)
        ph_load2 = struct.pack(
            "<IIQQQQQQ", 1, 5, 0, vaddr_base + 0x10, vaddr_base + 0x10, total, total, 0x1000
        )
        ph_dyn = struct.pack(
            "<IIQQQQQQ", 2, 6, dyn_off, vaddr_base + dyn_off, vaddr_base + dyn_off, len(dynamic), len(dynamic), 8
        )
        overlapping_elf = ehdr + ph_load1 + ph_load2 + ph_dyn + dynstr + dynamic
        with self.assertRaises(EwfIsolationError):
            parse_elf64_dynamic_info_bytes(overlapping_elf)

    def test_memfd_and_deleted_mappings_never_excluded_regardless_of_perms_and_fail_closed(self) -> None:
        """Revision 6/7 P1 regression: executable, r--p, rw-p memfd & deleted mappings fail closed."""
        cases = (
            ("r-xp memfd", "7f0000001000-7f0000002000 r-xp 00000000 00:01 424242 /memfd:custom_engine (deleted)"),
            ("r--p memfd", "7f0000003000-7f0000004000 r--p 00000000 00:01 424243 /memfd:custom_engine (deleted)"),
            ("rw-p memfd", "7f0000005000-7f0000006000 rw-p 00000000 00:01 424244 /memfd:custom_engine (deleted)"),
            ("r--p deleted", "7f0000007000-7f0000008000 r--p 00000000 08:01 424245 /opt/vendor/custom_engine (deleted)"),
            ("rw-p deleted", "7f0000009000-7f000000a000 rw-p 00000000 08:01 424246 /opt/vendor/custom_engine (deleted)"),
        )
        for label, line in cases:
            with self.subTest(case=label):
                entries = parse_proc_maps(line)
                self.assertEqual(len(entries), 1)
                self.assertTrue(ewf_shim._is_candidate_mapped_elf(entries[0]))
                with self.assertRaises(EwfIsolationError):
                    validate_initial_ewf_role_maps(entries)
                with self.assertRaises(EwfIsolationError):
                    validate_runtime_ewf_maps(entries, allowed_baseline_bfio_inodes=frozenset())

    def test_initial_preload_maps_rejects_pathnames_and_renamed_sonames(self) -> None:
        clean_maps = """
7f0000001000-7f0000002000 r-xp 00000000 08:01 1001 /usr/lib/x86_64-linux-gnu/libc.so.6
7f0000003000-7f0000004000 r-xp 00000000 08:01 1002 /usr/lib/x86_64-linux-gnu/libz.so.1
"""
        clean_stub = lambda _e: Elf64DynamicInfo(soname="libc.so.6", dt_needed=())
        validate_initial_ewf_role_maps(parse_proc_maps(clean_maps), elf_info_fn=clean_stub)

        # 1. Pathname-based rejections
        contaminated_cases = [
            "7f01-7f02 r-xp 0 08:01 2001 /usr/lib/x86_64-linux-gnu/libewf.so.2",
            "7f01-7f02 r-xp 0 08:01 2002 /usr/lib/x86_64-linux-gnu/libbfio.so.1",
            (
                "7f01-7f02 r-xp 0 08:01 2001 /usr/lib/x86_64-linux-gnu/libewf.so.2\n"
                "7f03-7f04 r-xp 0 08:01 2002 /usr/lib/x86_64-linux-gnu/libbfio.so.1"
            ),
            "7f01-7f02 r-xp 0 08:01 2003 /usr/lib/x86_64-linux-gnu/libtsk.so.19",
            "7f01-7f02 r-xp 0 08:01 2004 /usr/lib/x86_64-linux-gnu/libvmdk.so.1",
            "7f01-7f02 r-xp 0 08:01 2005 /usr/lib/x86_64-linux-gnu/libvhdi.so.1",
            "7f01-7f02 r-xp 0 08:01 2006 /usr/lib/x86_64-linux-gnu/libafflib.so.0",
        ]
        for bad_maps in contaminated_cases:
            with self.assertRaises(EwfIsolationError):
                validate_initial_ewf_role_maps(
                    parse_proc_maps(bad_maps),
                    elf_info_fn=lambda _e: Elf64DynamicInfo(soname=None, dt_needed=()),
                )

        # 2. Adversarial renamed-library DT_SONAME rejections (benign path /opt/vendor/custom_engine.so)
        renamed_entry = parse_proc_maps(
            "7f01-7f02 r-xp 0 08:01 3001 /opt/vendor/custom_engine.so"
        )
        for disguised_soname in (
            "libtsk.so.19",
            "libvmdk.so.1",
            "libvhdi.so.1",
            "libafflib.so.0",
            "libbfio.so.1",
            "libewf.so.2",
        ):
            with self.assertRaises(EwfIsolationError, msg=f"Should reject SONAME {disguised_soname}"):
                validate_initial_ewf_role_maps(
                    renamed_entry,
                    elf_info_fn=lambda _e, s=disguised_soname: Elf64DynamicInfo(
                        soname=s, dt_needed=("libc.so.6",)
                    ),
                )

    def test_post_load_and_runtime_soname_and_libbfio_classification(self) -> None:
        base_entries = parse_proc_maps(
            """
7f10-7f11 r-xp 0 08:01 5555 /usr/lib/vestara/libvestara_ewf_shim.so (deleted)
7f20-7f21 r-xp 0 08:01 6666 /usr/lib/x86_64-linux-gnu/libewf.so.2
"""
        )
        shim_known = {
            (8, 1, 5555): Elf64DynamicInfo(soname=None, dt_needed=("libewf.so.2", "libc.so.6"))
        }

        def _info_no_bfio(entry: MappedFileEntry) -> Elf64DynamicInfo | None:
            if entry.identity == (8, 1, 6666):
                return Elf64DynamicInfo(soname="libewf.so.2", dt_needed=("libz.so.1", "libc.so.6"))
            if entry.identity == (8, 1, 7777):
                return Elf64DynamicInfo(soname="libbfio.so.1", dt_needed=("libc.so.6",))
            if entry.identity == (8, 1, 8888):
                return Elf64DynamicInfo(soname="libbfio.so.1", dt_needed=("libc.so.6",))
            if entry.identity == (8, 1, 9991):
                return Elf64DynamicInfo(soname="libtsk.so.19", dt_needed=("libc.so.6",))
            return Elf64DynamicInfo(soname=None, dt_needed=())

        def _info_with_bfio(entry: MappedFileEntry) -> Elf64DynamicInfo | None:
            if entry.identity == (8, 1, 6666):
                return Elf64DynamicInfo(
                    soname="libewf.so.2", dt_needed=("libbfio.so.1", "libz.so.1", "libc.so.6")
                )
            return _info_no_bfio(entry)

        # Debian 13 case: libewf_declares_libbfio == False, no libbfio -> OK
        declares, baseline = validate_post_load_maps(
            base_entries,
            shim_dev_major=8,
            shim_dev_minor=1,
            shim_inode=5555,
            elf_info_fn=_info_no_bfio,
            known_elf_info=shim_known,
        )
        self.assertFalse(declares)
        self.assertEqual(baseline, frozenset())

        # Wrong shim inode -> fail closed
        with self.assertRaises(EwfShimLoadError):
            validate_post_load_maps(
                base_entries,
                shim_dev_major=8,
                shim_dev_minor=1,
                shim_inode=9999,
                elf_info_fn=_info_no_bfio,
                known_elf_info=shim_known,
            )

        # Renamed libbfio (/opt/vendor/benign_io.so with DT_SONAME=libbfio.so.1) rejected when undeclared
        entries_with_renamed_bfio = base_entries + (
            MappedFileEntry(8, 1, 7777, "/opt/vendor/benign_io.so", perms="r-xp"),
        )
        with self.assertRaises(EwfIsolationError):
            validate_post_load_maps(
                entries_with_renamed_bfio,
                shim_dev_major=8,
                shim_dev_minor=1,
                shim_inode=5555,
                elf_info_fn=_info_no_bfio,
                known_elf_info=shim_known,
            )

        # Alternate libewf declaring libbfio in PT_DYNAMIC -> baseline recorded
        declares_t, baseline_t = validate_post_load_maps(
            entries_with_renamed_bfio,
            shim_dev_major=8,
            shim_dev_minor=1,
            shim_inode=5555,
            elf_info_fn=_info_with_bfio,
            known_elf_info=shim_known,
        )
        self.assertTrue(declares_t)
        self.assertEqual(baseline_t, frozenset({(8, 1, 7777)}))

        # Runtime check allows exact baseline libbfio inode
        validate_runtime_ewf_maps(
            entries_with_renamed_bfio,
            allowed_baseline_bfio_inodes=baseline_t,
            elf_info_fn=_info_with_bfio,
            known_elf_info=shim_known,
        )

        # Runtime check rejects additional renamed non-baseline libbfio inode
        extra_bfio = entries_with_renamed_bfio + (
            MappedFileEntry(8, 1, 8888, "/opt/other/sneaky_io.so", perms="r-xp"),
        )
        with self.assertRaises(EwfIsolationError):
            validate_runtime_ewf_maps(
                extra_bfio,
                allowed_baseline_bfio_inodes=baseline_t,
                elf_info_fn=_info_with_bfio,
                known_elf_info=shim_known,
            )

        # Runtime check rejects renamed SleuthKit library (/opt/vendor/custom_engine.so -> DT_SONAME=libtsk.so.19)
        with_renamed_tsk = entries_with_renamed_bfio + (
            MappedFileEntry(8, 1, 9991, "/opt/vendor/custom_engine.so", perms="r-xp"),
        )
        with self.assertRaises(EwfIsolationError):
            validate_runtime_ewf_maps(
                with_renamed_tsk,
                allowed_baseline_bfio_inodes=baseline_t,
                elf_info_fn=_info_with_bfio,
                known_elf_info=shim_known,
            )


class TestPathTraversalOwnershipBoundsAndPoisoningUnit(unittest.TestCase):
    """Cross-platform tests for path, ownership, no UID override, ABI bounds, and writer poisoning."""

    def test_load_ewf_shim_has_no_injectable_euid_override_parameter(self) -> None:
        """P1 regression: load_ewf_shim() must not accept any caller-supplied UID callback."""
        params = set(inspect.signature(load_ewf_shim).parameters.keys())
        self.assertNotIn("_geteuid_fn", params)
        self.assertEqual(
            params,
            {"shim_path", "expected_sha256", "_allow_unprivileged_test_owner", "_pre_dlopen_hook"},
        )
        with self.assertRaises(TypeError):
            load_ewf_shim(  # type: ignore[call-arg]
                "/usr/lib/vestara/libvestara_ewf_shim.so",
                _allow_unprivileged_test_owner=True,
                _geteuid_fn=lambda: 1000,
            )

    def test_decompose_absolute_posix_path(self) -> None:
        dirs, leaf = ewf_shim._decompose_absolute_posix_path(
            "/usr/lib/vestara/libvestara_ewf_shim.so"
        )
        self.assertEqual(dirs, ("usr", "lib", "vestara"))
        self.assertEqual(leaf, "libvestara_ewf_shim.so")

        for bad in (
            "",
            "relative/lib.so",
            "/lib.so",
            "/usr//lib/lib.so",
            "/usr/./lib/lib.so",
            "/usr/../lib/lib.so",
            "/usr/lib/lib.so/",
            "/usr/lib/lib\x00.so",
            "/usr\\lib\\lib.so",
        ):
            with self.assertRaises(UnsafeEvidencePathError, msg=f"Should reject {bad!r}"):
                ewf_shim._decompose_absolute_posix_path(bad)

    def test_trusted_owner_and_write_bit_policy_matrix(self) -> None:
        ewf_shim._validate_directory_stat(
            _fake_stat(mode=stat.S_IFDIR | 0o755, uid=0),
            label="/usr/lib/vestara",
            is_root=False,
            is_parent=True,
            allow_unprivileged_test_owner=False,
            euid=0,
        )
        ewf_shim._validate_so_stat(
            _fake_stat(mode=stat.S_IFREG | 0o555, uid=0),
            label="/usr/lib/vestara/lib.so",
            allow_unprivileged_test_owner=False,
            euid=0,
        )

        for bad_dir in (
            _fake_stat(mode=stat.S_IFDIR | 0o755, uid=1000),
            _fake_stat(mode=stat.S_IFDIR | stat.S_ISVTX | 0o777, uid=0),
            _fake_stat(mode=stat.S_IFDIR | 0o775, uid=0),
            _fake_stat(mode=stat.S_IFDIR | 0o777, uid=0),
        ):
            with self.assertRaises(EwfShimLoadError):
                ewf_shim._validate_directory_stat(
                    bad_dir,
                    label="/opt/bad",
                    is_root=False,
                    is_parent=True,
                    allow_unprivileged_test_owner=False,
                    euid=1000,
                )

        for bad_mode in (0o755, 0o644, 0o575, 0o557, 0o777):
            with self.assertRaises(EwfShimLoadError):
                ewf_shim._validate_so_stat(
                    _fake_stat(mode=stat.S_IFREG | bad_mode, uid=0),
                    label="/usr/lib/lib.so",
                    allow_unprivileged_test_owner=False,
                    euid=0,
                )
            with self.assertRaises(EwfShimLoadError):
                ewf_shim._validate_so_stat(
                    _fake_stat(mode=stat.S_IFREG | bad_mode, uid=1000),
                    label="/tmp/test/lib.so",
                    allow_unprivileged_test_owner=True,
                    euid=1000,
                )

        # Test-only mode: allows root sticky /tmp strictly ABOVE parent_dir,
        # rejects sticky /tmp AS parent_dir, rejects third-party UID everywhere.
        ewf_shim._validate_directory_stat(
            _fake_stat(mode=stat.S_IFDIR | stat.S_ISVTX | 0o777, uid=0),
            label="/tmp",
            is_root=False,
            is_parent=False,
            allow_unprivileged_test_owner=True,
            euid=1000,
        )
        with self.assertRaises(EwfShimLoadError):
            ewf_shim._validate_directory_stat(
                _fake_stat(mode=stat.S_IFDIR | stat.S_ISVTX | 0o777, uid=0),
                label="/tmp",
                is_root=False,
                is_parent=True,
                allow_unprivileged_test_owner=True,
                euid=1000,
            )
        for is_parent in (False, True):
            with self.assertRaises(EwfShimLoadError):
                ewf_shim._validate_directory_stat(
                    _fake_stat(mode=stat.S_IFDIR | 0o755, uid=2000),
                    label="/tmp/other",
                    is_root=False,
                    is_parent=is_parent,
                    allow_unprivileged_test_owner=True,
                    euid=1000,
                )
        with self.assertRaises(EwfShimLoadError):
            ewf_shim._validate_so_stat(
                _fake_stat(mode=stat.S_IFREG | 0o555, uid=2000),
                label="/tmp/other/lib.so",
                allow_unprivileged_test_owner=True,
                euid=1000,
            )

    def test_no_environment_variable_can_enable_unprivileged_owner_mode(self) -> None:
        source_text = Path(ewf_shim.__file__).read_text(encoding="utf-8")
        self.assertNotIn("os.environ", source_text)
        self.assertNotIn("os.getenv", source_text)

    def test_writer_config_and_add_acquiry_error_reject_c_abi_wrapping_bounds(self) -> None:
        """P1 regression: reject Python ints above UINT32_MAX / UINT64_MAX that would wrap in ctypes."""
        cfg = EwfWriterConfig(
            base_path="/tmp/case/evidence",
            media_size_bytes=65536,
            case_number="CASE-2026-001",
            examiner_name="Analyst",
        )
        snap = cfg.to_metadata_snapshot()
        self.assertEqual(snap["media_size_bytes"], 65536)
        self.assertEqual(snap["headers"]["case_number"], "CASE-2026-001")

        # media_size_bytes > UINT64_MAX (including wrapping to 512)
        for bad_ms in (513, UINT64_MAX + 1, (1 << 64) + 512):
            with self.assertRaises(EwfWriteError):
                EwfWriterConfig(base_path="/tmp/x", media_size_bytes=bad_ms)

        # max_segment_bytes > UINT64_MAX (including wrapping to 1 MiB)
        for bad_seg in (512, UINT64_MAX + 1, (1 << 64) + 1_048_576):
            with self.assertRaises(EwfWriteError):
                EwfWriterConfig(base_path="/tmp/x", media_size_bytes=512, max_segment_bytes=bad_seg)

        # max_error_ranges > UINT32_MAX (including wrapping to 1)
        for bad_err in (-1, UINT32_MAX + 1, (1 << 32) + 1, (1 << 64) + 1):
            with self.assertRaises(EwfWriteError):
                EwfWriterConfig(base_path="/tmp/x", media_size_bytes=512, max_error_ranges=bad_err)

        # Verify add_acquiry_error rejects wrapping values BEFORE calling native C
        c_called = []

        class _FakeCdll:
            def vestara_ewf_writer_create(self, _cfg, out_ptr, _eb, _es):
                out_ptr._obj.value = 0x1234
                return 0

            def vestara_ewf_writer_add_acquiry_error(self, _h, start, count, _eb, _es):
                c_called.append((start.value, count.value))
                return 0

            def vestara_ewf_writer_abort_and_free(self, handle_ptr):
                handle_ptr._obj.value = None

        fake_shim = LoadedEwfShim(
            cdll=_FakeCdll(),  # type: ignore[arg-type]
            st_dev=1,
            st_ino=1,
            libewf_version="20140816",
            libewf_declares_libbfio=False,
            allowed_baseline_bfio_inodes=frozenset(),
        )
        with mock.patch.object(ewf_shim, "assert_ewf_runtime_isolation", return_value=None):
            with EwfWriter(fake_shim, cfg) as w:
                # 65536 / 512 == 128 sectors total
                wrapping_bad_calls = [
                    (-1, 1),
                    (0, 0),
                    (UINT32_MAX + 1, 1),
                    ((1 << 64) + 1, 1),  # Would wrap to start=1 in c_uint64!
                    ((1 << 64), 1),  # Would wrap to start=0 in c_uint64!
                    (0, UINT32_MAX + 1),
                    (0, (1 << 64) + 1),  # Would wrap to count=1 in c_uint64!
                    (UINT32_MAX, 2),
                    (128, 1),  # Exceeds configured total_sectors=128
                    (120, 9),  # 120 + 9 > 128
                ]
                for s, c in wrapping_bad_calls:
                    with self.assertRaises(EwfWriteError, msg=f"Should reject ({s}, {c})"):
                        w.add_acquiry_error(s, c)
                self.assertEqual(c_called, [], "Invalid/wrapping bounds must never reach C ABI")

                # Valid range succeeds
                w.add_acquiry_error(1, 2)
                self.assertEqual(c_called, [(1, 2)])

    def test_partial_native_write_failure_poisons_and_aborts_writer(self) -> None:
        """P2 regression: any native write error poisons, aborts, and blocks reuse."""
        abort_calls = 0
        write_calls = 0

        class _PartialFailCdll:
            def vestara_ewf_writer_create(self, _cfg, out_ptr, _eb, _es):
                out_ptr._obj.value = 0x5678
                return 0

            def vestara_ewf_writer_write_chunk(self, _h, _buf, _n, err_buf, _es):
                nonlocal write_calls
                write_calls += 1
                if write_calls == 1:
                    return 0
                err_buf.value = b"simulated partial write I/O error"
                return -1

            def vestara_ewf_writer_abort_and_free(self, handle_ptr):
                nonlocal abort_calls
                abort_calls += 1
                handle_ptr._obj.value = None

        fake_shim = LoadedEwfShim(
            cdll=_PartialFailCdll(),  # type: ignore[arg-type]
            st_dev=1,
            st_ino=2,
            libewf_version="20140816",
            libewf_declares_libbfio=False,
            allowed_baseline_bfio_inodes=frozenset(),
        )
        cfg = EwfWriterConfig(base_path="/tmp/case/ev", media_size_bytes=8192)
        with mock.patch.object(ewf_shim, "assert_ewf_runtime_isolation", return_value=None):
            w = EwfWriter(fake_shim, cfg)
            w.write_chunk(b"\xAA" * 4096)
            self.assertEqual(w.bytes_written, 4096)
            self.assertFalse(w.is_poisoned)

            with self.assertRaises(EwfWriteError):
                w.write_chunk(b"\xBB" * 4096)

            self.assertTrue(w.is_poisoned)
            self.assertTrue(w.is_closed)
            self.assertEqual(abort_calls, 1)

            # Subsequent operations MUST fail closed without calling C again
            with self.assertRaises(EwfWriteError):
                w.write_chunk(b"\xCC" * 512)
            with self.assertRaises(EwfWriteError):
                w.add_acquiry_error(0, 1)
            with self.assertRaises(EwfWriteError):
                w.finalize_and_close("0" * 32, "0" * 40)
            self.assertEqual(write_calls, 2)


# ---------------------------------------------------------------------------
# Native Linux / Debian 13 Integration Tests (0 skips on Debian 13)
# ---------------------------------------------------------------------------


def _run_py_subprocess(code: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    src_root = str(Path(ewf_shim.__file__).resolve().parents[2])
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}:{existing}" if existing else src_root
    return subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _compile_dummy_so(out_path: Path, *, soname: str, extra_flags: tuple[str, ...] = ()) -> None:
    src = out_path.with_suffix(".c")
    src.write_text("int vestara_dummy_fn(void) { return 42; }\n", encoding="utf-8")
    cmd = [
        "gcc",
        "-shared",
        "-fPIC",
        f"-Wl,-soname,{soname}",
        str(src),
        *extra_flags,
        "-o",
        str(out_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"gcc failed building dummy .so: {proc.stderr}")
    os.chmod(out_path, 0o555)


@unittest.skipUnless(sys.platform == "linux", "Native C11/ELF/libewf shim tests require Linux")
class TestLinuxNativeBuildLoaderAndIsolation(unittest.TestCase):
    """Native Debian 13 tests for hardened build, traversal, ownership, TOCTOU, SONAME, and UI-3."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="vestara_p4a_loader_")
        cls._base = Path(cls._tmpdir.name)
        os.chmod(cls._base, 0o755)
        cls._so_dir = cls._base / "shim_bin"
        cls._so_dir.mkdir(mode=0o755)
        os.chmod(cls._so_dir, 0o755)
        cls._so_path = cls._so_dir / build_shim.DEFAULT_SHIM_SO_NAME
        cls._build_res = build_shim.build_ewf_shim(cls._so_path)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def test_build_gate_produces_0o555_full_relro_nx_7_symbols_and_clean_dt_needed(self) -> None:
        res = self._build_res
        self.assertEqual(res.file_mode, 0o555)
        self.assertEqual(set(res.dt_needed), {"libewf.so.2", "libc.so.6"})
        self.assertEqual(set(res.exported_symbols), build_shim.EXPECTED_EXPORTED_SYMBOLS)
        self.assertTrue(res.has_full_relro)
        self.assertTrue(res.has_nx_stack)
        self.assertFalse(res.libewf_declares_libbfio)
        self.assertEqual(len(res.sha256), 64)

    def test_stripped_real_elf64_without_section_headers_parses_soname_and_needed(self) -> None:
        """P1 regression: real GCC shared object with section headers removed still parses via PT_DYNAMIC."""
        d = self._base / "stripped_so"
        d.mkdir(exist_ok=True)
        orig_so = d / "orig.so"
        _compile_dummy_so(orig_so, soname="libvestara_stripped.so.1", extra_flags=("-Wl,--no-as-needed", "-lz"))

        # Strip section headers completely (zero e_shoff/e_shentsize/e_shnum/e_shstrndx & truncate)
        raw = bytearray(orig_so.read_bytes())
        e_shoff = struct.unpack_from("<Q", raw, 40)[0]
        self.assertGreater(e_shoff, 0)
        struct.pack_into("<Q", raw, 40, 0)  # e_shoff = 0
        struct.pack_into("<HHH", raw, 58, 0, 0, 0)  # e_shentsize=0, e_shnum=0, e_shstrndx=0
        stripped_so = d / "stripped_no_shdr.so"
        stripped_so.write_bytes(bytes(raw[:e_shoff]))
        os.chmod(stripped_so, 0o555)

        fd = os.open(stripped_so, os.O_RDONLY | os.O_CLOEXEC)
        try:
            info = parse_elf64_dynamic_info_from_fd(fd)
        finally:
            os.close(fd)
        self.assertEqual(info.soname, "libvestara_stripped.so.1")
        self.assertIn("libz.so.1", info.dt_needed)

        # Revision 6 P1 native regression: mutate PT_DYNAMIC p_vaddr so it disagrees with p_offset
        mutated = bytearray(stripped_so.read_bytes())
        e_phoff = struct.unpack_from("<Q", mutated, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", mutated, 54)
        patched_dyn = False
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
                struct.unpack_from("<IIQQQQQQ", mutated, off)
            )
            if p_type == 2:  # PT_DYNAMIC
                struct.pack_into(
                    "<IIQQQQQQ",
                    mutated,
                    off,
                    p_type,
                    p_flags,
                    p_offset,
                    p_vaddr - 16,
                    p_paddr,
                    p_filesz,
                    p_memsz,
                    p_align,
                )
                patched_dyn = True
                break
        self.assertTrue(patched_dyn)
        bad_dyn_so = d / "bad_dyn_vaddr.so"
        bad_dyn_so.write_bytes(bytes(mutated))
        os.chmod(bad_dyn_so, 0o555)
        fd2 = os.open(bad_dyn_so, os.O_RDONLY | os.O_CLOEXEC)
        try:
            with self.assertRaises(EwfIsolationError):
                parse_elf64_dynamic_info_from_fd(fd2)
        finally:
            os.close(fd2)

    def test_memfd_backed_renamed_forbidden_soname_rejected_at_initial_audit_and_runtime(self) -> None:
        """Revision 6 P1 regression: renamed forbidden SONAME loaded from memfd fails closed."""
        d = self._base / "memfd_soname"
        d.mkdir(exist_ok=True)
        tsk_so = d / "tmp_tsk.so"
        bfio_so = d / "tmp_bfio.so"
        _compile_dummy_so(tsk_so, soname="libtsk.so.19")
        _compile_dummy_so(bfio_so, soname="libbfio.so.1")
        tsk_bytes = tsk_so.read_bytes()
        bfio_bytes = bfio_so.read_bytes()
        # Remove on-disk copies so the library exists ONLY in memfd
        tsk_so.unlink()
        bfio_so.unlink()
        tsk_hex = tsk_bytes.hex()
        bfio_hex = bfio_bytes.hex()

        # 1. Pre-existing memfd-loaded libtsk.so.19 under benign memfd name "custom_engine"
        code_pre_memfd = f"""
import ctypes, os
from vestara.evidence.ewf_shim import (
    load_ewf_shim,
    assert_ewf_runtime_isolation,
    EwfIsolationError,
    is_ewf_role_initialized,
)

mfd = os.memfd_create("custom_engine")
os.write(mfd, bytes.fromhex({tsk_hex!r}))
ctypes.CDLL(f"/proc/self/fd/{{mfd}}")
os.close(mfd)

with open("/proc/self/maps", "r", encoding="utf-8") as fh:
    maps_text = fh.read()
assert "/memfd:custom_engine" in maps_text, maps_text

try:
    load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True)
    raise AssertionError("Expected initial EWF-role check to reject memfd-loaded libtsk.so.19")
except EwfIsolationError:
    pass
assert is_ewf_role_initialized() is False

try:
    assert_ewf_runtime_isolation()
    raise AssertionError("Expected runtime isolation check to reject memfd-loaded libtsk.so.19")
except EwfIsolationError:
    pass
print("MEMFD_INITIAL_AND_RUNTIME_BLOCKED_OK")
"""
        proc1 = _run_py_subprocess(code_pre_memfd)
        self.assertEqual(proc1.returncode, 0, f"stdout={proc1.stdout}\nstderr={proc1.stderr}")
        self.assertIn("MEMFD_INITIAL_AND_RUNTIME_BLOCKED_OK", proc1.stdout)

        # 2. Post-init audit hook blocks ctypes.CDLL("/proc/self/fd/<mfd>") for memfd libtsk & libbfio
        code_audit_memfd = f"""
import ctypes, os
from vestara.evidence.ewf_shim import load_ewf_shim, EwfIsolationError

load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True)
for name, payload_hex in (("custom_engine", {tsk_hex!r}), ("benign_io", {bfio_hex!r})):
    mfd = os.memfd_create(name)
    try:
        os.write(mfd, bytes.fromhex(payload_hex))
        try:
            ctypes.CDLL(f"/proc/self/fd/{{mfd}}")
            raise AssertionError(f"Expected audit hook to block memfd {{name}}")
        except EwfIsolationError:
            pass
    finally:
        os.close(mfd)
print("MEMFD_AUDIT_HOOK_BLOCKED_OK")
"""
        proc2 = _run_py_subprocess(code_audit_memfd)
        self.assertEqual(proc2.returncode, 0, f"stdout={proc2.stdout}\nstderr={proc2.stderr}")
        self.assertIn("MEMFD_AUDIT_HOOK_BLOCKED_OK", proc2.stdout)

        # 3. Live Linux non-executable r--p memfd, rw-p memfd, and r--p deleted mapping named custom_engine
        code_nonexec_maps = f"""
import mmap, os, tempfile
from pathlib import Path
from vestara.evidence.ewf_shim import (
    load_ewf_shim,
    assert_ewf_runtime_isolation,
    EwfIsolationError,
)

# Case A: r--p memfd named custom_engine
mfd_ro = os.memfd_create("custom_engine")
os.write(mfd_ro, b"\\x7fELF" + b"\\x00" * 4092)
mm_ro = mmap.mmap(mfd_ro, 4096, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ)
os.close(mfd_ro)
try:
    for fn in (
        lambda: load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True),
        assert_ewf_runtime_isolation,
    ):
        try:
            fn()
            raise AssertionError("Expected r--p memfd custom_engine to fail closed")
        except EwfIsolationError:
            pass
finally:
    mm_ro.close()

# Case B: rw-p memfd named custom_engine
mfd_rw = os.memfd_create("custom_engine")
os.write(mfd_rw, b"\\x7fELF" + b"\\x00" * 4092)
mm_rw = mmap.mmap(mfd_rw, 4096, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
os.close(mfd_rw)
try:
    for fn in (
        lambda: load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True),
        assert_ewf_runtime_isolation,
    ):
        try:
            fn()
            raise AssertionError("Expected rw-p memfd custom_engine to fail closed")
        except EwfIsolationError:
            pass
finally:
    mm_rw.close()

# Case C: non-executable deleted file mapping named custom_engine
with tempfile.TemporaryDirectory(prefix="vestara_del_map_") as td:
    p = Path(td) / "custom_engine"
    p.write_bytes(b"\\x7fELF" + b"\\x00" * 4092)
    fd = os.open(p, os.O_RDONLY)
    mm_del = mmap.mmap(fd, 4096, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ)
    os.close(fd)
    p.unlink()
    try:
        for fn in (
            lambda: load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True),
            assert_ewf_runtime_isolation,
        ):
            try:
                fn()
                raise AssertionError("Expected non-executable deleted custom_engine to fail closed")
            except EwfIsolationError:
                pass
    finally:
        mm_del.close()

print("NONEXEC_MEMFD_AND_DELETED_BLOCKED_OK")
"""
        proc3 = _run_py_subprocess(code_nonexec_maps)
        self.assertEqual(proc3.returncode, 0, f"stdout={proc3.stdout}\nstderr={proc3.stderr}")
        self.assertIn("NONEXEC_MEMFD_AND_DELETED_BLOCKED_OK", proc3.stdout)

    def test_intermediate_component_symlink_and_leaf_symlink_rejected(self) -> None:
        real_parent = self._base / "real_parent"
        sub = real_parent / "sub"
        sub.mkdir(parents=True, exist_ok=True)
        os.chmod(real_parent, 0o755)
        os.chmod(sub, 0o755)
        target_so = sub / "libvestara_ewf_shim.so"
        shutil.copy2(self._so_path, target_so)
        os.chmod(target_so, 0o555)

        sym_parent = self._base / "sym_parent"
        if not sym_parent.exists() and not sym_parent.is_symlink():
            os.symlink(real_parent, sym_parent)

        via_intermediate_symlink = sym_parent / "sub" / "libvestara_ewf_shim.so"
        with self.assertRaises(UnsafeEvidencePathError):
            load_ewf_shim(via_intermediate_symlink, _allow_unprivileged_test_owner=True)

        leaf_sym = sub / "leaf_link.so"
        if not leaf_sym.exists() and not leaf_sym.is_symlink():
            os.symlink(target_so, leaf_sym)
        with self.assertRaises(UnsafeEvidencePathError):
            load_ewf_shim(leaf_sym, _allow_unprivileged_test_owner=True)

    def test_production_default_rejects_non_root_and_real_geteuid0_refuses_test_flag(self) -> None:
        # Production default (_allow_unprivileged_test_owner=False) MUST reject /tmp & user-owned shim
        with self.assertRaises(EwfShimLoadError):
            load_ewf_shim(self._so_path)

        # Simulate root via os.geteuid patch (no injectable parameter on load_ewf_shim!)
        with mock.patch.object(os, "geteuid", return_value=0):
            with self.assertRaises(EwfShimLoadError):
                load_ewf_shim(self._so_path, _allow_unprivileged_test_owner=True)

    def test_write_bits_on_parent_dir_and_so_non_elf_and_sha256_mismatch_rejected(self) -> None:
        for bad_dir_mode in (0o775, 0o777):
            d = self._base / f"bad_dir_{bad_dir_mode:o}"
            d.mkdir(exist_ok=True)
            so_copy = d / "libvestara_ewf_shim.so"
            shutil.copy2(self._so_path, so_copy)
            os.chmod(so_copy, 0o555)
            os.chmod(d, bad_dir_mode)
            try:
                with self.assertRaises(EwfShimLoadError):
                    load_ewf_shim(so_copy, _allow_unprivileged_test_owner=True)
            finally:
                os.chmod(d, 0o755)

        for bad_so_mode in (0o755, 0o575, 0o557, 0o644):
            d = self._base / f"bad_so_{bad_so_mode:o}"
            d.mkdir(exist_ok=True)
            os.chmod(d, 0o755)
            so_copy = d / "libvestara_ewf_shim.so"
            shutil.copy2(self._so_path, so_copy)
            os.chmod(so_copy, bad_so_mode)
            try:
                with self.assertRaises(EwfShimLoadError):
                    load_ewf_shim(so_copy, _allow_unprivileged_test_owner=True)
            finally:
                os.chmod(so_copy, 0o644)

        non_elf_dir = self._base / "non_elf"
        non_elf_dir.mkdir(exist_ok=True)
        os.chmod(non_elf_dir, 0o755)
        fake_so = non_elf_dir / "fake.so"
        fake_so.write_bytes(b"NOT_ELF_PAYLOAD_1234")
        os.chmod(fake_so, 0o555)
        with self.assertRaises(EwfShimLoadError):
            load_ewf_shim(fake_so, _allow_unprivileged_test_owner=True)

        with self.assertRaises(EwfShimLoadError):
            load_ewf_shim(
                self._so_path,
                expected_sha256="0" * 64,
                _allow_unprivileged_test_owner=True,
            )

    def test_toctou_post_open_pathname_swap_and_inode_cache_conflict_subprocess(self) -> None:
        """Prove `/proc/self/fd/<so_fd>` binds strictly to the validated inode despite disk swap."""
        with tempfile.TemporaryDirectory(prefix="vestara_p4a_toctou_") as td:
            os.chmod(td, 0o755)
            so_a = Path(td) / "shim_a.so"
            so_b = Path(td) / "shim_b.so"
            shutil.copy2(self._so_path, so_a)
            shutil.copy2(self._so_path, so_b)
            os.chmod(so_a, 0o555)
            os.chmod(so_b, 0o555)
            sha = self._build_res.sha256

            code = f"""
import os
from pathlib import Path
from vestara.evidence.ewf_shim import (
    load_ewf_shim,
    assert_ewf_runtime_isolation,
    EwfShimLoadError,
)

so_a = Path({str(so_a)!r})
so_b = Path({str(so_b)!r})
orig_ino = os.stat(so_a).st_ino

def swap_after_validate(so_fd, so_st):
    assert so_st.st_ino == orig_ino
    os.unlink(so_a)
    so_a.write_bytes(b"POISONED_NON_ELF_REPLACEMENT")
    os.chmod(so_a, 0o555)

loaded = load_ewf_shim(
    so_a,
    expected_sha256={sha!r},
    _allow_unprivileged_test_owner=True,
    _pre_dlopen_hook=swap_after_validate,
)
assert loaded.st_ino == orig_ino
assert loaded.libewf_version == "20140816", loaded.libewf_version
assert loaded.libewf_declares_libbfio is False
assert_ewf_runtime_isolation()

try:
    load_ewf_shim(so_b, _allow_unprivileged_test_owner=True)
    raise AssertionError("Expected second differing inode to be rejected")
except EwfShimLoadError:
    pass
print("TOCTOU_AND_CACHE_OK")
"""
            proc = _run_py_subprocess(code)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertIn("TOCTOU_AND_CACHE_OK", proc.stdout)

    def test_renamed_forbidden_soname_libraries_blocked_at_initial_audit_and_runtime(self) -> None:
        """P1 regression: renamed `.so` with forbidden `DT_SONAME` rejected in initial, audit & runtime checks."""
        d = self._base / "renamed_soname"
        d.mkdir(exist_ok=True)
        renamed_tsk = d / "custom_engine.so"
        renamed_bfio = d / "benign_io.so"
        _compile_dummy_so(renamed_tsk, soname="libtsk.so.19")
        _compile_dummy_so(renamed_bfio, soname="libbfio.so.1")

        # 1. Pre-existing renamed libtsk (custom_engine.so) rejected at initial EWF-role entry
        code_init_tsk = f"""
import ctypes
from vestara.evidence.ewf_shim import (
    load_ewf_shim,
    assert_ewf_runtime_isolation,
    EwfIsolationError,
    is_ewf_role_initialized,
)

ctypes.CDLL({str(renamed_tsk)!r})
try:
    load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True)
    raise AssertionError("Expected EwfIsolationError on renamed libtsk.so.19")
except EwfIsolationError:
    pass
assert is_ewf_role_initialized() is False

# Runtime /proc/self/maps check also detects the renamed DT_SONAME directly
try:
    assert_ewf_runtime_isolation()
    raise AssertionError("Expected runtime isolation to detect renamed libtsk.so.19")
except EwfIsolationError:
    pass
print("RENAMED_TSK_BLOCKED_OK")
"""
        proc1 = _run_py_subprocess(code_init_tsk)
        self.assertEqual(proc1.returncode, 0, f"stdout={proc1.stdout}\nstderr={proc1.stderr}")
        self.assertIn("RENAMED_TSK_BLOCKED_OK", proc1.stdout)

        # 2. Pre-existing renamed libbfio (benign_io.so) rejected at initial EWF-role entry
        code_init_bfio = f"""
import ctypes
from vestara.evidence.ewf_shim import (
    load_ewf_shim,
    EwfIsolationError,
    is_ewf_role_initialized,
)

ctypes.CDLL({str(renamed_bfio)!r})
try:
    load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True)
    raise AssertionError("Expected EwfIsolationError on renamed libbfio.so.1")
except EwfIsolationError:
    pass
assert is_ewf_role_initialized() is False
print("RENAMED_BFIO_BLOCKED_OK")
"""
        proc2 = _run_py_subprocess(code_init_bfio)
        self.assertEqual(proc2.returncode, 0, f"stdout={proc2.stdout}\nstderr={proc2.stderr}")
        self.assertIn("RENAMED_BFIO_BLOCKED_OK", proc2.stdout)

        # 3. After clean shim load, audit hook blocks ctypes.CDLL on renamed custom_engine.so & benign_io.so
        code_audit_renamed = f"""
import ctypes
from vestara.evidence.ewf_shim import load_ewf_shim, EwfIsolationError

load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True)
for disguised in ({str(renamed_tsk)!r}, {str(renamed_bfio)!r}):
    try:
        ctypes.CDLL(disguised)
        raise AssertionError(f"Expected DT_SONAME audit hook to block {{disguised}}")
    except EwfIsolationError:
        pass
print("AUDIT_RENAMED_SONAME_OK")
"""
        proc3 = _run_py_subprocess(code_audit_renamed)
        self.assertEqual(proc3.returncode, 0, f"stdout={proc3.stdout}\nstderr={proc3.stderr}")
        self.assertIn("AUDIT_RENAMED_SONAME_OK", proc3.stdout)

    def test_live_preexisting_libewf_contamination_and_audit_hook_subprocesses(self) -> None:
        code_pre = f"""
import ctypes
from vestara.evidence.ewf_shim import (
    load_ewf_shim,
    EwfIsolationError,
    is_ewf_role_initialized,
)

ctypes.CDLL("libewf.so.2")
try:
    load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True)
    raise AssertionError("Expected EwfIsolationError on pre-existing libewf.so.2")
except EwfIsolationError:
    pass
assert is_ewf_role_initialized() is False
print("PRELOAD_REJECT_OK")
"""
        proc_pre = _run_py_subprocess(code_pre)
        self.assertEqual(proc_pre.returncode, 0, f"stdout={proc_pre.stdout}\nstderr={proc_pre.stderr}")
        self.assertIn("PRELOAD_REJECT_OK", proc_pre.stdout)

        code_audit = f"""
import ctypes
from vestara.evidence.ewf_shim import (
    load_ewf_shim,
    EwfIsolationError,
    is_ewf_role_initialized,
    assert_ewf_runtime_isolation,
)

loaded = load_ewf_shim(
    {str(self._so_path)!r},
    expected_sha256={self._build_res.sha256!r},
    _allow_unprivileged_test_owner=True,
)
assert is_ewf_role_initialized() is True
assert_ewf_runtime_isolation()

loaded2 = load_ewf_shim({str(self._so_path)!r}, _allow_unprivileged_test_owner=True)
assert loaded2 is loaded

for bad_lib in ("libtsk.so.19", "libvmdk.so.1", "libvhdi.so.1", "libafflib.so.0", "libbfio.so.1"):
    try:
        ctypes.CDLL(bad_lib)
        raise AssertionError(f"Expected audit hook to block {{bad_lib}}")
    except EwfIsolationError:
        pass

try:
    __import__("pytsk3")
    raise AssertionError("Expected audit hook to block pytsk3 import")
except EwfIsolationError:
    pass

print("AUDIT_HOOK_OK")
"""
        proc_audit = _run_py_subprocess(code_audit)
        self.assertEqual(
            proc_audit.returncode, 0, f"stdout={proc_audit.stdout}\nstderr={proc_audit.stderr}"
        )
        self.assertIn("AUDIT_HOOK_OK", proc_audit.stdout)


@unittest.skipUnless(sys.platform == "linux", "Native libewf roundtrip tests require Linux")
class TestLinuxNativeE01RoundtripAndHazards(unittest.TestCase):
    """Native Debian 13 E01 write/read, rollover, `error2`, `WS1-T8c`, and `ewfverify` tests."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="vestara_p4a_ewf_")
        cls._base = Path(cls._tmpdir.name)
        os.chmod(cls._base, 0o755)
        so_dir = cls._base / "shim"
        so_dir.mkdir(mode=0o755)
        os.chmod(so_dir, 0o755)
        so_path = so_dir / build_shim.DEFAULT_SHIM_SO_NAME
        cls._build_res = build_shim.build_ewf_shim(so_path)
        cls._shim = load_ewf_shim(
            so_path,
            expected_sha256=cls._build_res.sha256,
            _allow_unprivileged_test_owner=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    @staticmethod
    def _deterministic_payload(size: int, seed_byte: int = 0x5A) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < size:
            block = hashlib.sha256(struct.pack("<BI", seed_byte, counter)).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:size])

    def test_multisegment_roundtrip_and_ewfverify_ewfinfo_crosscheck(self) -> None:
        work = self._base / "multiseg"
        work.mkdir()
        media_size = 3 * 1024 * 1024
        payload = self._deterministic_payload(media_size, seed_byte=0x11)

        p1 = AcquisitionStreamHasher(media_size_bytes=media_size, sector_size=512)
        base_out = str(work / "img")
        cfg = EwfWriterConfig(
            base_path=base_out,
            media_size_bytes=media_size,
            bytes_per_sector=512,
            sectors_per_chunk=64,
            max_segment_bytes=1_048_576,
            compression_level=EWF_COMPRESSION_FAST,
            ewf_format=EWF_FORMAT_ENCASE6,
            media_type=EWF_MEDIA_TYPE_FIXED,
            media_flags=EWF_MEDIA_FLAG_PHYSICAL,
            case_number="CASE-4A-001",
            description="Phase 4a multi-segment roundtrip",
            examiner_name="Vestara Examiner",
            evidence_number="EV-001",
            notes="Verified roundtrip",
            model="VESTARA-TEST-DISK",
            serial_number="SN-4A-001",
        )
        with EwfWriter(self._shim, cfg) as writer:
            for off in range(0, media_size, 65536):
                chunk = payload[off : off + 65536]
                p1.update_readable(chunk)
                writer.write_chunk(chunk)
            p1_res = p1.finalize()
            fin_res = writer.finalize_and_close(p1_res.md5_hex, p1_res.sha1_hex)

        self.assertEqual(fin_res.bytes_written, media_size)
        self.assertEqual(fin_res.effective_max_segment_bytes, 1_048_576)
        self.assertEqual(fin_res.error_ranges_written, 0)

        segments = sorted(str(p) for p in work.glob("img.E*"))
        self.assertGreaterEqual(len(segments), 3, f"Expected >=3 segments, got {segments}")

        reader = EwfReader(self._shim)
        verify_res = reader.stream_and_verify(
            segments,
            expected_media_size_bytes=media_size,
            expected_acquired_sha256=p1_res.acquired_stream_sha256,
            expected_acquired_blake2b=p1_res.acquired_stream_blake2b,
            expected_md5_hex=p1_res.md5_hex,
            expected_sha1_hex=p1_res.sha1_hex,
            expected_bad_sector_ranges=(),
        )
        self.assertEqual(verify_res.stored_md5_hex, p1_res.md5_hex)
        self.assertEqual(verify_res.stored_sha1_hex, p1_res.sha1_hex)
        self.assertEqual(verify_res.headers["case_number"], "CASE-4A-001")
        self.assertEqual(verify_res.headers["examiner_name"], "Vestara Examiner")
        self.assertIsNotNone(verify_res.readable_extents_v1)
        assert verify_res.readable_extents_v1 is not None
        expected_v1 = hashlib.sha256(
            READABLE_EXTENTS_V1_DOMAIN + struct.pack(">QQ", 0, media_size) + payload
        ).hexdigest()
        self.assertEqual(verify_res.readable_extents_v1.readable_extents_sha256, expected_v1)

        ev = subprocess.run(
            ["ewfverify", "-q", segments[0]], capture_output=True, text=True, check=False
        )
        self.assertEqual(ev.returncode, 0, f"ewfverify failed: {ev.stdout}\n{ev.stderr}")
        self.assertIn("SUCCESS", ev.stdout)

        ei = subprocess.run(
            ["ewfinfo", segments[0]], capture_output=True, text=True, check=False
        )
        self.assertEqual(ei.returncode, 0, f"ewfinfo failed: {ei.stdout}\n{ei.stderr}")
        self.assertIn(p1_res.md5_hex, ei.stdout)
        self.assertIn(p1_res.sha1_hex, ei.stdout)
        self.assertIn("CASE-4A-001", ei.stdout)

    def test_gt99_segment_eaa_rollover_and_ewfverify(self) -> None:
        """Write >99 segments (102 MiB uncompressed @ 1 MiB segments) to exercise `.E99 -> .EAA`."""
        work = self._base / "eaa_rollover"
        work.mkdir()
        media_size = 102 * 1024 * 1024
        chunk_1m = bytes([0xA5]) * (1024 * 1024)

        p1 = AcquisitionStreamHasher(media_size_bytes=media_size, sector_size=512)
        cfg = EwfWriterConfig(
            base_path=str(work / "big"),
            media_size_bytes=media_size,
            bytes_per_sector=512,
            sectors_per_chunk=64,
            max_segment_bytes=1_048_576,
            compression_level=EWF_COMPRESSION_NONE,
        )
        with EwfWriter(self._shim, cfg) as writer:
            for i in range(102):
                block = bytes([i & 0xFF]) + chunk_1m[1:]
                p1.update_readable(block)
                writer.write_chunk(block)
            p1_res = p1.finalize()
            writer.finalize_and_close(p1_res.md5_hex, p1_res.sha1_hex)

        segments = sorted(str(p) for p in work.glob("big.E*"))
        names = [Path(s).name for s in segments]
        self.assertGreater(len(segments), 100, f"Expected >100 segments, got {len(segments)}")
        self.assertIn("big.E99", names)
        self.assertIn("big.EAA", names)

        reader = EwfReader(self._shim)
        res = reader.stream_and_verify(
            segments,
            expected_media_size_bytes=media_size,
            expected_acquired_sha256=p1_res.acquired_stream_sha256,
            expected_md5_hex=p1_res.md5_hex,
            expected_sha1_hex=p1_res.sha1_hex,
        )
        self.assertEqual(res.total_bytes_read, media_size)

        ev = subprocess.run(
            ["ewfverify", "-q", segments[0]], capture_output=True, text=True, check=False
        )
        self.assertEqual(ev.returncode, 0, f"ewfverify (.EAA) failed: {ev.stdout}\n{ev.stderr}")
        self.assertIn("SUCCESS", ev.stdout)

    def test_error2_injection_readback_and_v1_readable_extents_digest(self) -> None:
        work = self._base / "error2"
        work.mkdir()
        sector_size = 512
        total_sectors = 256
        media_size = total_sectors * sector_size
        bad_ranges = (
            BadSectorRange(10, 4, 10 * 512, 4 * 512),
            BadSectorRange(100, 10, 100 * 512, 10 * 512),
        )
        raw_healthy = self._deterministic_payload(media_size, seed_byte=0x33)

        p1 = AcquisitionStreamHasher(media_size_bytes=media_size, sector_size=sector_size)
        cfg = EwfWriterConfig(
            base_path=str(work / "degraded"),
            media_size_bytes=media_size,
            bytes_per_sector=sector_size,
            max_segment_bytes=1_048_576,
            compression_level=EWF_COMPRESSION_FAST,
        )
        with EwfWriter(self._shim, cfg) as writer:
            s0 = raw_healthy[0 : 10 * 512]
            p1.update_readable(s0)
            writer.write_chunk(s0)

            p1.record_bad_sectors(10, 4)
            writer.write_chunk(b"\x00" * (4 * 512))

            s1 = raw_healthy[14 * 512 : 100 * 512]
            p1.update_readable(s1)
            writer.write_chunk(s1)

            p1.record_bad_sectors(100, 10)
            writer.write_chunk(b"\x00" * (10 * 512))

            s2 = raw_healthy[110 * 512 : 256 * 512]
            p1.update_readable(s2)
            writer.write_chunk(s2)

            p1_res = p1.finalize()
            self.assertIsNone(p1_res.source_stream_sha256)
            self.assertIsNone(p1_res.source_stream_blake2b)
            self.assertEqual(p1_res.bad_sector_count, 14)
            self.assertEqual(p1_res.bad_sector_ranges, bad_ranges)

            for r in p1_res.bad_sector_ranges:
                writer.add_acquiry_error(r.start_sector, r.sector_count)
            fin_res = writer.finalize_and_close(p1_res.md5_hex, p1_res.sha1_hex)

        self.assertEqual(fin_res.error_ranges_written, 2)

        ref_v1 = hashlib.sha256(
            READABLE_EXTENTS_V1_DOMAIN
            + struct.pack(">QQ", 0, 10 * 512)
            + s0
            + struct.pack(">QQ", 14 * 512, 86 * 512)
            + s1
            + struct.pack(">QQ", 110 * 512, 146 * 512)
            + s2
        ).hexdigest()

        segments = sorted(str(p) for p in work.glob("degraded.E*"))
        reader = EwfReader(self._shim)
        v_res = reader.stream_and_verify(
            segments,
            expected_media_size_bytes=media_size,
            expected_acquired_sha256=p1_res.acquired_stream_sha256,
            expected_md5_hex=p1_res.md5_hex,
            expected_sha1_hex=p1_res.sha1_hex,
            expected_bad_sector_ranges=bad_ranges,
        )
        self.assertEqual(v_res.bad_sector_ranges, bad_ranges)
        assert v_res.readable_extents_v1 is not None
        self.assertEqual(v_res.readable_extents_v1.readable_extents_sha256, ref_v1)
        self.assertEqual(v_res.readable_extents_v1.logical_bytes_consumed, media_size)
        self.assertEqual(v_res.readable_extents_v1.readable_bytes_hashed, media_size - 14 * 512)

        ei = subprocess.run(
            ["ewfinfo", segments[0]], capture_output=True, text=True, check=False
        )
        self.assertEqual(ei.returncode, 0)
        self.assertIn("Read errors during acquiry", ei.stdout)
        self.assertIn("total number: 2", ei.stdout)
        self.assertIn("at sector(s): 10 - 13 number: 4", ei.stdout)
        self.assertIn("at sector(s): 100 - 109 number: 10", ei.stdout)

    def test_ws1_t8c_incomplete_segment_set_rejected(self) -> None:
        """Dropping the final segment from a multi-segment E01 MUST fail closed."""
        work = self._base / "ws1_t8c"
        work.mkdir()
        media_size = 3 * 1024 * 1024
        payload = self._deterministic_payload(media_size, seed_byte=0x77)
        p1 = AcquisitionStreamHasher(media_size_bytes=media_size, sector_size=512)
        cfg = EwfWriterConfig(
            base_path=str(work / "split"),
            media_size_bytes=media_size,
            max_segment_bytes=1_048_576,
            compression_level=EWF_COMPRESSION_NONE,
        )
        with EwfWriter(self._shim, cfg) as writer:
            p1.update_readable(payload)
            writer.write_chunk(payload)
            p1_res = p1.finalize()
            writer.finalize_and_close(p1_res.md5_hex, p1_res.sha1_hex)

        segments = sorted(str(p) for p in work.glob("split.E*"))
        self.assertGreaterEqual(len(segments), 3)

        incomplete_segments = segments[:-1]
        reader = EwfReader(self._shim)
        with self.assertRaises(EwfReadError):
            reader.stream_and_verify(
                incomplete_segments,
                expected_media_size_bytes=media_size,
                expected_acquired_sha256=p1_res.acquired_stream_sha256,
            )

    def test_truncated_write_poisoning_abort_and_c_and_python_uint32_overflow_rejection(self) -> None:
        work = self._base / "hazards"
        work.mkdir()

        # 1. Truncated write finalize rejection + unconditional cleanup
        cfg = EwfWriterConfig(
            base_path=str(work / "trunc"),
            media_size_bytes=65536,
            max_segment_bytes=1_048_576,
            compression_level=EWF_COMPRESSION_NONE,
        )
        w = EwfWriter(self._shim, cfg)
        w.write_chunk(b"\x00" * 4096)
        with self.assertRaises(EwfWriteError):
            w.finalize_and_close("0" * 32, "0" * 40)
        self.assertTrue(w.is_closed)
        w.abort_and_free()
        w.abort_and_free()

        # 2. Native write failure poisons & aborts writer immediately, preventing reuse
        cfg_poison = EwfWriterConfig(
            base_path=str(work / "poison"),
            media_size_bytes=65536,
            max_segment_bytes=1_048_576,
            compression_level=EWF_COMPRESSION_NONE,
        )
        wp = EwfWriter(self._shim, cfg_poison)
        wp.write_chunk(b"\x11" * 4096)
        with self.assertRaises(EwfWriteError):
            wp.write_chunk(b"\x22" * 65536)  # Overruns remaining 61440 bytes -> C returns -1
        self.assertTrue(wp.is_poisoned)
        self.assertTrue(wp.is_closed)
        with self.assertRaises(EwfWriteError):
            wp.write_chunk(b"\x33" * 512)
        with self.assertRaises(EwfWriteError):
            wp.add_acquiry_error(0, 1)
        with self.assertRaises(EwfWriteError):
            wp.finalize_and_close("0" * 32, "0" * 40)

        # 3. Context manager auto-aborts on exception
        cfg_ctx = EwfWriterConfig(
            base_path=str(work / "ctx_abort"),
            media_size_bytes=65536,
            max_segment_bytes=1_048_576,
            compression_level=EWF_COMPRESSION_NONE,
        )
        with self.assertRaises(RuntimeError):
            with EwfWriter(self._shim, cfg_ctx) as w2:
                w2.write_chunk(b"\x01" * 512)
                raise RuntimeError("simulated mid-acquisition failure")
        self.assertTrue(w2.is_closed)

        # 4. Both Python-side wrapping bounds AND raw C-level UINT32_MAX & max_error_ranges guards
        big_media = ((1 << 32) + 1024) * 512
        cfg_u32 = EwfWriterConfig(
            base_path=str(work / "u32_guard"),
            media_size_bytes=big_media,
            max_segment_bytes=1_048_576,
            compression_level=EWF_COMPRESSION_NONE,
            max_error_ranges=2,
        )
        with EwfWriter(self._shim, cfg_u32) as w3:
            # Python-side rejection (including > UINT64_MAX wrap-to-1 hazard)
            for s, c in (
                (1 << 32, 1),
                ((1 << 32) - 1, 2),
                (0, 1 << 32),
                ((1 << 64) + 1, 1),
                (0, (1 << 64) + 1),
            ):
                with self.assertRaises(EwfWriteError):
                    w3.add_acquiry_error(s, c)

            # Defense-in-depth: raw C ABI call directly rejects uint64_t values > UINT32_MAX
            eb = ctypes.create_string_buffer(256)
            rc_c_start = self._shim.cdll.vestara_ewf_writer_add_acquiry_error(
                w3._handle, ctypes.c_uint64(1 << 32), ctypes.c_uint64(1), eb, len(eb)
            )
            self.assertNotEqual(rc_c_start, 0)
            rc_c_end = self._shim.cdll.vestara_ewf_writer_add_acquiry_error(
                w3._handle, ctypes.c_uint64((1 << 32) - 1), ctypes.c_uint64(2), eb, len(eb)
            )
            self.assertNotEqual(rc_c_end, 0)

            # Valid ranges up to max_error_ranges == 2 succeed; 3rd rejected in C
            w3.add_acquiry_error(0, 1)
            w3.add_acquiry_error(10, 2)
            with self.assertRaises(EwfWriteError):
                w3.add_acquiry_error(20, 1)
            w3.abort_and_free()
        self.assertTrue(w3.is_closed)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
