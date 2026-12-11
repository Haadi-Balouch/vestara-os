# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure-Python x86_64 cBPF seccomp-bpf policy compiler and TSYNC installer (Phase 4b).

Implements the empirically verified Phase 4b Revision 3 seccomp-bpf filter for
`ewf_verify_worker.py`:

- Enforces `AUDIT_ARCH_X86_64` and rejects `__X32_SYSCALL_BIT` (`0x40000000`).
- Default action is `SECCOMP_RET_KILL_PROCESS` (unconditional process-wide kill).
- Argument-filtered syscalls:
  - `openat(257)`: allows read-only opens only (`args[2]` high-32 == 0 and
    `(low-32 & (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND|__O_TMPFILE)) == 0`).
    `openat2(437)` is omitted and killed unconditionally.
  - `mmap(9)` and `mprotect(10)`: allows non-executable mappings only
    (`args[2]` high-32 == 0 and `(low-32 & PROT_EXEC) == 0`).
  - `write(1)` and `writev(20)`: allows writes strictly to `fd in {1, 2, 3}`
    (`args[0]` high-32 == 0 and `args[0]` low-32 in `{1, 2, 3}`).
  - `ioctl(16)`: returns `ENOTTY` strictly for `TCGETS` (`0x5401`, high-32 == 0);
    all other `ioctl` commands trigger `SECCOMP_RET_KILL_PROCESS`.
- Fails closed whenever `PR_SET_NO_NEW_PRIVS` or
  `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, ...)` fails.
  Never falls back to a weaker filter or non-TSYNC installation.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import errno
import platform
import sys
from typing import Callable, Sequence


# ---------------------------------------------------------------------------
# Linux x86_64 Seccomp & cBPF Constants
# ---------------------------------------------------------------------------

AUDIT_ARCH_X86_64 = 0xC000003E
X32_SYSCALL_BIT = 0x40000000

PR_SET_NO_NEW_PRIVS = 38
SYS_SECCOMP_X86_64 = 317
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_FILTER_FLAG_TSYNC = 1

SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000

# cBPF instruction encodings (<linux/filter.h>)
BPF_LD = 0x00
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_JSET = 0x40
BPF_K = 0x00
BPF_RET = 0x06

# Offsets in `struct seccomp_data` on x86_64 little-endian
SECCOMP_DATA_NR_OFFSET = 0
SECCOMP_DATA_ARCH_OFFSET = 4
SECCOMP_DATA_ARGS_OFFSET = 16

# Linux x86_64 syscall numbers
NR_READ = 0
NR_WRITE = 1
NR_CLOSE = 3
NR_FSTAT = 5
NR_LSEEK = 8
NR_MMAP = 9
NR_MPROTECT = 10
NR_MUNMAP = 11
NR_BRK = 12
NR_RT_SIGACTION = 13
NR_RT_SIGPROCMASK = 14
NR_RT_SIGRETURN = 15
NR_IOCTL = 16
NR_PREAD64 = 17
NR_READV = 19
NR_WRITEV = 20
NR_MREMAP = 25
NR_MADVISE = 28
NR_EXIT = 60
NR_FUTEX = 202
NR_CLOCK_GETTIME = 228
NR_EXIT_GROUP = 231
NR_OPENAT = 257
NR_NEWFSTATAT = 262
NR_STATX = 332

# Linux openat / mmap / mprotect / ioctl constants (x86_64)
O_WRONLY_LINUX = 0o1
O_RDWR_LINUX = 0o2
O_CREAT_LINUX = 0o100
O_TRUNC_LINUX = 0o1000
O_APPEND_LINUX = 0o2000
O_TMPFILE_BIT_LINUX = 0o20000000
FORBIDDEN_OPENAT_FLAGS = (
    O_WRONLY_LINUX
    | O_RDWR_LINUX
    | O_CREAT_LINUX
    | O_TRUNC_LINUX
    | O_APPEND_LINUX
    | O_TMPFILE_BIT_LINUX
)

PROT_EXEC_LINUX = 0x4
TCGETS_IOCTL = 0x5401
ENOTTY_LINUX = 25

ALLOWED_WRITE_FDS: tuple[int, ...] = (1, 2, 3)

UNCONDITIONAL_ALLOW_SYSCALLS: tuple[int, ...] = (
    NR_READ,
    NR_CLOSE,
    NR_FSTAT,
    NR_LSEEK,
    NR_MUNMAP,
    NR_BRK,
    NR_RT_SIGACTION,
    NR_RT_SIGPROCMASK,
    NR_RT_SIGRETURN,
    NR_PREAD64,
    NR_READV,
    NR_MREMAP,
    NR_MADVISE,
    NR_EXIT,
    NR_FUTEX,
    NR_CLOCK_GETTIME,
    NR_EXIT_GROUP,
    NR_NEWFSTATAT,
    NR_STATX,
)


class SeccompInstallError(RuntimeError):
    """Raised when compiling or installing the fail-closed seccomp-bpf filter fails."""


@dataclass(frozen=True)
class SeccompInstallInfo:
    """Verified metadata returned after successful `TSYNC` seccomp installation."""

    instruction_count: int
    tsync_enforced: bool
    arch: int
    allowed_write_fds: tuple[int, ...]


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


def _arg_lo_offset(arg_index: int) -> int:
    if not (0 <= arg_index <= 5):
        raise ValueError(f"arg_index out of range: {arg_index}")
    return SECCOMP_DATA_ARGS_OFFSET + arg_index * 8


def _arg_hi_offset(arg_index: int) -> int:
    if not (0 <= arg_index <= 5):
        raise ValueError(f"arg_index out of range: {arg_index}")
    return SECCOMP_DATA_ARGS_OFFSET + arg_index * 8 + 4


def compile_ewf_verify_seccomp_bpf() -> tuple[tuple[int, int, int, int], ...]:
    """Compile the Phase 4b Revision 3 x86_64 cBPF filter into `(code, jt, jf, k)` tuples."""
    raw_insns: list[tuple[int, str | int, str | int, int]] = []
    labels: dict[str, int] = {}

    def label(name: str) -> None:
        if name in labels:
            raise SeccompInstallError(f"Duplicate BPF label: {name}")
        labels[name] = len(raw_insns)

    def emit(code: int, k: int, jt: str | int = 0, jf: str | int = 0) -> None:
        raw_insns.append((code, jt, jf, k))

    # 1. Verify AUDIT_ARCH_X86_64
    emit(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH_OFFSET)
    emit(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, "arch_ok", "kill")

    # 2. Load syscall number and reject x32 ABI bit
    label("arch_ok")
    emit(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR_OFFSET)
    emit(BPF_JMP | BPF_JSET | BPF_K, X32_SYSCALL_BIT, "kill", "dispatch")

    # 3. Dispatch argument-filtered syscalls
    label("dispatch")
    emit(BPF_JMP | BPF_JEQ | BPF_K, NR_OPENAT, "check_openat", "d_not_openat")
    label("d_not_openat")
    emit(BPF_JMP | BPF_JEQ | BPF_K, NR_MMAP, "check_mmap", "d_not_mmap")
    label("d_not_mmap")
    emit(BPF_JMP | BPF_JEQ | BPF_K, NR_MPROTECT, "check_mprotect", "d_not_mprotect")
    label("d_not_mprotect")
    emit(BPF_JMP | BPF_JEQ | BPF_K, NR_IOCTL, "check_ioctl", "d_not_ioctl")
    label("d_not_ioctl")
    emit(BPF_JMP | BPF_JEQ | BPF_K, NR_WRITE, "check_write_fd", "d_not_write")
    label("d_not_write")
    emit(BPF_JMP | BPF_JEQ | BPF_K, NR_WRITEV, "check_write_fd", "unconditional_allow")

    # 4. Dispatch unconditionally allowed minimal syscalls
    label("unconditional_allow")
    for idx, nr in enumerate(UNCONDITIONAL_ALLOW_SYSCALLS):
        nxt = f"allow_next_{idx}"
        emit(BPF_JMP | BPF_JEQ | BPF_K, nr, "allow", nxt)
        label(nxt)
    emit(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

    # 5. openat(dirfd, pathname, flags, mode): arg2 must be read-only (hi32==0, no forbidden bits)
    label("check_openat")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_hi_offset(2))
    emit(BPF_JMP | BPF_JEQ | BPF_K, 0, "openat_lo", "kill")
    label("openat_lo")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_lo_offset(2))
    emit(BPF_JMP | BPF_JSET | BPF_K, FORBIDDEN_OPENAT_FLAGS, "kill", "allow")

    # 6. mmap(addr, len, prot, flags, fd, off): arg2 hi32==0 and PROT_EXEC bit clear
    label("check_mmap")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_hi_offset(2))
    emit(BPF_JMP | BPF_JEQ | BPF_K, 0, "mmap_lo", "kill")
    label("mmap_lo")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_lo_offset(2))
    emit(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC_LINUX, "kill", "allow")

    # 7. mprotect(addr, len, prot): arg2 hi32==0 and PROT_EXEC bit clear
    label("check_mprotect")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_hi_offset(2))
    emit(BPF_JMP | BPF_JEQ | BPF_K, 0, "mprotect_lo", "kill")
    label("mprotect_lo")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_lo_offset(2))
    emit(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC_LINUX, "kill", "allow")

    # 8. ioctl(fd, request, ...): arg1 hi32==0 and TCGETS -> ENOTTY; all others killed
    label("check_ioctl")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_hi_offset(1))
    emit(BPF_JMP | BPF_JEQ | BPF_K, 0, "ioctl_lo", "kill")
    label("ioctl_lo")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_lo_offset(1))
    emit(BPF_JMP | BPF_JEQ | BPF_K, TCGETS_IOCTL, "ret_enotty", "kill")

    # 9. write(fd, ...) and writev(fd, ...): arg0 hi32==0 and fd in {1, 2, 3}
    label("check_write_fd")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_hi_offset(0))
    emit(BPF_JMP | BPF_JEQ | BPF_K, 0, "write_fd_lo", "kill")
    label("write_fd_lo")
    emit(BPF_LD | BPF_W | BPF_ABS, _arg_lo_offset(0))
    for idx, fd_num in enumerate(ALLOWED_WRITE_FDS):
        nxt = f"write_fd_next_{idx}"
        emit(BPF_JMP | BPF_JEQ | BPF_K, fd_num, "allow", nxt)
        label(nxt)
    emit(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

    # 10. Terminal verdicts
    label("allow")
    emit(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    label("ret_enotty")
    emit(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOTTY_LINUX)
    label("kill")
    emit(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

    resolved: list[tuple[int, int, int, int]] = []
    for idx, (code, jt, jf, k) in enumerate(raw_insns):
        if isinstance(jt, str):
            jt_off = labels[jt] - (idx + 1)
            if not (0 <= jt_off <= 255):
                raise SeccompInstallError(f"BPF jt jump offset out of uint8 range: {jt} -> {jt_off}")
        else:
            jt_off = jt
        if isinstance(jf, str):
            jf_off = labels[jf] - (idx + 1)
            if not (0 <= jf_off <= 255):
                raise SeccompInstallError(f"BPF jf jump offset out of uint8 range: {jf} -> {jf_off}")
        else:
            jf_off = jf
        resolved.append((code, jt_off, jf_off, k & 0xFFFFFFFF))

    if len(resolved) > 4096:
        raise SeccompInstallError(f"Compiled BPF program exceeds BPF_MAXINSNS: {len(resolved)}")
    return tuple(resolved)


def evaluate_seccomp_bpf(
    program: Sequence[tuple[int, int, int, int]],
    *,
    nr: int,
    arch: int = AUDIT_ARCH_X86_64,
    args: Sequence[int] = (0, 0, 0, 0, 0, 0),
) -> int:
    """Pure-Python cBPF interpreter for cross-platform policy verification tests."""
    if len(args) > 6:
        raise ValueError("seccomp_data has at most 6 syscall arguments")
    padded = list(args) + [0] * (6 - len(args))

    # Build 64-byte little-endian struct seccomp_data image.
    words: dict[int, int] = {
        SECCOMP_DATA_NR_OFFSET: nr & 0xFFFFFFFF,
        SECCOMP_DATA_ARCH_OFFSET: arch & 0xFFFFFFFF,
        8: 0,
        12: 0,
    }
    for i, val in enumerate(padded):
        u64 = val & 0xFFFFFFFFFFFFFFFF
        words[_arg_lo_offset(i)] = u64 & 0xFFFFFFFF
        words[_arg_hi_offset(i)] = (u64 >> 32) & 0xFFFFFFFF

    acc = 0
    pc = 0
    steps = 0
    max_steps = len(program) + 4
    while pc < len(program):
        steps += 1
        if steps > max_steps:
            raise SeccompInstallError("cBPF evaluation exceeded instruction bound")
        code, jt, jf, k = program[pc]
        if code == (BPF_LD | BPF_W | BPF_ABS):
            if k not in words:
                raise SeccompInstallError(f"cBPF out-of-bounds seccomp_data load offset: {k}")
            acc = words[k]
            pc += 1
        elif code == (BPF_JMP | BPF_JEQ | BPF_K):
            pc += 1 + (jt if acc == k else jf)
        elif code == (BPF_JMP | BPF_JSET | BPF_K):
            pc += 1 + (jt if (acc & k) != 0 else jf)
        elif code == (BPF_RET | BPF_K):
            return k
        else:
            raise SeccompInstallError(f"Unsupported cBPF opcode in evaluator: {code:#x}")

    raise SeccompInstallError("cBPF program fell off end without BPF_RET")


def install_ewf_verify_seccomp(
    *,
    _prctl_fn: Callable[[int, int, int, int, int], int] | None = None,
    _seccomp_syscall_fn: Callable[[int, int, int, object], int] | None = None,
    _get_errno_fn: Callable[[], int] | None = None,
) -> SeccompInstallInfo:
    """Install the Phase 4b Revision 3 seccomp-bpf filter with mandatory `TSYNC`.

    Always enforces `PR_SET_NO_NEW_PRIVS=1` and `SECCOMP_FILTER_FLAG_TSYNC`.
    Fails closed (`SeccompInstallError`) on any non-zero kernel return; never
    falls back to non-TSYNC or a weaker filter.
    """
    program = compile_ewf_verify_seccomp_bpf()

    if _prctl_fn is None or _seccomp_syscall_fn is None:
        if sys.platform != "linux":
            raise SeccompInstallError(
                f"Seccomp installation requires Linux (current platform: {sys.platform})"
            )
        machine = platform.machine().lower()
        if machine not in ("x86_64", "amd64"):
            raise SeccompInstallError(
                f"Phase 4b seccomp policy requires x86_64 architecture (got {machine!r})"
            )
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        libc.prctl.restype = ctypes.c_int
        libc.syscall.restype = ctypes.c_long
        prctl_call = libc.prctl
        syscall_call = libc.syscall
        get_errno_call = ctypes.get_errno
    else:
        prctl_call = _prctl_fn
        syscall_call = _seccomp_syscall_fn
        get_errno_call = _get_errno_fn or (lambda: errno.EPERM)

    rc_nnp = prctl_call(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if rc_nnp != 0:
        err = get_errno_call()
        raise SeccompInstallError(
            f"prctl(PR_SET_NO_NEW_PRIVS, 1) failed (rc={rc_nnp}, errno={err})"
        )

    bpf_array = (_SockFilter * len(program))(*[_SockFilter(*insn) for insn in program])
    fprog = _SockFprog(len=len(program), filter=bpf_array)

    # Mandatory TSYNC installation — no fallback to non-TSYNC or prctl(PR_SET_SECCOMP).
    rc_sec = syscall_call(
        ctypes.c_long(SYS_SECCOMP_X86_64),
        ctypes.c_uint(SECCOMP_SET_MODE_FILTER),
        ctypes.c_uint(SECCOMP_FILTER_FLAG_TSYNC),
        ctypes.byref(fprog),
    )
    if rc_sec != 0:
        err = get_errno_call()
        raise SeccompInstallError(
            f"seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC) failed "
            f"(rc={rc_sec}, errno={err}); refusing to continue without TSYNC seccomp"
        )

    return SeccompInstallInfo(
        instruction_count=len(program),
        tsync_enforced=True,
        arch=AUDIT_ARCH_X86_64,
        allowed_write_fds=ALLOWED_WRITE_FDS,
    )
