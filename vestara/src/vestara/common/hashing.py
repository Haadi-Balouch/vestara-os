# SPDX-License-Identifier: GPL-3.0-or-later
"""Cryptographic hashing and canonical JSON serialisation for VESTARA."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
from typing import Any, BinaryIO, Callable

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB


@dataclass(frozen=True)
class FileHashes:
    """Dual digest (SHA-256 + BLAKE2b-256) and exact byte size of an artefact."""

    sha256: str
    blake2b: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "blake2b": self.blake2b,
            "size_bytes": self.size_bytes,
        }


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def blake2b_256_hex(data: bytes) -> str:
    """Return the lowercase hexadecimal 256-bit BLAKE2b digest of bytes."""
    return hashlib.blake2b(data, digest_size=32).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialise an object into deterministic, sorted-key UTF-8 JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def canonical_json_sha256(obj: Any) -> str:
    """Return the SHA-256 hex digest of an object's canonical JSON representation."""
    return sha256_hex(canonical_json_bytes(obj))


def hash_stream(
    stream: BinaryIO,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_cb: Callable[[int], None] | None = None,
) -> FileHashes:
    """Compute SHA-256 and BLAKE2b-256 of a binary stream in a single pass."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    sha = hashlib.sha256()
    b2b = hashlib.blake2b(digest_size=32)
    total = 0
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        sha.update(chunk)
        b2b.update(chunk)
        total += len(chunk)
        if progress_cb is not None:
            progress_cb(total)
    return FileHashes(
        sha256=sha.hexdigest(),
        blake2b=b2b.hexdigest(),
        size_bytes=total,
    )


def hash_file(
    path: Path | str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_cb: Callable[[int], None] | None = None,
) -> FileHashes:
    """Compute SHA-256 and BLAKE2b-256 of a file on disk."""
    file_path = Path(path)
    with file_path.open("rb") as fh:
        return hash_stream(fh, chunk_size=chunk_size, progress_cb=progress_cb)


def hash_fd(
    fd: int,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_cb: Callable[[int], None] | None = None,
) -> FileHashes:
    """Compute SHA-256 and BLAKE2b-256 directly from an already-open file descriptor.

    Seeks to offset 0 and reads using `os.read()` without reopening by path or closing `fd`.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    os.lseek(fd, 0, os.SEEK_SET)
    sha = hashlib.sha256()
    b2b = hashlib.blake2b(digest_size=32)
    total = 0
    while True:
        chunk = os.read(fd, chunk_size)
        if not chunk:
            break
        sha.update(chunk)
        b2b.update(chunk)
        total += len(chunk)
        if progress_cb is not None:
            progress_cb(total)
    return FileHashes(
        sha256=sha.hexdigest(),
        blake2b=b2b.hexdigest(),
        size_bytes=total,
    )
