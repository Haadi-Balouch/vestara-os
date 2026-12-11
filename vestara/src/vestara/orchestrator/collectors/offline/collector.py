# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline disk/mounted-root forensic artefact collector (ADR 0005, F3 hardened).

Operates strictly on mounted read-only filesystem trees or extracted disk
images on VESTARA. Never executes target binaries, never follows symlinks
(preventing host-filesystem escape via symlinks on suspect media), and records
lstat/symlink metadata without mutating evidence timestamps.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat as stat_mod
from typing import Any

from vestara.orchestrator.playbook import OFFLINE_COLLECTOR_TYPES, PlaybookStep


@dataclass(frozen=True)
class OfflineArtifactEntryMetadata:
    relative_path: str
    entry_type: str  # 'regular_file', 'symlink', 'symlink_directory', 'missing'
    collection_status: str
    size_bytes: int
    mode_octal: str
    uid: int
    gid: int
    inode: int
    mtime_ns: int
    ctime_ns: int
    atime_ns: int
    symlink_target: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "relative_path": self.relative_path,
            "entry_type": self.entry_type,
            "collection_status": self.collection_status,
            "size_bytes": self.size_bytes,
            "mode_octal": self.mode_octal,
            "uid": self.uid,
            "gid": self.gid,
            "inode": self.inode,
            "mtime_ns": self.mtime_ns,
            "ctime_ns": self.ctime_ns,
            "atime_ns": self.atime_ns,
            "symlink_target": self.symlink_target,
        }


def _lstat_metadata(
    path: Path,
    rel_posix: str,
    entry_type: str,
    collection_status: str,
    symlink_target: str | None = None,
) -> OfflineArtifactEntryMetadata:
    st = os.lstat(path)
    return OfflineArtifactEntryMetadata(
        relative_path=f"/{rel_posix.lstrip('/')}",
        entry_type=entry_type,
        collection_status=collection_status,
        size_bytes=int(st.st_size),
        mode_octal=oct(stat_mod.S_IMODE(st.st_mode)),
        uid=int(st.st_uid),
        gid=int(st.st_gid),
        inode=int(st.st_ino),
        mtime_ns=int(st.st_mtime_ns),
        ctime_ns=int(st.st_ctime_ns),
        atime_ns=int(st.st_atime_ns),
        symlink_target=symlink_target,
    )


class OfflineCollector:
    """Collects static forensic artefacts from an offline mounted filesystem root."""

    def __init__(self, mounted_root: Path | str) -> None:
        raw_root = Path(mounted_root)
        if raw_root.is_symlink():
            raise ValueError(
                f"Offline mounted_root must not itself be a symlink: {raw_root}"
            )
        self.mounted_root = raw_root.resolve()
        if not self.mounted_root.is_dir():
            raise FileNotFoundError(
                f"Offline mounted root directory does not exist: {self.mounted_root}"
            )
        self.last_collected_metadata: list[OfflineArtifactEntryMetadata] = []

    def _ensure_inside_root(self, candidate: Path, original_target: str) -> None:
        resolved = candidate.resolve()
        if (
            resolved != self.mounted_root
            and self.mounted_root not in resolved.parents
        ):
            raise ValueError(
                f"Target path {original_target!r} escapes offline root {self.mounted_root}"
            )

    def collect_step(self, step: PlaybookStep) -> tuple[str, bytes]:
        """Collect raw bytes for a single offline playbook step and return (source_origin, content_bytes).

        Populates `self.last_collected_metadata` with per-file/per-symlink lstat records.
        Never dereferences symlinks (F3).
        """
        if step.collector not in OFFLINE_COLLECTOR_TYPES:
            raise ValueError(f"Unsupported offline collector type: {step.collector!r}")

        rel_raw = step.target.strip().lstrip("/\\").replace("\\", "/")
        parts = [p for p in rel_raw.split("/") if p and p != "."]
        if any(p == ".." for p in parts):
            raise ValueError(
                f"Target path {step.target!r} contains '..' traversal and escapes offline root {self.mounted_root}"
            )

        self.last_collected_metadata = []

        # Walk component-by-component from mounted_root so intermediate symlinks are caught
        cur = self.mounted_root
        traversed: list[str] = []
        for idx, part in enumerate(parts):
            cur = cur / part
            traversed.append(part)
            rel_so_far = "/".join(traversed)
            if os.path.lexists(cur) and cur.is_symlink():
                link_target = os.readlink(cur)
                is_intermediate = idx < len(parts) - 1
                etype = "symlink_directory" if is_intermediate else "symlink"
                status = (
                    "UNFOLLOWED_INTERMEDIATE_SYMLINK"
                    if is_intermediate
                    else "RECORDED_SYMLINK_NOT_DEREFERENCED"
                )
                meta = _lstat_metadata(
                    cur,
                    rel_posix=rel_so_far,
                    entry_type=etype,
                    collection_status=status,
                    symlink_target=link_target,
                )
                self.last_collected_metadata.append(meta)
                record = (
                    f"# [VESTARA-SYMLINK] path=/{rel_so_far} "
                    f"target={link_target} status={status} "
                    f"mode={meta.mode_octal} mtime_ns={meta.mtime_ns}\n"
                ).encode("utf-8")
                return f"offline:{step.target} (symlink)", record

        if not os.path.lexists(cur):
            self.last_collected_metadata.append(
                OfflineArtifactEntryMetadata(
                    relative_path=f"/{'/'.join(parts)}",
                    entry_type="missing",
                    collection_status="MISSING_OPTIONAL_ARTIFACT",
                    size_bytes=0,
                    mode_octal="0o0",
                    uid=0,
                    gid=0,
                    inode=0,
                    mtime_ns=0,
                    ctime_ns=0,
                    atime_ns=0,
                    symlink_target=None,
                )
            )
            return f"offline:{step.target} (missing)", b""

        self._ensure_inside_root(cur, step.target)

        if cur.is_file():
            rel_posix = cur.relative_to(self.mounted_root).as_posix()
            meta = _lstat_metadata(
                cur,
                rel_posix=rel_posix,
                entry_type="regular_file",
                collection_status="COLLECTED_OK",
            )
            self.last_collected_metadata.append(meta)
            return f"offline:{step.target}", cur.read_bytes()

        if cur.is_dir():
            chunks: list[bytes] = []
            for dirpath, dirnames, filenames in os.walk(cur, topdown=True, followlinks=False):
                dirnames.sort()
                filenames.sort()
                dp = Path(dirpath)

                # Filter out symlinked subdirectories so os.walk never enters them,
                # while recording their symlink metadata explicitly.
                kept_dirs: list[str] = []
                for dname in dirnames:
                    dpath = dp / dname
                    rel_d = dpath.relative_to(self.mounted_root).as_posix()
                    if dpath.is_symlink():
                        link_target = os.readlink(dpath)
                        meta = _lstat_metadata(
                            dpath,
                            rel_posix=rel_d,
                            entry_type="symlink_directory",
                            collection_status="RECORDED_SYMLINK_DIR_NOT_ENTERED",
                            symlink_target=link_target,
                        )
                        self.last_collected_metadata.append(meta)
                        chunks.append(
                            (
                                f"# --- /{rel_d} [SYMLINK_DIR -> {link_target}] ---\n"
                                f"# [VESTARA-SYMLINK] path=/{rel_d} target={link_target} "
                                f"status={meta.collection_status}\n"
                            ).encode("utf-8")
                        )
                    else:
                        kept_dirs.append(dname)
                dirnames[:] = kept_dirs

                for fname in filenames:
                    fpath = dp / fname
                    rel_f = fpath.relative_to(self.mounted_root).as_posix()
                    if fpath.is_symlink():
                        link_target = os.readlink(fpath)
                        meta = _lstat_metadata(
                            fpath,
                            rel_posix=rel_f,
                            entry_type="symlink",
                            collection_status="RECORDED_SYMLINK_NOT_DEREFERENCED",
                            symlink_target=link_target,
                        )
                        self.last_collected_metadata.append(meta)
                        chunks.append(
                            (
                                f"# --- /{rel_f} [SYMLINK -> {link_target}] ---\n"
                                f"# [VESTARA-SYMLINK] path=/{rel_f} target={link_target} "
                                f"status={meta.collection_status}\n"
                            ).encode("utf-8")
                        )
                    elif fpath.is_file():
                        self._ensure_inside_root(fpath, str(rel_f))
                        meta = _lstat_metadata(
                            fpath,
                            rel_posix=rel_f,
                            entry_type="regular_file",
                            collection_status="COLLECTED_OK",
                        )
                        self.last_collected_metadata.append(meta)
                        header = (
                            f"# --- /{rel_f} (size={meta.size_bytes} mode={meta.mode_octal} "
                            f"mtime_ns={meta.mtime_ns}) ---\n"
                        ).encode("utf-8")
                        chunks.append(header + fpath.read_bytes() + b"\n")

            return f"offline:{step.target}", b"".join(chunks)

        return f"offline:{step.target} (unsupported_special_file)", b""
