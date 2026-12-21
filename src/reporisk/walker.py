"""Find the files to scan and read their text."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from reporisk.config import Config

BINARY_SNIFF_BYTES = 8192
# The one skip reason that means the scan is incomplete.
UNREADABLE = "unreadable"
# Directories pruned at any depth, along with .git. Kept out of Config.exclude,
# so that a user's `exclude` adds to them instead of replacing them.
DEFAULT_EXCLUDED_DIRS = frozenset({".venv", "venv", "node_modules", "__pycache__"})


@dataclass(frozen=True)
class SourceFile:
    """A text file to scan. `rel_path` is POSIX-style and relative to the scan root."""

    path: Path
    rel_path: str
    text: str


@dataclass(frozen=True)
class Skipped:
    """A path that was found but not scanned, and why."""

    rel_path: str
    reason: str


def walk(root: Path, config: Config) -> Iterator[SourceFile | Skipped]:
    """Yield every file under `root`, sorted by relative path.

    Excluded paths, DEFAULT_EXCLUDED_DIRS, `.git` and symlinks are left out entirely.
    Files that can't be scanned come back as Skipped. Raises OSError if `root` itself
    can't be listed.
    """
    root = root.absolute()
    yield from _walk_entries(_list_directory(root), "", config)


def _walk_entries(
    entries: list[os.DirEntry[str]], prefix: str, config: Config
) -> Iterator[SourceFile | Skipped]:
    """Walk one directory's entries. `prefix` is its relative path plus "/"."""
    for entry in entries:
        if entry.name == ".git" or entry.is_symlink():
            continue
        rel_path = prefix + entry.name

        if entry.is_dir(follow_symlinks=False):
            if entry.name in DEFAULT_EXCLUDED_DIRS:
                continue
            # The trailing "/" lets globs such as "vendor/*" prune the directory.
            if _is_excluded(rel_path, config) or _is_excluded(rel_path + "/", config):
                continue
            try:
                children = _list_directory(Path(entry.path))
            except OSError:
                yield Skipped(rel_path, UNREADABLE)
                continue
            yield from _walk_entries(children, rel_path + "/", config)
        elif not _is_excluded(rel_path, config):
            if entry.is_file(follow_symlinks=False):
                yield _read_file(Path(entry.path), rel_path, config.max_file_size)
            else:
                yield Skipped(rel_path, "not a regular file")


def _list_directory(directory: Path) -> list[os.DirEntry[str]]:
    with os.scandir(directory) as entries:
        return sorted(entries, key=_sort_key)


def _sort_key(entry: os.DirEntry[str]) -> str:
    # A directory sorts as "name/", so the output is ordered by full relative path.
    return entry.name + "/" if entry.is_dir(follow_symlinks=False) else entry.name


def _is_excluded(rel_path: str, config: Config) -> bool:
    return any(fnmatchcase(rel_path, glob) for glob in config.exclude)


def _read_file(path: Path, rel_path: str, max_size: int) -> SourceFile | Skipped:
    try:
        with path.open("rb") as handle:
            # Check the size first: read(max_size) would allocate the whole limit up front.
            if os.fstat(handle.fileno()).st_size > max_size:
                return Skipped(rel_path, "too large")
            data = handle.read()
    except OSError:
        return Skipped(rel_path, UNREADABLE)

    if b"\0" in data[:BINARY_SNIFF_BYTES]:
        return Skipped(rel_path, "binary")
    return SourceFile(path, rel_path, data.decode("utf-8", errors="replace"))
