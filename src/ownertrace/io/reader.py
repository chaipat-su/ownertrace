"""Read files from an untrusted source tree without leaving it.

Symlinks are never followed, not even to a target inside the root. On POSIX, every
path component is opened relative to its parent with O_NOFOLLOW, so replacing a
directory with a symlink while a scan runs cannot redirect a read. Windows lacks
these primitives: there the path is checked and then opened, which leaves a race.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from ownertrace.core.model import Skipped

IGNORED_DIRS = frozenset({".git", ".gradle", ".idea", ".svn", "node_modules"})
BUILD_DIRS = frozenset({"build", "target"})

_SAFE_OPEN = os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")


class UnsafePath(Exception):
    """A path was refused. The message is a stable reason code."""


@dataclass(frozen=True, slots=True)
class Limits:
    max_file_bytes: int = 2 * 1024 * 1024
    max_files: int = 100_000
    max_entries: int = 1_000_000
    max_depth: int = 64


@dataclass(slots=True)
class SourceTree:
    root: Path
    limits: Limits = field(default_factory=Limits)
    skipped: list[Skipped] = field(default_factory=list)

    def __post_init__(self) -> None:
        # The user chose the root, so a symlink there is resolved once, up front.
        self.root = self.root.resolve(strict=True)
        if not self.root.is_dir():
            raise NotADirectoryError(str(self.root))

    def files(self, suffix: str) -> Iterator[str]:
        """Yield root-relative POSIX paths in a stable order."""
        found = entries = 0
        stack: list[tuple[str, int]] = [("", 0)]
        while stack:
            directory, depth = stack.pop()
            children: list[os.DirEntry[str]] = []
            try:
                with os.scandir(self.root / directory) as scan:
                    for entry in scan:
                        entries += 1
                        if entries > self.limits.max_entries:
                            self._skip(directory or ".", "entry_limit_reached")
                            return
                        children.append(entry)
            except OSError:
                self._skip(directory or ".", "unreadable_directory")
                continue

            subdirectories: list[tuple[str, int]] = []
            for entry in sorted(children, key=lambda e: e.name):
                relative = f"{directory}/{entry.name}" if directory else entry.name
                if entry.is_symlink() or _is_junction(entry.path):
                    self._skip(relative, "symlink")
                elif entry.is_dir(follow_symlinks=False):
                    if _is_ignored(directory, entry.name):
                        self._skip(relative, "ignored_directory")
                    elif depth >= self.limits.max_depth:
                        self._skip(relative, "depth_limit_reached")
                    else:
                        subdirectories.append((relative, depth + 1))
                elif entry.name.endswith(suffix):
                    if found >= self.limits.max_files:
                        self._skip(relative, "file_limit_reached")
                        return
                    found += 1
                    yield relative
            stack.extend(reversed(subdirectories))

    def read(self, relative: str) -> bytes:
        """Return the file's bytes, or raise UnsafePath with a reason code."""
        parts = _split(relative)
        try:
            descriptor = self._open_beneath(parts) if _SAFE_OPEN else self._open_checked(parts)
        except UnsafePath:
            raise
        except (OSError, ValueError) as error:
            raise UnsafePath("unreadable") from error

        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise UnsafePath("not_a_regular_file")
            if info.st_size > self.limits.max_file_bytes:
                raise UnsafePath("file_too_large")
            try:
                # The file can grow after fstat, so the read itself is bounded too.
                data = handle.read(self.limits.max_file_bytes + 1)
            except OSError as error:
                raise UnsafePath("unreadable") from error
        if len(data) > self.limits.max_file_bytes:
            raise UnsafePath("file_too_large")
        return data

    def _skip(self, path: str, reason: str) -> None:
        self.skipped.append(Skipped(path, reason))

    def _open_beneath(self, parts: list[str]) -> int:
        # O_NONBLOCK keeps a FIFO named like a source file from hanging the scan.
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        dir_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
        parent = os.open(self.root, dir_flags)
        try:
            for index, part in enumerate(parts):
                last = index == len(parts) - 1
                try:
                    child = os.open(part, file_flags if last else dir_flags, dir_fd=parent)
                except OSError as error:
                    if _is_symlink_at(part, parent):
                        raise UnsafePath("symlink") from error
                    raise
                if last:
                    return child
                os.close(parent)
                parent = child
        finally:
            os.close(parent)
        raise UnsafePath("invalid_path")

    def _open_checked(self, parts: list[str]) -> int:
        current = self.root
        for part in parts:
            current = current / part
            if current.is_symlink() or _is_junction(current):
                raise UnsafePath("symlink")
        if not current.resolve(strict=True).is_relative_to(self.root):
            raise UnsafePath("outside_root")
        if not current.is_file():
            raise UnsafePath("not_a_regular_file")
        return os.open(current, os.O_RDONLY | getattr(os, "O_BINARY", 0))


def _is_ignored(parent: str, name: str) -> bool:
    # Below a "src" directory, "build" and "target" are Java packages, not build output.
    return name in IGNORED_DIRS or (name in BUILD_DIRS and "src" not in parent.split("/"))


def _split(relative: str) -> list[str]:
    """Split a root-relative path, refusing anything that could leave the root."""
    if not relative or "\0" in relative:
        raise UnsafePath("invalid_path")
    if os.name == "nt":
        relative = relative.replace("\\", "/")
    if relative.startswith("/"):
        raise UnsafePath("outside_root")
    parts = [part for part in relative.split("/") if part not in ("", ".")]
    if not parts:
        raise UnsafePath("invalid_path")
    if ".." in parts or (os.name == "nt" and any(":" in part for part in parts)):
        raise UnsafePath("outside_root")
    return parts


def _is_symlink_at(name: str, parent: int) -> bool:
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _is_junction(path: str | Path) -> bool:
    """Windows directory junctions redirect like symlinks but are not reported as such."""
    if os.name != "nt":
        return False
    try:
        tag = getattr(os.lstat(path), "st_reparse_tag", 0)
    except OSError:
        return False
    return bool(tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1))
