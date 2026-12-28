"""Parse Java, Python and TypeScript, reporting which lines could not be parsed.

tree-sitter recovers from syntax errors and always returns a tree. That is useful for
code that does not compile, but a recovered tree can silently miss a security rule, so
later stages must answer UNKNOWN for anything that overlaps an error range.

Error recovery can also run for a very long time or use gigabytes of memory on a file of
a few kilobytes, and tree-sitter offers no memory limit. Each file is therefore parsed
first in a disposable worker process, which is killed when it exceeds a limit. Parsing is
deterministic, so a file the worker survives is then parsed here.
"""

from __future__ import annotations

import subprocess  # noqa: S404 - runs only our own worker module
import sys
from dataclasses import dataclass
from types import TracebackType

from tree_sitter import Node, Parser, Tree

from ownertrace.core.model import LineRange
from ownertrace.lang.watchdog import Watchdog
from ownertrace.lang.worker import DONE, LANGUAGES, READY, load_language

# -I keeps the current directory, which may be the target, off the import path.
WORKER_COMMAND = [sys.executable, "-I", "-m", "ownertrace.lang.worker"]
_START_SECONDS = 30.0
_MEMORY_BYTES = 1024 * 1024 * 1024


class ParserLimit(Exception):
    """The file needs more memory or time than the parser is allowed."""


@dataclass(frozen=True, slots=True)
class Parsed:
    source: bytes
    tree: Tree
    errors: tuple[LineRange, ...]


class SourceParser:
    def __init__(self, timeout_seconds: float = 3.0, memory_bytes: int = _MEMORY_BYTES) -> None:
        self._timeout = timeout_seconds
        self._memory = memory_bytes
        self._worker: subprocess.Popen[bytes] | None = None
        self._parsers = {name: Parser(load_language(name)) for name in LANGUAGES}

    def __enter__(self) -> SourceParser:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._stop()

    def parse(self, source: bytes, language: str = "java") -> Parsed:
        reused = self._worker is not None
        # Memory left over from earlier files must not decide this one, so a failure in a
        # reused worker is confirmed in a fresh one.
        if not self._survives(source, language) and not (
            reused and self._survives(source, language)
        ):
            raise ParserLimit
        tree = self._parsers[language].parse(source)
        return Parsed(source, tree, _error_ranges(tree.root_node))

    def _survives(self, source: bytes, language: str) -> bool:
        worker = self._worker or self._start()
        request = bytes([LANGUAGES.index(language)]) + len(source).to_bytes(4, "big") + source
        reply = _exchange(worker, request, self._timeout, self._memory)
        if reply == DONE:
            return True
        self._stop()
        return False

    def _start(self) -> subprocess.Popen[bytes]:
        self._worker = subprocess.Popen(  # noqa: S603 - fixed command, no target input
            WORKER_COMMAND,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        if _exchange(self._worker, b"", _START_SECONDS, _MEMORY_BYTES) != READY:
            self._stop()
            raise RuntimeError("the parser worker did not start")
        return self._worker

    def _stop(self) -> None:
        if self._worker is not None:
            self._worker.kill()
            self._worker.communicate()
            self._worker = None


def _exchange(
    worker: subprocess.Popen[bytes], request: bytes, timeout: float, memory: int
) -> bytes:
    """Send a request and read a one-byte reply; empty if the worker died or was killed."""
    if worker.stdin is None or worker.stdout is None:
        raise RuntimeError("the parser worker has no pipes")
    # Killing the worker unblocks both the write and the read, on every platform.
    with Watchdog(worker, timeout, memory):
        try:
            worker.stdin.write(request)
            worker.stdin.flush()
            return worker.stdout.read(1)
        except OSError:
            return b""


def _error_ranges(root: Node) -> tuple[LineRange, ...]:
    # An explicit stack: hostile input can nest deeper than Python's recursion limit.
    found: set[tuple[int, int]] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if node.is_error or node.is_missing:
            found.add((node.start_point.row + 1, node.end_point.row + 1))
        elif node.has_error:
            stack.extend(node.children)
    return tuple(LineRange(start, end) for start, end in sorted(found))
