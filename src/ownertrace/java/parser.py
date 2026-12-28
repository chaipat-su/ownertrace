"""Thin tree-sitter wrapper that reports which lines could not be parsed.

tree-sitter recovers from syntax errors and always returns a tree. That is useful for
code that does not compile, but a recovered tree can silently miss a security rule, so
later stages must answer UNKNOWN for anything that overlaps an error range.

Error recovery can also run for a very long time or use gigabytes of memory on a file of
a few kilobytes, and tree-sitter offers no memory limit. Each file is therefore
parsed first in a disposable worker process. Parsing is deterministic, so a file the
worker survives is then parsed here, where later stages can walk the tree.
"""

from __future__ import annotations

import subprocess  # noqa: S404 - runs only our own worker module
import sys
import threading
from dataclasses import dataclass
from types import TracebackType

import tree_sitter_java
from tree_sitter import Language, Node, Parser, Tree

from ownertrace.core.model import LineRange
from ownertrace.java.worker import DONE, READY

_JAVA = Language(tree_sitter_java.language())
# -I keeps the current directory, which may be the target, off the import path.
WORKER_COMMAND = [sys.executable, "-I", "-m", "ownertrace.java.worker"]
_START_SECONDS = 30.0


class ParserLimit(Exception):
    """The file needs more memory or time than the parser is allowed."""


@dataclass(frozen=True, slots=True)
class ParsedJava:
    source: bytes
    tree: Tree
    errors: tuple[LineRange, ...]


class JavaParser:
    def __init__(self, timeout_seconds: float = 3.0) -> None:
        self._timeout = timeout_seconds
        self._worker: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> JavaParser:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._stop()

    def parse(self, source: bytes) -> ParsedJava:
        reused = self._worker is not None
        # Memory left over from earlier files must not decide this one, so a failure in a
        # reused worker is confirmed in a fresh one.
        if not self._survives(source) and not (reused and self._survives(source)):
            raise ParserLimit
        tree = Parser(_JAVA).parse(source)
        return ParsedJava(source, tree, _error_ranges(tree.root_node))

    def _survives(self, source: bytes) -> bool:
        worker = self._worker or self._start()
        reply = _exchange(worker, len(source).to_bytes(4, "big") + source, self._timeout)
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
        if _exchange(self._worker, b"", _START_SECONDS) != READY:
            self._stop()
            raise RuntimeError("the parser worker did not start")
        return self._worker

    def _stop(self) -> None:
        if self._worker is not None:
            self._worker.kill()
            self._worker.communicate()
            self._worker = None


def _exchange(worker: subprocess.Popen[bytes], request: bytes, timeout: float) -> bytes:
    """Send a request and read a one-byte reply; empty if the worker died or was killed."""
    if worker.stdin is None or worker.stdout is None:
        raise RuntimeError("the parser worker has no pipes")
    # Killing the worker unblocks both the write and the read, on every platform.
    timer = threading.Timer(timeout, worker.kill)
    timer.start()
    try:
        worker.stdin.write(request)
        worker.stdin.flush()
        return worker.stdout.read(1)
    except OSError:
        return b""
    finally:
        timer.cancel()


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
