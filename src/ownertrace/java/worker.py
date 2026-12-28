"""Child process that proves a file is safe to parse, under time and memory limits.

Protocol: writes READY once, then for each request reads a 4-byte big-endian length and
that many bytes, parses them and writes DONE. A hostile file makes this process die instead
of the scan. It receives bytes only: it never opens or runs anything from the target.
"""

from __future__ import annotations

import sys

import tree_sitter_java
from tree_sitter import Language, Parser

READY = b"R"
DONE = b"D"


def _limit_resources() -> None:
    try:
        import resource
    except ImportError:  # Windows: only the parent's timeout applies.
        return
    for name, value in (("RLIMIT_CORE", 0), ("RLIMIT_AS", 1024 * 1024 * 1024)):
        try:
            resource.setrlimit(getattr(resource, name), (value, value))
        except (AttributeError, OSError, ValueError):
            continue


def main() -> None:
    _limit_resources()
    parser = Parser(Language(tree_sitter_java.language()))
    requests, replies = sys.stdin.buffer, sys.stdout.buffer
    replies.write(READY)
    replies.flush()
    while header := requests.read(4):
        parser.parse(requests.read(int.from_bytes(header, "big")))
        replies.write(DONE)
        replies.flush()


if __name__ == "__main__":
    main()
