"""Child process that proves a file is safe to parse, under time and memory limits.

Protocol: writes READY once, then for each request reads a language index byte, a
4-byte big-endian length and that many bytes, parses them and writes DONE. A hostile
file makes this process die instead of the scan. It receives bytes only: it never opens
or runs anything from the target.
"""

from __future__ import annotations

import sys

import tree_sitter_java
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language, Parser

READY = b"R"
DONE = b"D"
LANGUAGES = ("java", "python", "typescript")


def load_language(name: str) -> Language:
    if name == "java":
        return Language(tree_sitter_java.language())
    if name == "python":
        return Language(tree_sitter_python.language())
    return Language(tree_sitter_typescript.language_typescript())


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
    parsers = [Parser(load_language(name)) for name in LANGUAGES]
    requests, replies = sys.stdin.buffer, sys.stdout.buffer
    replies.write(READY)
    replies.flush()
    while header := requests.read(5):
        parsers[header[0]].parse(requests.read(int.from_bytes(header[1:], "big")))
        replies.write(DONE)
        replies.flush()


if __name__ == "__main__":
    main()
