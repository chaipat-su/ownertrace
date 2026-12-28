"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ownertrace import __version__
from ownertrace.core.model import Skipped
from ownertrace.io.reader import Limits, SourceTree, UnsafePath
from ownertrace.java.parser import JavaParser, ParserLimit


def main(argv: Sequence[str] | None = None) -> int:
    args = _arguments().parse_args(argv)
    try:
        tree = SourceTree(args.path, Limits(max_file_bytes=args.max_file_bytes))
    except (OSError, ValueError, RuntimeError) as error:
        print(
            f"ownertrace: cannot open {_printable(str(args.path))}: {_printable(str(error))}",
            file=sys.stderr,
        )
        return 2

    result = _inventory(tree)
    if args.json:
        # ensure_ascii keeps control characters and lone surrogates out of the terminal.
        print(json.dumps(result, indent=2, ensure_ascii=True))
    else:
        _print_text(result)
    return 0


def _arguments() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ownertrace", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="read a source tree and report what can be analyzed")
    scan.add_argument("path", type=Path, help="root of the Java source tree")
    scan.add_argument("--json", action="store_true", help="print JSON")
    scan.add_argument(
        "--max-file-bytes",
        type=_positive,
        default=Limits().max_file_bytes,
        help="skip larger files (default: %(default)s)",
    )
    return parser


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _inventory(tree: SourceTree) -> dict[str, Any]:
    parsed = 0
    partial: list[dict[str, Any]] = []
    unread: list[Skipped] = []
    with JavaParser() as parser:
        for path in tree.files(".java"):
            try:
                errors = parser.parse(tree.read(path)).errors
            except UnsafePath as refused:
                unread.append(Skipped(path, str(refused)))
                continue
            except ParserLimit:
                unread.append(Skipped(path, "parser_limit_reached"))
                continue
            if errors:
                lines = [{"start": e.start, "end": e.end} for e in errors]
                partial.append({"file": path, "lines": lines})
            else:
                parsed += 1
    skipped = sorted([*tree.skipped, *unread], key=lambda s: (s.path, s.reason))
    return {
        "tool": {"name": "ownertrace", "version": __version__},
        "parsed_files": parsed,
        "partially_parsed": partial,
        "skipped": [{"path": s.path, "reason": s.reason} for s in skipped],
    }


def _print_text(result: dict[str, Any]) -> None:
    print(f"Parsed: {result['parsed_files']}")
    print(f"Partially parsed: {len(result['partially_parsed'])}")
    for item in result["partially_parsed"]:
        for lines in item["lines"]:
            print(f"  {_printable(item['file'])}:{lines['start']}-{lines['end']}")
    print(f"Skipped: {len(result['skipped'])}")
    for item in result["skipped"]:
        print(f"  {_printable(item['path'])} ({item['reason']})")


def _printable(text: str) -> str:
    """Escape characters a file name could use to rewrite or spoof terminal output."""
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode() for c in text
    )
