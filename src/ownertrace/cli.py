"""Build an authorization matrix from source code, offline."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from collections import Counter
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path

from ownertrace import __version__
from ownertrace import compare as changes
from ownertrace.analyze import analyze
from ownertrace.core.model import SUPPORTED, AuthStatus, OwnershipStatus, Result
from ownertrace.core.project import LANGUAGES, load
from ownertrace.declared import ConfigError, Declared, load_declared
from ownertrace.io.reader import Limits, SourceTree, UnsafePath
from ownertrace.lang.parser import SourceParser
from ownertrace.report import csv_report, html_report
from ownertrace.report.table import document
from ownertrace.routes.noir import RoutesError, load_noir

_NOIR = "noir scan {path} -f json --no-log -o {file}"


def main(argv: Sequence[str] | None = None) -> int:
    args = _arguments().parse_args(argv)
    if args.command == "diff":
        return _diff(args)
    try:
        tree = SourceTree(args.path, Limits(max_file_bytes=args.max_file_bytes))
    except (OSError, ValueError, RuntimeError) as error:
        return _fail(f"cannot open {args.path}: {error}")
    try:
        return _check(tree, args) if args.command == "check" else _scan(tree, args)
    except BrokenPipeError:  # ownertrace scan ... | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1


def _arguments() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ownertrace", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="build the authorization matrix")
    scan.add_argument("path", type=Path, help="root of the source tree")
    scan.add_argument(
        "--routes",
        type=Path,
        metavar="FILE",
        help=f"endpoint list from OWASP Noir (required): {_NOIR.format(path='PATH', file='FILE')}",
    )
    scan.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help="YAML file that names access checks of the application",
    )
    scan.add_argument("--json", type=Path, metavar="FILE", help="write the JSON report")
    scan.add_argument("--csv", type=Path, metavar="FILE", help="write the CSV report")
    scan.add_argument("--html", type=Path, metavar="FILE", help="write the HTML report")
    scan.add_argument(
        "--allow-empty",
        action="store_true",
        help="write an empty report if the route file lists no endpoints",
    )
    scan.add_argument("--force", action="store_true", help="replace existing report files")

    check = commands.add_parser("check", help="report which source files can be read and parsed")
    check.add_argument("path", type=Path, help="root of the source tree")
    check.add_argument("--json", action="store_true", help="print JSON")

    diff = commands.add_parser(
        "diff", help="compare two JSON reports and list what a change made worse"
    )
    diff.add_argument("base", type=Path, help="JSON report from before the change")
    diff.add_argument("head", type=Path, help="JSON report from after the change")
    diff.add_argument("--json", type=Path, metavar="FILE", help="write the changes as JSON")
    diff.add_argument("--markdown", type=Path, metavar="FILE", help="write a summary for a job")
    diff.add_argument("--force", action="store_true", help="replace existing files")
    diff.add_argument(
        "--fail-on",
        type=_kinds,
        default=frozenset(),
        metavar="KINDS",
        help=f'exit with 1 for these changes: "any" or a list of {", ".join(changes.FAILING)}',
    )

    for command in (scan, check):
        command.add_argument(
            "--max-file-bytes",
            type=_positive,
            default=Limits().max_file_bytes,
            metavar="N",
            help="skip larger files (default: %(default)s)",
        )
    return parser


def _kinds(value: str) -> frozenset[str]:
    names = frozenset(v.strip() for v in value.split(",") if v.strip())
    if names == {"any"}:
        return frozenset(changes.FAILING)
    unknown = names - set(changes.FAILING)
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown kind {sorted(unknown)[0]!r}")
    return names


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _scan(tree: SourceTree, args: argparse.Namespace) -> int:
    noir = _NOIR.format(path=shlex.quote(str(args.path)), file="routes.json")
    if args.routes is None:
        return _fail("--routes FILE is missing. OWASP Noir makes the file:", noir)
    outputs = [p for p in (args.json, args.csv, args.html) if p is not None]
    for path in outputs:
        if path.resolve().is_relative_to(tree.root):
            return _fail(
                f"{path} is inside the scanned directory, which is never written to. "
                "Choose a place outside of it"
            )
        if path.exists() and not args.force:
            return _fail(f"{path} exists, use --force to replace it")
    if not args.routes.exists():
        return _fail(f"{args.routes} does not exist. OWASP Noir makes the file:", noir)
    declared = Declared()
    if args.config:
        try:
            declared = load_declared(args.config)
        except ConfigError as error:
            return _fail(str(error))
    files = [f for suffix in LANGUAGES.values() for f in tree.files(suffix)]
    try:
        routes = load_noir(args.routes, files)
    except RoutesError as error:
        return _fail(str(error))
    if not routes and not args.allow_empty:
        return _fail(
            "the route file lists no endpoints. Check that Noir scanned the right directory"
        )
    with SourceParser() as parser:
        result = analyze(tree, routes, parser, declared)
    if routes and not any(r.file for r in result.rows):
        result.notes.insert(
            0,
            "no endpoint could be matched with a file here, so the route file may belong to "
            "another directory or version",
        )
    try:
        if args.json:
            args.json.write_text(json.dumps(document(result), indent=2) + "\n", encoding="utf-8")
        if args.csv:
            # The byte order mark makes Excel read the file as UTF-8.
            args.csv.write_text(csv_report.render(result), encoding="utf-8-sig", newline="")
        if args.html:
            page = html_report.render(result, _snippets(tree))
            args.html.write_text(page, encoding="utf-8")
    except OSError as error:
        return _fail(f"cannot write the report: {error}")
    _summary(result)
    for path in outputs:
        print(f"Wrote {_printable(str(path))}")
    return 0


def _diff(args: argparse.Namespace) -> int:
    outputs = [p for p in (args.json, args.markdown) if p is not None]
    for path in outputs:
        if path.exists() and not args.force:
            return _fail(f"{path} exists, use --force to replace it")
    try:
        found = changes.compare(changes.load_report(args.base), changes.load_report(args.head))
    except changes.ReportError as error:
        return _fail(str(error))
    try:
        if args.json:
            text = json.dumps(changes.as_document(found), indent=2) + "\n"
            args.json.write_text(text, encoding="utf-8")
        if args.markdown:
            args.markdown.write_text(changes.as_markdown(found), encoding="utf-8")
    except OSError as error:
        return _fail(f"cannot write the report: {error}")
    print(f"Endpoints: {found.added} new, {found.removed} removed")
    for item in found.findings:
        e = item.endpoint
        print(_printable(f"{item.kind}: {e.method} {e.path}  {item.detail}  {e.file}:{e.line}"))
    if not found.findings:
        print("Nothing to review was found in this change.")
    for note in found.notes:
        print(f"Note: {_printable(note)}")
    return 1 if changes.failing(found, args.fail_on) else 0


def _snippets(tree: SourceTree, around: int = 3) -> html_report.Snippet:
    """Source lines for the report, read again through the same safe reader."""

    @lru_cache(maxsize=256)
    def lines(path: str) -> tuple[str, ...]:
        try:
            return tuple(tree.read(path).decode("utf-8", "replace").split("\n"))
        except (OSError, UnsafePath):
            return ()

    def snippet(path: str, line: int) -> list[tuple[int, str]]:
        text = lines(path)
        first, last = max(1, line - around), min(len(text), line + around)
        return [(n, text[n - 1].expandtabs(4).rstrip()[:200]) for n in range(first, last + 1)]

    return snippet


def _summary(result: Result) -> None:
    supported = [r for r in result.rows if r.framework in SUPPORTED]
    print(f"Endpoints: {len(result.rows)}, analyzed: {len(supported)}")
    access = Counter(r.auth_status for r in supported)
    print("Access:    " + ", ".join(f"{s.value} {access[s]}" for s in AuthStatus if access[s]))
    owned = Counter(r.ownership for r in supported)
    print("Ownership: " + ", ".join(f"{s.value} {owned[s]}" for s in OwnershipStatus if owned[s]))
    review = [
        r
        for r in supported
        if r.ownership is OwnershipStatus.NOT_FOUND
        and r.auth_status in (AuthStatus.AUTHENTICATED, AuthStatus.NO_CHECK_FOUND)
        and not r.path_checked
    ]
    if review:
        print("Should be reviewed first, no ownership check found:")
        for row in review[:20]:
            print("  " + _printable(f"{row.method} {row.path}  {row.file}:{row.line}"))
        if len(review) > 20:
            print(f"  and {len(review) - 20} more")
    unread = len(result.skipped) + len(result.partially_parsed)
    if unread:
        print(f"Files not read or only partly parsed: {unread}")
    for note in result.notes:
        print(f"Note: {_printable(note)}")


def _check(tree: SourceTree, args: argparse.Namespace) -> int:
    result = Result([], 0, [], [])
    with SourceParser() as parser:
        for language in LANGUAGES:
            project = load(tree, language, parser)
            result.parsed_files += project.parsed_files
            result.partially_parsed += project.partially_parsed
            result.skipped += project.skipped
    result.skipped = sorted({*result.skipped, *tree.skipped}, key=lambda s: (s.path, s.reason))
    if args.json:
        # ensure_ascii keeps control characters and lone surrogates out of the terminal.
        print(json.dumps(document(result)["coverage"], indent=2, ensure_ascii=True))
        return 0
    print(f"Parsed: {result.parsed_files}")
    print(f"Partially parsed: {len(result.partially_parsed)}")
    for path, ranges in result.partially_parsed:
        for lines in ranges:
            print(f"  {_printable(path)}:{lines.start}-{lines.end}")
    print(f"Skipped: {len(result.skipped)}")
    for item in result.skipped:
        print(f"  {_printable(item.path)} ({item.reason})")
    return 0


def _fail(message: str, hint: str = "") -> int:
    print(f"ownertrace: {_printable(message)}", file=sys.stderr)
    if hint:
        print(f"  {_printable(hint)}", file=sys.stderr)
    return 2


def _printable(text: str) -> str:
    """Escape characters a file name could use to rewrite or spoof terminal output."""
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode() for c in text
    )
