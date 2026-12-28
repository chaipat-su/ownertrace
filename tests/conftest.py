"""Build a small application on disk and analyze it."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from textwrap import dedent

import pytest

from ownertrace.analyze import analyze
from ownertrace.core.model import Route, Row
from ownertrace.declared import Declared
from ownertrace.io.reader import SourceTree
from ownertrace.lang.parser import SourceParser

Analyze = Callable[..., Row]


@pytest.fixture(scope="session")
def source_parser() -> Iterator[SourceParser]:
    with SourceParser() as parser:
        yield parser


@pytest.fixture
def run(tmp_path: Path, source_parser: SourceParser) -> Analyze:
    def call(
        files: dict[str, str],
        technology: str,
        handler: str,
        method: str,
        path: str,
        declared: Declared | None = None,
    ) -> Row:
        for name, text in files.items():
            target = tmp_path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(dedent(text))
        owner = handler.partition(".")[0]
        file, line = next(
            (name, number)
            for name in files
            for number, text in enumerate((tmp_path / name).read_text().splitlines(), 1)
            if (owner if "." in handler else f"def {handler}(") in text
            and ("class" in text or "def" in text)
        )
        route = Route(method, path, technology, handler, file, line)
        return analyze(SourceTree(tmp_path), [route], source_parser, declared).rows[0]

    return call
