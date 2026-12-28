import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from ownertrace.core.model import LineRange
from ownertrace.lang import parser as parser_module
from ownertrace.lang.parser import ParserLimit, SourceParser
from ownertrace.lang.watchdog import resident_bytes

FIXTURES = Path(__file__).parent.parent / "fixtures/java"
# Found by fuzzing tree-sitter-java 0.23.5: error recovery needs gigabytes for the first
# input and runs for longer than 5 seconds on the second, which is only 6 KB.
MEMORY_BOMB = b"a<" * 200_000
TIME_BOMB = b")+" * 3000


@pytest.fixture(scope="module")
def parser() -> Iterator[SourceParser]:
    with SourceParser() as instance:
        yield instance


def test_valid_file_has_no_errors(parser: SourceParser) -> None:
    assert parser.parse((FIXTURES / "OrderController.java").read_bytes()).errors == ()


def test_broken_file_reports_the_line(parser: SourceParser) -> None:
    assert parser.parse((FIXTURES / "Broken.java").read_bytes()).errors == (LineRange(4, 4),)


@pytest.mark.parametrize(
    "source",
    [
        "record A(int x) {}",
        "sealed interface S permits A {}",
        "class C { int f(Object o) { return switch (o) { case A(int x) -> x; default -> 0; }; } }",
        'class C { String s = """\n  text\n  """; }',
        "class C { void f() { for (var _ : list) {} } }",
    ],
)
def test_modern_syntax_is_supported(parser: SourceParser, source: str) -> None:
    assert parser.parse(source.encode()).errors == ()


@pytest.mark.parametrize(
    "source",
    [
        "import module java.base; class C {}",
        "class C extends B { C(int x) { if (x < 0) throw new E(); super(x); } }",
    ],
)
def test_java_25_syntax_the_grammar_lacks_is_reported(parser: SourceParser, source: str) -> None:
    # If this fails after a grammar upgrade, the limitation in docs/limitations.md is gone.
    assert parser.parse(source.encode()).errors


@pytest.mark.parametrize("source", [b"", b"\xff\xfe\x00class", b"class C { \x00 }"])
def test_odd_bytes_do_not_raise(parser: SourceParser, source: bytes) -> None:
    parser.parse(source)


def test_deep_nesting_does_not_exhaust_the_stack(parser: SourceParser) -> None:
    parser.parse(b"class C { int x = " + b"(" * 50_000 + b"; }")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has only the time limit")
def test_memory_growth_is_stopped_from_outside() -> None:
    # Works without RLIMIT_AS, which macOS does not enforce. The input is 20 KB.
    with SourceParser(timeout_seconds=30.0, memory_bytes=150 * 1024 * 1024) as parser:
        with pytest.raises(ParserLimit):
            parser.parse(MEMORY_BOMB[:20_000])
        assert parser.parse(b"class A {}").errors == ()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has only the time limit")
def test_resident_size_is_measured() -> None:
    assert resident_bytes(os.getpid()) > 1024 * 1024


@pytest.mark.parametrize(
    ("language", "source"),
    [
        ("python", "@router.get('/x')\nasync def f(a: int): ..."),
        ("typescript", "class A { @Get() f() {} }"),
    ],
)
def test_other_languages(parser: SourceParser, language: str, source: str) -> None:
    assert parser.parse(source.encode(), language).errors == ()
    assert parser.parse(b"def (((", language).errors


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has only the time limit")
def test_memory_bomb_is_refused_and_the_parser_recovers(parser: SourceParser) -> None:
    with pytest.raises(ParserLimit):
        parser.parse(MEMORY_BOMB)
    assert parser.parse(b"class A {}").errors == ()


def test_timeout_is_refused_and_the_parser_recovers() -> None:
    with SourceParser() as parser:
        parser.parse(b"class A {}")
        parser._timeout = 0.5
        with pytest.raises(ParserLimit):
            parser.parse(TIME_BOMB)
        parser._timeout = 10.0
        assert parser.parse(b"class A {}").errors == ()


def test_worker_that_cannot_start_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # Must not look like a hostile file, or a broken install would skip everything quietly.
    monkeypatch.setattr(parser_module, "WORKER_COMMAND", [sys.executable, "-c", "pass"])
    with SourceParser() as parser, pytest.raises(RuntimeError):
        parser.parse(b"class A {}")


def test_worker_exits_with_the_parser() -> None:
    with SourceParser() as parser:
        parser.parse(b"class A {}")
        worker = parser._worker
        assert worker is not None and worker.poll() is None
    assert worker.poll() is not None
