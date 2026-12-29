"""Patterns, requirements, ID names, route import and reports."""

import csv
import io
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from ownertrace.core.idparams import is_path_id, is_value_id, path_variables
from ownertrace.core.model import AuthStatus, Evidence, IdParam, OwnershipStatus, Result, Row
from ownertrace.core.paths import Match, match
from ownertrace.core.requirement import (
    All,
    AnyOf,
    Atom,
    Kind,
    Negation,
    Requirement,
    render_roles,
    status,
)
from ownertrace.frameworks import spel
from ownertrace.lang import ir
from ownertrace.report import csv_report, html_report
from ownertrace.routes.noir import RoutesError, load_noir


@pytest.mark.parametrize(
    ("pattern", "route", "expected"),
    [
        ("/a/**", "/a", Match.ALL),
        ("/a/**", "/a/b/{id}", Match.ALL),
        ("/a/*", "/a/{id}", Match.ALL),
        ("/a/{x}", "/a/{id}", Match.ALL),
        ("/a/list", "/a/{id}", Match.SOME),
        ("/a/{x:[0-9]+}", "/a/{id}", Match.SOME),
        ("/a/*", "/a/b/c", Match.NONE),
        ("/**/c", "/a/b/c", Match.ALL),
        ("/a/*.js", "/a/x.js", Match.ALL),
        ("/a", "/b", Match.NONE),
        ("/a/b", "/a/{*rest}", Match.SOME),
    ],
)
def test_patterns(pattern: str, route: str, expected: Match) -> None:
    assert match(pattern, route) is expected


def test_patterns_from_hostile_code_finish() -> None:
    assert match("/**" * 60 + "/x", "/a" * 60) is Match.NONE
    assert match("/" + "*a" * 3000, "/" + "a" * 3000 + "b") is Match.NONE


ROLE, USER = Atom(Kind.ROLE, "A"), Atom(Kind.AUTHENTICATED)
PUBLIC, UNKNOWN = Atom(Kind.PUBLIC), Atom(Kind.UNKNOWN)


@pytest.mark.parametrize(
    ("requirement", "expected"),
    [
        (None, AuthStatus.NO_CHECK_FOUND),
        (AnyOf((ROLE, PUBLIC)), AuthStatus.PUBLIC),
        (AnyOf((ROLE, USER)), AuthStatus.AUTHENTICATED),
        (All((PUBLIC, ROLE)), AuthStatus.ROLE_BASED),
        (All((ROLE, Atom(Kind.DENY))), AuthStatus.DENIED),
        (All((USER, UNKNOWN)), AuthStatus.UNKNOWN),
        # The unknown part cannot change these two.
        (AnyOf((PUBLIC, UNKNOWN)), AuthStatus.PUBLIC),
        (All((Atom(Kind.DENY), UNKNOWN)), AuthStatus.DENIED),
        # A plain user is refused whatever the unknown part says.
        (All((ROLE, UNKNOWN)), AuthStatus.ROLE_BASED),
        (AnyOf((ROLE, UNKNOWN)), AuthStatus.UNKNOWN),
        (Negation(ROLE), AuthStatus.PUBLIC),
        (All((USER, Negation(Atom(Kind.ANONYMOUS)))), AuthStatus.AUTHENTICATED),
    ],
)
def test_requirement_status(requirement: Requirement | None, expected: AuthStatus) -> None:
    assert status(requirement) is expected


def test_roles_keep_and_or_or_apart() -> None:
    b, c = Atom(Kind.ROLE, "B"), Atom(Kind.ROLE, "C")
    assert render_roles(All((AnyOf((ROLE, b)), c))) == "(A OR B) AND C"
    assert render_roles(All((USER, AnyOf((ROLE, AnyOf((b, c))))))) == "A OR B OR C"


def test_id_names() -> None:
    assert all(is_path_id(n) for n in ("id", "orderId", "user_id", "slug", "username", "uuid"))
    assert not any(is_path_id(n) for n in ("lang", "version", "csrf_token"))
    assert is_value_id("accountNumber") and is_value_id("order_id")
    # A session in the path is an object that a user can own.
    assert is_path_id("sessionId") and not is_path_id("requestId")
    assert not any(is_value_id(n) for n in ("name", "paid", "valid", "email", "sessionId"))
    assert path_variables("/a/{id:[0-9]+}/:slug/{p:path}") == ["id", "p", "slug"]


@pytest.mark.parametrize("text", ["(" * 500, "a and", "#", "'open", "a b", "x" * 5000, "T(", "{1,"])
def test_bad_expressions_are_refused(text: str) -> None:
    with pytest.raises(spel.SpelError):
        spel.parse(text, 1)


def test_expression() -> None:
    parsed = spel.parse("hasRole('A') and !(#o?.owner == principal['id'])", 1)
    assert ir.text(parsed) == "hasRole('A') and not #o.owner == principal.id"


# Route import


def endpoint(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "method": "get",
        "url": "/x/{id}",
        "handler": {"name": "C.f", "path": "scan/root/src/C.java", "line": 3},
        "details": {"technology": "java_spring"},
    }
    return {**base, **changes}


def write(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document))
    return path


def test_routes_are_mapped_to_files_in_the_tree(tmp_path: Path) -> None:
    file = write(tmp_path / "r.json", {"endpoints": [endpoint(), endpoint()]})
    (route,) = load_noir(file, ["src/C.java", "other/C.java"])
    assert (route.method, route.file, route.line) == ("GET", "src/C.java", 3)


@pytest.mark.parametrize(
    "path", ["/etc/passwd", "../../../etc/passwd", "src/../../C.java", "", "C.java\0"]
)
def test_route_paths_cannot_leave_the_tree(tmp_path: Path, path: str) -> None:
    file = write(
        tmp_path / "r.json", {"endpoints": [endpoint(handler={"name": "f", "path": path})]}
    )
    (route,) = load_noir(file, ["src/C.java"])
    assert route.file is None


@pytest.mark.parametrize(
    "content", ["", "[", "3", "{}", '{"endpoints": 1}', "[" * 100_000, '{"a": NaN}']
)
def test_bad_route_files_are_errors(tmp_path: Path, content: str) -> None:
    file = tmp_path / "r.json"
    file.write_text(content)
    with pytest.raises(RoutesError):
        load_noir(file, [])


def test_odd_entries_are_skipped(tmp_path: Path) -> None:
    items = [None, 3, {}, endpoint(method=1), endpoint(handler=[]), endpoint(details="x")]
    assert len(load_noir(write(tmp_path / "r.json", items), [])) == 2


# Reports

HOSTILE = "<img src=x onerror=alert(1)>\"'</script>\u202e\x1b"


def result(text: str) -> Result:
    row = Row("GET", text, text, text, 1, "spring", AuthStatus.PUBLIC, text)
    row.auth_evidence = [Evidence(text, 1, text)]
    row.id_params = [IdParam("path", text)]
    row.ownership, row.ownership_evidence = OwnershipStatus.FOUND, [Evidence(text, 1, text)]
    row.reasons = [text]
    return Result([row], 1, [], [], [text])


def test_html_escapes_everything() -> None:
    # The lines around the evidence come from the source as well.
    page = html_report.render(result(HOSTILE), lambda _, n: [(n, HOSTILE), (n + 1, "\t" + HOSTILE)])
    tags: list[tuple[str, list[str]]] = []
    links: list[str] = []

    class Collect(HTMLParser):
        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            tags.append((tag, [k for k, _ in attrs]))
            links.extend(v or "" for k, v in attrs if k == "href")

    Collect().feed(page)
    assert "img" not in [t for t, _ in tags]
    assert [t for t, _ in tags].count("script") == 1
    assert not any(k.startswith("on") or k == "src" for _, keys in tags for k in keys)
    assert links == ["#found", "#e1"]  # Only to places on the same page.
    assert "\x1b" not in page and "\u202e" not in page
    assert "default-src 'none'" in page and "http://" not in page and "https://" not in page


def test_html_starts_with_the_rows_to_review() -> None:
    def row(path: str, framework: str, auth: AuthStatus, owned: OwnershipStatus) -> Row:
        made = Row("GET", path, "h", "f", 1, framework, auth)
        made.ownership = owned
        return made

    rows = [
        row("/other", "gin", AuthStatus.UNKNOWN, OwnershipStatus.NOT_APPLICABLE),
        row("/found", "spring", AuthStatus.AUTHENTICATED, OwnershipStatus.FOUND),
        row("/admin", "spring", AuthStatus.ROLE_BASED, OwnershipStatus.NOT_FOUND),
        row("/first", "spring", AuthStatus.AUTHENTICATED, OwnershipStatus.NOT_FOUND),
    ]
    page = html_report.render(Result(rows, 1, [], [], []))
    for part in page.split("<main>"):  # The index and the entries.
        order = sorted(("/other", "/found", "/admin", "/first"), key=part.index)
        assert order == ["/first", "/admin", "/found", "/other"]
    assert "<h1>2 of 4 endpoints to review</h1>" in page
    # Every link of the index has a target.
    targets = set(re.findall(r'href="#(\w+)"', page))
    assert len(targets) == 8 and all(f'id="{t}"' in page for t in targets)


def test_html_says_a_missing_check_once() -> None:
    row = Row("GET", "/a", "h", "f", 1, "spring", AuthStatus.AUTHENTICATED)
    row.ownership = OwnershipStatus.NOT_FOUND
    row.id_params = [IdParam("path", "id"), IdParam("body", "shop")]
    row.reasons = ["id, body:shop: no comparison with the current user found"]
    assert "<dt>Why</dt>" not in html_report.render(Result([row], 1, [], [], []))
    # A reason about some of the IDs says more than the ownership line.
    row.reasons = ["body:shop: no comparison with the current user found"]
    assert "<dt>Why</dt>" in html_report.render(Result([row], 1, [], [], []))


@pytest.mark.parametrize("start", ["=", "+", "-", "@", "\t=", "\r=", " =", "\n@", "＝"])
def test_csv_cannot_start_a_formula(start: str) -> None:
    text = csv_report.render(result(start + 'cmd|"/c calc"!A1'))
    (header, row) = csv.reader(io.StringIO(text))
    cells = dict(zip(header, row, strict=True))
    assert len(header) == 11
    for name in ("path", "handler", "roles", "file", "review_reason"):
        assert cells[name].startswith("'")
    assert "\n" not in "".join(row) and "\t" not in "".join(row)


def test_api_descriptions_do_not_repeat_endpoints_of_the_code() -> None:
    from ownertrace.analyze import _without_copies
    from ownertrace.core.model import Route

    code = Route("GET", "/orders/:id", "ts_nestjs", "Orders.find", "a.ts", 3)
    same = Route("GET", "/orders/{orderId}", "oas3", "", "", 0)
    other = Route("DELETE", "/orders/{orderId}", "oas3", "", "", 0)
    assert _without_copies([code, same, other], {"ts_nestjs"}) == ([code, other], 1)
