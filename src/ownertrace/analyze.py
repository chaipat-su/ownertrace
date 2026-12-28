"""Turn a source tree and a route list into the matrix."""

from __future__ import annotations

import re
from collections import Counter

from ownertrace.core.idparams import is_path_id, path_variables
from ownertrace.core.model import (
    SUPPORTED,
    AuthStatus,
    IdParam,
    OwnershipStatus,
    Result,
    Route,
    Row,
)
from ownertrace.core.project import load
from ownertrace.declared import Declared
from ownertrace.frameworks.base import Framework
from ownertrace.frameworks.fastapi import FastAPI
from ownertrace.frameworks.nestjs import NestJS
from ownertrace.frameworks.spring import Spring
from ownertrace.io.reader import SourceTree
from ownertrace.lang.parser import SourceParser

FRAMEWORKS = {f.technology: f for f in (Spring, FastAPI, NestJS)}


def analyze(
    tree: SourceTree,
    routes: list[Route],
    parser: SourceParser,
    declared: Declared | None = None,
) -> Result:
    declared = declared or Declared()
    result = Result([], 0, [], [])
    analyzers: dict[str, Framework] = {}
    for technology in dict.fromkeys(r.technology for r in routes):
        factory = FRAMEWORKS.get(technology)
        if factory is None:
            continue
        project = load(tree, factory.language, parser)
        result.parsed_files += project.parsed_files
        result.partially_parsed += project.partially_parsed
        result.skipped += project.skipped
        analyzers[technology] = factory(project, tree, declared)
    unsupported: Counter[str] = Counter()
    routes, repeated = _without_copies(routes, set(analyzers))
    if repeated:
        result.notes.append(
            f"{repeated} endpoints of API descriptions are the same as endpoints in the code"
        )
    for route in routes:
        analyzer = analyzers.get(route.technology)
        if analyzer is None:
            unsupported[route.technology or "unknown"] += 1
            result.rows.append(_unsupported(route))
            continue
        try:
            row = analyzer.analyze(route)
        except RecursionError:
            row = _unsupported(route)
            row.reasons = ["the code is nested too deeply to analyze"]
        declared.apply(row)
        result.rows.append(row)
    for technology, count in sorted(unsupported.items()):
        result.notes.append(f"{count} endpoints from {technology} are listed but not analyzed")
    result.notes += declared.unused()
    result.declared = [str(c.evidence) for c in declared.checks]
    read = [r for r in result.rows if r.framework in SUPPORTED]
    missing = sum(r.auth_status is AuthStatus.NO_CHECK_FOUND for r in read)
    if len(read) >= 10 and missing >= 0.8 * len(read):
        result.notes.append(
            f"{missing} of {len(read)} endpoints have no access check. The way this application "
            "checks access was probably not recognized. Name its checks in a --config file"
        )
    result.skipped = sorted({*result.skipped, *tree.skipped}, key=lambda s: (s.path, s.reason))
    result.rows.sort(key=lambda r: (r.path, r.method, r.file, r.line))
    return result


def _without_copies(routes: list[Route], supported: set[str]) -> tuple[list[Route], int]:
    """An OpenAPI file next to the code lists the same endpoints a second time."""

    def key(route: Route) -> tuple[str, str]:
        return route.method, re.sub(r"\{[^}]*\}|:\w+", "{}", route.path.rstrip("/"))

    known = {key(r) for r in routes if r.technology in supported}
    kept = [
        r for r in routes if r.technology in supported or r.handler or r.file or key(r) not in known
    ]
    return kept, len(routes) - len(kept)


def _unsupported(route: Route) -> Row:
    ids = [IdParam("path", n) for n in path_variables(route.path) if is_path_id(n)]
    return Row(
        route.method,
        route.path,
        route.handler or "",
        route.file or "",
        route.line or 0,
        route.technology,
        AuthStatus.UNKNOWN,
        id_params=ids,
        ownership=OwnershipStatus.UNKNOWN if ids else OwnershipStatus.NOT_APPLICABLE,
        reasons=["this framework is not supported yet"],
    )
