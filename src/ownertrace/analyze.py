"""Turn a source tree and a route list into the matrix."""

from __future__ import annotations

from collections import Counter

from ownertrace.core.idparams import is_path_id, path_variables
from ownertrace.core.model import AuthStatus, IdParam, OwnershipStatus, Result, Route, Row
from ownertrace.core.project import load
from ownertrace.frameworks.base import Framework
from ownertrace.frameworks.fastapi import FastAPI
from ownertrace.frameworks.nestjs import NestJS
from ownertrace.frameworks.spring import Spring
from ownertrace.io.reader import SourceTree
from ownertrace.lang.parser import SourceParser

FRAMEWORKS = {f.technology: f for f in (Spring, FastAPI, NestJS)}


def analyze(tree: SourceTree, routes: list[Route], parser: SourceParser) -> Result:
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
        analyzers[technology] = factory(project, tree)
    unsupported: Counter[str] = Counter()
    for route in routes:
        analyzer = analyzers.get(route.technology)
        if analyzer is None:
            unsupported[route.technology or "unknown"] += 1
            result.rows.append(_unsupported(route))
            continue
        try:
            result.rows.append(analyzer.analyze(route))
        except RecursionError:
            row = _unsupported(route)
            row.reasons = ["the code is nested too deeply to analyze"]
            result.rows.append(row)
    for technology, count in sorted(unsupported.items()):
        result.notes.append(f"{count} endpoints from {technology} are listed but not analyzed")
    result.skipped = sorted({*result.skipped, *tree.skipped}, key=lambda s: (s.path, s.reason))
    result.rows.sort(key=lambda r: (r.path, r.method, r.file, r.line))
    return result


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
