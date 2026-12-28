"""Compare security rule patterns with route templates.

A route such as /orders/{id} stands for many paths, so a pattern can match all of them,
some of them or none. The difference matters: a rule for /orders/export says nothing about
/orders/{id} in general.
"""

from __future__ import annotations

import re
from enum import Enum
from functools import cache


class Match(Enum):
    ALL = "all"
    SOME = "some"
    NONE = "none"


def match(pattern: str, route: str) -> Match:
    pattern_parts, route_parts = _split(pattern), _split(route)
    if len(pattern_parts) > 64 or len(route_parts) > 64:
        return Match.SOME
    if _compare(pattern_parts, route_parts, True):
        return Match.ALL
    return Match.SOME if _compare(pattern_parts, route_parts, False) else Match.NONE


def _split(path: str) -> tuple[str, ...]:
    # Slashes inside a {name:regex} segment do not separate segments.
    path = re.sub(r"\{\*[\w-]+\}", "**", path)
    path = re.sub(r"\{[\w-]+\}", "*", path)
    path = re.sub(r"\{[\w-]+:(?:[^{}]|\{[^{}]*\})*\}", "\0", path)
    return tuple(path.removeprefix("/").split("/"))


def _compare(pattern: tuple[str, ...], route: tuple[str, ...], whole: bool) -> bool:
    @cache
    def run(i: int, j: int) -> bool:
        if i == len(pattern):
            return j == len(route) or (not whole and route[j:] == ("**",))
        if pattern[i] == "**":
            return any(run(i + 1, k) for k in range(j, len(route) + 1))
        if j == len(route):
            return False
        if route[j] == "**":
            return not whole and (run(i, j + 1) or run(i + 1, j) or run(i + 1, j + 1))
        test = _covers if whole else _overlaps
        return test(pattern[i], route[j]) and run(i + 1, j + 1)

    return run(0, 0)


def _covers(pattern: str, segment: str) -> bool:
    if pattern == "*":
        return True
    if pattern == segment:
        return True
    if any(c in segment for c in "*\0"):
        return False
    return "\0" not in pattern and _glob(pattern, segment)


def _overlaps(pattern: str, segment: str) -> bool:
    if any(c in segment for c in "*\0"):
        return True
    return "\0" in pattern or _glob(pattern, segment)


def _glob(pattern: str, text: str) -> bool:
    """* and ? matching in linear space, without regex backtracking on untrusted input."""
    p = t = 0
    star, mark = -1, 0
    while t < len(text):
        if p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif p < len(pattern) and pattern[p] in ("?", text[t]):
            p += 1
            t += 1
        elif star >= 0:
            p, mark = star + 1, mark + 1
            t = mark
        else:
            return False
    return all(c == "*" for c in pattern[p:])
