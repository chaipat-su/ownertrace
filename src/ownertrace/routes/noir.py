"""Import the endpoint list that OWASP Noir writes with "noir scan PATH -f json".

The file is untrusted input. Its paths are only used to look up files that the safe reader
found on its own, never to open anything.
"""

from __future__ import annotations

import json
from collections.abc import Collection
from pathlib import Path
from typing import Any

from ownertrace.core.model import Route

MAX_BYTES = 64 * 1024 * 1024
MAX_ROUTES = 100_000


class RoutesError(ValueError):
    """The route file cannot be used."""


def load_noir(path: Path, files: Collection[str]) -> list[Route]:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise RoutesError(f"cannot read the route file: {error.strerror}") from error
    if len(data) > MAX_BYTES:
        raise RoutesError("the route file is too large")
    try:
        document = json.loads(data)
    except (ValueError, RecursionError) as error:
        raise RoutesError("the route file is not valid JSON") from error
    items = document.get("endpoints") if isinstance(document, dict) else document
    if not isinstance(items, list):
        raise RoutesError('the route file has no "endpoints" list')
    if len(items) > MAX_ROUTES:
        raise RoutesError("the route file lists too many endpoints")
    index: dict[str, list[str]] = {}
    for name in files:
        index.setdefault(name.rpartition("/")[2], []).append(name)
    routes = [r for item in items if (r := _route(item, index)) is not None]
    return list(dict.fromkeys(routes))


def _route(item: Any, index: dict[str, list[str]]) -> Route | None:
    if not isinstance(item, dict):
        return None
    method, url = item.get("method"), item.get("url")
    if not isinstance(method, str) or not isinstance(url, str):
        return None
    details = item.get("details")
    technology = details.get("technology") if isinstance(details, dict) else None
    handler = item.get("handler")
    name = file = line = None
    if isinstance(handler, dict):
        if isinstance(handler.get("name"), str):
            name = handler["name"]
        if isinstance(handler.get("path"), str):
            file = _locate(handler["path"], index)
        if type(handler.get("line")) is int and handler["line"] > 0:
            line = handler["line"]
    if not url.startswith("/"):
        url = "/" + url
    return Route(
        method.upper()[:20],
        url[:2000],
        technology if isinstance(technology, str) else "",
        name,
        file,
        line,
    )


def _locate(path: str, index: dict[str, list[str]]) -> str | None:
    """Noir prefixes paths with the scanned directory, so match by the longest suffix."""
    path = path.replace("\\", "/").removeprefix("./")
    fits = [
        f for f in index.get(path.rpartition("/")[2], []) if path == f or path.endswith("/" + f)
    ]
    return max(fits, key=len, default=None)
