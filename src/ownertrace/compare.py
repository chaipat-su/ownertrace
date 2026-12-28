"""Compare two JSON reports and list what a change made worse or unclear.

Only a difference is reported. An endpoint that was already open before the change is not.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ownertrace.core.model import SUPPORTED, AuthStatus, OwnershipStatus

MAX_BYTES = 256 * 1024 * 1024
# What each kind of change means. The first four can fail a pipeline.
FAILING = {
    "no-access-check": "New endpoint, no access check found",
    "looser-access": "Fewer checks than before",
    "lost-ownership-check": "The ownership check is gone",
    "no-ownership-check": "An object ID without an ownership check",
}
INFORMING = {
    "public": "New endpoint that is open to everybody",
    "unclear": "Could not be read, so a person should look",
    "changed-roles": "Other roles than before",
}
KINDS = {**FAILING, **INFORMING}
_RANK = {
    AuthStatus.PUBLIC: 0,
    AuthStatus.NO_CHECK_FOUND: 0,
    AuthStatus.AUTHENTICATED: 1,
    AuthStatus.ROLE_BASED: 2,
    AuthStatus.DENIED: 3,
}


class ReportError(ValueError):
    """A report cannot be compared."""


@dataclass(frozen=True, slots=True)
class Endpoint:
    method: str
    path: str
    handler: str
    file: str
    line: int
    access: AuthStatus
    roles: str
    ownership: OwnershipStatus
    unchecked: frozenset[str]
    path_checked: bool

    @property
    def lacks_owner(self) -> bool:
        return self.ownership is OwnershipStatus.NOT_FOUND and not self.path_checked


@dataclass(frozen=True, slots=True)
class Finding:
    kind: str
    endpoint: Endpoint
    detail: str


@dataclass(slots=True)
class Changes:
    findings: list[Finding] = field(default_factory=list)
    added: int = 0
    removed: int = 0
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Report:
    endpoints: list[Endpoint]
    version: str
    config: list[Any]
    unread: int


def load_report(path: Path) -> Report:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ReportError(f"{path} is too large")
        document = json.loads(data)
    except OSError as error:
        raise ReportError(f"cannot read {path}: {error.strerror}") from error
    except (ValueError, RecursionError) as error:
        if isinstance(error, ReportError):
            raise
        raise ReportError(f"{path} is not valid JSON") from error
    try:
        coverage = document["coverage"]
        return Report(
            [_endpoint(e) for e in document["endpoints"] if e["framework"] in SUPPORTED],
            str(document["tool"]["version"]),
            list(document.get("config", [])),
            len(coverage["skipped"]) + len(coverage["partially_parsed"]),
        )
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise ReportError(f"{path} is not a JSON report of ownertrace scan") from error


def _endpoint(item: dict[str, Any]) -> Endpoint:
    params = item["object_id_params"]
    left = [p for p in params if not p["checked"]]
    return Endpoint(
        str(item["method"]),
        str(item["path"]),
        str(item["handler"]),
        str(item["file"]),
        int(item["line"] or 0),
        AuthStatus(item["auth_status"]),
        str(item["roles"]),
        OwnershipStatus(item["ownership_check"]),
        frozenset(f"{p['in']}:{p['name']}" for p in left),
        len(left) < len(params) and all(p["in"] != "path" for p in left),
    )


def compare(base: Report, head: Report) -> Changes:
    changes = Changes()
    if base.version != head.version:
        changes.notes.append(
            f"the reports come from different versions ({base.version} and {head.version}), "
            "so some changes may come from the tool"
        )
    if base.config != head.config:
        changes.notes.append("the reports were made with different config files")
    if head.unread > base.unread:
        changes.notes.append(
            f"{head.unread - base.unread} more files than before could not be read completely"
        )
    pairs, new, gone = _pair(base.endpoints, head.endpoints)
    changes.added, changes.removed = len(new), len(gone)
    for endpoint in new:
        changes.findings += _new(endpoint)
    for old, endpoint in pairs:
        changes.findings += _changed(old, endpoint)
    order = list(KINDS)
    changes.findings.sort(
        key=lambda f: (order.index(f.kind), f.endpoint.path, f.endpoint.method, f.endpoint.file)
    )
    return changes


def _pair(
    base: list[Endpoint], head: list[Endpoint]
) -> tuple[list[tuple[Endpoint, Endpoint]], list[Endpoint], list[Endpoint]]:
    """Match by route first, and then by handler, for a route whose path was changed."""
    pairs = []
    for key in (
        lambda e: (e.method, _shape(e.path), e.handler, e.file),
        lambda e: (e.method, _shape(e.path)),
        lambda e: (e.method, e.handler, e.file),
    ):
        base, head, found = _match(base, head, key)
        pairs += found
    return pairs, head, base


def _match(
    base: list[Endpoint], head: list[Endpoint], key: Callable[[Endpoint], tuple[str, ...]]
) -> tuple[list[Endpoint], list[Endpoint], list[tuple[Endpoint, Endpoint]]]:
    waiting: dict[tuple[str, ...], list[Endpoint]] = {}
    for endpoint in base:
        waiting.setdefault(key(endpoint), []).append(endpoint)
    pairs, rest = [], []
    for endpoint in head:
        same = waiting.get(key(endpoint))
        if same:
            pairs.append((same.pop(0), endpoint))
        else:
            rest.append(endpoint)
    return [e for group in waiting.values() for e in group], rest, pairs


def _shape(path: str) -> str:
    """The names of the variables do not matter."""
    return re.sub(r"\{[^{}]*\}|:\w+", "{}", path.rstrip("/"))


def _new(endpoint: Endpoint) -> list[Finding]:
    found = []
    if endpoint.access is AuthStatus.NO_CHECK_FOUND:
        found.append(Finding("no-access-check", endpoint, "new endpoint"))
    if endpoint.access is AuthStatus.PUBLIC:
        found.append(Finding("public", endpoint, "new endpoint"))
    if endpoint.lacks_owner and endpoint.access not in (AuthStatus.PUBLIC, AuthStatus.DENIED):
        found.append(Finding("no-ownership-check", endpoint, f"new endpoint, {_ids(endpoint)}"))
    if endpoint.access is AuthStatus.UNKNOWN or endpoint.ownership is OwnershipStatus.UNKNOWN:
        found.append(Finding("unclear", endpoint, f"new endpoint, {_state(endpoint)}"))
    return found


def _changed(old: Endpoint, new: Endpoint) -> list[Finding]:
    found = []
    moved = f"{_access(old)} -> {_access(new)}"
    if old.access is not new.access:
        if new.access is AuthStatus.UNKNOWN:
            found.append(Finding("unclear", new, moved))
        elif old.access is AuthStatus.UNKNOWN:
            if _RANK[new.access] == 0:
                found.append(Finding("unclear", new, moved))
        elif _RANK[new.access] < _RANK[old.access]:
            found.append(Finding("looser-access", new, moved))
    elif old.roles != new.roles:
        found.append(Finding("changed-roles", new, moved))
    if new.access is AuthStatus.PUBLIC:
        return found  # Nobody is signed in, so there is no owner to compare with.
    if old.ownership is OwnershipStatus.FOUND and new.ownership is OwnershipStatus.NOT_FOUND:
        found.append(Finding("lost-ownership-check", new, _ids(new)))
    elif new.lacks_owner and (not old.lacks_owner or new.unchecked - old.unchecked):
        if old.ownership is OwnershipStatus.UNKNOWN:
            found.append(Finding("unclear", new, f"ownership UNKNOWN -> NOT_FOUND, {_ids(new)}"))
        else:
            found.append(Finding("no-ownership-check", new, _ids(new, old)))
    elif new.ownership is OwnershipStatus.UNKNOWN and old.ownership is not new.ownership:
        found.append(Finding("unclear", new, f"ownership {old.ownership.value} -> UNKNOWN"))
    return found


def _ids(endpoint: Endpoint, old: Endpoint | None = None) -> str:
    fresh = endpoint.unchecked - old.unchecked if old else endpoint.unchecked
    return "ID: " + ", ".join(sorted(fresh or endpoint.unchecked))


def _access(endpoint: Endpoint) -> str:
    return endpoint.access.value + (f" [{endpoint.roles}]" if endpoint.roles else "")


def _state(endpoint: Endpoint) -> str:
    return f"access {_access(endpoint)}, ownership {endpoint.ownership.value}"


def failing(changes: Changes, kinds: frozenset[str]) -> int:
    return sum(f.kind in kinds for f in changes.findings)


def as_document(changes: Changes) -> dict[str, Any]:
    return {
        "added": changes.added,
        "removed": changes.removed,
        "findings": [
            {
                "kind": f.kind,
                "method": f.endpoint.method,
                "path": f.endpoint.path,
                "handler": f.endpoint.handler,
                "detail": f.detail,
                "file": f.endpoint.file,
                "line": f.endpoint.line or None,
            }
            for f in changes.findings
        ],
        "notes": changes.notes,
    }


def as_markdown(changes: Changes, limit: int = 100) -> str:
    """For a job summary or a comment, so nothing from the source may act as markup."""
    lines = ["## Authorization changes to review", ""]
    counts = Counter(f.kind for f in changes.findings)
    lines.append(
        f"{changes.added} new and {changes.removed} removed endpoints. "
        + (
            "These are places to review, not confirmed vulnerabilities."
            if changes.findings
            else "Nothing to review was found in this change."
        )
    )
    shown = 0
    for kind, title in KINDS.items():
        if not counts[kind]:
            continue
        lines += ["", f"### {title} ({counts[kind]})", ""]
        lines += ["| Endpoint | What changed | Where |", "| --- | --- | --- |"]
        for finding in (f for f in changes.findings if f.kind == kind):
            if shown == limit:
                break
            shown += 1
            e = finding.endpoint
            cells = (f"{e.method} {e.path}", finding.detail, f"{e.file}:{e.line}")
            lines.append("| " + " | ".join(_code(c) for c in cells) + " |")
    if shown < len(changes.findings):
        lines += ["", f"{len(changes.findings) - shown} more are in the JSON output."]
    lines += [f"\nNote: {_code(n)}" for n in changes.notes]
    return "\n".join(lines) + "\n"


def _code(text: str) -> str:
    """A code span: no links, mentions, HTML or table breaks can come out of it."""
    flat = "".join(c if c.isprintable() else "?" for c in text)
    return "`" + flat.replace("`", "'").replace("|", "¦")[:300] + "`"
