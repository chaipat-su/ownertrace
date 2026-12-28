"""Access checks that a user names in a file, for code that the tool cannot read.

The file is only read when it is given on the command line. A file that was picked up from the
scanned tree could switch off the findings about the tree.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ownertrace.core.model import AuthStatus, Evidence, OwnershipStatus, Row
from ownertrace.core.paths import Match, match
from ownertrace.core.requirement import Atom, Kind, Requirement, render_roles, roles
from ownertrace.lang import ir

MAX_BYTES = 1024 * 1024
_GRANTS = {"public", "authenticated", "role", "nothing"}
_KEYS = {"name", "paths", "except", "grants", "roles", "ownership"}


class ConfigError(ValueError):
    """The configuration file cannot be used."""


@dataclass(slots=True, eq=False)
class Check:
    """One entry: a check with a name in the code, or one that covers paths."""

    evidence: Evidence
    grants: str
    names: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()
    roles: tuple[str, ...] = ()
    # Names of the IDs it compares with the user.
    ownership: tuple[str, ...] = ()
    used: bool = False

    def requirement(self, given: list[str] | None = None) -> Requirement | None:
        """given: the strings passed where the check is used, as in @Perm("order:read")."""
        if self.grants == "nothing":
            return None
        if self.grants == "public":
            return Atom(Kind.PUBLIC, "", self.evidence)
        if self.grants == "authenticated":
            return Atom(Kind.AUTHENTICATED, "", self.evidence)
        wanted = list(self.roles) or given or [f"<{(self.names or self.paths)[0]}>"]
        return roles(wanted, self.evidence)


@dataclass(slots=True)
class Declared:
    checks: list[Check] = field(default_factory=list)

    def named(self, name: str | None) -> Check | None:
        if not name:
            return None
        last = name.rpartition(".")[2]
        found = next((c for c in self.checks if name in c.names or last in c.names), None)
        if found is not None:
            found.used = True
        return found

    def on(self, marks: Iterator[ir.Annotation] | list[ir.Annotation]) -> list[Requirement]:
        """What the declared annotations or decorators of a handler ask for."""
        found = []
        for mark in marks:
            check = self.named(mark.name)
            if check is None:
                continue
            made = check.requirement(
                [
                    a.value
                    for arg in (*mark.args, *(v for _, v in mark.kwargs))
                    for a in ir.walk(arg)
                    if isinstance(a, ir.Lit) and isinstance(a.value, str)
                ]
            )
            if made is not None:
                found.append(made)
        return found

    def apply(self, row: Row) -> None:
        """Rules for paths, and the ownership that declared checks prove."""
        applied = [c for c in self.checks if c.names and c.evidence in row.auth_evidence]
        for check in self.checks:
            if check.paths and self._covers(check, row):
                check.used = True
                applied.append(check)
                self._access(check, row)
        for check in applied:
            _own(check, row)

    def _covers(self, check: Check, row: Row) -> bool:
        if any(match(p, row.path) is not Match.NONE for p in check.excluded):
            return False
        return any(match(p, row.path) is Match.ALL for p in check.paths)

    def _access(self, check: Check, row: Row) -> None:
        requirement = check.requirement()
        if requirement is None:
            return
        open_ = (AuthStatus.NO_CHECK_FOUND, AuthStatus.UNKNOWN)
        if check.grants == "public":
            replaces = row.auth_status in open_
        elif check.grants == "authenticated":
            replaces = row.auth_status in (*open_, AuthStatus.PUBLIC)
        else:
            replaces = row.auth_status not in (AuthStatus.ROLE_BASED, AuthStatus.DENIED)
        row.auth_evidence.append(check.evidence)
        if replaces:
            row.auth_status = {
                "public": AuthStatus.PUBLIC,
                "authenticated": AuthStatus.AUTHENTICATED,
                "role": AuthStatus.ROLE_BASED,
            }[check.grants]
            row.roles = render_roles(requirement)
        elif check.grants == "role" and row.auth_status is AuthStatus.ROLE_BASED:
            row.review(f"{check.evidence} also asks for {render_roles(requirement)}")

    def unused(self) -> list[str]:
        return [
            f"{c.evidence.file}:{c.evidence.line} matched no endpoint: "
            + ", ".join(c.names or c.paths)
            for c in self.checks
            if not c.used
        ]


def _own(check: Check, row: Row) -> None:
    wanted = {n for n in check.ownership}
    held = [p for p in row.id_params if p.name in wanted and p not in row.checked_params]
    if not held:
        return
    row.checked_params += held
    row.ownership_evidence.append(
        Evidence(check.evidence.file, check.evidence.line, check.evidence.text, "check")
    )
    names = ", ".join(p.name for p in held)
    known = {p.name for p in held} | {p.label for p in held}
    row.reasons = [r for r in row.reasons if not known.issuperset(_subject(r))]
    row.review(f"{names}: checked according to {check.evidence.file}:{check.evidence.line}")
    if all(p in row.checked_params for p in row.id_params):
        row.ownership = OwnershipStatus.FOUND


def _subject(reason: str) -> list[str]:
    """The IDs a reason such as "id, body:userId: no comparison ..." is about."""
    return reason.partition(": ")[0].split(", ")


def load_declared(path: Path) -> Declared:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise ConfigError(f"cannot read the config file: {error.strerror}") from error
    if len(data) > MAX_BYTES:
        raise ConfigError("the config file is too large")
    try:
        text = data.decode("utf-8")
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except (yaml.YAMLError, UnicodeDecodeError, RecursionError) as error:
        raise ConfigError("the config file is not valid YAML") from error
    if root is None:
        return Declared()
    top = _mapping(root)
    unknown = set(top) - {"checks"}
    if unknown:
        raise ConfigError(f"unknown key {sorted(unknown)[0]!r}, expected 'checks'")
    items = top.get("checks")
    if items is None:
        return Declared()
    if not isinstance(items, yaml.SequenceNode):
        raise _error(items, "'checks' must be a list")
    lines = text.splitlines()
    return Declared([_check(item, path.name, lines) for item in items.value])


def _check(node: yaml.Node, file: str, lines: list[str]) -> Check:
    entry = _mapping(node)
    unknown = set(entry) - _KEYS
    if unknown:
        raise _error(node, f"unknown key {sorted(unknown)[0]!r}")
    values = {k: _strings(v) for k, v in entry.items()}
    names, paths = values.get("name", ()), values.get("paths", ())
    if bool(names) == bool(paths):
        raise _error(node, "an entry needs either 'name' or 'paths'")
    if values.get("except") and not paths:
        raise _error(node, "'except' needs 'paths'")
    if any(not p.startswith("/") for p in (*paths, *values.get("except", ()))):
        raise _error(node, "a path starts with /")
    wanted = values.get("roles", ())
    grants = "".join(values.get("grants", ())) or ("role" if wanted else "authenticated")
    if grants not in _GRANTS:
        raise _error(node, f"'grants' must be one of {', '.join(sorted(_GRANTS))}")
    if wanted and grants != "role":
        raise _error(node, "'roles' needs 'grants: role'")
    owned = values.get("ownership", ())
    if owned and grants in ("nothing", "public"):
        raise _error(node, f"'ownership' does not fit 'grants: {grants}'")
    line = node.start_mark.line + 1
    text = lines[line - 1].strip()[:200] if line <= len(lines) else ""
    where = Evidence(f"[config] {file}", line, text)
    return Check(where, grants, names, paths, values.get("except", ()), wanted, owned)


def _mapping(node: yaml.Node) -> dict[str, yaml.Node]:
    if not isinstance(node, yaml.MappingNode):
        raise _error(node, "expected a mapping")
    found: dict[str, yaml.Node] = {}
    for key, value in node.value:
        if not isinstance(key, yaml.ScalarNode):
            raise _error(key, "expected a name")
        if key.value in found:
            raise _error(key, f"{key.value!r} is repeated")
        found[key.value] = value
    return found


def _strings(node: yaml.Node) -> tuple[str, ...]:
    items = node.value if isinstance(node, yaml.SequenceNode) else [node]
    if not all(isinstance(i, yaml.ScalarNode) and i.value for i in items):
        raise _error(node, "expected text or a list of texts")
    return tuple(i.value for i in items)


def _error(node: yaml.Node, message: str) -> ConfigError:
    return ConfigError(f"config line {node.start_mark.line + 1}: {message}")
