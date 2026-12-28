"""What a caller must satisfy to reach a handler, as a three-valued boolean expression.

Instead of pattern matching on shapes such as "hasRole or permitAll", an expression is
evaluated for three callers: anonymous, signed in without any role, and signed in with
every role. The answers decide the status, so nested and negated rules need no special
cases, and an atom we cannot interpret only makes the status UNKNOWN if it matters.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import Enum

from ownertrace.core.model import AuthStatus, Evidence


class Kind(Enum):
    PUBLIC = "public"
    ANONYMOUS = "anonymous"
    AUTHENTICATED = "authenticated"
    ROLE = "role"
    OWNER = "owner"
    DENY = "deny"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Atom:
    kind: Kind
    text: str = ""
    evidence: Evidence | None = None


@dataclass(frozen=True, slots=True)
class All:
    items: tuple[Requirement, ...]


@dataclass(frozen=True, slots=True)
class AnyOf:
    items: tuple[Requirement, ...]


@dataclass(frozen=True, slots=True)
class Negation:
    item: Requirement


Requirement = Atom | All | AnyOf | Negation


def roles(names: list[str], evidence: Evidence | None) -> Requirement:
    return AnyOf(tuple(Atom(Kind.ROLE, n, evidence) for n in names))


def atoms(requirement: Requirement) -> Iterator[Atom]:
    stack = [requirement]
    while stack:
        item = stack.pop()
        if isinstance(item, Atom):
            yield item
        elif isinstance(item, Negation):
            stack.append(item.item)
        else:
            stack.extend(reversed(item.items))


def status(requirement: Requirement | None) -> AuthStatus:
    if requirement is None:
        return AuthStatus.NO_CHECK_FOUND
    # (passes as anonymous, as a plain user, as a user with every role)
    anonymous = _evaluate(requirement, lambda kind: _ANONYMOUS.get(kind))
    if anonymous:
        return AuthStatus.PUBLIC
    plain = _evaluate(requirement, lambda kind: _PLAIN.get(kind))
    if anonymous is None:
        return AuthStatus.UNKNOWN
    if plain:
        return AuthStatus.AUTHENTICATED
    privileged = _evaluate(requirement, lambda kind: _PRIVILEGED.get(kind))
    if plain is None:
        return AuthStatus.UNKNOWN
    if privileged is None:
        # A plain user is refused whatever the unread part says. The reason stays in the row.
        known = any(a.kind is Kind.ROLE for a in atoms(requirement))
        return AuthStatus.ROLE_BASED if known else AuthStatus.UNKNOWN
    return AuthStatus.ROLE_BASED if privileged else AuthStatus.DENIED


_ANONYMOUS = {
    Kind.PUBLIC: True,
    Kind.ANONYMOUS: True,
    Kind.AUTHENTICATED: False,
    Kind.ROLE: False,
    Kind.OWNER: False,
    Kind.DENY: False,
}
_PLAIN = {**_ANONYMOUS, Kind.ANONYMOUS: False, Kind.AUTHENTICATED: True, Kind.OWNER: True}
_PRIVILEGED = {**_PLAIN, Kind.ROLE: True}


def _evaluate(item: Requirement, lookup: Callable[[Kind], bool | None]) -> bool | None:
    if isinstance(item, Atom):
        return lookup(item.kind)
    if isinstance(item, Negation):
        value = _evaluate(item.item, lookup)
        return None if value is None else not value
    values = [_evaluate(i, lookup) for i in item.items]
    decisive = isinstance(item, AnyOf)
    if decisive in values:
        return decisive
    return None if None in values else not decisive


def render_roles(requirement: Requirement | None) -> str:
    """The role part of the expression, keeping AND, OR and NOT visible."""
    return "" if requirement is None else _render(requirement, False)


def _render(item: Requirement, nested: bool) -> str:
    if isinstance(item, Atom):
        if item.kind is Kind.ROLE:
            return item.text
        return "(object owner)" if item.kind is Kind.OWNER else ""
    if isinstance(item, Negation):
        inner = _render(item.item, True)
        return f"NOT {inner}" if inner else ""
    # Flatten "(A or B) or C".
    items: list[Requirement] = []
    for part in item.items:
        items += (
            part.items
            if type(part) is type(item) and not isinstance(part, Atom | Negation)
            else [part]
        )
    parts = list(dict.fromkeys(p for i in items if (p := _render(i, True))))
    if len(parts) == 1:
        # A lone group needs no parentheses of its own.
        parts = [p for i in items if (p := _render(i, nested))][:1]
    if parts == ["(object owner)"]:
        return ""
    text = (" AND " if isinstance(item, All) else " OR ").join(parts)
    return f"({text})" if nested and len(parts) > 1 else text
