"""Framework-independent data shared by every stage."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


@dataclass(frozen=True, slots=True)
class LineRange:
    """1-based, inclusive source lines."""

    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Skipped:
    """A path the tool did not read, and why. Never dropped silently."""

    path: str
    reason: str


SUPPORTED = frozenset({"spring", "fastapi", "nestjs"})


class AuthStatus(StrEnum):
    PUBLIC = "PUBLIC"
    AUTHENTICATED = "AUTHENTICATED"
    ROLE_BASED = "ROLE_BASED"
    DENIED = "DENIED"
    NO_CHECK_FOUND = "NO_CHECK_FOUND"
    UNKNOWN = "UNKNOWN"


class OwnershipStatus(StrEnum):
    FOUND = "FOUND"
    NOT_FOUND = "NOT_FOUND"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True, order=True)
class Evidence:
    """A place in the source that supports a result."""

    file: str
    line: int
    text: str
    # What the place shows: "check", "use" or "unclear". Empty for an access rule.
    shows: str = field(default="", compare=False)

    def __str__(self) -> str:
        return f"{self.file}:{self.line} {self.text}"


@dataclass(frozen=True, slots=True)
class Route:
    """An endpoint as listed by the route inventory."""

    method: str
    path: str
    technology: str
    handler: str | None = None
    file: str | None = None
    line: int | None = None


@dataclass(frozen=True, slots=True)
class IdParam:
    """A request value that probably names an object. source: path, query, header or body."""

    source: str
    name: str

    @property
    def label(self) -> str:
        return f"{self.source}:{self.name}"


@dataclass(slots=True)
class Row:
    """One line of the matrix."""

    method: str
    path: str
    handler: str
    file: str
    line: int
    framework: str
    auth_status: AuthStatus = AuthStatus.UNKNOWN
    roles: str = ""
    auth_evidence: list[Evidence] = field(default_factory=list)
    id_params: list[IdParam] = field(default_factory=list)
    ownership: OwnershipStatus = OwnershipStatus.UNKNOWN
    ownership_evidence: list[Evidence] = field(default_factory=list)
    # The parameters that are compared with the current user.
    checked_params: list[IdParam] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def path_checked(self) -> bool:
        """The object in the path is checked, and only other IDs of the request are not."""
        rest = [p for p in self.id_params if p not in self.checked_params]
        return bool(self.checked_params) and all(p.source != "path" for p in rest)

    def review(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)


@dataclass(slots=True)
class Result:
    rows: list[Row]
    parsed_files: int
    partially_parsed: list[tuple[str, tuple[LineRange, ...]]]
    skipped: list[Skipped]
    notes: list[str] = field(default_factory=list)
    # The entries of the config file, so that two reports can be compared.
    declared: list[str] = field(default_factory=list)
