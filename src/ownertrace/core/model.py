"""Framework-independent data shared by every stage."""

from __future__ import annotations

from dataclasses import dataclass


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
