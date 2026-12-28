"""Read the URL rules of an Apache Shiro filter chain definition.

Shiro keeps the rules in a map from an Ant pattern to a list of filters, and uses the first
pattern that fits. The order of the put() calls is therefore the order of the rules, as long
as the map keeps it: a plain HashMap does not, so nothing can be said about it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ownertrace.core.model import Evidence
from ownertrace.core.paths import Match, match
from ownertrace.core.project import Project
from ownertrace.core.requirement import All, Atom, Kind, Requirement
from ownertrace.lang import ir

_SETS_RULES = re.compile(
    r"setFilterChainDefinitionMap|addPathDefinitions?|setFilterChainDefinitions"
)
_ADDS = {"put", "addPathDefinition"}
_OPEN = {"anon", "logout"}
_LOGIN = {"authc", "user", "authcBasic", "authcBearer"}
_HARMLESS = {"noSessionCreation", "ssl", "port", "invalidRequest"}
_FILTER = re.compile(r"\s*([\w.-]+)\s*(?:\[([^\]]*)\])?\s*(?:,|$)")


@dataclass(frozen=True, slots=True)
class _Rule:
    # None for a rule that is made at run time, such as one read from a database.
    pattern: str | None
    filters: str | None
    evidence: Evidence
    conditional: bool


@dataclass(slots=True)
class ShiroRules:
    """The rules of one method that sets up the filter."""

    func: ir.Func
    evidence: Evidence
    ordered: bool = True
    rules: list[_Rule] = field(default_factory=list)

    @property
    def module(self) -> ir.Module:
        return self.func.module

    def decide(self, path: str) -> Requirement | None:
        """What the first fitting rule asks for, or None when no rule fits."""
        if not self.ordered:
            return Atom(
                Kind.UNKNOWN,
                f"the Shiro rules are in a HashMap, which keeps no order ({_at(self.evidence)})",
                self.evidence,
            )
        for rule in self.rules:
            if rule.pattern is None:
                return Atom(
                    Kind.UNKNOWN,
                    f"a Shiro rule is made at run time ({_at(rule.evidence)})",
                    rule.evidence,
                )
            found = match(rule.pattern, path)
            if found is Match.NONE:
                continue
            if found is Match.SOME or rule.conditional:
                return Atom(
                    Kind.UNKNOWN,
                    f"the Shiro rule {rule.pattern} may or may not apply ({_at(rule.evidence)})",
                    rule.evidence,
                )
            return _requirement(rule)
        return None


def read_shiro(project: Project) -> list[ShiroRules]:
    found = []
    for cls in project.classes():
        for func in cls.methods:
            source = "\n".join(func.module.lines[func.line - 1 : func.end_line])
            if func.body and "hiro" in "\n".join(cls.module.lines) and _SETS_RULES.search(source):
                found.append(_read(project, func))
    return [f for f in found if f.rules]


def _read(project: Project, func: ir.Func) -> ShiroRules:
    module = func.module
    result = ShiroRules(func, _evidence(module, func.line))
    maps = {
        s.target.id: ir.text(s.value)
        for s in ir.walk_statements(func.body or ())
        if isinstance(s, ir.Assign) and isinstance(s.target, ir.Name)
    }

    def add(call: ir.Call, conditional: bool) -> None:
        name = ir.simple_name(call.func)
        place = _evidence(module, call.line)
        if not isinstance(call.func, ir.Attr):
            return
        if name in ("putAll", "addPathDefinitions", "setFilterChainDefinitions"):
            result.rules.append(_Rule(None, None, place, conditional))
        if name not in _ADDS or len(call.args) != 2:
            return
        pattern = project.strings(module, call.args[0])
        filters = project.strings(module, call.args[1])
        if pattern and not pattern[0].startswith("/"):
            return  # filters.put("jwt", new JwtFilter())
        if not pattern and not _looks_like_rule(call.args[1]):
            return
        made = maps.get(ir.text(call.func.obj), "")
        if re.search(r"(?<!Linked)HashMap\b", made):
            result.ordered = False
        result.rules.append(
            _Rule(
                pattern[0] if pattern else None, filters[0] if filters else None, place, conditional
            )
        )

    def visit(body: tuple[ir.Stmt, ...], conditional: bool) -> None:
        for stmt in body:
            if isinstance(stmt, ir.If):
                visit(stmt.then, True)
                visit(stmt.other, True)
            elif isinstance(stmt, ir.Block):
                visit(stmt.body, True)
            else:
                for root in ir.statement_exprs(stmt):
                    for expr in ir.walk(root):
                        if isinstance(expr, ir.Call):
                            add(expr, conditional)

    visit(func.body or (), False)
    return result


def _looks_like_rule(value: ir.Expr) -> bool:
    return not (isinstance(value, ir.Call) and value.is_new)


def _requirement(rule: _Rule) -> Requirement:
    place = rule.evidence
    names = _FILTER.findall(rule.filters or "")
    if not names:
        return Atom(Kind.UNKNOWN, f"cannot read the Shiro filters at {_at(place)}", place)
    items: list[Requirement] = []
    for name, options in names:
        if name in _OPEN | _HARMLESS:
            continue
        if name in _LOGIN:
            items.append(Atom(Kind.AUTHENTICATED, "", place))
        elif name in ("perms", "roles") and options.strip():
            wanted = [o.strip(" \"'") for o in options.split(",")]
            items += [Atom(Kind.ROLE, w, place) for w in wanted if w]
        else:
            why = f"cannot tell what the Shiro filter {name} requires ({_at(place)})"
            items.append(Atom(Kind.UNKNOWN, why, place))
    if not items:
        return Atom(Kind.PUBLIC, "", place)
    return items[0] if len(items) == 1 else All(tuple(items))


def _evidence(module: ir.Module, line: int) -> Evidence:
    text = module.lines[line - 1].strip() if 0 < line <= len(module.lines) else ""
    return Evidence(module.path, line, text[:200])


def _at(evidence: Evidence) -> str:
    return f"{evidence.file}:{evidence.line}"
