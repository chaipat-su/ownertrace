"""What every framework analyzer provides."""

from __future__ import annotations

import re
from typing import Protocol

from ownertrace.core.idparams import is_path_id, is_value_id, path_variables
from ownertrace.core.model import AuthStatus, Evidence, IdParam, Route, Row
from ownertrace.core.ownership import NOTHING, Tracer, Value, compound
from ownertrace.core.project import Project
from ownertrace.core.requirement import All, Kind, Requirement, atoms, render_roles, roles, status
from ownertrace.lang import ir


class Framework(Protocol):
    def analyze(self, route: Route) -> Row: ...


def find_handler(project: Project, route: Route) -> ir.Func | None:
    """The function a route inventory entry points to, by file, name and line."""
    module = project.modules.get(route.file or "")
    if module is None or not route.handler:
        return None
    owner, _, name = route.handler.rpartition(".")
    line = route.line or 0
    found: list[ir.Func] = []
    if owner:
        cls = module.classes.get(owner.rpartition(".")[2])
        found = cls.named(name) if cls else []
    elif name in module.functions:
        found = [module.functions[name]]
    if not found:
        everything = [*module.functions.values()]
        everything += [m for c in module.classes.values() for m in c.methods]
        found = [f for top in everything for f in top.nested() if f.name == name]
    return min(found, key=lambda f: (abs(f.line - line), f.line), default=None)


def new_row(route: Route, func: ir.Func | None, framework: str) -> Row:
    return Row(
        method=route.method,
        path=route.path,
        handler=func.qualified if func else route.handler or "",
        file=func.module.path if func else route.file or "",
        line=func.line if func else route.line or 0,
        framework=framework,
    )


def set_auth(row: Row, requirement: Requirement | None) -> None:
    row.auth_status = status(requirement)
    row.roles = render_roles(requirement)
    if requirement is None:
        return
    evidence = [a.evidence for a in atoms(requirement) if a.evidence]
    row.auth_evidence = list(dict.fromkeys(evidence))
    if row.auth_status in (AuthStatus.UNKNOWN, AuthStatus.ROLE_BASED):
        for atom in atoms(requirement):
            if atom.kind is Kind.UNKNOWN:
                row.review(atom.text)


def add_path_ids(row: Row, known: list[IdParam], template: str) -> None:
    """ID parameters in route order: path variables first, even if the handler ignores them."""
    names = {p.name for p in known if p.source == "path"}
    extra = [
        IdParam("path", n) for n in path_variables(template) if n not in names and is_path_id(n)
    ]
    in_path = [p for p in known if p.source == "path"]
    row.id_params = list(
        dict.fromkeys([*in_path, *extra, *(p for p in known if p.source != "path")])
    )


def set_ownership(row: Row, tracer: Tracer) -> None:
    if row.auth_status is AuthStatus.AUTHENTICATED and tracer.decisions:
        name, place = tracer.decisions[0]
        row.review(f"{name}() in the handler may let only some users in ({at(place)})")
        row.auth_evidence.append(place)
    outcome = tracer.outcome(row.id_params)
    row.ownership = outcome.status
    row.ownership_evidence = outcome.evidence
    row.checked_params = outcome.checked
    for reason in outcome.reasons:
        row.review(reason)


def body_value(
    project: Project, cls: ir.Class | None, ids: list[IdParam], prefix: str = "", depth: int = 0
) -> Value:
    """A request body: ID-like fields get their own label, nested objects are followed."""
    if cls is None:
        return NOTHING
    parts: list[tuple[str, Value]] = []
    for owner in project.ancestry(cls):
        for name, item in owner.fields.items():
            if any(k == name for k, _ in parts):
                continue
            nested = project.type_class(owner.module, item.type)
            if is_value_id(name):
                param = IdParam("body", prefix + name)
                ids.append(param)
                parts.append((name, Value(frozenset({param.label}))))
            elif nested is not None and nested.kind != "enum" and depth < 2 and nested is not cls:
                parts.append(
                    (name, body_value(project, nested, ids, f"{prefix}{name}.", depth + 1))
                )
            else:
                parts.append((name, NOTHING))
    return compound(parts, cls=cls)


def evidence(module: ir.Module, line: int) -> Evidence:
    text = module.lines[line - 1].strip() if 0 < line <= len(module.lines) else ""
    return Evidence(module.path, line, text[:200])


def at(place: Evidence) -> str:
    return f"{place.file}:{place.line}"


_DENIED = re.compile(
    r"(?i)unauthori[sz]ed|unauthenticated|not_?authenticated|invalid_?(token|credential)"
    r"|^(auth|authentication|login|token|credentials?)_?(exception|error|required)$"
)
_REFUSED = re.compile(
    r"(?i)forbidden|permission|access_?denied|not_?allowed|privilege"
    r"|^authori[sz]ation_?(exception|error)$"
)
_COMPARISONS = {"==", "!=", "in", "not in", "<=", ">=", "<", ">"}
_ROLE_TEST = re.compile(
    r"(?i)^(user_?)?(roles?|permissions?|scopes?|authorit(y|ies)|groups?)$"
    r"|^(is|has)_?(super_?user|admin|staff|owner_admin|moderator|manager)$|^(admin|super_?user)$"
)


_SET_TESTS = {"issubset", "issuperset", "isdisjoint", "intersection", "any", "all"}


def denial(
    body: tuple[ir.Stmt, ...], project: Project, module: ir.Module
) -> list[tuple[ir.Expr | None, int, int]]:
    """Places that answer 401 or 403, with the condition that leads there, if any."""
    found: list[tuple[ir.Expr | None, int, int]] = []

    def visit(statements: tuple[ir.Stmt, ...], test: ir.Expr | None) -> None:
        for stmt in statements:
            if isinstance(stmt, ir.If):
                condition = ir.substitute(stmt.test, aliases)
                visit(stmt.then, condition)
                visit(stmt.other, condition)
                # "if allowed: return" makes the rest the refusal.
                left = [ir.substitute(t, aliases) for t in _early_returns(stmt)]
                if left:
                    earlier = () if test is None else (test,)
                    test = ir.Other("or", (*earlier, *left), stmt.line)
            elif isinstance(stmt, ir.Block):
                visit(stmt.body, test)
            elif isinstance(stmt, ir.Raise) and stmt.value is not None:
                code = _denial_code(stmt.value)
                if code is None and isinstance(stmt.value, ir.Name):
                    # raise credentials_exception, assigned earlier
                    code = names.get(stmt.value.id)
                if code is not None:
                    found.append((test, stmt.line, code))

    # permissions = user.permissions
    aliases = {
        s.target.id: s.value
        for s in ir.walk_statements(body)
        if isinstance(s, ir.Assign) and isinstance(s.target, ir.Name) and _tests_role(s.value)
    }
    names = {
        s.target.id: code
        for s in ir.walk_statements(body)
        if isinstance(s, ir.Assign)
        and isinstance(s.target, ir.Name)
        and (code := _denial_code(s.value))
    }
    for name, value in module.variables.items():
        code = _denial_code(value)
        if code is not None:
            names.setdefault(name, code)
    visit(body, None)
    return found


def _early_returns(stmt: ir.If) -> list[ir.Expr]:
    found = []
    for part in ir.walk_statements((stmt,)):
        if isinstance(part, ir.If) and part.then and isinstance(part.then[-1], ir.Return):
            found.append(part.test)
    return found


def _denial_code(expr: ir.Expr) -> int | None:
    if isinstance(expr, ir.Attr):  # raise errors.TokenError
        expr = ir.Call(expr, (), expr.line)
    if not isinstance(expr, ir.Call):
        return None
    name = ir.simple_name(expr.func) or ""
    if _DENIED.search(name):
        return 401
    if _REFUSED.search(name):
        return 403
    for value in (*expr.args, *(v for _, v in expr.kwargs)):
        if isinstance(value, ir.Lit) and value.value in (401, 403):
            return 401 if value.value == 401 else 403
        text = ir.text(value) if isinstance(value, ir.Attr | ir.Name) else ""
        if re.search(r"401|UNAUTHORIZED", text):
            return 401
        if re.search(r"403|FORBIDDEN", text):
            return 403
    return None


def role_names(
    test: ir.Expr, project: Project, module: ir.Module, constants: tuple[str, ...]
) -> list[str]:
    """Roles a condition tests: "user.role != ADMIN" gives ADMIN, "not user.is_admin" is_admin."""
    names: list[str] = []

    def visit(expr: ir.Expr) -> None:
        name = ir.simple_name(expr) or ""
        if isinstance(expr, ir.Binary) and expr.op in _COMPARISONS:
            if isinstance(expr.right, ir.Lit) and expr.right.value is None:
                visit(expr.left)  # find_admin(user) is None
                return
            tested = [_tests_role(side) for side in (expr.left, expr.right)]
            if any(tested):
                other = expr.right if tested[0] else expr.left
                found = project.strings(module, other)
                names.extend(found or constants or [f"<{ir.text(other)}>"])
                return
        elif isinstance(expr, ir.Call) and name in _SET_TESTS and constants:
            if any(_tests_role(e) for e in (expr.func, *expr.args)):
                names.extend(constants)
                return
        elif isinstance(expr, ir.Call) and _ROLE_TEST.match(name):
            given = [t for a in expr.args for t in project.strings(module, a) or []]
            names.extend(given or constants or [name])
            return
        elif isinstance(expr, ir.Attr | ir.Name) and _ROLE_TEST.match(name):
            plural = name.lower().startswith(("role", "perm", "scope"))
            names.extend(constants if plural else [name])
            return
        for child in ir.children(expr):
            visit(child)

    visit(test)
    return list(dict.fromkeys(names))


def denied_roles(
    test: ir.Expr | None,
    project: Project,
    module: ir.Module,
    place: Evidence,
    constants: tuple[str, ...] = (),
) -> Requirement | None:
    """What a user needs to avoid a refusal: "not admin or not staff" refuses without both."""
    if test is None:
        return None
    parts = [test]
    while any(isinstance(p, ir.Binary) and p.op in ("or", "||") for p in parts):
        parts = [
            side
            for p in parts
            for side in (
                (p.left, p.right) if isinstance(p, ir.Binary) and p.op in ("or", "||") else (p,)
            )
        ]
    named = [n for p in parts if (n := role_names(p, project, module, constants))]
    found = list(dict.fromkeys(tuple(n) for n in named))
    if not found:
        return None
    needed = tuple(roles(list(n), place) for n in found)
    return needed[0] if len(needed) == 1 else All(needed)


def _tests_role(expr: ir.Expr) -> bool:
    return any(
        isinstance(e, ir.Attr | ir.Name) and _ROLE_TEST.match(ir.simple_name(e) or "")
        for e in ir.walk(expr)
    )
