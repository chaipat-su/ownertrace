"""NestJS controllers, guards, metadata decorators and middleware.

A guard is ordinary code, so it is read rather than recognized by name: which metadata it
looks up, whether it rejects anonymous requests, and whether it compares the object with the
user. A guard whose effect stays unclear makes the status UNKNOWN.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ownertrace.core.idparams import is_path_id, is_value_id, path_variables
from ownertrace.core.model import AuthStatus, Evidence, IdParam, OwnershipStatus, Route, Row
from ownertrace.core.ownership import (
    CURRENT_USER,
    NOTHING,
    Tracer,
    Value,
    compound,
    is_current_user,
)
from ownertrace.core.paths import Match, match
from ownertrace.core.project import Project
from ownertrace.core.requirement import All, Atom, Kind, Requirement, roles
from ownertrace.frameworks.base import (
    add_path_ids,
    at,
    body_value,
    denial,
    evidence,
    find_handler,
    new_row,
    role_names,
    set_auth,
    set_ownership,
)
from ownertrace.io.reader import SourceTree
from ownertrace.lang import ir

_VERBS = {"Get", "Post", "Put", "Patch", "Delete", "Options", "Head", "All"}
_READS = {"get", "getAll", "getAllAndOverride", "getAllAndMerge"}
_NOT_AUTH = re.compile(
    r"(?i)throttl|rate|csrf|captcha|recaptcha|feature|cache|maintenance|validation"
)
_LOGIN = re.compile(r"(?i)user|jwt|token|session|authorization|passport|cookie|api_?key")
_PUBLIC_KEY = re.compile(r"(?i)public|skip|anonymous|no_?auth|allow_?un|bypass|open")


@dataclass(frozen=True, slots=True)
class _Metadata:
    """SetMetadata(key, value) reached from a decorator on the handler or controller."""

    values: tuple[str, ...]
    flag: bool
    evidence: Evidence


@dataclass(frozen=True, slots=True)
class _Applied:
    """consumer.apply(X).exclude(...).forRoutes(...)"""

    middleware: ir.Expr
    module: ir.Module
    line: int
    routes: tuple[ir.Expr, ...]
    excluded: tuple[ir.Expr, ...]


class NestJS:
    technology = "ts_nestjs"
    language = "typescript"

    def __init__(self, project: Project, tree: SourceTree) -> None:
        self.project = project
        self._global: list[tuple[ir.Expr, ir.Module, int]] = []
        self._middleware: list[_Applied] = []
        self._read_modules()

    def analyze(self, route: Route) -> Row:
        func = find_handler(self.project, route)
        row = new_row(route, func, "nestjs")
        if func is None or func.owner is None:
            add_path_ids(row, [], route.path)
            row.review("the handler was not found in the source tree")
            row.ownership = (
                OwnershipStatus.UNKNOWN if row.id_params else OwnershipStatus.NOT_APPLICABLE
            )
            return row
        ids: list[IdParam] = []
        variables = path_variables(route.path)
        request = self._request(variables, ids)
        tracer = Tracer(self.project, _is_user)
        args = {p.name: self._bind(p, func, variables, ids, request) for p in func.params}

        items: list[Requirement] = self._middleware_rules(row, route, func)
        for expr, module, line in self._guards(func):
            made = self._guard(expr, module, line, func, tracer, request)
            if made is not None:
                items.append(made)
        requirement = None if not items else items[0] if len(items) == 1 else All(tuple(items))
        set_auth(row, requirement)
        if row.auth_status is AuthStatus.NO_CHECK_FOUND:
            row.review("no guard or authentication middleware applies to this route")
        elif row.auth_status is AuthStatus.AUTHENTICATED:
            self._explain_inline(row, func)

        returned = tracer.call(func, Value(cls=func.owner), args)
        tracer.finish(returned)
        add_path_ids(row, ids, route.path)
        if func.broken:
            row.auth_status = AuthStatus.UNKNOWN
            row.review("the handler contains a syntax error")
        set_ownership(row, tracer)
        return row

    # Application setup

    def _read_modules(self) -> None:
        for module in self.project.modules.values():
            bodies: list[tuple[ir.Stmt, ...]] = [tuple(module.statements)]
            bodies += [f.body or () for f in module.functions.values()]
            for cls in module.classes.values():
                bodies += [m.body or () for m in cls.methods]
                for mark in cls.annotations:
                    if mark.name == "Module":
                        for arg in mark.args:
                            self._read_providers(arg, module)
            for body in bodies:
                for expr in ir.walk(body):
                    if not isinstance(expr, ir.Call) or not isinstance(expr.func, ir.Attr):
                        continue
                    if expr.func.name == "useGlobalGuards":
                        self._global += [(a, module, expr.line) for a in expr.args]
                    elif expr.func.name == "forRoutes":
                        self._read_middleware(expr, module)

    def _read_providers(self, expr: ir.Expr, module: ir.Module) -> None:
        for item in ir.walk(expr):
            if not isinstance(item, ir.Dict):
                continue
            entry = dict((k, v) for k, v in item.items if k)
            if ir.simple_name(entry.get("provide")) != "APP_GUARD":
                continue
            target = entry.get("useClass") or entry.get("useExisting") or entry.get("useFactory")
            if target is not None:
                self._global.append((target, module, item.line))

    def _read_middleware(self, call: ir.Call, module: ir.Module) -> None:
        excluded: list[ir.Expr] = []
        expr = call.func
        while isinstance(expr, ir.Attr) and isinstance(expr.obj, ir.Call):
            inner = expr.obj
            name = ir.simple_name(inner.func)
            if name == "exclude":
                excluded += inner.args
            elif name == "apply":
                for target in inner.args:
                    self._middleware.append(
                        _Applied(target, module, call.line, call.args, tuple(excluded))
                    )
                return
            expr = inner.func

    # Middleware

    def _middleware_rules(self, row: Row, route: Route, func: ir.Func) -> list[Requirement]:
        found: list[Requirement] = []
        for applied in self._middleware:
            name = ir.simple_name(applied.middleware) or ""
            symbol = self.project.resolve(applied.module, name)
            body = symbol
            if isinstance(symbol, ir.Class):
                body = next(iter(symbol.named("use")), None)
            place = evidence(applied.module, applied.line)
            rejects = isinstance(body, ir.Func) and _rejects(body, self.project)
            if not rejects and (body is not None or not re.search(r"(?i)auth(?!or)|jwt", name)):
                continue
            verdict = self._applies(applied, route, func)
            if verdict is Match.NONE:
                continue
            if verdict is Match.SOME:
                row.review(f"{name} also covers some values of this path ({at(place)})")
            elif verdict is None:
                found.append(
                    Atom(Kind.UNKNOWN, f"cannot tell whether {name} applies ({at(place)})", place)
                )
            elif rejects and isinstance(body, ir.Func):
                line = denial(body.body or (), self.project, body.module)
                spot = evidence(body.module, line[0][1] if line else body.line)
                found += [Atom(Kind.AUTHENTICATED, "", place), Atom(Kind.AUTHENTICATED, "", spot)]
            else:
                found.append(
                    Atom(Kind.UNKNOWN, f"{name} is not in the source tree ({at(place)})", place)
                )
        return found

    def _applies(self, applied: _Applied, route: Route, func: ir.Func) -> Match | None:
        for expr in applied.excluded:
            verdict = self._route_match(expr, applied.module, route, func)
            if verdict is not Match.NONE:
                return Match.NONE if verdict is Match.ALL else verdict
        verdicts = [self._route_match(e, applied.module, route, func) for e in applied.routes]
        if Match.ALL in verdicts:
            return Match.ALL
        if None in verdicts:
            return None
        return Match.SOME if Match.SOME in verdicts else Match.NONE

    def _route_match(
        self, expr: ir.Expr, module: ir.Module, route: Route, func: ir.Func
    ) -> Match | None:
        method = None
        if isinstance(expr, ir.Dict):
            entry = dict((k, v) for k, v in expr.items if k)
            verb = ir.simple_name(entry.get("method"))
            method = verb if verb and verb != "ALL" else None
            path = entry.get("path")
        else:
            path = expr
            symbol = self.project.resolve(module, ir.simple_name(expr) or "")
            if isinstance(symbol, ir.Class):
                return Match.ALL if symbol is func.owner else Match.NONE
        if method is not None and method != route.method:
            return Match.NONE
        texts = self.project.strings(module, path)
        if not texts:
            return None
        pattern = _pattern(texts[0])
        local = self._local_path(func)
        verdicts = [match(pattern, p) for p in local]
        if Match.ALL in verdicts:
            return Match.ALL
        return Match.SOME if Match.SOME in verdicts else Match.NONE

    def _local_path(self, func: ir.Func) -> list[str]:
        """Controller path plus method path, without global prefix or version."""
        assert func.owner is not None  # noqa: S101 - checked by the caller
        base = next((a for a in func.owner.annotations if a.name == "Controller"), None)
        prefixes = self._paths(base, func.module)
        endings = [
            p for a in func.annotations if a.name in _VERBS for p in self._paths(a, func.module)
        ]
        joined = [
            f"{a.strip('/')}/{b.strip('/')}".strip("/") for a in prefixes for b in endings or [""]
        ]
        return [_pattern(p) for p in joined]

    def _paths(self, mark: ir.Annotation | None, module: ir.Module) -> list[str]:
        if mark is None or not mark.args:
            return [""]
        value: ir.Expr | None = mark.args[0]
        if isinstance(value, ir.Dict):
            value = next((v for k, v in value.items if k == "path"), None)
        return self.project.strings(module, value) or [""]

    # Guards

    def _guards(self, func: ir.Func) -> list[tuple[ir.Expr, ir.Module, int]]:
        found = list(self._global)
        for marks, module in self._decorators(func):
            for mark in marks:
                if mark.name == "UseGuards":
                    found += [(a, module, mark.line) for a in mark.args]
        return found

    def _decorators(self, func: ir.Func) -> list[tuple[list[ir.Annotation], ir.Module]]:
        """Decorators of the method, then of the controller, with composed ones expanded."""
        found = [(self._expanded(func.annotations, func.module, 0), func.module)]
        for cls in self.project.ancestry(func.owner) if func.owner else []:
            found.append((self._expanded(cls.annotations, cls.module, 0), cls.module))
        return found

    def _expanded(
        self, marks: tuple[ir.Annotation, ...], module: ir.Module, depth: int
    ) -> list[ir.Annotation]:
        """@Auth("admin") that returns applyDecorators(Roles(...), UseGuards(...))."""
        found: list[ir.Annotation] = []
        for mark in marks:
            found.append(mark)
            maker = self.project.resolve(module, mark.name) if depth < 4 else None
            if not isinstance(maker, ir.Func):
                continue
            given = [t for a in mark.args for t in self.project.strings(module, a) or []]
            for expr in ir.walk(maker.body or ()):
                if not isinstance(expr, ir.Call) or ir.simple_name(expr.func) != "applyDecorators":
                    continue
                inner = []
                for item in expr.args:
                    if not isinstance(item, ir.Call):
                        continue
                    name = ir.simple_name(item.func) or ""
                    args = item.args
                    if (
                        name != "UseGuards"
                        and given
                        and not all(self.project.strings(maker.module, a) for a in args)
                    ):
                        # Roles(...roles): the values come from the outer decorator.
                        args = tuple(ir.Lit(t, mark.line) for t in given)
                    inner.append(ir.Annotation(name, args, (), mark.line, item))
                found += self._expanded(tuple(inner), maker.module, depth + 1)
        return found

    def _metadata(self, func: ir.Func) -> dict[str, _Metadata]:
        found: dict[str, _Metadata] = {}
        for marks, module in self._decorators(func):
            for mark in marks:
                made = self._set_metadata(mark, module)
                if made is not None:
                    # The method overrides the class, as with getAllAndOverride.
                    found.setdefault(made[0], made[1])
        return found

    def _set_metadata(self, mark: ir.Annotation, module: ir.Module) -> tuple[str, _Metadata] | None:
        place = evidence(module, mark.line)
        if mark.name == "SetMetadata" and mark.args:
            key = self._key(mark.args[0], module)
            values = [t for a in mark.args[1:] for t in self.project.strings(module, a) or []]
            flag = any(isinstance(a, ir.Lit) and a.value is True for a in mark.args[1:])
            return (key, _Metadata(tuple(values), flag, place)) if key else None
        maker = self.project.resolve(module, mark.name)
        source: ir.Module | None = None
        calls: list[ir.Expr] = []
        if isinstance(maker, ir.Func):
            source, calls = maker.module, list(ir.walk(maker.body or ()))
        else:
            variable = self._variable(mark.name, module)
            if variable is not None:
                source, value = variable
                calls = list(ir.walk(value))
        given = tuple(t for a in mark.args for t in self.project.strings(module, a) or [])
        for expr in calls:
            if not isinstance(expr, ir.Call) or source is None:
                continue
            name = ir.simple_name(expr.func)
            if name == "SetMetadata" and expr.args:
                key = self._key(expr.args[0], source)
                fixed = [t for a in expr.args[1:] for t in self.project.strings(source, a) or []]
                flag = any(isinstance(a, ir.Lit) and a.value is True for a in expr.args[1:])
                return (key, _Metadata(given or tuple(fixed), flag, place)) if key else None
            if name == "createDecorator":
                flag = not mark.args or any(
                    isinstance(a, ir.Lit) and a.value is True for a in mark.args
                )
                return mark.name, _Metadata(given, flag, place)
        return None

    def _key(self, expr: ir.Expr, module: ir.Module) -> str:
        found = self.project.strings(module, expr)
        return found[0] if found else ir.simple_name(expr) or ""

    def _variable(self, name: str, module: ir.Module) -> tuple[ir.Module, ir.Expr] | None:
        if name in module.variables:
            return module, module.variables[name]
        found = module.imports.get(name)
        if found is None or not found.name:
            return None
        for target in self.project.modules_for(module, found.source):
            if found.name in target.variables:
                return target, target.variables[found.name]
            for star in target.star_imports:
                for inner in self.project.modules_for(target, star):
                    if found.name in inner.variables:
                        return inner, inner.variables[found.name]
        return None

    def _guard(
        self,
        expr: ir.Expr,
        module: ir.Module,
        line: int,
        handler: ir.Func,
        tracer: Tracer,
        request: Value,
    ) -> Requirement | None:
        place = evidence(module, line)
        name = ir.simple_name(expr) or ""
        if name == "AuthGuard" and isinstance(expr, ir.Call):
            return self._passport(expr, module, place)
        symbol = self.project.resolve(module, name)
        given: tuple[str, ...] = ()
        if isinstance(symbol, ir.Func):
            # RoleGuard("admin") returns a mixin class.
            if isinstance(expr, ir.Call):
                given = tuple(t for a in expr.args for t in self.project.strings(module, a) or [])
            return self._mixin(symbol, given, place)
        if not isinstance(symbol, ir.Class):
            if _NOT_AUTH.search(name):
                return None
            return Atom(
                Kind.UNKNOWN,
                f"the guard {name or 'here'} is not in the source tree ({at(place)})",
                place,
            )
        parent = self._passport_base(symbol)
        if parent is not None and self._optional_login(symbol):
            return None
        method = self.project.method(symbol, "canActivate", 1)
        if not isinstance(method, ir.Func) or method.body is None:
            return parent if parent is None else self._with_place(parent, place)
        return self._read_guard(symbol, method, parent, place, handler, tracer, request)

    def _passport(self, expr: ir.Call, module: ir.Module, place: Evidence) -> Requirement | None:
        names = [t for a in expr.args for t in self.project.strings(module, a) or []]
        if any("anonymous" in n.lower() for n in names):
            return None
        return Atom(Kind.AUTHENTICATED, "", place)

    def _passport_base(self, cls: ir.Class) -> Requirement | None:
        for owner in self.project.ancestry(cls):
            for base in owner.bases:
                if isinstance(base, ir.Call) and ir.simple_name(base.func) == "AuthGuard":
                    return self._passport(base, owner.module, evidence(owner.module, owner.line))
        return None

    def _with_place(self, requirement: Requirement, place: Evidence) -> Requirement:
        return All((Atom(Kind.AUTHENTICATED, "", place), requirement))

    def _optional_login(self, cls: ir.Class) -> bool:
        """handleRequest that returns the user without throwing lets anonymous users in."""
        handle = next(iter(cls.named("handleRequest")), None)
        return (
            handle is not None
            and not any(isinstance(s, ir.Raise) for s in ir.walk_statements(handle.body or ()))
            and "super.handleRequest"
            not in "\n".join(cls.module.lines[handle.line - 1 : handle.end_line])
        )

    def _mixin(self, maker: ir.Func, given: tuple[str, ...], place: Evidence) -> Requirement | None:
        lines = maker.module.lines[maker.line - 1 : maker.end_line]
        source = "\n".join(lines)
        if "canActivate" in source and given and re.search(r"(?i)role|permission|scope", source):
            return roles(list(given), place)
        return Atom(
            Kind.UNKNOWN, f"cannot read the guard factory {maker.name} ({at(place)})", place
        )

    def _read_guard(
        self,
        cls: ir.Class,
        method: ir.Func,
        parent: Requirement | None,
        place: Evidence,
        handler: ir.Func,
        tracer: Tracer,
        request: Value,
    ) -> Requirement | None:
        """Combine what the metadata says with what the guard does without metadata."""
        body = method.body or ()
        own = evidence(method.module, method.line)
        metadata = self._metadata(handler)
        items: list[Requirement] = [] if parent is None else [parent]
        restricts = False
        for key in self._keys(cls):
            found = metadata.get(key)
            if found is not None and (found.flag and not found.values):
                if _PUBLIC_KEY.search(key):
                    return Atom(Kind.PUBLIC, "", found.evidence)
                items.append(
                    Atom(Kind.UNKNOWN, f"{cls.name} reads the metadata {key!r} ({at(own)})", own)
                )
            elif found is not None and found.values:
                restricts = True
                if ".every(" in "\n".join(method.module.lines[method.line - 1 : method.end_line]):
                    items.append(
                        All(tuple(Atom(Kind.ROLE, v, found.evidence) for v in found.values))
                    )
                else:
                    items.append(roles(list(found.values), found.evidence))
            elif found is None and not _PUBLIC_KEY.search(key):
                restricts = True  # A role guard lets a route without roles through.
        # Guards such as OwnerGuard compare the object with the user.
        value = tracer.call(method, Value(cls=cls), {p.name: request for p in method.params[:1]})
        tracer.enforce(c for c in value.checks if c.owner is not False)
        owned = any(c.evidence.file for c in value.checks) or bool(tracer.found)
        if owned:
            items.append(Atom(Kind.OWNER, "", own))
        rejects = _rejects(method, self.project) or any(
            _rejects(m, self.project) for m in cls.methods if m is not method
        )
        inline = [
            n
            for test, _, _ in denial(body, self.project, method.module)
            if test
            for n in role_names(test, self.project, method.module, ())
            if not n.startswith("<")
        ]
        if inline:
            items.append(roles(inline, own))
            restricts = True
        source = "\n".join(cls.module.lines[cls.line - 1 : cls.end_line])
        if parent is None and not restricts and not owned:
            if rejects and _LOGIN.search(source):
                items.append(Atom(Kind.AUTHENTICATED, "", own))
            elif re.search(r"return\s+(Boolean\(|!!)?[\w.()]*(user|isAuthenticated\(\))\b", source):
                items.append(Atom(Kind.AUTHENTICATED, "", own))
            elif not _NOT_AUTH.search(cls.name):
                items.append(
                    Atom(Kind.UNKNOWN, f"cannot tell what {cls.name} requires ({at(own)})", own)
                )
        if not items:
            return None
        return self._with_guard(items, place)

    def _with_guard(self, items: list[Requirement], place: Evidence) -> Requirement:
        """Point to the @UseGuards line as well, without changing the meaning."""
        neutral = Atom(Kind.PUBLIC, "", place)
        return All((neutral, *items))

    def _keys(self, cls: ir.Class) -> list[str]:
        """Metadata keys that a guard reads through the Reflector."""
        keys = []
        for method in cls.methods:
            for expr in ir.walk(method.body or ()):
                if (
                    isinstance(expr, ir.Call)
                    and isinstance(expr.func, ir.Attr)
                    and expr.func.name in _READS
                    and "reflector" in ir.text(expr.func.obj).lower()
                    and expr.args
                ):
                    keys.append(self._key(expr.args[0], method.module))
        return list(dict.fromkeys(keys))

    def _explain_inline(self, row: Row, func: ir.Func) -> None:
        for test, line, _ in denial(func.body or (), self.project, func.module):
            names = role_names(test, self.project, func.module, ()) if test else []
            if names:
                place = evidence(func.module, line)
                row.review(f"the handler itself tests {', '.join(names)} ({at(place)})")
                return

    # Values

    def _request(self, variables: list[str], ids: list[IdParam]) -> Value:
        """The Express request, whose user is filled in by authentication."""
        return compound([("user", CURRENT_USER), ("params", self._params(variables))])

    def _params(self, variables: list[str]) -> Value:
        return compound(
            (v, Value(frozenset({IdParam("path", v).label}))) for v in variables if is_path_id(v)
        )

    def _bind(
        self,
        param: ir.Param,
        func: ir.Func,
        variables: list[str],
        ids: list[IdParam],
        request: Value,
    ) -> Value:
        module = func.module
        cls = self.project.type_class(module, param.type)
        for mark in param.annotations:
            key = (
                next(iter(self.project.strings(module, mark.args[0]) or []), None)
                if mark.args
                else None
            )
            if mark.name == "Param":
                if key is None:
                    ids += [IdParam("path", v) for v in variables if is_path_id(v)]
                    return self._params(variables)
                return self._identified(IdParam("path", key), ids) if is_path_id(key) else NOTHING
            if mark.name in ("Query", "Headers"):
                source = "query" if mark.name == "Query" else "header"
                if key is not None:
                    return (
                        self._identified(IdParam(source, key), ids) if is_value_id(key) else NOTHING
                    )
                return self._object(cls, source, ids)
            if mark.name == "Body":
                if key is not None and (cls is None or cls.kind == "enum"):
                    return (
                        self._identified(IdParam("body", key), ids) if is_value_id(key) else NOTHING
                    )
                return body_value(self.project, cls, ids, f"{key}." if key else "")
            if mark.name in ("Req", "Request"):
                return request
            if self._is_principal(mark, module):
                return Value(frozenset({"user"}), cls=cls)
        return Value(cls=cls)

    def _object(self, cls: ir.Class | None, source: str, ids: list[IdParam]) -> Value:
        found: list[IdParam] = []
        value = body_value(self.project, cls, found)
        renamed = {p.label: IdParam(source, p.name) for p in found}
        ids += renamed.values()
        parts = []
        for name, part in value.parts:
            labels = frozenset(renamed[x].label if x in renamed else x for x in part.all_labels())
            parts.append((name, Value(labels, cls=part.cls)))
        return compound(parts, cls=cls)

    def _identified(self, param: IdParam, ids: list[IdParam]) -> Value:
        ids.append(param)
        return Value(frozenset({param.label}))

    def _is_principal(self, mark: ir.Annotation, module: ir.Module) -> bool:
        """createParamDecorator((data, ctx) => ctx.switchToHttp().getRequest().user)"""
        variable = self._variable(mark.name, module)
        if variable is not None and ir.simple_name(variable[1]) == "createParamDecorator":
            return any(_is_user(e, variable[0]) for e in ir.walk(variable[1]))
        return is_current_user(mark.name) or mark.name in (
            "User",
            "CurrentUser",
            "GetUser",
            "AuthUser",
        )


def _rejects(func: ir.Func, project: Project) -> bool:
    if denial(func.body or (), project, func.module):
        return True
    source = "\n".join(func.module.lines[func.line - 1 : func.end_line])
    return bool(
        re.search(
            r"\.(status|sendStatus)\(\s*(40[13]|HttpStatus\.(UNAUTHORIZED|FORBIDDEN))", source
        )
    )


def _pattern(path: str) -> str:
    """Nest path syntax to the pattern syntax of core.paths."""
    path = re.sub(r":(\w+)(\([^)]*\))?", r"{\1}", path.strip("/"))
    path = re.sub(r"\{\*\w+\}|\(\.\*\)|\*\w+", "**", path)
    parts = ["**" if p == "*" else p for p in path.split("/")]
    return "/" + "/".join(parts)


def _is_user(expr: ir.Expr, module: ir.Module) -> bool:
    if isinstance(expr, ir.Attr) and expr.name in ("user", "currentUser", "userId", "auth"):
        text = ir.text(expr.obj)
        return bool(re.search(r"(?i)(^|\.)(req|request|session)$|getRequest\(\)$", text))
    if isinstance(expr, ir.Attr) and expr.name in ("authorization", "Authorization"):
        return ir.text(expr.obj).endswith("headers")
    return False
