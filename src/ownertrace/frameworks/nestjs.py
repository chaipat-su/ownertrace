"""NestJS controllers, guards, metadata decorators and middleware.

A guard is ordinary code, so it is read rather than recognized by name: which metadata it
looks up, whether it rejects anonymous requests, and whether it compares the object with the
user. A guard whose effect stays unclear makes the status UNKNOWN.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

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
from ownertrace.core.requirement import All, AnyOf, Atom, Kind, Requirement, atoms, roles
from ownertrace.declared import Declared
from ownertrace.frameworks.base import (
    add_path_ids,
    at,
    body_value,
    denial,
    denied_roles,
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
_ACCESS_NAME = re.compile(r"(?i)auth|role|permission|policy|jwt|login|user|access")
_API_KEY = re.compile(r"(?i)api_?key")
_TOKEN_SCOPE = re.compile(r"(?i)(api_?key|o_?auth|token)_?scopes?|(require|need)\w*session")
_VERIFIES = re.compile(r"(?i)(auth|verify|validate|check|login|resolve_?user|get_?user)")
_LOGIN = re.compile(r"(?i)user|jwt|token|session|authorization|passport|cookie|api_?key")
_AUTH_DECORATOR = re.compile(
    r"(?i)^(?!api)(auth(?!or)|.*(guard|roles?$|permission|polic(y|ies)|protected|secured|public$))"
)
_USER_FIELDS = ("user", "userId", "user_id", "currentUser", "currentUserId")
_CLIENT_FIELDS = {"body", "params", "param", "query", "headers", "header", "cookies", "url", "raw"}
# Calls that only fetch the request or the metadata.
_NEUTRAL_CALLS = re.compile(
    r"^(getRequest|getArgs?|getArgByIndex|getHandler|getClass|getType|getContext|switchTo\w+|"
    r"create|get|getAll|getAllAndOverride|getAllAndMerge|HttpException|\w*Exception)$"
)
_PUBLIC_KEY = re.compile(r"(?i)public|skip|anonymous|no_?auth|allow_?un|bypass|open")


# A decorator, the module its names belong to, and where the controller applies it.
_Mark = tuple[ir.Annotation, ir.Module, Evidence]

# Metadata values that sound like the opposite of a role.
_NOBODY = re.compile(r"(?i)^(public|anonymous|everyone|anyone|any|all|none|open|webhook|\\*)$")


@dataclass(frozen=True, slots=True)
class _Metadata:
    """SetMetadata(key, value) reached from a decorator on the handler or controller."""

    values: tuple[str, ...]
    flag: bool
    evidence: Evidence
    # The value is not a constant that this tool can read.
    unread: bool = False
    # The strings given to the decorator pass through a function before they are stored.
    through: bool = False
    # SetMetadata(KEY, { admin: true, public: false })
    options: tuple[tuple[str, tuple[str, ...] | bool | None], ...] | None = None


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

    def __init__(
        self, project: Project, tree: SourceTree, declared: Declared | None = None
    ) -> None:
        self.project = project
        self.declared = declared or Declared()
        # Guards of the current route that decide on something other than the user.
        self._other_guards: dict[str, Evidence] = {}
        self._through: Evidence | None = None
        self._unresolved: set[str] = set()
        self._path_readers: dict[ir.Func, bool] = {}
        self._throwers: set[str] | None = None
        self._key_options: dict[str, Evidence | None] = {}
        self._global: list[tuple[ir.Expr, ir.Module, Evidence]] = []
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
        self._other_guards.clear()
        self._through = None
        for expr, module, place in self._guards(func):
            made = self._guard(expr, module, place, func, tracer, request)
            if made is not None:
                items.append(made)
        items += self._unread_decorators(func)
        requirement = None if not items else items[0] if len(items) == 1 else All(tuple(items))
        set_auth(row, requirement)
        if row.auth_status is AuthStatus.NO_CHECK_FOUND:
            row.review("no guard or authentication middleware applies to this route")
            for name, place in self._other_guards.items():
                row.review(
                    f"{name} can reject requests, but it does not test the user ({at(place)})"
                )
        elif row.auth_status is AuthStatus.AUTHENTICATED:
            self._explain_inline(row, func)
        if self._through is not None:
            row.review(f"a function may change the role before it is stored ({at(self._through)})")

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
                        self._global += [
                            (a, module, evidence(module, expr.line)) for a in expr.args
                        ]
                    elif expr.func.name == "forRoutes":
                        self._read_middleware(expr, module)

    def _read_providers(self, expr: ir.Expr, module: ir.Module, depth: int = 0) -> None:
        for item in ir.walk(expr):
            if isinstance(item, ir.Name) and depth < 4:
                # providers: [...common], with const common = [{ provide: APP_GUARD, ... }]
                shared = self.project.variable(module, item.id)
                if shared is not None and isinstance(shared[1], ir.Other | ir.Dict):
                    self._read_providers(shared[1], shared[0], depth + 1)
            if not isinstance(item, ir.Dict):
                continue
            entry = dict((k, v) for k, v in item.items if k)
            if ir.simple_name(entry.get("provide")) != "APP_GUARD":
                continue
            target = entry.get("useClass") or entry.get("useExisting")
            target = target or _built(entry.get("useFactory"))
            given = (target, module, evidence(module, item.line)) if target else None
            if given is not None and given not in self._global:
                self._global.append(given)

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

    def _guards(self, func: ir.Func) -> list[tuple[ir.Expr, ir.Module, Evidence]]:
        found = list(self._global)
        for mark, module, place in self._decorators(func):
            if mark.name == "UseGuards":
                found += [(a, module, place) for a in mark.args]
        return found

    def _decorators(self, func: ir.Func) -> list[_Mark]:
        """Decorators of the method, then of the controller, with composed ones expanded."""
        found = self._expanded(func.annotations, func.module)
        for cls in self.project.ancestry(func.owner) if func.owner else []:
            found += self._expanded(cls.annotations, cls.module)
        return found

    def _expanded(
        self,
        marks: tuple[ir.Annotation, ...],
        module: ir.Module,
        origin: Evidence | None = None,
        depth: int = 0,
    ) -> list[_Mark]:
        """@Auth("admin") that returns applyDecorators(Roles(...), UseGuards(...))."""
        found: list[_Mark] = []
        for mark in marks:
            place = origin or evidence(module, mark.line)
            found.append((mark, module, place))
            maker = self.project.resolve(module, mark.name) if depth < 4 else None
            if not isinstance(maker, ir.Func):
                continue
            env = _arguments(maker, tuple(self._settled(a, module) for a in mark.args))
            for expr in ir.walk(maker.body or ()):
                if not isinstance(expr, ir.Call) or ir.simple_name(expr.func) != "applyDecorators":
                    continue
                inner = [
                    ir.Annotation(
                        ir.simple_name(item.func) or "",
                        tuple(_substitute(a, env) for a in item.args),
                        (),
                        mark.line,
                        item,
                    )
                    for item in expr.args
                    if isinstance(item, ir.Call)
                ]
                found += self._expanded(tuple(inner), maker.module, place, depth + 1)
        return found

    def _settled(self, expr: ir.Expr, module: ir.Module) -> ir.Expr:
        """Constants as literals, so that they keep their meaning in another module."""
        texts = self.project.strings(module, expr)
        if texts is None:
            return expr
        items = tuple(ir.Lit(t, expr.line) for t in texts)
        single = isinstance(expr, (ir.Lit, ir.Name, ir.Attr, ir.Binary)) and len(items) == 1
        return items[0] if single else ir.Other("array", items, expr.line)

    def _unread_decorators(self, func: ir.Func) -> list[Requirement]:
        """A decorator such as @Protected() from a library may apply guards of its own."""
        marks = self._decorators(func)
        found = self.declared.on([mark for mark, _, _ in marks])
        for mark, module, place in marks:
            if self.declared.named(mark.name) is not None:
                continue
            source = self.project.import_source(module, mark.name) or ""
            if (
                _AUTH_DECORATOR.search(mark.name)
                and self.project.resolve(module, mark.name) is None
                and self.project.variable(module, mark.name) is None
                and not source.startswith("@nestjs/")
                and mark.name not in ("UseGuards", "SetMetadata")
            ):
                why = f"the decorator @{mark.name} is not in the source tree ({at(place)})"
                found.append(Atom(Kind.UNKNOWN, why, place))
        return found

    def _metadata(self, func: ir.Func) -> dict[str, _Metadata]:
        found: dict[str, _Metadata] = {}
        for mark, module, place in self._decorators(func):
            made = self._set_metadata(mark, module, place)
            if made is not None:
                # The method overrides the class, as with getAllAndOverride.
                found.setdefault(made[0], made[1])
        return found

    def _set_metadata(
        self, mark: ir.Annotation, module: ir.Module, place: Evidence
    ) -> tuple[str, _Metadata] | None:
        if mark.name == "SetMetadata" and mark.args:
            key = self._key(mark.args[0], module)
            return (key, self._value(mark.args[1:], module, place)) if key else None
        maker = self.project.resolve(module, mark.name)
        source: ir.Module | None = None
        calls: list[ir.Expr] = []
        settled = tuple(self._settled(a, module) for a in mark.args)
        env: dict[str, ir.Expr] = {}
        if isinstance(maker, ir.Func):
            source, calls = maker.module, list(ir.walk(maker.body or ()))
            env = _arguments(maker, settled)
        else:
            variable = self.project.variable(module, mark.name)
            if variable is not None:
                source, value = variable
                calls = list(ir.walk(value))
        for expr in calls:
            if not isinstance(expr, ir.Call) or source is None:
                continue
            name = ir.simple_name(expr.func)
            if name == "SetMetadata" and expr.args:
                key = self._key(expr.args[0], source)
                values = tuple(_substitute(a, env) for a in expr.args[1:])
                if self._value(values, source, place).unread and settled:
                    # SetMetadata(KEY, schema.parse({ name }).name) keeps the given strings.
                    given = [a for a in settled if self.project.strings(module, a)]
                    reached = [e for v in values for e in ir.walk(v)]
                    if len(given) == len(settled) and all(g in reached for g in given):
                        return (key, replace(self._value(settled, source, place), through=True))
                if settled and not isinstance(maker, ir.Func):
                    values = settled  # const Roles = (...roles) => SetMetadata("roles", roles)
                return (key, self._value(values, source, place)) if key else None
            if name == "createDecorator":
                key = self._decorator_key(expr, source) or mark.name
                if not settled:
                    return key, _Metadata((), True, place)
                return key, self._value(settled, source, place)
        return None

    def _value(self, args: tuple[ir.Expr, ...], module: ir.Module, place: Evidence) -> _Metadata:
        if len(args) == 1 and isinstance(args[0], ir.Dict) and all(k for k, _ in args[0].items):
            read = tuple((k or "", self._option(v, module)) for k, v in args[0].items)
            return _Metadata((), False, place, any(v is None for _, v in read), options=read)
        constants = [a for a in args if isinstance(a, ir.Lit) and not isinstance(a.value, str)]
        texts = [self._names(a, module) for a in args if a not in constants]
        return _Metadata(
            tuple(t for found in texts for t in found or []),
            any(a.value is True for a in constants),
            place,
            any(found is None for found in texts),
        )

    def _for_api_keys(self, name: str) -> Evidence | None:
        """if (auth.apiKey && !isGranted(permission)) throw: other logins skip the test."""
        if name in self._key_options:
            return self._key_options[name]
        places: list[Evidence | None] = []
        for cls in self.project.classes():
            for method in cls.methods:
                source = "\n".join(method.module.lines[method.line - 1 : method.end_line])
                if name.lower() not in source.lower() or not _LOGIN.search(source):
                    continue
                for test, line, _ in denial(method.body or (), self.project, method.module):
                    if test is None or name.lower() not in ir.text(test).lower():
                        continue
                    parts = [test]
                    while isinstance(parts[0], ir.Binary) and parts[0].op == "and":
                        parts = [parts[0].left, parts[0].right, *parts[1:]]
                    key = any(_API_KEY.search(ir.simple_name(p) or "") for p in parts)
                    places.append(evidence(method.module, line) if key else None)
        found = places[0] if places and None not in places else None
        self._key_options[name] = found
        return found

    def _option(self, expr: ir.Expr, module: ir.Module) -> tuple[str, ...] | bool | None:
        if isinstance(expr, ir.Lit) and not isinstance(expr.value, str):
            return bool(expr.value)
        found = self._names(expr, module)
        return None if found is None else tuple(found)

    def _options(self, found: _Metadata) -> list[Requirement]:
        """What { public: true } or { admin: true } says by the names of its options."""
        place, items = found.evidence, list[Requirement]()
        given = [(k, v) for k, v in found.options or () if v not in (False, ())]
        for name, value in given:
            if value is True and _PUBLIC_KEY.search(name):
                return [Atom(Kind.PUBLIC, "", place)]
        for name, value in given:
            if value is True and re.search(r"(?i)admin|superuser|^owner$", name):
                items.append(Atom(Kind.ROLE, name, place))
            elif isinstance(value, tuple) and re.search(r"(?i)role", name):
                items.append(roles(list(value), place))
            elif value is not True and self._for_api_keys(name) is not None:
                # The kind of API key a client needs is not a role of the user.
                items.append(Atom(Kind.AUTHENTICATED, "", self._for_api_keys(name)))
            else:
                shown = "true" if value is True else ", ".join(value or ("a value",))
                why = f"a login guard reads the option {name}: {shown}, and its effect was not seen"
                items.append(Atom(Kind.UNKNOWN, f"{why} ({at(place)})", place))
        return items

    def _names(self, expr: ir.Expr, module: ir.Module) -> list[str] | None:
        """Constant strings. A member of an enum outside the tree is shown as it is written."""
        found = self.project.strings(module, expr)
        if found is not None:
            return found
        if isinstance(expr, ir.Other) and "array" in expr.kind:
            parts = [self._names(c, module) for c in expr.children]
            return None if None in parts else [t for p in parts for t in p or ()]
        text = ir.text(expr) if isinstance(expr, ir.Attr) else ""
        return [text] if re.fullmatch(r"[A-Z]\w*\.\w+", text) else None

    def _decorator_key(self, call: ir.Call, module: ir.Module) -> str | None:
        """Reflector.createDecorator({ key: "roles" })"""
        for arg in call.args:
            if isinstance(arg, ir.Dict):
                value = next((v for k, v in arg.items if k == "key"), None)
                return next(iter(self.project.strings(module, value) or []), None)
        return None

    def _key(self, expr: ir.Expr, module: ir.Module) -> str:
        found = self.project.strings(module, expr)
        variable = self.project.variable(module, expr.id) if isinstance(expr, ir.Name) else None
        if variable is not None and isinstance(variable[1], ir.Call):
            if ir.simple_name(variable[1].func) == "createDecorator":
                key = self._decorator_key(variable[1], variable[0])
                found = [key] if key else None
        if found:
            return found[0]
        name = ir.simple_name(expr) or ""
        self._unresolved.add(name)
        return name

    def _guard(
        self,
        expr: ir.Expr,
        module: ir.Module,
        place: Evidence,
        handler: ir.Func,
        tracer: Tracer,
        request: Value,
    ) -> Requirement | None:
        name = ir.simple_name(expr) or ""
        check = self.declared.named(name)
        if check is not None:
            return check.requirement(_texts(expr))
        if name == "AuthGuard" and isinstance(expr, ir.Call):
            return self._passport(expr, module, place)
        symbol = self.project.resolve(module, name)
        given: tuple[str, ...] = ()
        if isinstance(symbol, ir.Func):
            # RoleGuard("admin") returns a mixin class.
            if isinstance(expr, ir.Call):
                given = tuple(t for a in expr.args for t in self.project.strings(module, a) or [])
            args = expr.args if isinstance(expr, ir.Call) else ()
            return self._mixin(symbol, args, given, place)
        if not isinstance(symbol, ir.Class):
            if _NOT_AUTH.search(name):
                return None
            return Atom(
                Kind.UNKNOWN,
                f"the guard {name or 'here'} is not in the source tree ({at(place)})",
                place,
            )
        if _NOT_AUTH.search(name) and not _ACCESS_NAME.search(name):
            return None  # FeatureFlagGuard: its metadata names features, not roles.
        parent = self._passport_base(symbol)
        if parent is not None and self._optional_login(symbol):
            # It reads the login if there is one, and lets everybody in.
            handle = symbol.named("handleRequest")[0]
            open_ = Atom(Kind.PUBLIC, "", evidence(symbol.module, handle.line))
            return self._with_guard([open_], place)
        method = self.project.method(symbol, "canActivate", 1)
        if not isinstance(method, ir.Func) or method.body is None:
            return parent if parent is None else self._with_place(parent, place)
        return self._read_guard(symbol, method, parent, place, handler, tracer, request)

    def _passport(self, expr: ir.Call, module: ir.Module, place: Evidence) -> Requirement | None:
        names = [t for a in expr.args for t in self.project.strings(module, a) or []]
        if any("anonymous" in n.lower() for n in names):
            return Atom(Kind.PUBLIC, "", place)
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

    def _mixin(
        self, maker: ir.Func, args: tuple[ir.Expr, ...], given: tuple[str, ...], place: Evidence
    ) -> Requirement | None:
        for stmt in ir.walk_statements(maker.body or ()):
            value = stmt.value if isinstance(stmt, ir.Return) else None
            if not isinstance(value, ir.Call) or not isinstance(value.func, ir.Name):
                continue
            origin = maker.module.imports.get(value.func.id)
            if origin is not None and origin.name == "AuthGuard" and "passport" in origin.source:
                opened = any(
                    k and _PUBLIC_KEY.search(k) and isinstance(v, ir.Lit) and v.value is True
                    for a in args
                    if isinstance(a, ir.Dict)
                    for k, v in a.items
                )
                return None if opened else self._passport(value, maker.module, place)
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
        answers = [s.value for s in ir.walk_statements(body) if isinstance(s, ir.Return)]
        if parent is None and answers and not _raises(body):
            helpers = {ir.simple_name(e) for e in ir.walk(body) if isinstance(e, ir.Call)}
            refuses = bool(helpers.intersection(self._raising()))
            if not refuses and all(isinstance(a, ir.Lit) and a.value is True for a in answers):
                return None  # It only prepares something, such as a log entry.
        metadata = self._metadata(handler)
        items: list[Requirement] = [] if parent is None else [parent]
        restricts = False
        if parent is None and not self._reads_identity(cls):
            self._other_guards.setdefault(cls.name, place)
            return None
        for key in self._keys(cls):
            found = metadata.get(key)
            if found is not None and found.options is not None and not found.unread:
                said = self._options(found)
                if any(isinstance(i, Atom) and i.kind is Kind.PUBLIC for i in said):
                    return said[0]
                items += said
                restricts = restricts or bool(said)
            elif found is not None and found.unread:
                why = f"the value of the metadata {key!r} cannot be read ({at(found.evidence)})"
                items.append(Atom(Kind.UNKNOWN, why, found.evidence))
                restricts = True
            elif found is not None and _TOKEN_SCOPE.search(key):
                # A scope limits what an API key or an OAuth token may do, not a login.
                items.append(Atom(Kind.AUTHENTICATED, "", found.evidence))
            elif found is not None and (found.flag and not found.values):
                if _PUBLIC_KEY.search(key):
                    return Atom(Kind.PUBLIC, "", found.evidence)
                items.append(
                    Atom(Kind.UNKNOWN, f"{cls.name} reads the metadata {key!r} ({at(own)})", own)
                )
            elif found is not None and any(_NOBODY.match(v) for v in found.values):
                # @Access("public"): the guard may let everybody in, or it may not.
                why = f"{cls.name} may treat {found.values[0]!r} as open to everybody ({at(own)})"
                return Atom(Kind.UNKNOWN, why, found.evidence)
            elif found is not None and found.values:
                restricts = True
                if found.through:
                    self._through = found.evidence
                if _API_KEY.search(cls.name):
                    # The kind of API key a client needs is not a role of the user.
                    items.append(Atom(Kind.AUTHENTICATED, "", found.evidence))
                elif ".every(" in "\n".join(method.module.lines[method.line - 1 : method.end_line]):
                    items.append(
                        All(tuple(Atom(Kind.ROLE, v, found.evidence) for v in found.values))
                    )
                else:
                    items.append(roles(list(found.values), found.evidence))
            elif key in self._unresolved:
                why = f"the metadata key {key} of {cls.name} cannot be read ({at(own)})"
                items.append(Atom(Kind.UNKNOWN, why, own))
                restricts = True
            elif not _PUBLIC_KEY.search(key):
                restricts = True  # A role guard lets a route without roles through.
        # Guards such as OwnerGuard compare the object with the user.
        if not self._reads_path(cls, method, request):
            request = self._request([], [])
        value = tracer.call(method, Value(cls=cls), {p.name: request for p in method.params[:1]})
        tracer.enforce(c for c in value.checks if c.owner is not False)
        owned = any(c.evidence.file for c in value.checks) or bool(tracer.found)
        if owned and _open_when(body):
            why = f"{cls.name} also lets some requests in without an owner ({at(own)})"
            items.append(AnyOf((Atom(Kind.OWNER, "", own), Atom(Kind.UNKNOWN, why, own))))
        elif owned:
            items.append(Atom(Kind.OWNER, "", own))
        rejects = _rejects(method, self.project) or any(
            _rejects(m, self.project) for m in self._methods(cls) if m is not method
        )
        inline = [
            needed
            for test, _, _ in denial(body, self.project, method.module)
            if (needed := denied_roles(test, self.project, method.module, own)) is not None
            and not any(a.text.startswith("<") for a in atoms(needed))
        ]
        if inline:
            items += inline
            restricts = True
        source = "\n".join(
            line
            for c in self.project.ancestry(cls)
            for line in c.module.lines[c.line - 1 : c.end_line]
        )
        if parent is None and not restricts and not owned:
            named = re.search(r"(?i)auth|jwt|token|login|session", cls.name)
            called = {ir.simple_name(e) or "" for e in ir.walk(body) if isinstance(e, ir.Call)}
            # request.user = await this.auth.authenticate(request), which throws
            delegated = any(_VERIFIES.match(n) for n in called & self._raising())
            refuses = bool(named) and (_refuses_without_login(body) or delegated)
            if (rejects or refuses) and _LOGIN.search(source):
                items.append(Atom(Kind.AUTHENTICATED, "", own))
            elif re.search(r"return\s+(Boolean\(|!!)?[\w.()]*(user|isAuthenticated\(\))\b", source):
                items.append(Atom(Kind.AUTHENTICATED, "", own))
            elif not _NOT_AUTH.search(cls.name) or _ACCESS_NAME.search(cls.name):
                items.append(
                    Atom(Kind.UNKNOWN, f"cannot tell what {cls.name} requires ({at(own)})", own)
                )
        if not items:
            return None
        return self._with_guard(items, place)

    def _raising(self) -> set[str]:
        """Names of the methods and functions in this project that can throw."""
        if self._throwers is None:
            methods = [m for c in self.project.classes() for m in c.methods]
            methods += [f for m in self.project.modules.values() for f in m.functions.values()]
            self._throwers = {m.name for m in methods if _raises(m.body or ())}
        return self._throwers

    def _reads_path(self, cls: ir.Class, method: ir.Func, request: Value) -> bool:
        """False if neither the guard nor what it calls can look at a path parameter."""
        if method in self._path_readers:
            return self._path_readers[method]
        visited = {id(method): method}
        scout = Tracer(self.project, _is_user, lambda f, _: visited.update({id(f): f}))
        scout.call(method, Value(cls=cls), {p.name: request for p in method.params[:1]})
        found = bool(scout.cut) or any(self._may_read_path(f) for f in visited.values())
        self._path_readers[method] = found
        return found

    def _may_read_path(self, func: ir.Func) -> bool:
        source = "\n".join(func.module.lines[func.line - 1 : func.end_line])
        if re.search(r"(?i)params?\b|\burl\b|originalUrl|\.path\b", source):
            return True
        if re.search(r"(?i)\breq(uest)?(\?\.)?\[(?!['\"])", source):
            return True  # request[place][name]
        # The whole request handed to a library, which may read anything from it.
        for expr in ir.walk(func.body or ()):
            if not isinstance(expr, ir.Call):
                continue
            root = expr.func
            while isinstance(root, ir.Attr):
                root = root.obj
            name = ir.simple_name(root) or ""
            library = name in func.module.imports and not self.project.resolve(func.module, name)
            if library and re.search(r"(?i)\b(req(uest)?|ctx|context)\b(?!\.)", ir.text(expr)):
                return True
        return False

    def _methods(self, cls: ir.Class) -> list[ir.Func]:
        return [m for owner in self.project.ancestry(cls) for m in owner.methods]

    def _reads_identity(self, cls: ir.Class) -> bool:
        """False for a guard on, for example, the HTTP method: it says nothing about users."""
        for method in self._methods(cls):
            for expr in ir.walk(method.body or ()):
                name = ir.simple_name(expr) or ""
                if isinstance(expr, ir.Attr | ir.Name) and _LOGIN.search(name):
                    return True
                if isinstance(expr, ir.Lit) and _LOGIN.search(str(expr.value)):
                    return True
                if isinstance(expr, ir.Call) and not _NEUTRAL_CALLS.match(name):
                    given = " ".join(ir.text(a) for a in expr.args)
                    if re.search(r"(?i)\b(context|ctx|request|req)\b", given):
                        return True
                    if "this." in ir.text(expr.func) and "reflector" not in ir.text(expr.func):
                        return True
        return False

    def _with_guard(self, items: list[Requirement], place: Evidence) -> Requirement:
        """Point to the @UseGuards line as well, without changing the meaning."""
        neutral = Atom(Kind.PUBLIC, "", place)
        return All((neutral, *items))

    def _keys(self, cls: ir.Class) -> list[str]:
        """Metadata keys that a guard reads through the Reflector."""
        keys = []
        for method in self._methods(cls):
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
        # Empty parts keep the path parameters out of every other property.
        rest = ("headers", "query", "body", "cookies", "session", "ip", "url", "method")
        return compound(
            [
                ("user", CURRENT_USER),
                ("params", self._params(variables)),
                *((name, NOTHING) for name in rest),
            ]
        )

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
        for mark in (self._parameter_decorator(a, module) for a in param.annotations):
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
            if self._server_context(mark, module):
                # A guard put this object on the request. Its user fields are server-side.
                return compound(((n, CURRENT_USER) for n in _USER_FIELDS), cls=cls)
        return Value(cls=cls)

    def _parameter_decorator(self, mark: ir.Annotation, module: ir.Module) -> ir.Annotation:
        """@UUIDParam("id") that returns Param("id", new ParseUUIDPipe())."""
        maker = self.project.resolve(module, mark.name)
        if not isinstance(maker, ir.Func):
            return mark
        for stmt in ir.walk_statements(maker.body or ()):
            value = stmt.value if isinstance(stmt, ir.Return) else None
            if isinstance(value, ir.Call) and ir.simple_name(value.func) in (
                "Param",
                "Query",
                "Body",
            ):
                args = tuple(_substitute(a, _arguments(maker, mark.args)) for a in value.args)
                return ir.Annotation(ir.simple_name(value.func) or "", args, (), mark.line, value)
        return mark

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

    def _server_context(self, mark: ir.Annotation, module: ir.Module) -> bool:
        """A decorator that returns a request property which the client cannot send."""
        maker = self.project.resolve(module, mark.name)
        variable = self.project.variable(module, mark.name)
        body = maker.body or () if isinstance(maker, ir.Func) else ()
        found = list(ir.walk(variable[1]) if variable is not None else ir.walk(body))
        if not any(ir.simple_name(e) == "createParamDecorator" for e in found):
            return False
        names = {ir.simple_name(e) for e in found}
        reads = any(
            isinstance(e, ir.Attr) and re.search(r"(?i)request\(.*\)", ir.text(e.obj))
            for e in found
        ) or bool(re.search(r"(?i)getRequest", " ".join(n for n in names if n)))
        return reads and not _CLIENT_FIELDS.intersection(n.lower() for n in names if n)

    def _is_principal(self, mark: ir.Annotation, module: ir.Module) -> bool:
        """createParamDecorator((data, ctx) => ctx.switchToHttp().getRequest().user)"""
        maker = self.project.resolve(module, mark.name)
        if isinstance(maker, ir.Func):
            found = list(ir.walk(maker.body or ()))
            if any(ir.simple_name(e) == "createParamDecorator" for e in found):
                return any(_is_user(e, maker.module) for e in found)
        variable = self.project.variable(module, mark.name)
        if variable is not None and ir.simple_name(variable[1]) == "createParamDecorator":
            return any(_is_user(e, variable[0]) for e in ir.walk(variable[1]))
        return is_current_user(mark.name) or mark.name in (
            "User",
            "CurrentUser",
            "GetUser",
            "AuthUser",
        )


def _arguments(maker: ir.Func, args: tuple[ir.Expr, ...]) -> dict[str, ir.Expr]:
    """Parameters and local constants of a decorator function, with the given arguments."""
    env: dict[str, ir.Expr] = {}
    source = maker.module.lines[maker.line - 1 : maker.line + len(maker.params) + 1]
    for index, param in enumerate(maker.params):
        if f"...{param.name}" in "\n".join(source):
            env[param.name] = ir.Other("array", args[index:], maker.line)
        elif index < len(args):
            env[param.name] = args[index]
        else:
            env[param.name] = param.default or ir.Lit(None, param.line)
    for stmt in maker.body or ():
        if isinstance(stmt, ir.Assign) and isinstance(stmt.target, ir.Name):
            env[stmt.target.id] = _substitute(stmt.value, env)
    return env


def _substitute(expr: ir.Expr, env: dict[str, ir.Expr], depth: int = 0) -> ir.Expr:
    if depth > 20:
        return expr
    match expr:
        case ir.Name() if expr.id in env:
            return env[expr.id]
        case ir.Attr():
            owner = _substitute(expr.obj, env, depth + 1)
            if isinstance(owner, ir.Dict):
                return next((v for k, v in owner.items if k == expr.name), ir.Lit(None, expr.line))
            if isinstance(owner, ir.Lit) and owner.value is None:
                return owner
            return ir.Attr(owner, expr.name, expr.line)
        case ir.Call():
            args = tuple(_substitute(a, env, depth + 1) for a in expr.args)
            return ir.Call(expr.func, args, expr.line, expr.kwargs, expr.is_new)
        case ir.Dict():
            items = tuple((k, _substitute(v, env, depth + 1)) for k, v in expr.items)
            return ir.Dict(items, expr.line)
        case ir.Other():
            children = tuple(_substitute(c, env, depth + 1) for c in expr.children)
            return ir.Other("array" if "spread" in expr.kind else expr.kind, children, expr.line)
    return expr


def _built(factory: ir.Expr | None) -> ir.Expr | None:
    """The one class that useFactory: () => new RolesGuard(...) creates, else the factory."""
    if not isinstance(factory, ir.Lambda):
        return factory
    made = [s.value for s in ir.walk_statements(factory.body) if isinstance(s, ir.Return)]
    if len(made) == 1 and isinstance(made[0], ir.Call) and made[0].is_new:
        return made[0].func
    return factory


def _rejects(func: ir.Func, project: Project) -> bool:
    if denial(func.body or (), project, func.module):
        return True
    source = "\n".join(func.module.lines[func.line - 1 : func.end_line])
    return bool(
        re.search(
            r"\.(status|sendStatus)\(\s*(40[13]|HttpStatus\.(UNAUTHORIZED|FORBIDDEN))", source
        )
    )


def _refuses_without_login(body: tuple[ir.Stmt, ...]) -> bool:
    """if (!token) throw new BadRequestException(...)"""
    return any(
        isinstance(s, ir.If)
        and isinstance(s.test, ir.Not)
        and _LOGIN.search(ir.simple_name(s.test.value) or "")
        and bool(s.then)
        and isinstance(s.then[-1], ir.Raise)
        for s in ir.walk_statements(body)
    )


def _open_when(body: tuple[ir.Stmt, ...]) -> bool:
    """A path through a guard that returns true without having looked at the user.

    if (doc.visibility === "private") { if (!owner) throw ... } return true;
    """

    def on_user(test: ir.Expr) -> bool:
        return any(
            isinstance(e, ir.Name | ir.Attr | ir.Call) and _LOGIN.search(ir.simple_name(e) or "")
            for e in ir.walk(test)
        )

    def on_state(test: ir.Expr) -> bool:
        """The object decides: doc.visibility === "public", doc.isPublic"""
        if isinstance(test, ir.Not):
            return on_state(test.value)
        if isinstance(test, ir.Binary) and test.op in ("==", "!="):
            sides = (test.left, test.right)
            return any(isinstance(s, ir.Attr) for s in sides) and any(
                isinstance(s, ir.Lit) and s.value is not None for s in sides
            )
        return False

    def visit(statements: tuple[ir.Stmt, ...]) -> str:
        """How a request without a user leaves: "in", "out" or "on" to what follows."""
        for stmt in statements:
            if isinstance(stmt, ir.Raise):
                return "out"
            if isinstance(stmt, ir.Return):
                passes = isinstance(stmt.value, ir.Lit) and stmt.value.value is True
                return "in" if passes else "out"
            if isinstance(stmt, ir.Block) and stmt.always:
                left = visit(stmt.body)
                if left != "on":
                    return left
            elif isinstance(stmt, ir.If):
                then, other = visit(stmt.then), visit(stmt.other)
                if on_user(stmt.test) or not on_state(stmt.test):
                    if "out" in (then, other):
                        return "out"
                elif "in" in (then, other):
                    return "in"
                elif then == other != "on":
                    return then
        return "on"

    return visit(body) == "in"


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


def _raises(body: tuple[ir.Stmt, ...]) -> bool:
    return any(isinstance(s, ir.Raise) for s in ir.walk_statements(body))


def _texts(expr: ir.Expr | None) -> list[str]:
    """Strings given where a declared check is used, such as Allow("order:read")."""
    return [
        x.value
        for x in (ir.walk(expr) if isinstance(expr, ir.Call) else ())
        if isinstance(x, ir.Lit) and isinstance(x.value, str)
    ]
