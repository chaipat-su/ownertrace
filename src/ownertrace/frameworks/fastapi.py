"""FastAPI handlers, dependency injection and security schemes.

Access control in FastAPI is a tree of dependencies. Each one is read as a requirement: a
security scheme demands credentials, and a function that raises 401 or 403 demands whatever
its condition tests. The same tree also supplies the values of handler parameters, so it is
evaluated a second time by the ownership tracer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from ownertrace.core.idparams import is_path_id, is_value_id, path_variables
from ownertrace.core.model import AuthStatus, Evidence, IdParam, OwnershipStatus, Route, Row
from ownertrace.core.ownership import (
    CURRENT_USER,
    NOTHING,
    ROLE,
    USER,
    Tracer,
    Value,
    compound,
    is_current_user,
)
from ownertrace.core.paths import Match, match
from ownertrace.core.project import Project
from ownertrace.core.requirement import All, Atom, Kind, Requirement, render_roles, roles, status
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

_SCHEMES = {
    "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2", "HTTPBearer", "HTTPBasic",
    "HTTPDigest", "APIKeyHeader", "APIKeyCookie", "APIKeyQuery", "OpenIdConnect",
}  # fmt: skip
_ROUTERS = {"APIRouter", "FastAPI"}
_OTHER_MIDDLEWARE = re.compile(r"(?i)cors|csrf|gzip|rate_?limit|throttl|logg|trace|metric|header")
_EXEMPTS = re.compile(r"(?i)exclu|exempt|skip|white_?list|allow_?list|public|anonymous")
_MODELS = {"BaseModel", "SQLModel", "GenericModel"}
_AUTH_NAME = re.compile(
    r"(?i)auth|current_?user|require|permission|verify|login|jwt|token|role|scope"
)
_NOT_AUTH = re.compile(r"(?i)passwordrequestform|settings|session$|_db$|database")
_CREDENTIALS = re.compile(
    r"(?i)authorization|token|session|cookie|api_?key|credential|state\.user|jwt"
)
_MAX_DEPTH = 12


@dataclass(frozen=True, slots=True)
class _Dependency:
    """Depends(target) as written in one module."""

    target: ir.Expr | None
    module: ir.Module
    line: int
    scopes: tuple[str, ...] = ()
    type: str | None = None
    # Set when a project function returned the finished Depends(...).
    made: _Callable | None = None
    # Paths that function was told to leave open, such as exclude_routes=[...].
    exempt: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Callable:
    """What a dependency runs, with the constants a factory was given."""

    func: ir.Func | None
    line: int
    module: ir.Module
    scheme: str | None = None
    optional: bool = False
    constants: tuple[str, ...] = ()
    cls: ir.Class | None = None
    external: str | None = None
    kwargs: tuple[tuple[str, ir.Literal], ...] = ()
    # Permission classes given to it, each of which can refuse with 403.
    refusing: tuple[ir.Class, ...] = ()


@dataclass(slots=True)
class _Router:
    module: ir.Module
    name: str
    dependencies: list[_Dependency] = field(default_factory=list)
    application: bool = False
    # (parent, dependencies given to include_router)
    parents: list[tuple[tuple[str, str], list[_Dependency]]] = field(default_factory=list)


class FastAPI:
    technology = "python_fastapi"
    language = "python"

    def __init__(
        self, project: Project, tree: SourceTree, declared: Declared | None = None
    ) -> None:
        self.project = project
        self.declared = declared or Declared()
        self._routers: dict[tuple[str, str], _Router] = {}
        self._middleware: list[Evidence] = []
        self._path = ""
        # Functions that receive the application or a router and add routers to it.
        self._handed: dict[str, tuple[ir.Func, str]] = {}
        self._read_routers()

    def analyze(self, route: Route) -> Row:
        func = find_handler(self.project, route)
        row = new_row(route, func, "fastapi")
        if func is None:
            add_path_ids(row, [], route.path)
            row.review("the handler was not found in the source tree")
            row.ownership = (
                OwnershipStatus.UNKNOWN if row.id_params else OwnershipStatus.NOT_APPLICABLE
            )
            return row
        self._path = route.path
        fields = self._class_fields(func)
        declared = [*self._decorator_dependencies(func), *(d for _, _, d in fields if d)]
        chains = self._router_dependencies(func)
        found: list[Requirement | None] = []
        for chain in chains:
            found.append(self._combine([*chain, *declared, *self._parameter_dependencies(func)]))
        requirement = found[0]
        required = [*self._requires(func), *self.declared.on(list(func.annotations))]
        if required:
            requirement = All((*required, *([requirement] if requirement else ())))
        if len({(status(r), render_roles(r)) for r in found}) > 1:
            requirement = Atom(
                Kind.UNKNOWN, "the router is included more than once with different dependencies"
            )
        set_auth(row, requirement)
        if row.auth_status is AuthStatus.NO_CHECK_FOUND:
            if self._middleware:
                row.auth_status = AuthStatus.UNKNOWN
                row.auth_evidence = self._middleware[:1]
                row.review(f"a middleware may check access ({at(self._middleware[0])})")
            elif not self._reaches_app(func):
                row.auth_status = AuthStatus.UNKNOWN
                row.review(
                    "it was not seen how this route reaches the application, so dependencies "
                    "added there may be missing"
                )
            else:
                row.review("no security dependency was found")
        elif row.auth_status is AuthStatus.AUTHENTICATED:
            if not required:
                self._explain_presence(
                    row, [*chains[0], *declared, *self._parameter_dependencies(func)]
                )
            self._explain_inline(row, func)

        binder = _Binder(self, route.path)
        args = {p.name: binder.bind(p, func.module) for p in func.params}
        for dependency in [*chains[0], *declared]:
            binder.run(dependency, 0)
        add_path_ids(row, binder.ids, route.path)
        view = NOTHING
        if func.owner is not None and args.pop("self", None) is not None:
            held = [(p.name, binder.bind(p, owner)) for p, owner, _ in fields]
            view = compound(held, cls=func.owner)
        returned = binder.tracer.call(func, view, args)
        binder.tracer.finish(returned)
        if func.broken:
            row.auth_status = AuthStatus.UNKNOWN
            row.review("the handler contains a syntax error")
        set_ownership(row, binder.tracer)
        return row

    def _class_fields(self, func: ir.Func) -> list[tuple[ir.Param, ir.Module, _Dependency | None]]:
        """Class-based views: user = Depends(...) in the class body or its constructor."""
        if func.owner is None:
            return []
        found: dict[str, tuple[ir.Param, ir.Module, _Dependency | None]] = {}
        for cls in self.project.ancestry(func.owner):
            params = [
                ir.Param(name, item.type, item.annotations, item.value, item.line)
                for name, item in cls.fields.items()
            ]
            params += [p for m in cls.named("__init__") for p in m.params if p.name != "self"]
            for param in params:
                dependency = self.dependency_of(param, cls.module)
                if dependency is not None or param.name in cls.fields:
                    found.setdefault(param.name, (param, cls.module, dependency))
        return [item for item in found.values() if item[2] is not None]

    def reads(self, cls: ir.Class) -> set[str]:
        """Strings such as "order_id" in a permission class and in the classes it uses."""
        found: set[str] = set()
        queue, seen = [cls], list[ir.Class]()
        while queue and len(seen) < 30:
            current = queue.pop()
            if any(current is c for c in seen):
                continue
            seen.append(current)
            queue += self.project.bases(current)
            for method in current.methods:
                for expr in ir.walk(method.body or ()):
                    if isinstance(expr, ir.Lit) and isinstance(expr.value, str):
                        found.add(expr.value)
                    symbol = None
                    if isinstance(expr, ir.Name):
                        symbol = self.project.resolve(current.module, expr.id)
                    if isinstance(symbol, ir.Class):
                        queue.append(symbol)
        return found

    # Routers

    def _read_routers(self) -> None:
        for module in self.project.modules.values():
            for name, value in module.variables.items():
                self._read_router((module.path, name), value, module)
            for func in self._functions(module):
                for stmt in ir.walk_statements(func.body or ()):
                    if isinstance(stmt, ir.Assign) and isinstance(stmt.target, ir.Name):
                        name = f"{func.name}.{stmt.target.id}"
                        self._read_router((module.path, name), stmt.value, module)
        for module in self.project.modules.values():
            bodies: list[tuple[ir.Func | None, tuple[ir.Stmt, ...]]] = [
                (None, tuple(module.statements)),
                *((f, f.body or ()) for f in self._functions(module)),
            ]
            for scope, body in bodies:
                for expr in ir.walk(body):
                    if isinstance(expr, ir.Call) and isinstance(expr.func, ir.Attr):
                        self._read_call(expr, expr.func, module, scope)
            for func in module.functions.values():
                for mark in func.annotations:
                    if mark.name == "middleware" and self._rejects(func):
                        self._middleware.append(evidence(module, mark.line))
        self._link_handed(self._handed)

    def _link_handed(self, handed: dict[str, tuple[ir.Func, str]]) -> None:
        """configure_routes(app): the parameter of the function is the application."""
        for module in self.project.modules.values() if handed else ():
            scopes: list[tuple[ir.Func | None, tuple[ir.Stmt, ...]]] = [
                (None, tuple(module.statements)),
                *((f, f.body or ()) for f in self._functions(module)),
            ]
            for scope, body in scopes:
                for call in ir.walk(body):
                    if not isinstance(call, ir.Call) or ir.simple_name(call.func) not in handed:
                        continue
                    func, param = handed[ir.simple_name(call.func) or ""]
                    if self._symbol(call.func, module) is not func:
                        continue
                    place = next(i for i, p in enumerate(func.params) if p.name == param)
                    given = dict(call.kwargs).get(param)
                    given = given or (call.args[place] if place < len(call.args) else None)
                    key = self._router_key(given, module, scope) if given else None
                    if key is not None:
                        router = self._routers[(func.module.path, f"{func.name}.{param}")]
                        router.parents.append((key, []))

    def _functions(self, module: ir.Module) -> list[ir.Func]:
        tops = [
            *module.functions.values(),
            *(m for c in module.classes.values() for m in c.methods),
        ]
        return [f for top in tops for f in top.nested()]

    def _read_router(self, key: tuple[str, str], value: ir.Expr, module: ir.Module) -> None:
        name = ir.simple_name(value) or ""
        if not isinstance(value, ir.Call):
            return
        cls = self.project.resolve(module, name)
        known = name in _ROUTERS or (
            isinstance(cls, ir.Class)
            and bool(_ROUTERS.intersection(self.project.external_bases(cls)))
        )
        if known or (cls is None and name.endswith("Router")):
            application = name == "FastAPI" or (
                isinstance(cls, ir.Class) and "FastAPI" in self.project.external_bases(cls)
            )
            given = self._listed(value, module)
            for owner in self.project.ancestry(cls) if isinstance(cls, ir.Class) else ():
                # class UserRouter(APIRouter): super().__init__(dependencies=[...])
                for maker in owner.named("__init__"):
                    for expr in ir.walk(maker.body or ()):
                        if isinstance(expr, ir.Call) and ir.simple_name(expr) == "__init__":
                            given += self._listed(expr, owner.module)
            self._routers[key] = _Router(module, key[1], given, application)

    def _router_key(
        self, expr: ir.Expr, module: ir.Module, scope: ir.Func | None, depth: int = 0
    ) -> tuple[str, str] | None:
        """The router an expression stands for, also one made inside a function."""
        if scope is not None and isinstance(expr, ir.Name):
            key = (module.path, f"{scope.name}.{expr.id}")
            if key in self._routers:
                return key
            for stmt in ir.walk_statements(scope.body or ()):
                if (
                    isinstance(stmt, ir.Assign)
                    and stmt.target == ir.Name(expr.id, stmt.target.line)
                    and isinstance(stmt.value, ir.Call)
                ):
                    return self._router_key(stmt.value, module, scope, depth + 1)
        if isinstance(expr, ir.Call) and depth < 5:
            maker = self._symbol(expr.func, module)
            for stmt in ir.walk_statements(maker.body or () if isinstance(maker, ir.Func) else ()):
                if isinstance(stmt, ir.Return) and isinstance(stmt.value, ir.Name):
                    assert isinstance(maker, ir.Func)  # noqa: S101 - the loop is empty otherwise
                    return self._router_key(stmt.value, maker.module, maker, depth + 1)
            return None
        place = self._variable(expr, module)
        if place is not None and place not in self._routers and depth < 5:
            owner = self.project.modules[place[0]]
            made = owner.variables[place[1]]
            if isinstance(made, ir.Call):
                return self._router_key(made, owner, None, depth + 1) or place
        return place

    def _reaches_app(self, func: ir.Func) -> bool:
        for mark in func.annotations:
            if isinstance(mark.expr, ir.Call) and isinstance(mark.expr.func, ir.Attr):
                key = self._router_key(mark.expr.func.obj, func.module, self._enclosing(func))
                seen: set[tuple[str, str]] = set()
                stack = [key] if key else []
                while stack:
                    current = stack.pop()
                    router = self._routers.get(current)
                    if router is None or current in seen:
                        continue
                    seen.add(current)
                    if router.application:
                        return True
                    stack += [parent for parent, _ in router.parents]
        return False

    def _enclosing(self, func: ir.Func) -> ir.Func | None:
        for outer in self._functions(func.module):
            if func in outer.functions.values():
                return outer
        return None

    def _read_call(
        self, call: ir.Call, func: ir.Attr, module: ir.Module, scope: ir.Func | None
    ) -> None:
        included = call.args[0] if call.args else dict(call.kwargs).get("router")
        if func.name == "include_router" and included is not None:
            child = self._routers.get(self._router_key(included, module, scope) or ("", ""))
            name = func.obj.id if isinstance(func.obj, ir.Name) else ""
            if scope is not None and any(p.name == name for p in scope.params):
                key = (module.path, f"{scope.name}.{name}")
                self._routers.setdefault(key, _Router(module, key[1]))
                self._handed[scope.name] = (scope, name)
            parent = self._router_key(func.obj, module, scope) or (module.path, ir.text(func.obj))
            if child is not None:
                child.parents.append((parent, self._listed(call, module)))
        elif func.name == "add_middleware" and call.args:
            name = ir.simple_name(call.args[0]) or ""
            cls = self.project.resolve(module, name)
            if _OTHER_MIDDLEWARE.search(name):
                return
            if name == "AuthenticationMiddleware" and cls is None:
                backend = self._backend(call, module)
                if backend is not None and _lets_anybody_in(backend):
                    return  # It only says who is calling. @requires is what refuses.
            if isinstance(cls, ir.Class):
                if any(self._rejects(m) for m in cls.methods):
                    self._middleware.append(evidence(module, call.line))
            elif re.search(r"(?i)auth(?!or)", name):
                self._middleware.append(evidence(module, call.line))

    def _backend(self, call: ir.Call, module: ir.Module) -> ir.Func | None:
        """authenticate() of AuthenticationMiddleware(backend=Backend()) of Starlette."""
        given = dict(call.kwargs).get("backend")
        cls = self._symbol(given.func, module) if isinstance(given, ir.Call) else None
        found = self.project.method(cls, "authenticate", 1) if isinstance(cls, ir.Class) else None
        return found if isinstance(found, ir.Func) else None

    def _requires(self, func: ir.Func) -> list[Requirement]:
        """@requires(["authenticated"]) of starlette.authentication."""
        found: list[Requirement] = []
        for mark in func.annotations:
            source = self.project.import_source(func.module, mark.name)
            if mark.name != "requires" or source != "starlette.authentication":
                continue
            place = evidence(func.module, mark.line)
            scopes = self.project.strings(func.module, mark.arg("value", "scopes"))
            if not scopes:
                found.append(Atom(Kind.UNKNOWN, f"cannot read @requires at {at(place)}", place))
            for scope in scopes or ():
                login = scope == "authenticated"
                kind = Kind.AUTHENTICATED if login else Kind.ROLE
                found.append(Atom(kind, "" if login else f"scope:{scope}", place))
        return found

    def _rejects(self, func: ir.Func) -> bool:
        lines = func.module.lines[func.line - 1 : func.end_line]
        return any(
            re.search(r"\b40[13]\b|HTTP_40[13]|(?i:unauthorized|forbidden)", x)
            and not re.search(r"(?i)origin|csrf|rate.?limit|too.?many", x)
            for x in lines
        )

    def _variable(self, expr: ir.Expr, module: ir.Module, depth: int = 0) -> tuple[str, str] | None:
        """The file and name where a module-level variable is defined."""
        if depth > 20:  # two modules that import a name from each other
            return None
        if isinstance(expr, ir.Name):
            if expr.id in module.variables:
                return module.path, expr.id
            found = module.imports.get(expr.id)
            if found is None or found.name is None:
                return None
            for target in self.project.modules_for(module, found.source):
                if found.name in target.variables:
                    return target.path, found.name
                if found.name in target.imports and target is not module:
                    return self._variable(ir.Name(found.name, 0), target, depth + 1)
            return None
        if isinstance(expr, ir.Attr) and isinstance(expr.obj, ir.Name):
            symbol = self.project.resolve(module, expr.obj.id)
            if isinstance(symbol, ir.Module):
                return self._variable(ir.Name(expr.name, 0), symbol, depth + 1)
        if isinstance(expr, ir.Attr):
            # import app.api.items; app.api.items.router
            for target in self.project.modules_for(module, ir.text(expr.obj)):
                return self._variable(ir.Name(expr.name, 0), target, depth + 1)
        return None

    def _listed(self, call: ir.Call, module: ir.Module) -> list[_Dependency]:
        given = next((v for k, v in call.kwargs if k == "dependencies"), None)
        if isinstance(given, ir.Name):
            place = self._variable(given, module)
            if place is not None:
                module = self.project.modules[place[0]]
                given = module.variables[place[1]]
        if given is None:
            return []
        return [self._item(item, module) for item in ir.children(given)]

    def _item(self, expr: ir.Expr, module: ir.Module) -> _Dependency:
        """One entry of dependencies=[...], where a function may build the Depends(...)."""
        found = self._depends(expr, module, None) or self._maker(expr, module, None)
        if found is not None:
            return found
        place = self._variable(expr, module)
        if place is not None:
            owner = self.project.modules[place[0]]
            value = owner.variables[place[1]]
            found = self._depends(value, owner, None) or self._maker(value, owner, None)
            if found is not None:
                return found
        return _Dependency(expr, module, expr.line)

    def _maker(
        self, expr: ir.Expr | None, module: ir.Module, kind: str | None
    ) -> _Dependency | None:
        """A call to a project function that returns the finished Depends(...)."""
        maker = self._symbol(expr.func, module) if isinstance(expr, ir.Call) else None
        if isinstance(maker, ir.Func) and isinstance(expr, ir.Call):
            texts = tuple(
                t
                for v in (*expr.args, *(v for _, v in expr.kwargs))
                for t in self.project.strings(module, v) or ()
            )
            for stmt in ir.walk_statements(maker.body or ()):
                inner = stmt.value if isinstance(stmt, ir.Return) else None
                made = self._depends(inner, maker.module, None)
                if made is None or made.target is None:
                    continue
                name = ir.simple_name(made.target)
                if name in maker.functions:
                    target: _Callable | None = _Callable(
                        maker.functions[name], expr.line, module, constants=texts
                    )
                else:
                    target = self._resolve(made.target, maker.module, expr.line, {}, 0)
                if target is None:
                    return _Dependency(expr, module, expr.line, made.scopes, kind)
                if texts and not target.constants:
                    target = replace(target, constants=texts)
                exempt = self._exempt(maker, expr, module)
                return _Dependency(
                    made.target, module, expr.line, made.scopes, kind, target, exempt
                )
        return None

    def _exempt(self, maker: ir.Func, call: ir.Call, module: ir.Module) -> tuple[str, ...]:
        found: list[str] = []
        given = [(p.name, a) for p, a in zip(maker.params, call.args, strict=False)]
        for name, value in (*given, *call.kwargs):
            if not _EXEMPTS.search(name) or (isinstance(value, ir.Lit) and not value.value):
                continue
            if isinstance(value, ir.Name) and value.id in module.variables:
                value = module.variables[value.id]
            texts = [e.value for e in ir.walk(value) if isinstance(e, ir.Lit)]
            paths = [t for t in texts if isinstance(t, str) and t.startswith("/")]
            found += paths or ["/**"]  # An unreadable list may cover any path.
        return tuple(found)

    def _router_dependencies(self, func: ir.Func) -> list[list[_Dependency]]:
        """One dependency list for each way the router of a handler reaches the application."""
        start = None
        for mark in func.annotations:
            if isinstance(mark.expr, ir.Call) and isinstance(mark.expr.func, ir.Attr):
                start = start or self._router_key(
                    mark.expr.func.obj, func.module, self._enclosing(func)
                )
        if start is None:
            return [[]]
        found: list[list[_Dependency]] = []
        stack: list[tuple[tuple[str, str], list[_Dependency], int]] = [(start, [], 0)]
        while stack and len(found) < 20:
            key, collected, depth = stack.pop()
            router = self._routers.get(key)
            own = [*(router.dependencies if router else []), *collected]
            if router is None or not router.parents or depth > _MAX_DEPTH:
                found.append(own)
                continue
            for parent, given in router.parents:
                stack.append((parent, [*given, *own], depth + 1))
        return found or [[]]

    def _decorator_dependencies(self, func: ir.Func) -> list[_Dependency]:
        return [
            d
            for mark in func.annotations
            if isinstance(mark.expr, ir.Call)
            for d in self._listed(mark.expr, func.module)
        ]

    # Dependencies

    def _depends(
        self, expr: ir.Expr | None, module: ir.Module, kind: str | None
    ) -> _Dependency | None:
        if not isinstance(expr, ir.Call) or ir.simple_name(expr.func) not in (
            "Depends",
            "Security",
        ):
            return None
        target = expr.args[0] if expr.args else dict(expr.kwargs).get("dependency")
        scopes = self.project.strings(module, dict(expr.kwargs).get("scopes")) or []
        return _Dependency(target, module, expr.line, tuple(scopes), kind)

    def dependency_of(self, param: ir.Param, module: ir.Module) -> _Dependency | None:
        found = self._depends(param.default, module, param.type)
        found = found or self._maker(param.default, module, param.type)
        found = found or self._named(param.default, module, param.type)
        if found is not None:
            return found
        for mark in param.annotations:
            found = self._depends(mark.expr, module, param.type)
            found = found or self._maker(mark.expr, module, param.type)
            found = found or self._named(mark.expr, module, param.type)
            if found is not None:
                return found
        # CurrentUser = Annotated[User, Depends(get_current_user)]
        alias = re.fullmatch(r"\s*([\w.]+)\s*(\|\s*None)?\s*", param.type or "")
        if alias is None:
            return None
        parts = alias[1].split(".")
        expr: ir.Expr = ir.Name(parts[0], param.line)
        for part in parts[1:]:
            expr = ir.Attr(expr, part, param.line)
        place = self._variable(expr, module)
        if place is None:
            return None
        owner = self.project.modules[place[0]]
        value = owner.variables[place[1]]
        if ir.simple_name(value) in ("APIRouter", "FastAPI"):
            return None
        for item in ir.walk(value):
            found = self._depends(item, owner, ir.text(value))
            if found is None and isinstance(item, ir.Name):
                found = self._named(item, owner, ir.text(value))
            found = found or self._maker(item, owner, ir.text(value))
            if found is not None:
                return found
        return None

    def _named(
        self, expr: ir.Expr | None, module: ir.Module, kind: str | None
    ) -> _Dependency | None:
        """A module-level variable that holds a Depends(...)."""
        place = self._variable(expr, module) if isinstance(expr, ir.Name | ir.Attr) else None
        if place is None:
            return None
        owner = self.project.modules[place[0]]
        return self._depends(owner.variables[place[1]], owner, kind)

    def models(self, declared: str | None, module: ir.Module) -> list[ir.Class]:
        """The request models of a parameter type, also behind an alias for a union."""
        names = [ir.Name(n, 0) for n in re.findall(r"\w+", declared or "")]
        if len(names) == 1 and (place := self._variable(names[0], module)) is not None:
            module = self.project.modules[place[0]]
            names = [e for e in ir.walk(module.variables[place[1]]) if isinstance(e, ir.Name)]
        found: list[ir.Class] = []
        for name in names:
            symbol = self.project.resolve(module, name.id)
            if isinstance(symbol, ir.Class) and symbol not in found:
                if _MODELS.intersection(self.project.external_bases(symbol)):
                    found.append(symbol)
        return found

    def _parameter_dependencies(self, func: ir.Func) -> list[_Dependency]:
        found = [self.dependency_of(p, func.module) for p in func.params]
        return [d for d in found if d is not None]

    def resolve(
        self, dependency: _Dependency, constants: dict[str, ir.Literal] | None = None
    ) -> _Callable | None:
        if dependency.made is not None:
            return dependency.made
        target = dependency.target
        if target is None:
            cls = self.project.type_class(dependency.module, dependency.type)
            if cls is None:
                return None
            return self._class_callable(cls, dependency.line, dependency.module)
        return self._resolve(target, dependency.module, dependency.line, constants or {}, 0)

    def _resolve(
        self,
        expr: ir.Expr,
        module: ir.Module,
        line: int,
        env: dict[str, ir.Literal],
        depth: int,
    ) -> _Callable | None:
        if depth > _MAX_DEPTH:
            return None
        name = ir.simple_name(expr) or ""
        if isinstance(expr, ir.Ternary):
            test = expr.test
            known = env.get(test.id) if isinstance(test, ir.Name) else None
            if isinstance(known, bool):
                return self._resolve(
                    expr.then if known else expr.other, module, line, env, depth + 1
                )
            return None
        if isinstance(expr, ir.Lambda):
            return None
        if isinstance(expr, ir.Call):
            return self._resolve_call(expr, name, module, line, env, depth)
        place = self._variable(expr, module)
        if place is not None:
            owner = self.project.modules[place[0]]
            value = owner.variables[place[1]]
            return self._resolve(value, owner, line, {}, depth + 1)
        symbol = self._symbol(expr, module)
        if isinstance(symbol, ir.Func):
            return _Callable(symbol, line, module)
        if isinstance(symbol, ir.Class):
            return self._class_callable(symbol, line, module)
        holder = self._symbol(expr.obj, module) if isinstance(expr, ir.Attr) else None
        if isinstance(holder, ir.Class):
            held = self.project.field(holder, name)
            if held is not None and held.value is not None:
                # Depends(ApiKeyBackend.scheme)
                return self._resolve(held.value, holder.module, line, {}, depth + 1)
        return _Callable(None, line, module, external=ir.text(expr))

    def _resolve_call(
        self,
        expr: ir.Call,
        name: str,
        module: ir.Module,
        line: int,
        env: dict[str, ir.Literal],
        depth: int,
    ) -> _Callable | None:
        kwargs = {
            k: (env.get(v.id) if isinstance(v, ir.Name) else v.value)
            for k, v in expr.kwargs
            if isinstance(v, ir.Lit | ir.Name)
        }
        optional = kwargs.get("auto_error") is False
        symbol = self._symbol(expr.func, module)
        values = [*expr.args, *(v for _, v in expr.kwargs)]
        texts = tuple(t for v in values for t in self.project.strings(module, v) or ())
        if isinstance(symbol, ir.Class):
            scheme = next((b for b in self.project.external_bases(symbol) if b in _SCHEMES), None)
            if scheme:
                return _Callable(None, line, module, scheme, optional)
            found = self.project.method(symbol, "__call__", 0)
            if isinstance(found, ir.Func):
                refusing = self._permission_classes(expr, module)
                return _Callable(
                    found, line, module, constants=texts, cls=symbol, refusing=refusing
                )
            return None
        if name in _SCHEMES:
            return _Callable(None, line, module, name, optional)
        if isinstance(symbol, ir.Func):
            return self._factory(symbol, expr, module, line, texts, kwargs, depth)
        return _Callable(None, line, module, external=ir.text(expr), kwargs=tuple(kwargs.items()))

    def _permission_classes(self, call: ir.Call, module: ir.Module) -> tuple[ir.Class, ...]:
        """PermissionsDependency([OrderEditPermission]): classes that refuse with 403."""
        found = []
        for expr in ir.walk(call):
            symbol = self.project.resolve(module, expr.id) if isinstance(expr, ir.Name) else None
            if not isinstance(symbol, ir.Class) or expr is call.func:
                continue
            named = re.search(r"Permission|Role|Policy|Access|Scope", symbol.name)
            bodies = [
                (m.body or (), c.module) for c in self.project.ancestry(symbol) for m in c.methods
            ]
            if any(
                denial(body, self.project, owner)
                or named  # raise HTTPException(self.error_code)
                and any(isinstance(s, ir.Raise) for s in ir.walk_statements(body))
                for body, owner in bodies
            ):
                found.append(symbol)
        return tuple(found)

    def _factory(
        self,
        func: ir.Func,
        call: ir.Call,
        module: ir.Module,
        line: int,
        texts: tuple[str, ...],
        kwargs: dict[str, ir.Literal],
        depth: int,
    ) -> _Callable | None:
        """require_role("admin") returns the function that FastAPI runs."""
        env: dict[str, ir.Literal] = {
            p.name: p.default.value for p in func.params if isinstance(p.default, ir.Lit)
        }
        for param, arg in zip(func.params, call.args, strict=False):
            if isinstance(arg, ir.Lit):
                env[param.name] = arg.value
        env.update(kwargs)
        for stmt in ir.walk_statements(func.body or ()):
            if not isinstance(stmt, ir.Return) or stmt.value is None:
                continue
            if isinstance(stmt.value, ir.Name) and stmt.value.id in func.functions:
                return _Callable(func.functions[stmt.value.id], line, module, constants=texts)
            found = self._resolve(stmt.value, func.module, line, env, depth + 1)
            if found is not None and not found.constants and texts:
                return _Callable(
                    found.func,
                    line,
                    found.module,
                    found.scheme,
                    found.optional,
                    texts,
                    found.cls,
                    found.external,
                )
            return found
        return None

    def _symbol(self, expr: ir.Expr, module: ir.Module) -> ir.Func | ir.Class | ir.Module | None:
        if isinstance(expr, ir.Name):
            return self.project.resolve(module, expr.id)
        if isinstance(expr, ir.Attr):
            owner = self._symbol(expr.obj, module) or self._instance(expr.obj, module)
            if isinstance(owner, ir.Module):
                return self.project.resolve(owner, expr.name)
            if isinstance(owner, ir.Class):
                found = self.project.method(owner, expr.name, 0)
                return found if isinstance(found, ir.Func) else None
        return None

    def _instance(self, expr: ir.Expr, module: ir.Module) -> ir.Class | None:
        """The class of a module-level object: auth = Provider() or Provider.create()."""
        held = self.project.variable(module, expr.id) if isinstance(expr, ir.Name) else None
        if held is None or not isinstance(held[1], ir.Call):
            return None
        made = self._symbol(held[1].func, held[0])
        if isinstance(made, ir.Func):
            for stmt in ir.walk_statements(made.body or ()):
                value = stmt.value if isinstance(stmt, ir.Return) else None
                if isinstance(value, ir.Call):
                    text = ir.simple_name(value.func)
                    if text == "cls":
                        return made.owner
                    built = self._symbol(value.func, made.module)
                    return built if isinstance(built, ir.Class) else None
        return made if isinstance(made, ir.Class) else None

    def _class_callable(self, cls: ir.Class, line: int, module: ir.Module) -> _Callable | None:
        found = self.project.method(cls, "__init__", 0)
        return _Callable(found if isinstance(found, ir.Func) else None, line, module, cls=cls)

    # Requirements

    def _combine(self, dependencies: list[_Dependency]) -> Requirement | None:
        found = [r for d in dependencies if (r := self._requirement(d, ())) is not None]
        if not found:
            return None
        return found[0] if len(found) == 1 else All(tuple(found))

    def _requirement(
        self, dependency: _Dependency, seen: tuple[ir.Func, ...]
    ) -> Requirement | None:
        place = evidence(dependency.module, dependency.line)
        text = ir.simple_name(dependency.target) if dependency.target else dependency.type
        check = self.declared.named(text)
        if check is not None:
            return check.requirement(_texts(dependency.target))
        target = self.resolve(dependency)
        items: list[Requirement] = []
        if any(match(p, self._path) is not Match.NONE for p in dependency.exempt):
            why = f"a dependency has an exception that may cover this path ({at(place)})"
            return Atom(Kind.UNKNOWN, why, place)
        if dependency.scopes:
            items.append(
                All(tuple(Atom(Kind.ROLE, f"scope:{s}", place) for s in dependency.scopes))
            )
        if target is None:
            text = ir.text(dependency.target)
            if _AUTH_NAME.search(text) and not _NOT_AUTH.search(text):
                items.append(
                    Atom(Kind.UNKNOWN, f"cannot follow the dependency {text} at {at(place)}", place)
                )
        elif target.scheme:
            if not target.optional:
                items.append(Atom(Kind.AUTHENTICATED, "", place))
        elif target.external:
            made = self._external(target, place)
            if made is not None:
                items.append(made)
        elif target.func is not None and target.func not in seen and len(seen) < _MAX_DEPTH:
            items += self._function(target, target.func, place, (*seen, target.func))
        if not items:
            return None
        return items[0] if len(items) == 1 else All(tuple(items))

    def _external(self, target: _Callable, place: Evidence) -> Requirement | None:
        text = target.external or ""
        kwargs = dict(target.kwargs)
        if re.search(r"\.current_user\(", text):  # fastapi-users
            if kwargs.get("optional") is True:
                return None
            if kwargs.get("superuser") is True:
                return Atom(Kind.ROLE, "superuser", place)
            return Atom(Kind.AUTHENTICATED, "", place)
        if _AUTH_NAME.search(text) and not _NOT_AUTH.search(text):
            return Atom(
                Kind.UNKNOWN,
                f"the dependency {text[:80]} at {at(place)} is not in the source tree",
                place,
            )
        return None

    def _function(
        self, target: _Callable, func: ir.Func, place: Evidence, seen: tuple[ir.Func, ...]
    ) -> list[Requirement]:
        below = self._parameter_dependencies(func)
        items = [r for d in below if (r := self._requirement(d, seen)) is not None]
        if func.broken:
            return [Atom(Kind.UNKNOWN, f"{func.qualified} contains a syntax error", place)]
        source = "\n".join(func.module.lines[func.line - 1 : func.end_line])
        credentials = (
            bool(items or below) and self._has_scheme(func, ()) or bool(_CREDENTIALS.search(source))
        )
        for test, line, code in denial(func.body or (), self.project, func.module):
            if test is not None and _is_setting(test):
                continue  # if not ENABLE_TOKENS: raise HTTPException(403)
            where = evidence(func.module, line)
            needed = denied_roles(test, self.project, func.module, where, target.constants)
            if needed is None and code == 403 and target.constants and _on_self(test):
                # RequirePermission("orders:manage") compares it in a way that was not read.
                needed = roles(list(target.constants), where)
            if needed is None and code == 403 and test is not None:
                needed = self._refused_below(test, func)
            if needed is not None:
                items.append(needed)
            elif credentials and (code == 401 or not items):
                items.append(Atom(Kind.AUTHENTICATED, "", where))
        items += [Atom(Kind.ROLE, cls.name, place) for cls in target.refusing]
        # The place where the route asks for the dependency comes first.
        return (
            [Atom(Kind.AUTHENTICATED, "", place), *items]
            if items
            and status(All(tuple(items)))
            in (
                AuthStatus.AUTHENTICATED,
                AuthStatus.ROLE_BASED,
            )
            else items
        )

    def _refused_below(self, test: ir.Expr, func: ir.Func) -> Requirement | None:
        """if service.active_superuser(user) is None: the method says who gets nothing."""
        call = test.left if isinstance(test, ir.Binary) and test.op in ("is", "==") else None
        call = test.value if isinstance(test, ir.Not) else call
        for stmt in ir.walk_statements(func.body or ()):
            if isinstance(stmt, ir.Assign) and ir.text(stmt.target) == ir.text(call):
                call = stmt.value
        name = ir.simple_name(call.func) if isinstance(call, ir.Call) else None
        found: list[Requirement] = []
        for method in (m for c in self.project.classes() for m in c.named(name or "")):
            for stmt in ir.walk_statements(method.body or ()):
                last = stmt.then[-1] if isinstance(stmt, ir.If) and stmt.then else None
                if not isinstance(last, ir.Return) or not isinstance(stmt, ir.If):
                    continue
                if last.value is None or isinstance(last.value, ir.Lit) and not last.value.value:
                    where = evidence(method.module, stmt.line)
                    needed = denied_roles(stmt.test, self.project, method.module, where)
                    found += [needed] if needed is not None else []
        return found[0] if len(found) == 1 else None

    def _has_scheme(self, func: ir.Func, seen: tuple[ir.Func, ...]) -> bool:
        for dependency in self._parameter_dependencies(func):
            target = self.resolve(dependency)
            if target is None:
                continue
            if target.scheme:
                return True
            if target.func is not None and target.func not in seen and len(seen) < _MAX_DEPTH:
                if self._has_scheme(target.func, (*seen, target.func)):
                    return True
        return False

    # Reasons

    def _explain_presence(self, row: Row, dependencies: list[_Dependency]) -> None:
        """HTTPBearer alone accepts any token, it only demands that one is sent."""
        for dependency in dependencies:
            requirement = self._requirement(dependency, ())
            if requirement is None:
                continue
            target = self.resolve(dependency)
            if target is None or target.scheme is None:
                return
        row.review(
            "only the presence of a credential is required by dependencies; check who verifies it"
        )

    def _explain_inline(self, row: Row, func: ir.Func) -> None:
        for test, line, _ in denial(func.body or (), self.project, func.module):
            names = role_names(test, self.project, func.module, ()) if test else []
            if names:
                place = evidence(func.module, line)
                row.review(f"the handler itself tests {', '.join(names)} ({at(place)})")
                return


class _Binder:
    """Give every handler and dependency parameter the value FastAPI would inject."""

    def __init__(self, framework: FastAPI, path: str) -> None:
        self.framework = framework
        self.tracer = Tracer(framework.project, _is_user)
        self.ids: list[IdParam] = []
        self._variables = set(path_variables(path))
        self._values: dict[object, Value] = {}

    def bind(self, param: ir.Param, module: ir.Module, depth: int = 0) -> Value:
        framework = self.framework
        dependency = framework.dependency_of(param, module)
        cls = framework.project.type_class(module, param.type)
        if dependency is not None:
            value = self.run(dependency, depth)
            declared = framework.project.type_class(module, dependency.type)
            if is_current_user(param.name) and USER not in value.labels:
                return _typed(CURRENT_USER, declared or value.cls)
            if declared is not None and (
                value.cls is None or value.cls in framework.project.ancestry(declared)
            ):
                return _typed(value, declared)
            return value
        if param.name in self._variables:
            if not is_path_id(param.name):
                return NOTHING
            return self._identified(IdParam("path", param.name))
        bodies = framework.models(param.type, module)
        if len(bodies) > 1:
            # OrderCreate = ProductOrder | GiftOrder: the client picks one of them.
            made = [body_value(framework.project, c, self.ids) for c in bodies]
            self.ids = list(dict.fromkeys(self.ids))
            parts = {k: v for value in made for k, v in value.parts if v != NOTHING}
            return compound(list(parts.items()))
        if cls is not None:
            is_model = _MODELS.intersection(framework.project.external_bases(cls))
            return body_value(framework.project, cls, self.ids) if is_model else Value(cls=cls)
        if re.search(r"(^|\W)(Request|HTTPConnection)\b", param.type or ""):
            given = [
                (v, self._identified(IdParam("path", v)))
                for v in sorted(self._variables)
                if is_path_id(v)
                and re.search(rf"[\"']{re.escape(v)}[\"']", "\n".join(module.lines))
            ]
            return compound([("path_params", compound(given))])
        if param.name in ("self", "cls") or re.search(
            r"Request\b|Session|Response|Tasks", param.type or ""
        ):
            return NOTHING
        if is_value_id(param.name):
            maker = ir.simple_name(param.default) if isinstance(param.default, ir.Call) else ""
            maker = maker or next((a.name for a in param.annotations), "")
            sources = {"Header": "header", "Cookie": "cookie", "Body": "body", "Form": "body"}
            return self._identified(IdParam(sources.get(maker or "", "query"), param.name))
        return NOTHING

    def _explain_class(self, cls: ir.Class, dependency: _Dependency) -> None:
        """A permission class that reads the ID from the request may check the object."""
        read = self.framework.reads(cls)
        labels = frozenset(f"path:{v}" for v in self._variables if v in read)
        place = evidence(dependency.module, dependency.line)
        why = f"{cls.name} reads it from the request and may check the object"
        self.tracer.opaque(labels, place, why)

    def run(self, dependency: _Dependency, depth: int) -> Value:
        """Evaluate a dependency once per request, as FastAPI does."""
        target = self.framework.resolve(dependency)
        unread = ir.text(dependency.target) if target is None else target.external
        if unread and _AUTH_NAME.search(unread) and not _NOT_AUTH.search(unread):
            # Its access rule stays UNKNOWN, but what it returns is about the login.
            return CURRENT_USER
        if target is None or depth > _MAX_DEPTH:
            return NOTHING
        for cls in target.refusing:
            self._explain_class(cls, dependency)
        if target.scheme:
            return CURRENT_USER
        if target.func is None:
            if target.external and is_current_user(
                target.external.partition("(")[0].rpartition(".")[2]
            ):
                return CURRENT_USER
            return Value(cls=target.cls)
        key = (target.func, target.constants)
        if key not in self._values:
            self._values[key] = NOTHING
            args = {
                p.name: self.bind(p, target.func.module, depth + 1)
                for p in target.func.params
                if p.name not in ("self", "cls")
            }
            unlinked, cut = list(self.tracer.unlinked), set(self.tracer.cut)
            value = self.tracer.call(target.func, Value(cls=target.cls), args)
            if not any(v.all_labels() - {USER, ROLE} for v in args.values()):
                # Without a request ID, its comparisons are about the login, not an object.
                self.tracer.unlinked, self.tracer.cut = unlinked, cut
            if target.func.name == "__init__" and target.cls is not None:
                value = compound(args.items(), cls=target.cls)
            self._values[key] = value
        return self._values[key]

    def _identified(self, param: IdParam) -> Value:
        if param not in self.ids:
            self.ids.append(param)
        return Value(frozenset({param.label}))


def _lets_anybody_in(authenticate: ir.Func) -> bool:
    """A Starlette backend that answers "nobody" instead of raising."""
    for stmt in ir.walk_statements(authenticate.body or ()):
        if isinstance(stmt, ir.Return):
            text = ir.text(stmt.value)
            nothing = stmt.value is None or isinstance(stmt.value, ir.Lit) and not stmt.value.value
            if nothing or "UnauthenticatedUser" in text:
                return True
    return False


def _on_self(test: ir.Expr | None) -> bool:
    return test is not None and any(
        isinstance(e, ir.Name) and e.id == "self" for e in ir.walk(test)
    )


def _is_setting(test: ir.Expr) -> bool:
    """A test of configuration only, which is the same for every caller."""
    names = [e for e in ir.walk(test) if isinstance(e, ir.Name)]
    return bool(names) and all(n.id.isupper() or n.id in ("settings", "config") for n in names)


def _typed(value: Value, cls: ir.Class | None) -> Value:
    return replace(value, cls=cls)


def _is_user(expr: ir.Expr, module: ir.Module) -> bool:
    if isinstance(expr, ir.Attr):
        text = ir.text(expr) if isinstance(expr.obj, ir.Name | ir.Attr) else ""
        return bool(re.fullmatch(r"(\w+\.)?request\.(state\.)?(user|current_user|user_id)", text))
    if isinstance(expr, ir.Call) and expr.args:
        text = ir.text(expr.func)
        first = expr.args[0]
        if text.endswith(("headers.get", "cookies.get")) and isinstance(first, ir.Lit):
            return bool(re.search(r"(?i)authorization|token|session", str(first.value)))
    if isinstance(expr, ir.Other) and expr.kind == "subscript" and len(expr.children) == 2:
        key = expr.children[1]
        return (
            ir.text(expr.children[0]).endswith("request.session")
            and isinstance(key, ir.Lit)
            and bool(re.search(r"(?i)user|account", str(key.value)))
        )
    return False


def _texts(expr: ir.Expr | None) -> list[str]:
    """Strings given where a declared check is used, such as Allow("order:read")."""
    return [
        x.value
        for x in (ir.walk(expr) if isinstance(expr, ir.Call) else ())
        if isinstance(x, ir.Lit) and isinstance(x.value, str)
    ]
