"""Spring MVC handlers, Spring Security rules and method security."""

from __future__ import annotations

import re

import yaml

from ownertrace.core.idparams import is_path_id, is_value_id
from ownertrace.core.model import AuthStatus, Evidence, IdParam, OwnershipStatus, Route, Row
from ownertrace.core.ownership import CURRENT_USER, NOTHING, Env, Tracer, Value, is_current_user
from ownertrace.core.project import Project, nearest
from ownertrace.core.requirement import All, AnyOf, Atom, Kind, Negation, Requirement, roles
from ownertrace.declared import Declared
from ownertrace.frameworks import spel
from ownertrace.frameworks.base import (
    add_path_ids,
    at,
    body_value,
    evidence,
    find_handler,
    new_row,
    set_auth,
    set_ownership,
)
from ownertrace.frameworks.shiro import ShiroRules, read_shiro
from ownertrace.frameworks.spring_filters import Chain, FilterChains
from ownertrace.io.reader import SourceTree, UnsafePath
from ownertrace.lang import ir

_PRINCIPALS = {
    "Principal", "Authentication", "UserDetails", "Jwt", "OidcUser", "OAuth2User",
    "JwtAuthenticationToken", "UsernamePasswordAuthenticationToken", "OAuth2AuthenticationToken",
}  # fmt: skip
_BODIES = {"RequestBody", "ModelAttribute", "RequestPart"}
_VALUES = {"RequestParam": "query", "RequestHeader": "header", "CookieValue": "cookie"}
_PRE_POST = {"PreAuthorize", "PostAuthorize", "PreFilter", "PostFilter"}
_JSR250 = {"RolesAllowed", "PermitAll", "DenyAll"}
_SECURITY = _PRE_POST | _JSR250 | {"Secured"}
_BUILD_FILES = ("pom.xml", "build.gradle", "build.gradle.kts")
_REFUSES = re.compile(r"(?i)unauthori[sz]ed|forbidden|sendError|\b40[13]\b|return false|throw new")
_REGISTERS = re.compile(r"FilterRegistrationBean|addInterceptor\(")
_WEB_HOOKS = {"HandlerInterceptor", "HandlerInterceptorAdapter", "Filter", "OncePerRequestFilter",
              "GenericFilterBean", "AsyncHandlerInterceptor"}  # fmt: skip
_FOREIGN = re.compile(
    r"^(Requires(Roles?|Permissions?|Authentication|User|Guest|Login)|SaCheck\w+|SaIgnore|"
    r"(Check|Has|Pre|Need|Require)\w*(Permissions?|Perms?|Auth|Login|Roles?))$"
)
_APPLICATIONS = {"SpringBootApplication", "EnableAutoConfiguration"}
_AUTH_WORDS = re.compile(
    r"(?i)unauthorized|forbidden|\b40[13]\b|sendError|authenticat|permission|token"
)

# A resolver that looks up who is calling, and one that stops when nobody is.
_TOKEN = re.compile(r"(?i)token|session|authorization|principal|SecurityContext|getCurrent")
_GIVES_UP = re.compile(r"\bthrow\b|\w*Exception\.\w+\(|\bAssert\.\w+\(")


class Spring:
    technology = "java_spring"
    language = "java"

    def __init__(
        self, project: Project, tree: SourceTree, declared: Declared | None = None
    ) -> None:
        self.project = project
        self.declared = declared or Declared()
        self._read_method_security()
        self.filters = FilterChains(project, self._filter_spel)
        self._shiro = read_shiro(project)
        self._context_paths = _context_paths(tree)
        self._builds = _build_files(tree)
        self._hooks = [
            c for c in project.classes()
            if _WEB_HOOKS.intersection(project.external_bases(c))
            and any(_AUTH_WORDS.search(line) for line in c.module.lines[c.line - 1 : c.end_line])
        ]  # fmt: skip
        self._resolvers = [
            c
            for c in project.classes()
            if "HandlerMethodArgumentResolver" in project.external_bases(c)
        ]
        self._aspects = [
            (c, m)
            for c in project.classes()
            if any(a.name == "Aspect" for a in c.annotations)
            for m in c.methods
            if any(a.name in ("Before", "Around", "Pointcut") for a in m.annotations)
        ]

    # Rows

    def analyze(self, route: Route) -> Row:
        func = find_handler(self.project, route)
        row = new_row(route, func, "spring")
        requirement = self._filter_requirement(row, route)
        if func is None or func.owner is None:
            set_auth(row, requirement)
            add_path_ids(row, [], route.path)
            row.auth_status = AuthStatus.UNKNOWN
            row.review("the handler was not found in the source tree")
            row.ownership = (
                OwnershipStatus.UNKNOWN if row.id_params else OwnershipStatus.NOT_APPLICABLE
            )
            return row
        cls = self._controller(func, route)
        services: list[ir.Func] = []
        tracer = Tracer(
            self.project,
            _is_user,
            lambda f, _: (
                services.append(f) if f is not func and self._marks(f, f.owner)[0] else None
            ),
        )
        ids: list[IdParam] = []
        args = {p.name: self._bind(p, ids, func) for p in func.params}
        add_path_ids(row, ids, route.path)

        returned = tracer.call(func, Value(cls=cls), args)
        tracer.finish(returned)
        method_rule = self._method_requirement(row, func, cls, args, returned, tracer)
        parts = [r for r in (requirement, method_rule) if r is not None]
        parts += self._foreign_annotations(func, cls)
        parts += self._resolved_logins(func)
        set_auth(row, All(tuple(parts)) if len(parts) > 1 else (parts[0] if parts else None))
        if row.auth_status is AuthStatus.NO_CHECK_FOUND:
            self._explain_missing(row, func)
        elif row.auth_status is AuthStatus.PUBLIC:
            self._explain_registered(row, func)
        self._explain_services(row, services)
        self._explain_aspects(row, func, cls)
        if func.broken:
            row.auth_status = AuthStatus.UNKNOWN
            row.review("the handler contains a syntax error")
        set_ownership(row, tracer)
        return row

    def _controller(self, func: ir.Func, route: Route) -> ir.Class:
        """The concrete controller when the handler is inherited from a base class."""
        assert func.owner is not None  # noqa: S101 - checked by the caller
        if func.owner.kind == "class":
            concrete = [c for c in self.project.subclasses(func.owner) if _is_controller(c)]
            if len(concrete) == 1 and not _is_controller(func.owner):
                return concrete[0]
        elif func.owner.kind == "interface":
            found = self.project.method(func.owner, func.name, len(func.params))
            if isinstance(found, ir.Func) and found.owner:
                return found.owner
        return func.owner

    def _bind(self, param: ir.Param, ids: list[IdParam], func: ir.Func) -> Value:
        kind = (param.type or "").partition("<")[0].rpartition(".")[2]
        cls = self.project.type_class(func.module, param.type)
        marks = {a.name: a for a in param.annotations}
        resolver = self._login_resolver(param, func.module)
        by_login = resolver is not None and _TOKEN.search(
            "\n".join(resolver.module.lines[resolver.line - 1 : resolver.end_line])
        )
        if by_login or self._is_principal(param, func.module) or kind in _PRINCIPALS:
            return Value(frozenset({"user"}), cls=cls)
        if "PathVariable" in marks:
            name = self._named(marks["PathVariable"], param, func.module)
            if not is_path_id(name):
                return NOTHING
            return self._identified(IdParam("path", name), ids)
        for mark, source in _VALUES.items():
            if mark in marks:
                name = self._named(marks[mark], param, func.module)
                if not (is_value_id(name) or is_value_id(param.name)):
                    return NOTHING
                return self._identified(IdParam(source, name), ids)
        if _BODIES.intersection(marks) or (cls is not None and not marks):
            return body_value(self.project, cls, ids)
        if not marks and is_value_id(param.name) and _is_simple(kind):
            # Spring treats an unannotated simple parameter as @RequestParam.
            return self._identified(IdParam("query", param.name), ids)
        return Value(cls=cls)

    def _identified(self, param: IdParam, ids: list[IdParam]) -> Value:
        ids.append(param)
        return Value(frozenset({param.label}))

    def _named(self, mark: ir.Annotation, param: ir.Param, module: ir.Module) -> str:
        found = self.project.strings(module, mark.arg("value", "name"))
        return found[0] if found and found[0] else param.name

    def _is_principal(self, param: ir.Param, module: ir.Module) -> bool:
        for mark in param.annotations:
            if mark.name in ("AuthenticationPrincipal", "RegisteredOAuth2AuthorizedClient"):
                return True
            if is_current_user(mark.name) or mark.name in ("LoginUser", "CurrentUser", "Me"):
                return True
            declared = self.project.resolve(module, mark.name)
            if isinstance(declared, ir.Class) and any(
                a.name == "AuthenticationPrincipal" for a in declared.annotations
            ):
                return True
        return False

    def _login_resolver(self, param: ir.Param, module: ir.Module) -> ir.Func | None:
        """resolveArgument() that fills a parameter marked with an annotation of the project.

        login(@TokenToUser User user) asks for a login when the resolver refuses to go on
        without one.
        """
        for mark in param.annotations:
            declared = self.project.resolve(module, mark.name)
            if not isinstance(declared, ir.Class):
                continue
            for cls in self._resolvers:
                supports = next(iter(cls.named("supportsParameter")), None)
                if supports is None or not _speaks_of(supports, mark.name):
                    continue
                return next(iter(cls.named("resolveArgument")), None)
        return None

    def _resolved_logins(self, func: ir.Func) -> list[Requirement]:
        found: list[Requirement] = []
        for param in func.params:
            resolver = self._login_resolver(param, func.module)
            if resolver is None or any(self.declared.named(a.name) for a in param.annotations):
                continue
            source = "\n".join(resolver.module.lines[resolver.line - 1 : resolver.end_line])
            place = evidence(resolver.module, resolver.line)
            if not _TOKEN.search(source):
                continue
            if not _GIVES_UP.search(source):
                why = f"{resolver.qualified} reads a login, but may go on without one ({at(place)})"
                found.append(Atom(Kind.UNKNOWN, why, place))
                continue
            line = next(
                n
                for n in range(resolver.line, resolver.end_line + 1)
                if _GIVES_UP.search(resolver.module.lines[n - 1])
            )
            found.append(Atom(Kind.AUTHENTICATED, "", evidence(resolver.module, line)))
        return found

    # Filter layer

    def _filter_requirement(self, row: Row, route: Route) -> Requirement | None:
        file = route.file or ""
        path = self._without_context(route.path, file)
        root = _source_root(file)
        chains = [c for c in self.filters.chains if _source_root(c.module.path) == root]
        chains = chains or self._from_libraries(file)
        if chains:
            decision = self.filters.decide(self._closest(chains, file), route.method, path)
            if decision is None:
                row.review("no security filter chain matches this path")
                return None
            for note in decision.notes:
                row.review(note)
            return decision.requirement
        shiro = self._shiro_for(file)
        if shiro is not None:
            decided = shiro.decide(path)
            if decided is None:
                row.review(f"no Shiro rule covers this path (rules at {at(shiro.evidence)})")
            return decided
        build = self._build_for(file)
        if build is not None:
            place, text = build
            line = _line_with(text, r"spring-boot-starter-(security|oauth2)")
            if line:
                found = Evidence(place, line, text.splitlines()[line - 1].strip()[:200])
                row.review("no filter chain in the source: the Spring Boot default requires login")
                return Atom(Kind.AUTHENTICATED, "", found)
            line = _line_with(text, r"(?i)shiro|sa-token|spring-security-(config|web)")
            if line:
                found = Evidence(place, line, text.splitlines()[line - 1].strip()[:200])
                return Atom(
                    Kind.UNKNOWN, "a security library is used, but its rules were not found", found
                )
        others = [c for c in self.filters.chains if not self._separate(c.module.path, file)]
        if others:
            place_ = others[0].evidence
            return Atom(
                Kind.UNKNOWN,
                f"a filter chain in another module may apply ({place_.file}:{place_.line})",
                place_,
            )
        return None

    def _shiro_for(self, file: str) -> ShiroRules | None:
        root = _source_root(file)
        own = [r for r in self._shiro if _source_root(r.module.path) == root]
        seen = self._libraries(file) if not own else set()
        own = own or [r for r in self._shiro if _source_root(r.module.path).rstrip("/") in seen]
        return own[0] if len(own) == 1 else None

    def _from_libraries(self, file: str) -> list[Chain]:
        """Chains of modules this application is built from, such as a shared security module."""
        seen = self._libraries(file)
        return [c for c in self.filters.chains if _source_root(c.module.path).rstrip("/") in seen]

    def _libraries(self, file: str) -> set[str]:
        ours = self._build_for(file)
        if ours is None or ours[0].rpartition("/")[0] != _source_root(file).rstrip("/"):
            return set()
        applications = self._applications()
        texts, seen = [ours[1]], set[str]()
        while texts:
            text = texts.pop()
            for path, build in self._builds.items():
                folder = path.rpartition("/")[0]
                name = folder.rpartition("/")[2]
                if name and folder not in seen and f"{folder}/" not in applications:
                    if _mentions(text, name):
                        seen.add(folder)
                        texts.append(build)
        return seen

    def _applications(self) -> set[str]:
        return {
            _source_root(c.module.path)
            for c in self.project.classes()
            if any(a.name in _APPLICATIONS for a in c.annotations)
        }

    def _separate(self, chain: str, file: str) -> bool:
        """Two applications of one repository, neither of which is built from the other."""
        theirs, ours = _source_root(chain), _source_root(file)
        build = self._build_for(file)
        if ours not in self._applications() or build is None:
            return False
        if build[0].rpartition("/")[0] != ours.rstrip("/"):
            return False  # Only the build file of the whole repository was found.
        name = theirs.rstrip("/").rpartition("/")[2]
        return bool(name) and not _mentions(build[1], name)

    def _closest(self, chains: list[Chain], file: str) -> list[Chain]:
        """With several applications in one module, prefer the package of the handler."""
        apps = [
            c for c in self.project.classes() if any(a.name in _APPLICATIONS for a in c.annotations)
        ]
        module = self.project.modules.get(file)
        if len(apps) < 2 or module is None:
            return chains
        package = module.package + "."
        own = [
            c for c in chains
            if package.startswith(c.module.package + ".") and c.module.package not in ("",)
        ]  # fmt: skip
        return own or chains

    def _without_context(self, path: str, file: str) -> str:
        root = _source_root(file)
        for owner, prefix in self._context_paths:
            if _source_root(owner) == root and (path == prefix or path.startswith(prefix + "/")):
                return path[len(prefix) :] or "/"
        return path

    def _build_for(self, file: str) -> tuple[str, str] | None:
        parts = file.split("/")[:-1]
        while True:
            for name in _BUILD_FILES:
                path = "/".join([*parts, name])
                if path in self._builds:
                    return path, self._builds[path]
            if not parts:
                return None
            parts.pop()

    def _filter_spel(self, text: str, module: ir.Module, line: int) -> Requirement:
        return self._spel(text, module, line, None, {}, NOTHING)

    # Method layer

    def _read_method_security(self) -> None:
        self.pre_post = self.secured = self.jsr250 = False
        for cls in self.project.classes():
            for mark in cls.annotations:
                if mark.name in ("EnableMethodSecurity", "EnableReactiveMethodSecurity"):
                    self.pre_post |= not _flag(mark, "prePostEnabled", False)
                elif mark.name == "EnableGlobalMethodSecurity":
                    self.pre_post |= _flag(mark, "prePostEnabled", True)
                else:
                    continue
                self.secured |= _flag(mark, "securedEnabled", True)
                self.jsr250 |= _flag(mark, "jsr250Enabled", True)

    def _marks(
        self, func: ir.Func, cls: ir.Class | None
    ) -> tuple[list[tuple[ir.Annotation, ir.Module]], bool]:
        """Security annotations in force: the method's own, else those of its class."""
        holders: list[tuple[tuple[ir.Annotation, ...], ir.Module]] = [
            (func.annotations, func.module)
        ]
        owners = self.project.ancestry(cls) if cls else []
        for owner in owners:
            for method in owner.named(func.name):
                if method is not func and len(method.params) == len(func.params):
                    holders.append((method.annotations, owner.module))
        holders += [(o.annotations, o.module) for o in owners]
        for marks, module in holders:
            found = [e for a in marks for e in self._expand(a, module, 0)]
            if found:
                return found, True
        return [], False

    def _expand(
        self, mark: ir.Annotation, module: ir.Module, depth: int
    ) -> list[tuple[ir.Annotation, ir.Module]]:
        """Follow meta-annotations such as @AdminOnly."""
        if mark.name in _SECURITY:
            return [(mark, module)]
        declared = self.project.resolve(module, mark.name) if depth < 4 else None
        if not isinstance(declared, ir.Class) or declared.kind != "annotation":
            return []
        return [
            e for a in declared.annotations for e in self._expand(a, declared.module, depth + 1)
        ]

    def _method_requirement(
        self,
        row: Row,
        func: ir.Func,
        cls: ir.Class,
        args: dict[str, Value],
        returned: Value,
        tracer: Tracer,
    ) -> Requirement | None:
        marks, _ = self._marks(func, cls)
        found = []
        for mark, module in marks:
            if mark.name in ("PreFilter", "PostFilter"):
                row.review(f"@{mark.name} filters collections at {module.path}:{mark.line}")
                continue
            made = self._annotation(mark, module, tracer, args, returned)
            if not self._enabled(mark.name):
                place = evidence(module, mark.line)
                made = Atom(
                    Kind.UNKNOWN,
                    f"@{mark.name} at {place.file}:{place.line} has no effect unless method "
                    "security is enabled, and that was not found",
                    place,
                )
            found.append(made)
        return All(tuple(found)) if found else None

    def _foreign_annotations(self, func: ir.Func, cls: ir.Class) -> list[Requirement]:
        """Access annotations of other libraries, such as @RequiresPermissions of Shiro."""
        marks = [*func.annotations, *cls.annotations]
        found = self.declared.on([*marks, *(a for p in func.params for a in p.annotations)])
        for holder in (func, cls):
            for mark in holder.annotations:
                if self.declared.named(mark.name) is not None:
                    continue
                if (
                    _FOREIGN.search(mark.name)
                    and self.project.resolve(holder.module, mark.name) is None
                ):
                    place = evidence(holder.module, mark.line)
                    why = f"@{mark.name} is not supported ({place.file}:{place.line})"
                    found.append(Atom(Kind.UNKNOWN, why, place))
        return found

    def _enabled(self, name: str) -> bool:
        if name in _PRE_POST:
            return self.pre_post
        return self.jsr250 if name in _JSR250 else self.secured

    def _annotation(
        self,
        mark: ir.Annotation,
        module: ir.Module,
        tracer: Tracer | None,
        args: dict[str, Value],
        returned: Value,
    ) -> Requirement:
        place = evidence(module, mark.line)
        if mark.name == "PermitAll":
            return Atom(Kind.PUBLIC, "", place)
        if mark.name == "DenyAll":
            return Atom(Kind.DENY, "", place)
        texts = self.project.strings(module, mark.arg("value"))
        if not texts:
            return Atom(
                Kind.UNKNOWN,
                f"cannot read the value of @{mark.name} at {place.file}:{place.line}",
                place,
            )
        if mark.name in ("Secured", "RolesAllowed"):
            special = {
                "IS_AUTHENTICATED_ANONYMOUSLY": Kind.PUBLIC,
                "IS_AUTHENTICATED_FULLY": Kind.AUTHENTICATED,
                "IS_AUTHENTICATED_REMEMBERED": Kind.AUTHENTICATED,
            }
            return AnyOf(tuple(Atom(special.get(t, Kind.ROLE), t, place) for t in texts))
        return self._spel(texts[0], module, mark.line, tracer, args, returned)

    def _spel(
        self,
        text: str,
        module: ir.Module,
        line: int,
        tracer: Tracer | None,
        args: dict[str, Value],
        returned: Value,
    ) -> Requirement:
        place = evidence(module, line)
        try:
            expr = spel.parse(text, line)
        except spel.SpelError:
            return Atom(Kind.UNKNOWN, f"cannot parse the expression at {place.file}:{line}", place)
        names = {f"#{k}": v for k, v in args.items()}
        names |= {
            "authentication": CURRENT_USER,
            "principal": CURRENT_USER,
            "returnObject": returned,
        }
        for item in ir.walk(expr):
            if isinstance(item, ir.Name) and item.id.startswith("@"):
                names[item.id] = Value(cls=self._bean(item.id[1:], module.path))
        return _Conversion(self.project, module, place, tracer, names).convert(expr)

    def _bean(self, name: str, near: str) -> ir.Class | None:
        found = []
        for cls in self.project.classes():
            for mark in cls.annotations:
                if mark.name in (
                    "Component",
                    "Service",
                    "Repository",
                    "Configuration",
                    "Controller",
                ):
                    declared = self.project.strings(cls.module, mark.arg("value"))
                    if (declared or [cls.name[0].lower() + cls.name[1:]])[0] == name:
                        found.append(cls)
        if found:
            return nearest(near, found)
        for cls in self.project.classes():
            for method in cls.methods:
                if method.name == name and any(a.name == "Bean" for a in method.annotations):
                    return self.project.type_class(cls.module, method.returns)
        return None

    # Reasons

    def _explain_missing(self, row: Row, func: ir.Func) -> None:
        hooks = [
            h
            for h in self._hooks
            if _source_root(h.module.path) == _source_root(func.module.path)
            and not any(_speaks_of(r.func, h.name) for r in self._shiro)
        ]
        if hooks:
            row.auth_status = AuthStatus.UNKNOWN
            place = evidence(hooks[0].module, hooks[0].line)
            row.auth_evidence.append(place)
            row.review(
                f"{hooks[0].name} may check access in a filter or interceptor "
                f"({place.file}:{place.line})"
            )
        elif not row.reasons:
            row.review("no filter chain, method annotation or security dependency was found")

    def _explain_registered(self, row: Row, func: ir.Func) -> None:
        """permitAll() of a filter chain says nothing about filters outside of the chain."""
        file = func.module.path
        near = {_source_root(file).rstrip("/")} | self._libraries(file)
        for hook in self._hooks:
            source = "\n".join(hook.module.lines[hook.line - 1 : hook.end_line])
            if not _REFUSES.search(source):
                continue
            for owner in self.project.classes():
                if _source_root(owner.module.path).rstrip("/") not in near:
                    continue
                for method in owner.methods:
                    lines = owner.module.lines[method.line - 1 : method.end_line]
                    text = "\n".join(lines)
                    if not re.search(rf"\b{hook.name}\b", text) or not _REGISTERS.search(text):
                        continue
                    place = evidence(owner.module, method.line)
                    row.auth_status = AuthStatus.UNKNOWN
                    row.auth_evidence.append(place)
                    row.review(
                        f"the filter rules let everybody in, but {hook.name} is registered "
                        f"separately and can refuse requests ({place.file}:{place.line})"
                    )
                    return

    def _explain_services(self, row: Row, services: list[ir.Func]) -> None:
        for service in services[:5]:
            mark, module = self._marks(service, service.owner)[0][0]
            place = evidence(module, mark.line)
            row.review(
                f"{service.qualified} is also restricted: {place.text} ({place.file}:{place.line})"
            )
            row.auth_evidence.append(place)

    def _explain_aspects(self, row: Row, func: ir.Func, cls: ir.Class) -> None:
        names = {a.name for a in (*func.annotations, *cls.annotations)}
        for aspect, advice in self._aspects:
            text = " ".join(
                ir.text(x) for a in advice.annotations for x in (*a.args, *(v for _, v in a.kwargs))
            )
            types = " ".join(p.type or "" for p in advice.params)
            hit = next(
                (n for n in names if re.search(rf"\b{re.escape(n)}\b", f"{text} {types}")), None
            )
            source = "\n".join(aspect.module.lines[aspect.line - 1 : aspect.end_line])
            if not re.search(r"\bthrow\b", source) and not _AUTH_WORDS.search(source):
                continue  # logging or timing
            if hit and not hit.endswith("Mapping") and not hit.endswith("Controller"):
                place = evidence(aspect.module, advice.line)
                row.review(f"@{hit} runs {aspect.name}.{advice.name} ({place.file}:{place.line})")
                return


class _Conversion:
    """SpEL to requirement. Anything that is not a role test goes to the ownership tracer."""

    def __init__(
        self,
        project: Project,
        module: ir.Module,
        place: Evidence,
        tracer: Tracer | None,
        names: dict[str, Value],
    ) -> None:
        self.project, self.module, self.place = project, module, place
        self.tracer, self.names = tracer, names

    def convert(self, expr: ir.Expr) -> Requirement:
        match expr:
            case ir.Binary(op="and"):
                return All((self.convert(expr.left), self.convert(expr.right)))
            case ir.Binary(op="or"):
                return AnyOf((self.convert(expr.left), self.convert(expr.right)))
            case ir.Not():
                return Negation(self.convert(expr.value))
            case ir.Lit(value=bool() as value):
                return Atom(Kind.PUBLIC if value else Kind.DENY, "", self.place)
        name = ir.simple_name(expr) or ""
        direct = (
            isinstance(expr, ir.Name)
            or isinstance(expr, ir.Call)
            and isinstance(expr.func, ir.Name)
        )
        simple = {
            "permitAll": Kind.PUBLIC,
            "denyAll": Kind.DENY,
            "isAnonymous": Kind.ANONYMOUS,
            "anonymous": Kind.ANONYMOUS,
            "isAuthenticated": Kind.AUTHENTICATED,
            "authenticated": Kind.AUTHENTICATED,
            "isFullyAuthenticated": Kind.AUTHENTICATED,
            "fullyAuthenticated": Kind.AUTHENTICATED,
            "isRememberMe": Kind.AUTHENTICATED,
        }
        if name in simple and (direct or name == "authenticated"):
            return Atom(simple[name], "", self.place)
        if (
            direct
            and isinstance(expr, ir.Call)
            and re.fullmatch(r"has(Any|All)?(Role|Authority|Roles|Authorities)", name)
        ):
            return self._roles(name, expr.args)
        if (
            isinstance(expr, ir.Call)
            and isinstance(expr.func, ir.Attr)
            and isinstance(expr.func.obj, ir.Name)
            and expr.args
            and re.fullmatch(
                r"has(Any|All)?(Perm(i|s|ission|issions)?|Roles?|Authority|Authorities)", name
            )
        ):
            # @perms.hasPermission("order:read"), if the bean is in the source tree.
            bean = self.names.get(expr.func.obj.id)
            texts = [self.project.strings(self.module, a) for a in expr.args]
            known = bean is not None and bean.cls is not None
            if known and bean and bean.cls and all(texts):
                method = self.project.method(bean.cls, name, len(expr.args))
                if method is not None:
                    return self._roles(name, expr.args)
        return self._custom(expr)

    def _roles(self, name: str, args: tuple[ir.Expr, ...]) -> Requirement:
        shown: list[str] = []
        for arg in args:
            found = self.project.strings(self.module, arg)
            if found is None and isinstance(arg, ir.Attr) and isinstance(arg.obj, ir.Name):
                bean = self.names.get(arg.obj.id)
                declared = self.project.field(bean.cls, arg.name) if bean and bean.cls else None
                if declared and bean and bean.cls:
                    found = self.project.strings(bean.cls.module, declared.value)
            shown += found or [f"<{ir.text(arg)}>"]
        if name.startswith("hasAll"):
            return All(tuple(Atom(Kind.ROLE, n, self.place) for n in shown))
        return roles(shown, self.place)

    def _custom(self, expr: ir.Expr) -> Requirement:
        why = f"cannot evaluate the expression at {self.place.file}:{self.place.line}"
        if self.tracer is None:
            return Atom(Kind.UNKNOWN, why, self.place)
        value = self.tracer.eval(expr, Env(dict(self.names), None, self.module, NOTHING))
        if value.checks:
            self.tracer.enforce(value.checks)
            return Atom(Kind.OWNER, "", self.place)
        labels = frozenset().union(
            *(
                self.names[n.id].all_labels()
                for n in ir.walk(expr)
                if isinstance(n, ir.Name) and n.id in self.names
            )
        )
        self.tracer.opaque(
            labels, self.place, "checked by an expression that could not be followed"
        )
        return Atom(Kind.UNKNOWN, why, self.place)


def _is_user(expr: ir.Expr, module: ir.Module) -> bool:
    if not isinstance(expr, ir.Call):
        return False
    name = ir.simple_name(expr.func)
    if name in ("getUserPrincipal", "getRemoteUser") and not expr.args:
        return True
    if name in ("getAttribute", "getValue") and expr.args and isinstance(expr.func, ir.Attr):
        # HttpSession is filled by the server, so a user stored there is trusted.
        key = ir.text(expr.args[0])
        return "session" in ir.text(expr.func.obj).lower() and bool(
            re.search(r"(?i)user|account|member", key)
        )
    if name == "getHeader" and expr.args:
        return "authorization" in ir.text(expr.args[0]).lower()
    if name == "getContext" and isinstance(expr.func, ir.Attr):
        return ir.simple_name(expr.func.obj) in (
            "SecurityContextHolder",
            "ReactiveSecurityContextHolder",
        )
    return False


def _speaks_of(func: ir.Func, name: str) -> bool:
    source = "\n".join(func.module.lines[func.line - 1 : func.end_line])
    return bool(re.search(rf"\b{re.escape(name)}\b", source))


def _is_simple(kind: str) -> bool:
    return kind in ("String", "Long", "long", "Integer", "int", "UUID", "BigInteger")


def _is_controller(cls: ir.Class) -> bool:
    return any(a.name in ("RestController", "Controller") for a in cls.annotations)


def _flag(mark: ir.Annotation, name: str, value: bool) -> bool:
    found = mark.arg(name)
    return isinstance(found, ir.Lit) and found.value is value


def _source_root(path: str) -> str:
    """services/a/src/main/java/com/x/Y.java belongs to services/a."""
    head, marker, _ = path.partition("src/main/")
    if marker:
        return head
    head, marker, _ = path.partition("src/")
    return head if marker else ""


def _line_with(text: str, pattern: str) -> int | None:
    return next(
        (n for n, line in enumerate(text.splitlines(), 1) if re.search(pattern, line)), None
    )


def _read_text(tree: SourceTree, path: str) -> str | None:
    try:
        return tree.read(path).decode("utf-8", "replace")
    except UnsafePath:
        return None


def _build_files(tree: SourceTree) -> dict[str, str]:
    found = {}
    for name in _BUILD_FILES:
        for path in tree.files(name):
            if path.rpartition("/")[2] == name:
                text = _read_text(tree, path)
                if text is not None:
                    found[path] = text
    return found


def _context_paths(tree: SourceTree) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for suffix in (".properties", ".yml", ".yaml"):
        for path in tree.files(suffix):
            if (
                not path.rpartition("/")[2].startswith(("application", "bootstrap"))
                or "src/test/" in path
            ):
                continue
            text = _read_text(tree, path)
            for value in _context_values(text or "", suffix):
                default = re.fullmatch(r"\$\{[^:}]+:([^}]*)\}", value.strip())
                prefix = "/" + (default[1] if default else value).strip().strip("/")
                if prefix != "/" and "$" not in prefix:
                    found.append((path, prefix))
    return found


def _context_values(text: str, suffix: str) -> list[str]:
    if suffix == ".properties":
        return re.findall(r"(?m)^\s*server\.(?:servlet\.)?context-path\s*[=:]\s*(\S+)", text)
    if len(text) > 200_000 or re.search(r"(?m)[&*]\w+", text) and text.count("*") > 50:
        return []  # Many YAML aliases can expand to a huge document.
    try:
        documents = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except (yaml.YAMLError, RecursionError, ValueError):
        return []
    values = []
    for document in documents:
        server = document.get("server")
        servlet = server.get("servlet") if isinstance(server, dict) else None
        value = servlet.get("context-path") if isinstance(servlet, dict) else None
        if isinstance(value, str):
            values.append(value)
    return values


def _mentions(build: str, name: str) -> bool:
    """Whether a build file names a module, and not one whose name only starts like it."""
    return bool(re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", build))
