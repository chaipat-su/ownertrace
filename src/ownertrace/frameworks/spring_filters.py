"""Read HttpSecurity configuration and decide which rule applies to a route.

Spring walks filter chains by @Order and uses the first one whose securityMatcher fits.
Inside it, the first matching authorizeHttpRequests rule wins, and the order in the source
is the order at run time. Reading the rules in any other way gives wrong answers for
overlapping patterns.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from ownertrace.core.model import Evidence
from ownertrace.core.paths import Match, match
from ownertrace.core.project import Project
from ownertrace.core.requirement import (
    All,
    AnyOf,
    Atom,
    Kind,
    Negation,
    Requirement,
    render_roles,
    roles,
    status,
)
from ownertrace.lang import ir

_AUTHORIZE = {"authorizeHttpRequests", "authorizeRequests"}
_MATCHERS = {"requestMatchers", "antMatchers", "mvcMatchers", "regexMatchers", "requestMatcher"}
_SCOPES = {"securityMatcher", "securityMatchers", "antMatcher", "mvcMatcher", "requestMatcher"}
_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"}
_STATIC = ("/css/**", "/js/**", "/images/**", "/webjars/**", "/favicon.*", "/*/icon-*")
_LAST = 2**31 - 1

SpelReader = Callable[[str, ir.Module, int], Requirement]


@dataclass(slots=True)
class Matcher:
    """patterns is None when the matcher cannot be read."""

    patterns: list[str] | None
    method: str | None = None

    def test(self, method: str, path: str) -> Match | None:
        if self.method and self.method != method:
            return Match.NONE
        if self.patterns is None:
            return None
        results = [match(p, path) for p in self.patterns]
        if Match.ALL in results:
            return Match.ALL
        return Match.SOME if Match.SOME in results else Match.NONE


@dataclass(slots=True)
class Rule:
    matchers: list[Matcher]
    access: Requirement
    evidence: Evidence
    conditional: bool = False


@dataclass(slots=True)
class Chain:
    module: ir.Module
    evidence: Evidence
    order: int
    scope: list[Matcher] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    authorizes: bool = False
    # Unlike authorizeHttpRequests, authorizeRequests lets unmatched requests through.
    legacy: bool = False
    condition: str = ""
    problem: str = ""


@dataclass(slots=True)
class Decision:
    requirement: Requirement | None
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class _Step:
    name: str
    args: tuple[ir.Expr, ...]
    line: int


class FilterChains:
    def __init__(self, project: Project, spel: SpelReader) -> None:
        self._project = project
        self._spel = spel
        self.chains: list[Chain] = []
        self.ignored: list[tuple[ir.Module, Matcher, Evidence]] = []
        for cls in project.classes():
            for func in cls.methods:
                if func.body is not None:
                    self._read(cls, func)

    # Reading

    def _read(self, cls: ir.Class, func: ir.Func) -> None:
        module = cls.module
        types = [(p.type or "").rpartition(".")[2] for p in func.params]
        if "WebSecurity" in types or "WebSecurityCustomizer" in (func.returns or ""):
            for expr in ir.walk(func.body or ()):
                if isinstance(expr, ir.Call) and ir.simple_name(expr.func) in _MATCHERS:
                    matcher = self._matcher(module, expr.args, ir.simple_name(expr.func) or "")
                    self.ignored.append((module, matcher, _evidence(module, expr.line)))
            return
        security = next(
            (p.name for p, t in zip(func.params, types, strict=True) if t == "HttpSecurity"), None
        )
        is_bean = "SecurityFilterChain" in (func.returns or "")
        adapter = func.name == "configure" and "WebSecurityConfigurerAdapter" in cls.base_names()
        if security is None or not (is_bean or adapter):
            return
        owner = [*func.annotations, *cls.annotations] if is_bean else list(cls.annotations)
        chain = Chain(module, _evidence(module, func.line), 100 if adapter else _LAST)
        for mark in owner:
            if mark.name == "Order":
                chain.order = self._order(mark)
                break
        conditions = [a for a in (*func.annotations, *cls.annotations) if _is_condition(a.name)]
        chain.condition = ", ".join(module.lines[a.line - 1].strip() for a in conditions)
        if func.broken:
            chain.problem = "the security configuration contains a syntax error"
        self._statements(chain, func, security, func.body or (), False, 0)
        self.chains.append(chain)

    def _order(self, mark: ir.Annotation) -> int:
        value = mark.arg("value")
        if value is None:
            return _LAST
        if isinstance(value, ir.Lit) and isinstance(value.value, int):
            return value.value
        return -(2**31) if "HIGHEST" in ir.text(value) else _LAST

    def _statements(
        self,
        chain: Chain,
        func: ir.Func,
        security: str,
        body: tuple[ir.Stmt, ...],
        conditional: bool,
        depth: int,
    ) -> None:
        for stmt in body:
            if isinstance(stmt, ir.If):
                self._statements(chain, func, security, stmt.then, True, depth)
                self._statements(chain, func, security, stmt.other, True, depth)
                continue
            if isinstance(stmt, ir.Block):
                self._statements(chain, func, security, stmt.body, not stmt.always, depth)
                continue
            for expr in ir.statement_exprs(stmt):
                root, steps = _flatten(expr)
                if isinstance(root, ir.Name) and root.id == security:
                    self._configure(chain, func, steps, conditional)
                elif isinstance(expr, ir.Call) and any(
                    isinstance(a, ir.Name) and a.id == security for a in expr.args
                ):
                    self._helper(chain, func, expr, security, conditional, depth)

    def _helper(
        self,
        chain: Chain,
        func: ir.Func,
        call: ir.Call,
        security: str,
        conditional: bool,
        depth: int,
    ) -> None:
        """A call that receives http, such as super.configure(http) or common(http)."""
        name = ir.simple_name(call.func) or ""
        receiver = call.func.obj if isinstance(call.func, ir.Attr) else None
        if isinstance(receiver, ir.Name) and receiver.id == "super" and name == "configure":
            evidence = _evidence(func.module, call.line)
            chain.authorizes = True
            access = Atom(Kind.AUTHENTICATED, "", evidence)
            chain.rules.append(Rule([Matcher(["/**"])], access, evidence))
            return
        target = None
        if func.owner is not None and (receiver is None or ir.text(receiver) == "this"):
            target = self._project.method(func.owner, name, len(call.args))
        if not isinstance(target, ir.Func) or target.body is None or depth > 3:
            chain.problem = f"{name}() configures HttpSecurity and could not be followed"
            return
        index = next(
            i for i, a in enumerate(call.args) if isinstance(a, ir.Name) and a.id == security
        )
        self._statements(
            chain, target, target.params[index].name, target.body, conditional, depth + 1
        )

    def _configure(
        self, chain: Chain, func: ir.Func, steps: list[_Step], conditional: bool
    ) -> None:
        module = func.module
        index = 0
        while index < len(steps):
            step = steps[index]
            index += 1
            if step.name in _SCOPES:
                if step.args and isinstance(step.args[0], ir.Lambda):
                    for expr in ir.walk(step.args[0].body):
                        if isinstance(expr, ir.Call) and ir.simple_name(expr.func) in _MATCHERS:
                            chain.scope.append(self._matcher(module, expr.args, "requestMatchers"))
                else:
                    chain.scope.append(self._matcher(module, step.args, step.name))
            elif step.name == "requestMatchers" and not step.args:
                while index < len(steps) and steps[index].name in _MATCHERS:
                    chain.scope.append(self._matcher(module, steps[index].args, steps[index].name))
                    index += 1
            elif step.name in _AUTHORIZE:
                chain.authorizes = True
                chain.legacy = step.name == "authorizeRequests"
                if step.args:
                    self._customizer(chain, func, step, conditional)
                    continue
                end = index
                while end < len(steps) and steps[end].name != "and":
                    end += 1
                self._rules(chain, module, steps[index:end], conditional)
                index = end
            elif step.name in ("apply", "with"):
                chain.problem = chain.problem or f"{step.name}() applies a custom configurer"

    def _customizer(self, chain: Chain, func: ir.Func, step: _Step, conditional: bool) -> None:
        arg = step.args[0]
        if isinstance(arg, ir.Lambda) and arg.params:
            self._rule_block(chain, func.module, arg.params[0], arg.body, conditional)
            return
        if isinstance(arg, ir.Other) and arg.kind == "method_reference" and func.owner:
            name = ir.simple_name(arg.children[0]) or ""
            target = self._project.method(func.owner, name, 1)
            if isinstance(target, ir.Func) and target.body is not None:
                self._rule_block(
                    chain, target.module, target.params[0].name, target.body, conditional
                )
                return
        chain.problem = "the authorization rules are defined outside this method"

    def _rule_block(
        self,
        chain: Chain,
        module: ir.Module,
        root: str,
        body: tuple[ir.Stmt, ...],
        conditional: bool,
    ) -> None:
        for stmt in body:
            if isinstance(stmt, ir.If):
                self._rule_block(chain, module, root, stmt.then, True)
                self._rule_block(chain, module, root, stmt.other, True)
            elif isinstance(stmt, ir.Block):
                self._rule_block(chain, module, root, stmt.body, True)
            else:
                for expr in ir.statement_exprs(stmt):
                    base, steps = _flatten(expr)
                    if isinstance(base, ir.Name) and base.id == root:
                        self._rules(chain, module, steps, conditional)
                    elif any(isinstance(e, ir.Name) and e.id == root for e in ir.walk(expr)):
                        chain.problem = "some authorization rules are added by another method"

    def _rules(
        self, chain: Chain, module: ir.Module, steps: list[_Step], conditional: bool
    ) -> None:
        matchers: list[Matcher] = []
        negated = False
        for step in steps:
            evidence = _evidence(module, step.line)
            if step.name == "anyRequest":
                matchers.append(Matcher(["/**"]))
            elif step.name == "dispatcherTypeMatchers":
                matchers.append(Matcher([]))
            elif step.name in _MATCHERS:
                matchers.append(self._matcher(module, step.args, step.name))
            elif step.name == "not":
                negated = not negated
            elif matchers:
                access = self._access(module, step, evidence)
                if negated:
                    access = Negation(access)
                chain.rules.append(Rule(matchers, access, evidence, conditional))
                matchers, negated = [], False

    def _access(self, module: ir.Module, step: _Step, evidence: Evidence) -> Requirement:
        simple = {
            "permitAll": Kind.PUBLIC,
            "denyAll": Kind.DENY,
            "anonymous": Kind.ANONYMOUS,
            "authenticated": Kind.AUTHENTICATED,
            "fullyAuthenticated": Kind.AUTHENTICATED,
            "rememberMe": Kind.AUTHENTICATED,
        }
        if step.name in simple:
            return Atom(simple[step.name], "", evidence)
        if re.fullmatch(r"has(Any|All)?(Role|Authority|Roles|Authorities)", step.name):
            names = self._project.strings(module, ir.Other("array", step.args, step.line))
            if names:
                if step.name.startswith("hasAll"):
                    return All(tuple(Atom(Kind.ROLE, n, evidence) for n in names))
                return roles(names, evidence)
            shown = ", ".join(ir.text(a) for a in step.args)
            return Atom(Kind.ROLE, f"<{shown}>", evidence)
        if step.name == "access" and step.args:
            texts = self._project.strings(module, step.args[0])
            if texts and len(texts) == 1:
                return self._spel(texts[0], module, step.line)
            found = self._manager(module, step.args[0], evidence)
            if found is not None:
                return found
        return Atom(
            Kind.UNKNOWN, f"cannot evaluate the rule .{step.name}() at {_at(evidence)}", evidence
        )

    def _manager(self, module: ir.Module, expr: ir.Expr, evidence: Evidence) -> Requirement | None:
        """AuthorizationManagers.allOf(hasRole("A"), hasAuthority("B")) and similar."""
        if not isinstance(expr, ir.Call):
            return None
        name = ir.simple_name(expr.func) or ""
        if name in ("allOf", "anyOf"):
            items = [self._manager(module, a, evidence) for a in expr.args]
            known = tuple(i for i in items if i is not None)
            if len(known) == len(items):
                return All(known) if name == "allOf" else AnyOf(known)
        if name.startswith("has") or name in ("authenticated", "anonymous"):
            return self._access(module, _Step(name, expr.args, expr.line), evidence)
        return None

    def _matcher(self, module: ir.Module, args: tuple[ir.Expr, ...], name: str) -> Matcher:
        method: str | None = None
        patterns: list[str] | None = []
        for arg in args:
            verb = ir.simple_name(arg) if isinstance(arg, ir.Name | ir.Attr) else None
            if verb in _VERBS:
                method = verb
                continue
            found = self._patterns(module, arg)
            if isinstance(found, Matcher):
                method = found.method or method
                found = found.patterns
            patterns = None if patterns is None or found is None else patterns + found
        if name == "regexMatchers":
            return Matcher(None, method)
        if patterns == [] and method:
            patterns = ["/**"]
        return Matcher(patterns, method)

    def _patterns(self, module: ir.Module, expr: ir.Expr) -> list[str] | Matcher | None:
        texts = self._project.strings(module, expr)
        if texts is not None:
            return texts
        if isinstance(expr, ir.Call):
            name = ir.simple_name(expr.func) or ""
            source = ir.text(expr)
            if name in (
                "AntPathRequestMatcher",
                "antMatcher",
                "matcher",
                "pattern",
                "PathPatternRequestMatcher",
            ):
                verbs = [ir.simple_name(a) for a in expr.args if isinstance(a, ir.Name | ir.Attr)]
                found = [t for a in expr.args for t in self._project.strings(module, a) or []]
                verb = next((v for v in [*verbs, *found] if v in _VERBS), None)
                paths = [t for t in found if t.startswith("/")]
                if paths or verb:
                    return Matcher(paths or ["/**"], verb)
            if "toStaticResources" in source or "atCommonLocations" in source:
                return list(_STATIC)
            if "EndpointRequest" in source:
                return ["/actuator/**"]
            if "toH2Console" in source:
                return ["/h2-console/**"]
        return None

    # Deciding

    def decide(self, chains: list[Chain], method: str, path: str) -> Decision | None:
        """The filter-level requirement, or None if no chain applies to this path."""
        for module, matcher, evidence in self.ignored:
            if any(c.module.package == module.package for c in chains) and (
                matcher.test(method, path) is Match.ALL
            ):
                note = f"skips the security filters entirely ({_at(evidence)})"
                return Decision(Atom(Kind.PUBLIC, "", evidence), [note])
        results: list[tuple[Chain, Decision]] = []
        settled: int | None = None
        unread = False
        for chain in sorted(chains, key=lambda c: c.order):
            if settled is not None and chain.order > settled:
                break
            verdicts = [m.test(method, path) for m in chain.scope] or [Match.ALL]
            if Match.ALL in verdicts:
                results.append((chain, self._apply(chain, method, path)))
                # A conditional chain may be absent, so later ones stay in play.
                if not chain.condition:
                    settled = chain.order
            elif None in verdicts:
                unread = True
                results.append((chain, self._apply(chain, method, path)))
        if not results:
            return None
        first = results[0][1]
        shapes = {(status(d.requirement), render_roles(d.requirement)) for _, d in results}
        if len(shapes) == 1 and not (unread and settled is None):
            return first
        places = ", ".join(_at(c.evidence) for c, _ in results)
        if unread:
            why = f"cannot tell which filter chain applies ({places})"
        elif any(c.condition for c, _ in results):
            why = f"the filter chain depends on a profile or condition ({places})"
        else:
            why = f"several filter chains match and their order is not declared ({places})"
        return Decision(Atom(Kind.UNKNOWN, why, results[0][0].evidence), first.notes)

    def _apply(self, chain: Chain, method: str, path: str) -> Decision:
        if chain.problem:
            return Decision(
                Atom(Kind.UNKNOWN, f"{chain.problem} ({_at(chain.evidence)})", chain.evidence)
            )
        if not chain.authorizes:
            note = f"the filter chain at {_at(chain.evidence)} has no authorization rules"
            return Decision(None, [note])
        partial: list[Rule] = []
        uncertain: list[Rule] = []
        chosen: Requirement | None = None
        for rule in chain.rules:
            verdicts = [m.test(method, path) for m in rule.matchers]
            if Match.ALL in verdicts and not rule.conditional:
                chosen = rule.access
                break
            if None in verdicts or Match.ALL in verdicts:
                uncertain.append(rule)
            elif Match.SOME in verdicts:
                partial.append(rule)
        else:
            if chain.legacy:
                chosen = Atom(Kind.PUBLIC, "", chain.evidence)
            else:
                chosen = Atom(Kind.DENY, "", chain.evidence)
        result = status(chosen)
        for rule in uncertain:
            if status(rule.access) is not result or render_roles(rule.access) != render_roles(
                chosen
            ):
                why = (
                    f"an earlier rule at {_at(rule.evidence)} may apply, but its matcher or "
                    "condition could not be read"
                )
                return Decision(Atom(Kind.UNKNOWN, why, rule.evidence))
        notes = [
            f"some values of this path match an earlier rule at {_at(r.evidence)}"
            for r in partial
            if status(r.access) is not result
        ]
        return Decision(chosen, notes)


def _flatten(expr: ir.Expr) -> tuple[ir.Expr, list[_Step]]:
    """http.a(x).b(y) becomes http and [a(x), b(y)]."""
    steps: list[_Step] = []
    while True:
        if isinstance(expr, ir.Call) and isinstance(expr.func, ir.Attr):
            steps.append(_Step(expr.func.name, expr.args, expr.line))
            expr = expr.func.obj
        elif isinstance(expr, ir.Attr):
            expr = expr.obj
        else:
            return expr, steps[::-1]


def _is_condition(name: str) -> bool:
    return name == "Profile" or name.startswith("Conditional")


def _evidence(module: ir.Module, line: int) -> Evidence:
    text = module.lines[line - 1].strip() if 0 < line <= len(module.lines) else ""
    return Evidence(module.path, line, text[:200])


def _at(evidence: Evidence) -> str:
    return f"{evidence.file}:{evidence.line}"
