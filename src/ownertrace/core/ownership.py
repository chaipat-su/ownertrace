"""Look for evidence that an object ID from a request is tied to the current user.

The tracer interprets a handler abstractly. Each value carries labels: "user" for the
current user, "id:x" for request parameter x, and "obj:x" for something loaded with x.
Project calls are followed. Two kinds of evidence count, after MOCGuard (IEEE S&P 2025):

  query filter  a query receives both the ID and the current user
  comparison    the object or ID is compared with the current user, and the result can
                stop the request

A comparison whose result stops nothing, or a call that cannot be followed, gives UNKNOWN.
The analysis is path-insensitive: evidence on one path is reported, and whether every path
is protected remains a question for the reviewer.
"""

from __future__ import annotations

import builtins
import re
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from ownertrace.core.model import Evidence, IdParam, OwnershipStatus
from ownertrace.core.project import Ambiguous, Project
from ownertrace.lang import ir

USER = "user"
ROLE = "role"

_MAX_DEPTH = 14
_MAX_OPTIONS = 4
_MAX_STEPS = 60_000
_MAX_WEIGHT = 400

_ROLE_NAMES = re.compile(
    r"(?i)^(get|is|has)?_?(roles?|authorit(y|ies)|permissions?|scopes?|(is_?)?(super_?user|admin|staff|"
    r"active|enabled|verified|locked|disabled))$"
)
_CURRENT_USER = re.compile(
    r"(?i)^(get|find|load|fetch|retrieve)?_?(my|the)?_?"
    r"(current|logged_?in|login|signed_?in|auth(enticated)?|session)_?"
    r"(user|username|principal|account|member|customer|person)(_?(id|name|email))?$"
)
_READ = re.compile(
    r"(?i)^(get|find|load|fetch|read|select|query|search|list|lookup|one|first|exec|execute|scalars?|"
    r"scalar_?one|where|filter|andwhere|and$|retrieve|stream|paginate|queryfor|aggregate)"
)
# Query methods of common libraries. A project function such as fetch_for_user() can only be
# judged by its body, so other names do not count as a query filter on their own.
_QUERY = re.compile(
    r"(?i)^(where|filter(_by)?|and_?(where)?|or_?where|get|get_one|get_or_404|select|query\w*|find|"
    r"find_?(one|first|unique|many|all|by|and_?count)(_?(or_?(fail|throw)|by|and_?\w+))?|"
    r"exec\w*|scalars?|scalar_?one\w*|one|first|all|count|exists?|any|some|aggregate|raw|"
    r"fetch(_?(one|all|val|row|many))?|(delete|update|remove|destroy)(_?(one|many|all))?|"
    r"set_?parameters?|bind|eq|match)$"
)
_WRITE = re.compile(
    r"(?i)^(delete|remove|destroy|update|patch|modify|soft_?(delete|remove)|set|raw)"
)
_CREATE = re.compile(r"(?i)^(save|insert|create|add|persist|merge|put|store|upsert)")
_PREDICATE = re.compile(
    r"(?i)^(exists?|count|is|has|can|any|some|none|every|all|contains|includes|equals|test)"
)
_REQUEST = re.compile(r"^(switchTo(Http|Rpc|Ws)|getRequest|getRawRequest|getContext)$")
_CONTEXT = re.compile(_REQUEST.pattern + r"|^(getType|getHandler|getClass|getResponse|getNext)$")
_APPENDS = {"append", "extend", "push", "unshift", "add", "addAll", "insert"}
# Values for a page template.
_VIEW = {"addAttribute", "addFlashAttribute", "addAllAttributes", "addObject"}
_REMOTE = {"HttpExchange", "GetExchange", "PostExchange", "PutExchange", "PatchExchange",
           "DeleteExchange", "FeignClient", "RegisterRestClient"}  # fmt: skip
_OR_THROW = re.compile(r"(?i)^(or_?else_?throw|get$|one$|scalar_?one$|.*or_?(fail|404|throw)$)")
_COUNTS = re.compile(r"(?i)^(exists?|count|any$|some$)")
_CHECK = re.compile(
    r"(?i)^(assert|check|require|ensure|verify|validate|throw_?(if|unless)|enforce|authorize|guard|deny_?|"
    r"istrue$|isfalse$|state$)"
)
_FILTER = re.compile(
    r"(?i)^(filter|find(?!_?(last)?_?index)|where|removeif|takewhile|dropwhile|single)"
)
_NAMES_USER = re.compile(r"(?i)user|owner|member|author|account|customer|current|principal")
# Static access to the login that a filter stored for this request.
_LOGIN_HOLDER = re.compile(
    r"^\w*(Security|Auth|User|Login|Member|Account|Token|Jwt|Stp)\w*(Context|Holder|Utils?|Helper|Kit)$"
)
_HELD_USER = re.compile(
    r"^get((Current|Login|Sys|Auth|Token)?(User|Member|Account|Login)(Id|Name|Info|Detail\w*|AsLong|"
    r"AsString)?)?$|^(currentUser|user|loginUser)(Id)?$|^get(Subject|Principal)$"
)
# A call in a handler that may turn away some of the users who are signed in.
_DECIDES = re.compile(
    r"^(authorize|enforce|(check|require|ensure|assert|verify)_?\w*"
    r"([Aa]ccess|[Pp]ermission|[Rr]ole|[Aa]dmin|[Aa]llowed|[Aa]uthori[sz]))\w*$"
)
# Names of functions that decide about access. They are never called harmless.
_ACCESS_TEST = re.compile(
    r"^(has|can|may|check|assert|ensure|require|verify|validate|authorize|is|should)\w*"
    r"(Permission|Access|Owner|Member|[a-z]Admin|Authori[sz]ed|Authority|Allowed|Belongs|"
    r"CurrentUser|CanEdit|CanView|CanRead)\w*$|\w(From|To|For|Of)CurrentUser$"
    r"|^(has|can|may|check|assert|ensure|require|verify|validate|is|should)_\w*"
    r"(permission|access|owner|member|_admin|authori[sz]ed|belongs|current_user)\w*$"
)
_OWNER_FIELD = re.compile(
    r"(?i)^(owner|user|creator|author|created_?by|tenant|member|account|customer)(_?id)?$"
)
_CRITERION = re.compile(
    r"(and|or)[A-Z]\w*(EqualTo|In|Like|Between|Null|GreaterThan|LessThan|LessThanOrEqualTo)$"
)
_ACCOUNT = re.compile(r"(?i)^(users?|auth|account|session|api_?key|login|token)")
_CONTAINER = re.compile(r"(?i)^(contains|includes|has|indexof|containskey|anymatch|some|any)$")
_EQUALS = re.compile(
    r"(?i)^(equals|equalsignorecase|equals_?to|isequal|iseq|eq|is_?same|compareto|localecompare)$"
)
_BUILDER = {"where", "filter", "filter_by", "and", "andWhere", "and_", "eq", "setParameter", "bind"}
_COMBINE = {"and", "and_", "or", "or_", "allOf", "anyOf", "And", "Or"}
_ABSENT = {"None", "null", "empty", "notFound", "forbidden", "EMPTY"}
# Libraries whose code cannot know the current user of the scanned application.
_BENIGN = (
    "java.", "javax.", "jakarta.", "org.springframework.", "lombok", "org.apache.",
    "com.fasterxml.",
    "org.slf4j", "com.google.", "org.hibernate", "io.jsonwebtoken", "com.nimbusds", "io.swagger",
    "org.json", "org.modelmapper", "org.mapstruct", "com.querydsl", "com.baomidou", "org.mybatis",
    "io.vavr", "reactor.", "kotlin", "org.joda", "io.micrometer", "org.bson", "com.mongodb",
    "software.amazon", "com.amazonaws", "net.minidev", "org.jooq", "ognl", "graphql",
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class Check:
    """A comparison between the current user and request parameters."""

    evidence: Evidence
    covers: frozenset[str]
    # A lookup by object and user, whose result shows whether the two are related.
    lookup: bool = False
    # What a true result means: the user is the owner, is not the owner, or cannot tell.
    owner: bool | None = field(default=True, compare=False)


@dataclass(frozen=True, slots=True)
class Value:
    labels: frozenset[str] = frozenset()
    checks: frozenset[Check] = frozenset()
    cls: ir.Class | None = None
    parts: tuple[tuple[str, Value], ...] = ()
    func: ir.Lambda | ir.Func | None = None
    env: Env | None = field(default=None, compare=False)
    text: str | None = None
    # A class or module itself rather than an instance.
    static: ir.Class | ir.Module | None = None
    weight: int = field(default=1, compare=False)

    def part(self, name: str) -> Value | None:
        return next((v for k, v in self.parts if k == name), None)

    def all_labels(self) -> frozenset[str]:
        found = self.labels
        for _, value in self.parts:
            found |= value.all_labels()
        return found


def compound(
    parts: Iterable[tuple[str, Value]],
    labels: frozenset[str] = frozenset(),
    cls: ir.Class | None = None,
) -> Value:
    """An object made of parts. Values can nest exponentially, so large ones are flattened."""
    kept = tuple(parts)
    weight = 1 + sum(v.weight for _, v in kept)
    if weight > _MAX_WEIGHT:
        return Value(labels.union(*(v.all_labels() for _, v in kept)), cls=cls)
    return Value(labels, cls=cls, parts=kept, weight=weight)


_EVERYTHING = "*"
NOTHING = Value()
CURRENT_USER = Value(frozenset({USER}))


@dataclass(slots=True)
class Env:
    names: dict[str, Value]
    func: ir.Func | None
    module: ir.Module
    this: Value
    # Local variables that were created as a list.
    lists: set[str] = field(default_factory=set)
    # Criteria criteria = example.createCriteria(): what is added to one belongs to the other.
    aliases: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class Outcome:
    status: OwnershipStatus
    evidence: list[Evidence]
    reasons: list[str]
    checked: list[IdParam] = field(default_factory=list)


# Lets a framework name its own sources of the current user.
UserSource = Callable[[ir.Expr, ir.Module], bool]


class Tracer:
    def __init__(
        self,
        project: Project,
        is_user: UserSource,
        on_call: Callable[[ir.Func, dict[str, Value]], None] | None = None,
    ) -> None:
        self.project = project
        self._is_user = is_user
        self._on_call = on_call
        self.found: dict[str, list[Evidence]] = {}
        self.pending: dict[Check, None] = {}
        self.enforced: set[Check] = set()
        self.unresolved: dict[str, list[tuple[Evidence, str]]] = {}
        # Place, labels, and whether the call only creates something.
        self.accesses: list[tuple[Evidence, frozenset[str], bool]] = []
        # Enforced comparisons with the user that could not be tied to a parameter.
        self.unlinked: list[Evidence] = []
        # Labels that reached a data access in any role, also as a new column value.
        self.used: set[str] = set()
        # Labels that went into calls which were not followed because of a limit.
        self.decisions: list[tuple[str, Evidence]] = []
        self.cut: set[str] = set()
        self._steps = 0
        self._stack: list[int] = []
        self._memo: dict[object, Value] = {}
        self._returned: list[list[Value]] = []

    # Results

    def outcome(self, params: Iterable[IdParam]) -> Outcome:
        params = list(params)
        if not params:
            return Outcome(OwnershipStatus.NOT_APPLICABLE, [], [])
        checks: list[Evidence] = []
        unclear: list[Evidence] = []
        uses: list[Evidence] = []
        reasons: list[str] = []
        missing: list[IdParam] = []
        unused: list[IdParam] = []
        unread: dict[str, list[IdParam]] = {}
        unknown = False
        touched = self.used.union(*(labels for _, labels, _ in self.accesses))
        for param in params:
            if param.label in self.found:
                checks += self.found[param.label]
                continue
            weak = [
                c.evidence
                for c in self.pending
                if param.label in c.covers and c not in self.enforced
            ]
            opaque = self.unresolved.get(param.label, [])
            if weak:
                unknown = True
                unclear += weak
                reasons.append(
                    f"{param.name}: compared with the current user, but the comparison was not "
                    "seen to stop the request"
                )
            elif opaque:
                unknown = True
                place, why = opaque[0]
                unclear.append(place)
                unread.setdefault(why, []).append(param)
            elif {param.label, _obj(param.label), _EVERYTHING} & self.cut:
                unknown = True
                reasons.append(f"{param.name}: analysis limit reached")
            elif param.source == "body" and not {param.label, _obj(param.label)} & touched:
                unused.append(param)
            else:
                missing.append(param)
        reasons += [f"{_listed(some)}: {why}" for why, some in unread.items()]
        if len(unused) == len(params):
            missing, unused = unused, []
        if missing and self.unlinked:
            unknown = True
            unclear += self.unlinked
            reasons.append(
                f"{_listed(missing)}: the current user is compared with a value that could not "
                "be linked to this parameter"
            )
        elif missing:
            uses = [
                place
                for place, labels, _ in self.accesses
                if any({p.label, _obj(p.label)} & labels for p in missing)
            ]
            lost = [p for p in missing if not {p.label, _obj(p.label)} & touched]
            seen = [p for p in missing if p not in lost]
            if lost:
                # Without a visible use, a check may have been lost together with the value.
                unknown = True
                reasons.insert(
                    0,
                    f"{_listed(lost)}: no use in a data access was seen, so a check may be missed",
                )
            if seen:
                reasons.insert(0, f"{_listed(seen)}: no comparison with the current user found")
        if unused:
            # An entity used as a request body has many IDs that the code never reads.
            reasons.append(f"{_listed(unused)}: accepted in the body, but no use was seen")
        covered = [p for p in params if p.label in self.found]
        if covered and (unknown or missing):
            reasons.append(f"{_listed(covered)}: a comparison with the current user was found")
        checks.sort(key=lambda e: not _NAMES_USER.search(e.text))
        # What needs a person comes first, a check that covers another parameter last.
        evidence = list(
            dict.fromkeys(
                replace(place, shows=shows)
                for shows, places in (
                    ("unclear", unclear),
                    ("use", list(dict.fromkeys(uses))[:3]),
                    ("check", checks),
                )
                for place in places
            )
        )
        if unknown:
            return Outcome(OwnershipStatus.UNKNOWN, evidence, reasons, covered)
        if missing:
            return Outcome(OwnershipStatus.NOT_FOUND, evidence, reasons, covered)
        return Outcome(OwnershipStatus.FOUND, evidence, reasons, covered)

    def evidence(self, module: ir.Module, line: int) -> Evidence:
        text = module.lines[line - 1].strip() if 0 < line <= len(module.lines) else ""
        return Evidence(module.path, line, text[:200])

    def finish(self, returned: Value) -> None:
        """A handler that returns the result of a lookup returns only what the user may see."""
        self.enforce(c for c in returned.checks if c.lookup and c.owner is not None)

    def enforce(self, checks: Iterable[Check]) -> None:
        for check in checks:
            self.enforced.add(check)
            if not check.covers and check.evidence not in self.unlinked:
                self.unlinked.append(check.evidence)
            for label in check.covers:
                self._cover(label, check.evidence)

    def _cover(self, label: str, evidence: Evidence) -> None:
        places = self.found.setdefault(label, [])
        if evidence not in places:
            places.append(evidence)

    def opaque(self, labels: frozenset[str], evidence: Evidence, why: str) -> None:
        for label in _params(labels):
            self.unresolved.setdefault(label, []).append((evidence, why))

    # Functions

    def call(self, func: ir.Func, this: Value, args: dict[str, Value]) -> Value:
        """Interpret a project function and return the join of everything it returns."""
        if func.owner and (this.cls is None or func.owner not in self.project.ancestry(this.cls)):
            # The receiver was declared as an interface; the body belongs to its implementation.
            this = replace(this, cls=func.owner)
        labels = frozenset().union(*(v.all_labels() for v in args.values()), this.all_labels())
        if func.body is None:
            return NOTHING
        place = self.evidence(func.module, func.line)
        if func.broken:
            self.opaque(labels, place, f"{func.qualified} contains a syntax error")
            return Value(labels)
        if id(func) in self._stack:
            return Value(labels)
        if len(self._stack) >= _MAX_DEPTH or self._steps > _MAX_STEPS:
            self.cut |= labels if self._steps <= _MAX_STEPS else {_EVERYTHING}
            return Value(labels)
        key = (func, this, tuple(sorted(args.items(), key=lambda i: i[0])), len(self.found))
        # A lambda argument also depends on captured variables, which the key does not hold.
        reusable = all(v.func is None for v in args.values())
        if reusable and key in self._memo:
            return self._memo[key]
        if self._on_call is not None:
            self._on_call(func, args)
        env = Env(dict(args), func, func.module, this)
        for param in func.params:
            if param.name not in env.names and param.name not in ("self", "cls"):
                env.names[param.name] = self.eval(param.default, env) if param.default else NOTHING
        self._stack.append(id(func))
        self._returned.append([])
        try:
            self._run(func.body, env)
        finally:
            self._stack.pop()
            returned = self._returned.pop()
        result = join(returned)
        declared = self.project.type_class(func.module, func.returns)
        if declared is not None and (
            result.cls is None or declared not in self.project.ancestry(result.cls)
        ):
            result = replace(result, cls=declared)
        if reusable:
            self._memo[key] = result
        return result

    def bind(
        self,
        params: tuple[ir.Param, ...],
        args: list[Value],
        kwargs: dict[str, Value],
        env_module: ir.Module,
    ) -> dict[str, Value]:
        bound: dict[str, Value] = {}
        names = [p for p in params if p.name not in ("self", "cls")]
        for param, value in zip(names, args, strict=False):
            bound[param.name] = value
        if names and len(args) > len(names):  # f(...keys), f(*keys), f(String... keys)
            bound[names[-1].name] = join(args[len(names) - 1 :])
        for param in names:
            if param.name in kwargs:
                bound[param.name] = kwargs[param.name]
            value_ = bound.get(param.name)
            if value_ is not None and value_.cls is None and param.type:
                bound[param.name] = replace(
                    value_, cls=self.project.type_class(env_module, param.type)
                )
            if param.rest == "**":
                known = {p.name for p in params}
                left = [(k, _plain(v)) for k, v in kwargs.items() if k not in known]
                if left:
                    bound[param.name] = compound(left)
        return bound

    # Statements

    def _run(self, body: tuple[ir.Stmt, ...], env: Env) -> bool:
        """Interpret statements. True if control cannot reach the end."""
        for stmt in body:
            self._steps += 1
            if self._steps > _MAX_STEPS:
                self.cut.add(_EVERYTHING)
                return True
            match stmt:
                case ir.Assign():
                    self._assign(stmt, env)
                case ir.Eval():
                    self.eval(stmt.value, env)
                case ir.Return():
                    value = self.eval(stmt.value, env) if stmt.value else NOTHING
                    if self._returned:
                        self._returned[-1].append(value)
                    return True
                case ir.Raise():
                    if stmt.value:
                        self.eval(stmt.value, env)
                    return True
                case ir.If():
                    if self._if(stmt, env):
                        return True
                case ir.Block():
                    for expr in stmt.header:
                        self.eval(expr, env)
                    before = dict(env.names)
                    ended = self._run(stmt.body, env)
                    if ended and stmt.always and not _has_handler(stmt):
                        return True
                    env.names = _merge(before, env.names)
        return False

    def _assign(self, stmt: ir.Assign, env: Env) -> None:
        value = self.eval(stmt.value, env)
        if stmt.type and value.cls is None and value.func is None:
            value = replace(value, cls=self.project.type_class(env.module, stmt.type))
        if isinstance(stmt.target, ir.Name):
            env.names[stmt.target.id] = value
            if isinstance(stmt.value, ir.Call) and isinstance(stmt.value.func, ir.Attr):
                source = stmt.value.func
                if source.name in ("createCriteria", "or") and isinstance(source.obj, ir.Name):
                    env.aliases[stmt.target.id] = source.obj.id
            if _makes_list(stmt.value):
                env.lists.add(stmt.target.id)
            else:
                env.lists.discard(stmt.target.id)
        elif isinstance(stmt.target, ir.Attr):
            # where.ownerId = user.id
            owner = stmt.target.obj
            if isinstance(owner, ir.Name) and owner.id in ("self", "this"):
                env.this = _with_part(env.this, stmt.target.name, value)
                return
            known = env.names.get(owner.id) if isinstance(owner, ir.Name) else None
            if isinstance(owner, ir.Name) and known is not None and known.func is None:
                if known.static is None and USER not in known.labels:
                    parts = [(k, v) for k, v in known.parts if k != stmt.target.name]
                    made = compound([*parts, (stmt.target.name, _plain(value))], known.labels)
                    env.names[owner.id] = replace(made, cls=known.cls, checks=known.checks)
        elif isinstance(stmt.target, ir.Other) and stmt.target.kind.startswith("subscript"):
            # filters["owner_id"] = user.id
            base, *keys = stmt.target.children
            known = env.names.get(base.id) if isinstance(base, ir.Name) else None
            if isinstance(base, ir.Name) and known is not None and known.func is None:
                key = keys[0].value if keys and isinstance(keys[0], ir.Lit) else None
                part = key if isinstance(key, str) else f"#{len(known.parts)}"
                env.names[base.id] = _with_part(known, part, _plain(value))
        elif isinstance(stmt.target, ir.Other):
            for name in ir.walk(stmt.target):
                if isinstance(name, ir.Name):
                    env.names[name.id] = value

    def _if(self, stmt: ir.If, env: Env) -> bool:
        test = self.eval(stmt.test, env)
        accesses = len(self.accesses)
        then_env, else_env = (
            replace(env, names=dict(env.names)),
            replace(env, names=dict(env.names)),
        )
        frame = self._returned[-1] if self._returned else []
        returned = len(frame)
        then_ends = self._run(stmt.then, then_env)
        else_ends = self._run(stmt.other, else_env)
        if test.checks:
            refused = _refuses(stmt.then), _refuses(stmt.other)
            if not any(refused):
                refused = _drops(stmt.then, stmt.test), _drops(stmt.other, stmt.test)
            if any(refused) and not all(refused):
                # "if (owner == user) throw" keeps the owner out, which protects nobody else.
                wanted = refused[1]
                self.enforce(c for c in test.checks if c.owner in (wanted, None))
                for check in test.checks:
                    if check.owner is (not wanted) and check not in self.enforced:
                        self.pending.pop(check, None)
            elif _stops((*stmt.then, *stmt.other)):
                self.enforce(test.checks)
            elif _returns_bool((*stmt.then, *stmt.other)):
                # "if (owner) return true;": the caller has to act on the result.
                truthy = _returns_true(stmt.then)
                checks = test.checks if truthy else _flip(test.checks)
                frame[returned:] = [replace(v, checks=v.checks | checks) for v in frame[returned:]]
            else:
                guarded = frozenset().union(*(a[1] for a in self.accesses[accesses:] if not a[2]))
                covered = {label for c in test.checks for label in c.covers}
                if covered & _params(guarded):
                    self.enforce(test.checks)
        if then_ends and else_ends:
            return True
        if then_ends:
            env.names, env.this = else_env.names, else_env.this
        elif else_ends:
            env.names, env.this = then_env.names, then_env.this
        else:
            env.names = _merge(then_env.names, else_env.names)
            if then_env.this != else_env.this:
                env.this = replace(join([then_env.this, else_env.this]), static=env.this.static)
        return False

    # Expressions

    def eval(self, expr: ir.Expr, env: Env) -> Value:
        self._steps += 1
        if self._steps > _MAX_STEPS:
            self.cut.add(_EVERYTHING)
            return NOTHING
        if self._is_user(expr, env.module):
            return CURRENT_USER
        match expr:
            case ir.Name():
                return self._name(expr, env)
            case ir.Attr():
                return self._attribute(self.eval(expr.obj, env), expr.name)
            case ir.Lit():
                return Value(text=expr.value) if isinstance(expr.value, str) else NOTHING
            case ir.Call():
                return self._call(expr, env)
            case ir.Binary():
                return self._binary(expr, env)
            case ir.Not():
                value = self.eval(expr.value, env)
                return replace(value, cls=None, checks=_flip(value.checks))
            case ir.Ternary():
                return self._ternary(expr, env)
            case ir.Lambda():
                return Value(func=expr, env=env)
            case ir.Dict():
                parts = []
                spread: frozenset[str] = frozenset()
                for index, (key, item) in enumerate(expr.items):
                    value = self.eval(item, env)
                    if key is None:
                        spread |= value.labels
                        parts += [p for p in value.parts]
                    else:
                        parts.append((key or f"#{index}", _plain(value)))
                return compound(parts, spread)
            case ir.Other(kind="method_reference", children=(ir.Attr() as target,)):
                call = ir.Call(
                    ir.Attr(ir.Name("$it", expr.line), target.name, expr.line), (), expr.line
                )
                return Value(
                    func=ir.Lambda(("$it",), (ir.Return(call, expr.line),), expr.line), env=env
                )
            case ir.Other(kind="subscript_expression", children=(base, *_, key)) if self._picked(
                base, key, env
            ):  # A node between the two stands for the ?. of request.params?.[name]
                return NOTHING
            case ir.Other():
                values = [self.eval(c, env) for c in expr.children]
                merged = join(values)
                if len(values) == 1:
                    return merged
                # Keep the items apart: "id=? and user=?" is not the same as one mixed value.
                flat = [(f"#{i}", Value(v.all_labels())) for i, v in enumerate(values[:50])]
                return replace(merged, text=None, parts=(*merged.parts, *flat))

    def _picked(self, base: ir.Expr, key: ir.Expr, env: Env) -> bool:
        """request.params[name], where the name is decided at run time.

        Which ID the code reads then is not known, so none of them counts as checked.
        """
        if self.project.language != "typescript" or isinstance(key, ir.Lit):
            return False
        if isinstance(base, ir.Other) and base.kind == "subscript_expression":
            return self._picked(base.children[0], base.children[-1], env)
        request = self._quiet(base, env)
        if not any(k == "params" or v.labels == {f"path:{k}"} for k, v in request.parts):
            return False
        if self._quiet(key, env).text is not None:
            return False
        place = self.evidence(env.module, base.line)
        self.opaque(request.all_labels(), place, "which ID the code reads is decided at run time")
        return True

    def _name(self, expr: ir.Name, env: Env) -> Value:
        name = expr.id
        if name in env.names:
            return env.names[name]
        if name in ("this", "self", "super") or (
            name == "cls" and self.project.language == "python"
        ):
            return env.this
        if env.func and name in env.func.functions:
            inner = env.func.functions[name]
            return Value(func=inner, env=env)
        if self.project.language == "java" and env.this.cls is not None:
            if env.this.part(name) or self.project.field(env.this.cls, name):
                return self._attribute(env.this, name)
        symbol = self.project.resolve(env.module, name)
        if isinstance(symbol, ir.Func):
            return Value(func=symbol)
        if symbol is not None:
            return Value(static=symbol)
        texts = self.project.strings(env.module, expr)
        if texts and len(texts) == 1:
            return Value(text=texts[0])
        # orders = OrderRepository(), here or in the module it is imported from
        variable = self.project.variable(env.module, name)
        if variable is not None and isinstance(variable[1], ir.Call):
            made = ir.simple_name(variable[1].func)
            cls = self.project.resolve(variable[0], made) if made else None
            if isinstance(cls, ir.Class):
                return Value(cls=cls)
        return NOTHING

    def _attribute(self, obj: Value, name: str) -> Value:
        part = obj.part(name)
        if part is not None:
            return part
        if isinstance(obj.static, ir.Module):
            symbol = self.project.resolve(obj.static, name)
            if isinstance(symbol, ir.Func):
                return Value(func=symbol)
            if symbol is not None:
                return Value(static=symbol)
            value = obj.static.variables.get(name)
            if value is not None:
                made = ir.simple_name(value)
                cls = self.project.resolve(obj.static, made) if made else None
                if isinstance(cls, ir.Class) and isinstance(value, ir.Call):
                    return Value(cls=cls)
            return NOTHING
        if isinstance(obj.static, ir.Class):
            return NOTHING
        if obj.cls is not None:
            getter = self._getter(obj.cls, name)
            read = self.call(getter, obj, {}) if getter is not None else NOTHING
            if read != NOTHING:
                return read
        labels = obj.labels
        if USER in labels and _ROLE_NAMES.match(name):
            labels = (labels - {USER}) | {ROLE}
        kind = None
        if obj.cls is not None:
            declared = self.project.field(obj.cls, name)
            if declared is not None:
                owner = next(c for c in self.project.ancestry(obj.cls) if name in c.fields)
                if _CURRENT_USER.match(_innermost(declared.type)):
                    return CURRENT_USER
                kind = self.project.type_class(owner.module, declared.type)
                if kind is None and isinstance(declared.value, ir.Call):
                    made = ir.simple_name(declared.value)
                    symbol = self.project.resolve(owner.module, made) if made else None
                    kind = symbol if isinstance(symbol, ir.Class) else None
        return Value(labels, obj.checks, kind)

    def _getter(self, cls: ir.Class, name: str) -> ir.Func | None:
        """A @property or @cached_property."""
        for owner in self.project.ancestry(cls):
            for func in owner.named(name):
                if any(a.name.endswith("property") for a in func.annotations):
                    return func
        return None

    def _binary(self, expr: ir.Binary, env: Env) -> Value:
        left, right = self.eval(expr.left, env), self.eval(expr.right, env)
        checks = left.checks | right.checks
        if expr.op in ("==", "!=", "in", "not in"):
            if _is_truth(expr.left) or _is_truth(expr.right):
                # (order.paid_at is not None) == bool(payer) compares no identity.
                return Value(left.all_labels() | right.all_labels(), _unclear(checks))
            made = self._compare(left, right, env.module, expr.line)
            if not made:
                made = self._loose(expr, left, right, env.module)
            negative = expr.op in ("!=", "not in")
            other = expr.right if left.checks else expr.left
            if isinstance(other, ir.Lit) and not other.value:
                negative = not negative  # compared with null, false or 0
            if negative:
                made, checks = _flip(made), _flip(checks)
            return Value(left.all_labels() | right.all_labels(), checks | made)
        if expr.op in ("or", "||", "??") and not checks and self.project.language != "java":
            return join([left, right])  # name or default
        if expr.op in ("and", "or"):
            return Value(frozenset(), checks)
        return Value(left.all_labels() | right.all_labels(), _unclear(checks))

    def _compare(self, left: Value, right: Value, module: ir.Module, line: int) -> frozenset[Check]:
        for user, other in ((left, right), (right, left)):
            covers = self._subject(other.all_labels())
            trusted = self._trusted(user.all_labels())
            if USER not in user.all_labels() and len(covers) > 1:
                trusted = False  # A whole request body next to a verified object proves nothing.
            if USER not in user.all_labels() and all(p in self.found for p in covers):
                continue  # Two values that are both verified already.
            if covers and trusted:
                check = Check(self.evidence(module, line), covers)
                self.pending[check] = None
                return frozenset({check})
        return frozenset()

    def _loose(
        self, expr: ir.Binary, left: Value, right: Value, module: ir.Module
    ) -> frozenset[Check]:
        """The current user is compared with something whose origin was lost."""
        for user, other, source in ((left, right, expr.right), (right, left, expr.left)):
            if USER in user.all_labels() and not _params(user.all_labels()):
                if self._own_record(source, module):
                    continue
                if not other.all_labels() and other.text is None and _is_reference(source):
                    return frozenset({Check(self.evidence(module, expr.line), frozenset())})
        for one, other, field_, unknown in (
            (left, right, expr.left, expr.right),
            (right, left, expr.right, expr.left),
        ):
            name = _property(ir.simple_name(field_) or "") or ir.simple_name(field_) or ""
            held = isinstance(field_, ir.Attr | ir.Call) and _OWNER_FIELD.match(name)
            nothing = not other.all_labels() and other.text is None and other.func is None
            if held and nothing and _is_reference(unknown):
                why = (
                    f"its owner is compared with {ir.text(unknown)[:60]}, whose origin was not seen"
                )
                self.opaque(one.all_labels(), self.evidence(module, expr.line), why)
        return frozenset()

    def _own_record(self, source: ir.Expr, module: ir.Module) -> bool:
        """User.id == current.id selects the user, which says nothing about another object."""
        if not isinstance(source, ir.Attr) or not isinstance(source.obj, ir.Name):
            return False
        return isinstance(self.project.resolve(module, source.obj.id), ir.Class) and (
            source.name == "id" or bool(_ACCOUNT.match(source.obj.id))
        )

    def _trusted(self, labels: frozenset[str]) -> bool:
        """The value is known to belong to the current user."""
        params = _params(labels)
        return (
            USER in labels and not params or bool(params) and all(p in self.found for p in params)
        )

    def _subject(self, labels: frozenset[str]) -> frozenset[str]:
        return frozenset() if USER in labels else _params(labels)

    def _ternary(self, expr: ir.Ternary, env: Env) -> Value:
        test = self.eval(expr.test, env)
        then, other = self.eval(expr.then, env), self.eval(expr.other, env)
        result = join([then, other])
        if test.checks:
            literals = [b.value for b in (expr.then, expr.other) if isinstance(b, ir.Lit)]
            if any(isinstance(v, bool) for v in literals):
                return replace(result, checks=result.checks | test.checks)
            if any(c.lookup for c in test.checks):
                return replace(result, checks=_unclear(result.checks | test.checks))
            if None in literals or any(
                ir.simple_name(b) in _ABSENT for b in (expr.then, expr.other)
            ):
                self.enforce(test.checks)
        return result

    # Calls

    def _call(self, expr: ir.Call, env: Env) -> Value:
        name = ir.simple_name(expr.func) or ""
        if not expr.args and isinstance(expr.func, ir.Attr) and isinstance(expr.func.obj, ir.Name):
            if _LOGIN_HOLDER.search(expr.func.obj.id) and _HELD_USER.match(name):
                return CURRENT_USER  # AuthUserContext.get(), SecurityUtils.getUserId()
        made = self._apply(expr, env)
        if len(self._stack) == 1 and _DECIDES.match(name):
            given = [self._quiet(a, env) for a in expr.args]
            if any(USER in v.labels and not _params(v.labels) for v in given):
                self.decisions.append((name, self.evidence(env.module, expr.line)))
        if _ACCESS_TEST.search(name):
            labels = frozenset().union(*(self._quiet(a, env).all_labels() for a in expr.args))
            seen = set(self.found).union(self.unresolved, *(c.covers for c in self.pending))
            place = self.evidence(env.module, expr.line)
            why = f"{name}() looks like an access check, but how it decides was not seen"
            self.opaque(frozenset(labels - seen), place, why)
        return made

    def _given(self, expr: ir.Call, env: Env) -> tuple[list[Value], dict[str, Value]]:
        args: list[Value] = []
        kwargs = {k: self.eval(v, env) for k, v in expr.kwargs}
        for item in expr.args:
            value = self.eval(item, env)
            named = [(k, v) for k, v in value.parts if not k.startswith("#")]
            if isinstance(item, ir.Other) and item.kind == "dictionary_splat" and named:
                # query.filter_by(**conditions), with conditions = {"id": id, "user_id": user.id}
                kwargs = {**dict(named), **kwargs}
                if not value.labels:
                    continue
            args.append(value)
        return args, kwargs

    def _quiet(self, expr: ir.Expr, env: Env) -> Value:
        """What is known of a simple argument, without evaluating calls a second time."""
        if isinstance(expr, ir.Name):
            return env.names.get(expr.id, NOTHING)
        if isinstance(expr, ir.Attr):
            return self._attribute(self._quiet(expr.obj, env), expr.name)
        if isinstance(expr, ir.Call) and isinstance(expr.func, ir.Attr) and not expr.args:
            return self._quiet(expr.func.obj, env)
        return NOTHING

    def _apply(self, expr: ir.Call, env: Env) -> Value:
        func = expr.func
        receiver = NOTHING
        name = ir.simple_name(func) or ""
        if isinstance(func, ir.Attr):
            receiver = self.eval(func.obj, env)
            if isinstance(func.obj, ir.Name) and func.obj.id == "super":
                receiver = env.this
        args, kwargs = self._given(expr, env)
        parent = isinstance(func, ir.Name) and name == "super"
        if name == "__init__" and isinstance(func, ir.Attr):
            parent = ir.simple_name(func.obj) == "super"
        if parent and env.func is not None and env.func.owner is not None:
            for base in self.project.bases(env.func.owner)[:1]:
                env.this = self._initialized(base, env.this, args, kwargs)
            return NOTHING
        if self.project.language == "java":
            filled = self._fill(expr, name, receiver, args, env)
            if filled is not None:
                return filled
        if isinstance(func, ir.Attr) and isinstance(func.obj, ir.Name) and args:
            if func.obj.id in env.lists and name in _APPENDS:
                # conditions.append(Order.owner_id == user.id)
                added = [(f"#{len(receiver.parts)}+{i}", _plain(a)) for i, a in enumerate(args)]
                env.names[func.obj.id] = compound([*receiver.parts, *added], receiver.labels)
                return NOTHING
        if name == "cls" and isinstance(func, ir.Name) and "cls" not in env.names and env.this.cls:
            made_of = env.this.cls  # @classmethod def of(cls, session): return cls(session)
            parts = [(f"#{i}", _plain(a)) for i, a in enumerate(args)]
            parts += [(k, _plain(v)) for k, v in kwargs.items()]
            return self._initialized(made_of, compound(parts, cls=made_of), args, kwargs)
        if expr.is_new or (isinstance(func, ir.Name) and self._is_class(func.id, env)):
            made = self._construct(name, args, kwargs, env)
            if any(isinstance(a, ir.Other) and "spl" in a.kind for a in expr.args):
                # User(**row): any field may come from the row.
                made = replace(made, labels=made.all_labels().union(*(a.labels for a in args)))
            return made
        target = self._target(func, name, receiver, args, env)
        if isinstance(target, Value):
            return self._invoke(target, args, kwargs)
        if isinstance(target, ir.Func) and _CURRENT_USER.match(name):
            if not any(_params(a.all_labels()) for a in (*args, *kwargs.values())):
                # How the login is read does not matter, only what it is compared with.
                kind = self.project.type_class(target.module, target.returns)
                return replace(CURRENT_USER, cls=kind)
        if isinstance(target, ir.Func) and target.body is not None:
            this = receiver
            if receiver.static is not None:
                # A class method inherited from a base still belongs to the class it is called on.
                held = receiver.static if isinstance(receiver.static, ir.Class) else target.owner
                this = Value(cls=held)
            if not isinstance(func, ir.Attr):
                this = env.this
            if this.cls is None:
                this = replace(this, cls=target.owner)
            return self.call(target, this, self.bind(target.params, args, kwargs, target.module))
        if isinstance(target, Ambiguous):
            target = self._by_declared_type(target, expr.args, env)
        if isinstance(target, ir.Func) and target.body is not None:
            holder = env.this if not isinstance(func, ir.Attr) else receiver
            return self.call(target, holder, self.bind(target.params, args, {}, target.module))
        if isinstance(target, Ambiguous):
            agreed = self._all_unchecked(target, receiver if receiver.cls else env.this, args)
            if agreed is not None:
                return agreed
        return self._library(expr, name, receiver, args, kwargs, target, env)

    def _fill(
        self, expr: ir.Call, name: str, receiver: Value, args: list[Value], env: Env
    ) -> Value | None:
        """Objects that are filled by calls: setters, and the criteria of MyBatis examples."""
        root: ir.Expr = expr.func
        while isinstance(root, ir.Attr | ir.Call):
            root = root.obj if isinstance(root, ir.Attr) else root.func
        known = env.names.get(root.id) if isinstance(root, ir.Name) else None
        if not isinstance(root, ir.Name) or known is None or known.func is not None:
            return None
        target = env.aliases.get(root.id, root.id)
        if _CRITERION.match(name):
            # example.createCriteria().andIdEqualTo(id).andOwnerIdEqualTo(me)
            held = env.names.get(target, NOTHING)
            if args and name.endswith(("EqualTo", "In")) and not name.endswith("NotEqualTo"):
                part = Value(frozenset().union(*(a.all_labels() for a in args)))
                env.names[target] = _with_part(held, f"#{len(held.parts)}", part)
            return receiver
        setter = re.match(r"set([A-Z]\w*)$", name)
        if setter and len(args) == 1 and isinstance(expr.func, ir.Attr):
            if isinstance(expr.func.obj, ir.Name) and USER not in known.labels:
                field_name = setter[1][0].lower() + setter[1][1:]
                env.names[root.id] = _with_part(known, field_name, _plain(args[0]))
                return NOTHING
        return None

    def _by_declared_type(
        self, target: Ambiguous, args: tuple[ir.Expr, ...], env: Env
    ) -> ir.Func | Ambiguous:
        """Overloads that differ in the outer type: Page<Order> against Order."""
        if env.func is None:
            return target
        types = {p.name: p.type for p in env.func.params}
        for stmt in ir.walk_statements(env.func.body or ()):
            if isinstance(stmt, ir.Assign) and isinstance(stmt.target, ir.Name) and stmt.type:
                types[stmt.target.id] = stmt.type
        given = [_outer(types.get(a.id)) if isinstance(a, ir.Name) else "" for a in args]
        fits = [
            f
            for f in target.options
            if all(not g or g == _outer(p.type) for g, p in zip(given, f.params, strict=False))
        ]
        # Implementations of one interface have the same types, so they all stay.
        return fits[0] if len(fits) == 1 and any(given) else target

    def _all_unchecked(self, target: Ambiguous, this: Value, args: list[Value]) -> Value | None:
        """Which overload or implementation runs does not matter if none of them checks a user."""
        options = target.options
        if not 1 < len(options) <= _MAX_OPTIONS or any(f.body is None for f in options):
            return None
        kept = (
            {k: list(v) for k, v in self.found.items()},
            dict(self.pending),
            set(self.enforced),
            {k: list(v) for k, v in self.unresolved.items()},
            list(self.accesses),
            list(self.unlinked),
            set(self.used),
            set(self.cut),
            dict(self._memo),
        )
        values = []
        for func in options:
            holder = this if this.cls and func.owner in self.project.ancestry(this.cls) else NOTHING
            values.append(self.call(func, holder, self.bind(func.params, args, {}, func.module)))
        same = (self.found, self.pending, self.enforced, self.unresolved, self.unlinked, self.cut)
        if same == (*kept[:4], kept[5], kept[7]) and not any(v.checks for v in values):
            return join(values)
        (
            self.found,
            self.pending,
            self.enforced,
            self.unresolved,
            self.accesses,
            self.unlinked,
            self.used,
            self.cut,
            self._memo,
        ) = kept
        return None

    def _has_member(self, receiver: Value, name: str) -> bool:
        """Record components and fluent accessors: order.ownerId()."""
        if receiver.part(name) is not None:
            return True
        return receiver.cls is not None and self.project.field(receiver.cls, name) is not None

    def _is_class(self, name: str, env: Env) -> bool:
        return name not in env.names and isinstance(
            self.project.resolve(env.module, name), ir.Class
        )

    def _construct(self, name: str, args: list[Value], kwargs: dict[str, Value], env: Env) -> Value:
        """A new object: fields keep their labels, so a DTO is not itself a request ID."""
        cls = self.project.resolve(env.module, name)
        parts = [(k, _plain(v)) for k, v in kwargs.items()]
        if isinstance(cls, ir.Class):
            constructors = [
                m for m in cls.methods if m.name in (cls.name, "constructor", "__init__")
            ]
            matching = [
                m for m in constructors if len(m.params) - (m.name == "__init__") == len(args)
            ]
            names = (
                [p.name for p in matching[0].params if p.name != "self"]
                if matching
                else list(cls.fields)
            )
            if not matching and len(args) == 1 and args[0].parts and args[0].cls is None:
                parts += args[0].parts
            else:
                parts += [(n, _plain(v)) for n, v in zip(names, args, strict=False)]
            return self._initialized(cls, compound(parts, cls=cls), args, kwargs)
        labels = frozenset().union(*(a.all_labels() for a in args))
        made = compound(parts, labels)
        checks = frozenset[Check]().union(*(a.checks for a in args))
        # The response carries the relation next to other data, so it decides nothing.
        lookups = frozenset(c for c in checks if c.lookup)
        return replace(made, checks=(checks - lookups) | _unclear(lookups))

    def _initialized(
        self, cls: ir.Class, made: Value, args: list[Value], kwargs: dict[str, Value]
    ) -> Value:
        """Run the constructor, which may store its arguments under other names."""
        maker = next(
            (
                m
                for owner in self.project.ancestry(cls)
                for m in owner.methods
                if m.name in ("__init__", "constructor") and m.body and not m.broken
            ),
            None,
        )
        if maker is None or id(maker) in self._stack or len(self._stack) >= _MAX_DEPTH:
            return made
        names = self.bind(maker.params, args, kwargs, maker.module)
        for param in maker.params:
            if param.name not in ("self", "cls"):
                names.setdefault(param.name, NOTHING)
        env = Env(names, maker, maker.module, made)
        self._stack.append(id(maker))
        self._returned.append([])
        try:
            self._run(maker.body or (), env)
        finally:
            self._stack.pop()
            self._returned.pop()
        return replace(env.this, cls=made.cls)

    def _invoke(self, target: Value, args: list[Value], kwargs: dict[str, Value]) -> Value:
        if isinstance(target.func, ir.Func):
            func = target.func
            this = Value(cls=func.owner)
            return self.call(func, this, self.bind(func.params, args, kwargs, func.module))
        if target.func is None or target.env is None:
            return NOTHING
        if id(target.func) in self._stack:  # A nested function that calls itself.
            return Value(frozenset().union(*(a.all_labels() for a in args)))
        if len(self._stack) >= _MAX_DEPTH + 4:
            for value in (*args, *kwargs.values(), *target.env.names.values()):
                self.cut |= value.all_labels()
            return NOTHING
        names = dict(target.env.names)
        names.update(dict.fromkeys(target.func.params, NOTHING))
        names.update(zip(target.func.params, args, strict=False))
        env = replace(target.env, names=names)
        self._stack.append(id(target.func))
        self._returned.append([])
        try:
            self._run(target.func.body, env)
        finally:
            self._stack.pop()
            returned = self._returned.pop()
        # Assignments to captured variables stay visible outside.
        for key in target.env.names:
            if key not in target.func.params:
                target.env.names[key] = env.names[key]
        return join(returned)

    def _target(
        self, func: ir.Expr, name: str, receiver: Value, args: list[Value], env: Env
    ) -> ir.Func | Value | Ambiguous | None:
        if isinstance(func, ir.Attr):
            if isinstance(receiver.static, ir.Module):
                found = self._attribute(receiver, name)
                return found if found.func else None
            cls = receiver.static or receiver.cls
            part = receiver.part(name)
            if part is not None and part.func is not None:
                return part
            if not isinstance(cls, ir.Class):
                return None
            if (
                isinstance(func.obj, ir.Name)
                and func.obj.id == "super"
                and env.func
                and env.func.owner
            ):
                parents = self.project.bases(env.func.owner)
                return self._method(parents[0], name, args) if parents else None
            return self._method(cls, name, args)
        if isinstance(func, ir.Name):
            if func.id in env.names and env.names[func.id].func is not None:
                return env.names[func.id]
            if self.project.language == "java" and env.this.cls is not None:
                own = self._method(env.this.cls, name, args)
                if own is None and env.func and env.func.owner:
                    own = self._method(env.func.owner, name, args)
                if own is not None:
                    return own
            value = self._name(func, env)
            return value if value.func is not None else None
        value = self.eval(func, env)
        return value if value.func is not None else None

    def _method(self, cls: ir.Class, name: str, args: list[Value]) -> ir.Func | Ambiguous | None:
        """Pick a Java overload by the project types of its arguments, if that settles it."""
        found = self.project.method(cls, name, len(args))
        if not isinstance(found, Ambiguous):
            return found
        fits = []
        for owner in self.project.ancestry(cls):
            for func in owner.named(name):
                types = [self.project.type_class(func.module, p.type) for p in func.params]
                if len(types) == len(args) and all(
                    t is a.cls for t, a in zip(types, args, strict=True) if t or a.cls
                ):
                    fits.append(func)
        return fits[0] if len(fits) == 1 and fits[0].body is not None else found

    def _library(
        self,
        expr: ir.Call,
        name: str,
        receiver: Value,
        args: list[Value],
        kwargs: dict[str, Value],
        target: ir.Func | Ambiguous | None,
        env: Env,
    ) -> Value:
        """A call whose body is not in the tree: judge it by name and by what it receives."""
        if self.project.language == "python" and isinstance(expr.func, ir.Name) and args:
            if name in ("hasattr", "isinstance", "issubclass", "callable", "type"):
                return NOTHING
            if name == "getattr" and len(args) > 1 and args[1].text:
                return self._attribute(args[0], args[1].text)
        if self.project.language == "typescript" and _CONTEXT.match(name) and not args:
            # Nest wraps the request in an ExecutionContext. Here both are the same value.
            return receiver if _REQUEST.match(name) else NOTHING
        place = self.evidence(env.module, expr.line)
        values = [*args, *kwargs.values()]
        lambdas = [v for v in values if v.func is not None]
        plain = [v for v in values if v.func is None]
        inner = [self._invoke(v, [receiver], {}) for v in lambdas]
        checks = receiver.checks.union(*(v.checks for v in (*plain, *inner)))
        given = frozenset().union(*(v.all_labels() for v in plain))
        cls = self._result_class(receiver, target)
        if isinstance(expr.func, ir.Attr) and ir.simple_name(expr.func.obj) == "super":
            return Value(given)  # The base class belongs to a library.

        if name in ("get", "pop", "getOrDefault") and args and args[0].text and receiver.parts:
            # options.get("user_id"): the value under that key, or any of them.
            part = receiver.part(args[0].text)
            return join([part or Value(receiver.all_labels()), *args[1:]])

        # Accessors: order.getUserId() is order.userId.
        if not values:
            accessed = _property(name) or (name if self._has_member(receiver, name) else None)
            if accessed and receiver.part(accessed) is not None:
                return receiver.part(accessed) or NOTHING
            if accessed:
                return replace(self._attribute(receiver, accessed), text=None)
            if _CURRENT_USER.match(name) and not _params(receiver.labels):
                return CURRENT_USER
        if _CURRENT_USER.match(name) and not _params(given):
            return CURRENT_USER
        if _EQUALS.match(name) and plain:
            left = receiver if len(plain) == 1 else plain[0]
            made = self._compare(left, plain[-1], env.module, expr.line)
            if not made and isinstance(expr.func, ir.Attr):
                pair = ir.Binary("==", expr.func.obj, expr.args[-1], expr.line)
                made = self._loose(pair, left, plain[-1], env.module)
            return Value(receiver.all_labels() | given, checks | made)
        if _CONTAINER.match(name) and plain:
            made = self._compare(receiver, plain[0], env.module, expr.line)
            if made:
                return Value(checks=checks | made)
        if checks:
            lookup = any(c.lookup for v in (receiver, *plain) for c in v.checks)
            if (
                _CHECK.match(name)
                or (inner and _FILTER.match(name))
                or (lookup and (_WRITE.match(name) or _OR_THROW.match(name)))
            ):
                self.enforce(checks)
                checks = frozenset()
            elif name in _COMBINE:
                return Value(given | receiver.labels, checks)
        if name in _COMBINE and len(plain) > 1:
            return compound((f"#{i}", Value(v.all_labels())) for i, v in enumerate(plain[:50]))

        labels = receiver.all_labels() | given
        ids = _params(given) or _params(receiver.labels)
        owner = ir.simple_name(expr.func.obj) or "" if isinstance(expr.func, ir.Attr) else ""
        if (ids or USER in labels) and not self._standard(expr.func, env):
            result = self._data_access(
                name, receiver, args, kwargs, target, place, env, inner, owner
            )
            if result is not None:
                return replace(result, cls=result.cls or cls, checks=result.checks | checks)
        produced = join([v for v in inner if v.labels or v.cls or v.parts])
        if inner and re.match(r"(?i)(flat)?map|then|orelse|or_else|reduce|transform", name):
            return Value(
                labels | produced.labels, checks, produced.cls or receiver.cls, produced.parts
            )
        if not values and receiver.cls is not None:
            cls = cls or receiver.cls
        if _PREDICATE.match(name):
            return Value(labels, checks)
        parts = receiver.parts if not values else ()
        if len(plain) == 1 and not receiver.labels and not receiver.cls:
            # Wrappers such as str(id), Optional.of(order) or modelMapper.map(dto).
            return replace(plain[0], checks=checks, func=None)
        return Value(labels, checks, cls or receiver.cls, parts)

    def _standard(self, func: ir.Expr, env: Env) -> bool:
        """A builtin or standard library call of Python, which cannot know about users."""
        if self.project.language != "python":
            return False
        if isinstance(func, ir.Name) and func.id not in env.names:
            return hasattr(builtins, func.id) and func.id not in env.module.imports
        while isinstance(func, ir.Attr):
            func = func.obj
        if isinstance(func, ir.Lit):
            return True  # ", ".join(names)
        if not isinstance(func, ir.Name) or func.id in env.names:
            return False
        made = self.project.variable(env.module, func.id)
        if made is not None and isinstance(made[1], ir.Call):  # _CODE = re.compile(...)
            return self._standard(made[1].func, replace(env, module=made[0]))
        source = self.project.import_source(env.module, func.id) or ""
        return source.partition(".")[0] in sys.stdlib_module_names

    def _data_access(
        self,
        name: str,
        receiver: Value,
        args: list[Value],
        kwargs: dict[str, Value],
        target: ir.Func | Ambiguous | None,
        place: Evidence,
        env: Env,
        inner: list[Value],
        receiver_name: str,
    ) -> Value | None:
        """Classify a call that receives an ID or the current user."""
        selecting = self._selecting(name, args, kwargs)
        given = frozenset().union(*(v.all_labels() for v in selecting))
        given |= frozenset().union(*(v.labels for v in inner))
        everything = given.union(
            *(v.all_labels() for v in (*args, *kwargs.values()) if v.func is None)
        )
        chained = name in _BUILDER
        if chained:
            given |= receiver.all_labels()
        ids = _params(given)
        sql = next((v.text for v in args if v.text and _SQL.match(v.text)), None)
        reads, writes = bool(_READ.match(name)), bool(_WRITE.match(name))
        if name == "exec" and self.project.language == "java":
            return None  # Runtime.exec
        if name in _VIEW or re.search(r"(?i)(pattern|regex)$", receiver_name):
            return None
        creates = bool(_CREATE.match(name)) and not (
            # Collection methods, not data access.
            self.project.language == "java" and name in ("add", "put", "addAll")
        )
        creates = creates or bool(sql and re.match(r"(?i)\s*insert", sql))
        predicate = bool(_PREDICATE.match(name))

        if isinstance(target, Ambiguous):
            self.opaque(everything, place, f"several implementations of {target.name}")
            return Value(_loaded(everything))
        if isinstance(target, ir.Func) and target.body is None and target.owner is not None:
            marks = {a.name for a in (*target.annotations, *target.owner.annotations)}
            if marks & _REMOTE:
                self.opaque(ids, place, f"{target.qualified} calls another service, which decides")
                return Value(_loaded(everything))
        if name == "execute" and re.search(r"(?i)(bus|mediator|client)$", receiver_name):
            self.opaque(
                ids, place, f"{receiver_name}.{name}() hands the request to another handler"
            )
            return Value(_loaded(everything))
        if creates and not (target is not None and target.annotations):
            if _params(everything):
                self.accesses.append((place, _params(everything), True))
            return Value(everything | receiver.labels, cls=args[0].cls if args else None)
        if not ids:
            return (
                Value(given | receiver.labels) if USER in given and (reads or predicate) else None
            )

        queried = reads or writes or predicate
        condition = self._declared_query(target, args)
        if condition is not None:
            given, queried, reads = condition, True, not predicate
            ids = _params(given)
        elif target is not None and isinstance(target, ir.Func) and not self._derives(target, name):
            # An interface method with no body in the tree, for example mapped in XML.
            if USER in given or not queried:
                self.opaque(ids, place, f"{target.qualified} has no body in the source tree")
                return Value(_loaded(everything))
        source = self._external_source(receiver, place, env, name)
        if queried and target is None and USER in given:
            if source is None and not _QUERY.match(name) and not re.search(r"By[A-Z]", name):
                source = "code that was not found"
            if source is not None:
                self.opaque(
                    ids, place, f"{name}() belongs to {source}, so its check cannot be read"
                )
                return Value(_loaded(everything))
        if queried or writes or creates:
            self.used |= everything
        earlier = list(self.accesses)
        if queried:
            if not predicate or reads or chained or target is not None or _COUNTS.match(name):
                self.accesses.append((place, ids, False))
            leaves = [x for v in selecting for x in _leaves(v)] + [v.labels for v in inner]
            if chained:
                leaves += _leaves(receiver)
            if condition is not None:
                leaves = [given & x for x in leaves]
            # One value that mixes both, such as the author of a new comment, filters nothing.
            trusted = any(USER in x and not _params(x) for x in leaves)
            trusted = trusted or any(p in self.found for p in ids)
            fresh = frozenset(p for p in ids if p not in self.found)
            opaque_or = bool(re.search(r"[a-z]Or[A-Z]", name)) or bool(
                sql and re.match(r"(?i)\s*update", sql)
            )
            if trusted and fresh and opaque_or:
                self.opaque(
                    fresh, place, "the query mentions the current user, but maybe not as a filter"
                )
            elif trusted and fresh:
                check = Check(place, fresh, True)
                if predicate and not reads:
                    self.pending[check] = None
                    return Value(checks=frozenset({check}))
                loaded = any(
                    p in labels and p not in self.found for p in fresh for _, labels, _ in earlier
                )
                if (loaded or not fresh & given) and not chained:
                    # The object was loaded before, without the user. This query only looks up
                    # a relation, such as a membership, so its result has to be acted on.
                    self.pending[check] = None
                    return Value(_loaded(ids), frozenset({check}))
                self.enforced.add(check)
                for label in fresh:
                    self._cover(label, place)
            if predicate and not reads and not chained:
                return Value(ids)
            return Value(_loaded(ids))
        if USER in everything and not _benign_name(name):
            self.opaque(
                ids,
                place,
                f"{name}() receives the ID and the current user, but its body is not in the tree",
            )
            return Value(_loaded(everything))
        if source is not None:
            self.opaque(
                ids, place, f"{name}() comes from {source}, which is not in the source tree"
            )
        return None

    def _selecting(self, name: str, args: list[Value], kwargs: dict[str, Value]) -> list[Value]:
        """The arguments that choose rows, as opposed to the new values of an update."""
        wheres = []
        for value in (*args, *kwargs.values()):
            where = value.part("where") or value.part("filter")
            if where is not None:
                wheres.append(where)
        if wheres:
            return wheres
        if self.project.language == "java":
            plain = [v for v in (*args, *kwargs.values()) if v.func is None]
            if "ByExample" in name:
                return plain[-1:]
            if re.match(r"(?i)update|modify|edit|merge|save", name):
                # The other fields of an entity are its new values.
                return [
                    Value(v.labels.union((v.part("id") or NOTHING).labels)) if v.cls else v
                    for v in plain
                ]
        if (
            re.search(r"(?i)update|patch|modify|replace|^set", name)
            and self.project.language != "java"
        ):
            if len(args) > 1:
                return args[:1]
        return [v for v in (*args, *kwargs.values()) if v.func is None]

    def _derives(self, target: ir.Func, name: str) -> bool:
        """Spring Data builds the query from a name such as findByIdAndUserId."""
        if re.search(r"By(Example|PrimaryKey)", name):  # MyBatis Generator
            return target.body is None
        return (
            bool(re.search(r"By[A-Z]", name))
            and target.body is None
            and not any(
                a.name == "Mapper" for a in (target.owner.annotations if target.owner else ())
            )
        )

    def _declared_query(
        self, target: ir.Func | Ambiguous | None, args: list[Value]
    ) -> frozenset[str] | None:
        """Labels of the parameters an annotated query uses after WHERE."""
        if not isinstance(target, ir.Func):
            return None
        for mark in target.annotations:
            if mark.name not in ("Query", "Select", "Update", "Delete"):
                continue
            texts = self.project.strings(target.module, mark.arg("value"))
            if not texts:
                return None
            where = re.split(r"(?i)\bwhere\b", " ".join(texts), maxsplit=1)
            if len(where) < 2:
                return frozenset()
            found: frozenset[str] = frozenset()
            for index, (param, value) in enumerate(zip(target.params, args, strict=False)):
                names = {param.name}
                for note in param.annotations:
                    if note.name == "Param":
                        names.update(self.project.strings(target.module, note.arg("value")) or ())
                pattern = "|".join(re.escape(n) for n in names)
                if re.search(rf"\?{index + 1}\b|[:{{]\s*#?({pattern})\b", where[1]):
                    found |= value.all_labels()
            if not found and "?" in where[1]:
                return frozenset().union(*(v.all_labels() for v in args))
            return found
        return None

    def _result_class(self, receiver: Value, target: ir.Func | Ambiguous | None) -> ir.Class | None:
        if isinstance(target, ir.Func):
            return self.project.type_class(target.module, target.returns)
        cls = receiver.cls
        if cls is None or cls.kind != "interface":
            return None
        # findById of JpaRepository<Order, Long> returns an Order.
        for base in cls.bases:
            generic = ir.simple_name(base) or ""
            if "<" in generic:
                first = generic.partition("<")[2].partition(",")[0]
                return self.project.type_class(cls.module, first)
        return None

    def _external_source(self, receiver: Value, place: Evidence, env: Env, name: str) -> str | None:
        """Where a call goes, if that is another library the reviewer should know about."""
        if self.project.language != "java":
            return None
        call = next(
            (
                f
                for f in (env.this.cls.fields.values() if env.this.cls else ())
                if re.search(rf"\b{re.escape(f.name)}\s*\.\s*{re.escape(name)}\b", place.text)
            ),
            None,
        )
        if call is None or not call.type:
            return None
        kind = call.type.partition("<")[0]
        source = self.project.import_source(env.module, kind)
        if source is None or source.startswith(_BENIGN):
            return None
        return source if self.project.is_external(env.module, kind) else None


_REFUSAL = re.compile(
    r"(?i)failure|failed|error|forbidden|unauthori[sz]ed|denied|not_?found|bad_?request"
    r"|\b40[0134]\b"
)
_SQL = re.compile(r"(?i)\s*(select|update|delete|insert)\b")
_ACCESSOR = re.compile(r"^(get|is)([A-Z]\w*)$")


def is_current_user(name: str) -> bool:
    """A name such as current_user, getLoggedInUser or authenticated_user_id."""
    return bool(_CURRENT_USER.match(name))


def _is_reference(expr: ir.Expr) -> bool:
    """A variable, field or getter, as opposed to a constant such as Role.ADMIN."""
    name = ir.simple_name(expr) or ""
    return isinstance(expr, ir.Name | ir.Attr | ir.Call) and name.upper() != name


def _is_truth(expr: ir.Expr) -> bool:
    if isinstance(expr, ir.Call):
        return ir.simple_name(expr) in ("bool", "len", "Boolean")
    return isinstance(expr, ir.Not) or (
        isinstance(expr, ir.Binary) and expr.op in ("==", "!=", "in", "not in", "<", ">")
    )


def _innermost(declared: str | None) -> str:
    names = re.findall(r"\w+", declared or "")
    return names[-1] if names else ""


def _outer(declared: str | None) -> str:
    return (declared or "").partition("<")[0].strip().rpartition(".")[2]


def _with_part(value: Value, name: str, part: Value) -> Value:
    parts = [(k, v) for k, v in value.parts if k != name]
    made = compound([*parts, (name, part)], value.labels, value.cls)
    return replace(made, checks=value.checks, static=value.static)


def _property(name: str) -> str | None:
    match = _ACCESSOR.match(name)
    if match:
        return match[2][0].lower() + match[2][1:]
    return None


def _benign_name(name: str) -> bool:
    return bool(
        re.match(
            r"(?i)(publish|emit|notify|xadd$|handle_?event|dispatch_?event|track|audit|log|debug|info|warn|error|trace|print|format|put|append|to_?|build|ok|status|"
            r"body|of|from|map|parse|value|str|int|json|pop$|(full)?match$|sub$|split$|strip$|lower$|upper$|model_\w+$|parse_obj$|reduce$|(has|get|set|del|is|call)(attr|instance|able)$|omit$|"
            r"pick$|clone(deep)?$|structuredClone|plainToInstance|instanceToPlain|plainToClass)",
            name,
        )
    )


def _params(labels: frozenset[str]) -> frozenset[str]:
    """Request parameters behind the labels, whether raw or already loaded."""
    return frozenset(x.removeprefix("obj:") for x in labels if x not in (USER, ROLE))


def _obj(label: str) -> str:
    return "obj:" + label


def _leaves(value: Value) -> list[frozenset[str]]:
    if not value.parts:
        return [value.labels]
    found = [x for _, v in value.parts for x in _leaves(v)]
    if not any(k.startswith("#") for k, _ in value.parts):
        found.append(value.labels)
    return found


def _loaded(labels: frozenset[str]) -> frozenset[str]:
    return frozenset(_obj(p) for p in _params(labels))


def _plain(value: Value) -> Value:
    return replace(value, checks=frozenset(), env=None, func=None) if value.func is None else value


def _flip(checks: frozenset[Check]) -> frozenset[Check]:
    return frozenset(replace(c, owner=None if c.owner is None else not c.owner) for c in checks)


def _listed(params: list[IdParam]) -> str:
    """Names for a reason, with "body:" where a path parameter may have the same name."""
    shown = [p.label if p.source == "body" else p.name for p in params]
    more = f" and {len(shown) - 5} more" if len(shown) > 6 else ""
    return ", ".join(shown if not more else shown[:5]) + more


def _unclear(checks: frozenset[Check]) -> frozenset[Check]:
    return frozenset(replace(c, owner=None) for c in checks)


def join(values: Iterable[Value]) -> Value:
    items = [v for v in values if v != NOTHING]
    if not items:
        return NOTHING
    if len(items) == 1:
        return items[0]
    parts: dict[str, Value] = {}
    for item in items:
        for key, value in item.parts:
            parts[key] = join([parts[key], value]) if key in parts else value
    made = compound(
        parts.items(),
        frozenset().union(*(v.labels for v in items)),
        next((v.cls for v in items if v.cls), None),
    )
    holder = next((v for v in items if v.func), NOTHING)
    checks = frozenset().union(*(v.checks for v in items))
    return replace(made, checks=checks, func=holder.func, env=holder.env)


def _merge(left: dict[str, Value], right: dict[str, Value]) -> dict[str, Value]:
    merged = dict(left)
    for key, value in right.items():
        merged[key] = value if key not in left or left[key] == value else join([left[key], value])
    return merged


def _has_handler(block: ir.Block) -> bool:
    return any(isinstance(s, ir.Block) and not s.header for s in block.body)


def _stops(body: tuple[ir.Stmt, ...]) -> bool:
    """A branch raises, or returns something other than a bare true or false."""
    for stmt in ir.walk_statements(body):
        if isinstance(stmt, ir.Raise):
            return True
        if isinstance(stmt, ir.Return) and not _is_bool(stmt.value):
            return True
        for expr in ir.statement_exprs(stmt):
            if isinstance(expr, ir.Call) and (ir.simple_name(expr) or "") in (
                "sendError",
                "abort",
                "next",
            ):
                return True
    return False


def _raises(body: tuple[ir.Stmt, ...]) -> bool:
    return any(isinstance(s, ir.Raise) for s in ir.walk_statements(body))


def _refuses(body: tuple[ir.Stmt, ...]) -> bool:
    """A branch raises, or returns something that reads like a refusal."""
    return _raises(body) or any(
        isinstance(s, ir.Return) and s.value is not None and _REFUSAL.search(ir.text(s.value))
        for s in ir.walk_statements(body)
    )


def _drops(body: tuple[ir.Stmt, ...], test: ir.Expr) -> bool:
    """if order.owner_id != user.id: order = None"""
    tested = {e.id for e in ir.walk(test) if isinstance(e, ir.Name)}
    return any(
        isinstance(s, ir.Assign)
        and isinstance(s.target, ir.Name)
        and s.target.id in tested
        and isinstance(s.value, ir.Lit)
        and s.value.value is None
        for s in body
    )


def _returns_true(body: tuple[ir.Stmt, ...]) -> bool:
    return any(
        isinstance(s, ir.Return) and isinstance(s.value, ir.Lit) and s.value.value is True
        for s in ir.walk_statements(body)
    )


def _returns_bool(body: tuple[ir.Stmt, ...]) -> bool:
    return any(isinstance(s, ir.Return) and _is_bool(s.value) for s in ir.walk_statements(body))


def _makes_list(expr: ir.Expr) -> bool:
    if isinstance(expr, ir.Call) and expr.is_new:
        return bool(re.search(r"(List|Set)$", (ir.simple_name(expr) or "").partition("<")[0]))
    return isinstance(expr, ir.Other) and expr.kind in ("list", "array", "set")


def _is_bool(expr: ir.Expr | None) -> bool:
    return isinstance(expr, ir.Lit) and isinstance(expr.value, bool)
