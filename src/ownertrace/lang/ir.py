"""Small language-independent program representation.

Java, Python and TypeScript are lowered to these nodes so that one tracer can analyze all
of them. Only what authorization analysis needs is kept. Anything else becomes Other, whose
children are still visited, so unusual syntax is approximated and never silently dropped.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

Literal = str | int | bool | None


@dataclass(frozen=True, slots=True)
class Name:
    id: str
    line: int


@dataclass(frozen=True, slots=True)
class Attr:
    obj: Expr
    name: str
    line: int


@dataclass(frozen=True, slots=True)
class Lit:
    value: Literal
    line: int


@dataclass(frozen=True, slots=True)
class Call:
    func: Expr
    args: tuple[Expr, ...]
    line: int
    kwargs: tuple[tuple[str, Expr], ...] = ()
    is_new: bool = False


@dataclass(frozen=True, slots=True)
class Binary:
    """Operators are normalized: ==, !=, and, or, in, not in, plus the source text of others."""

    op: str
    left: Expr
    right: Expr
    line: int


@dataclass(frozen=True, slots=True)
class Not:
    value: Expr
    line: int


@dataclass(frozen=True, slots=True)
class Ternary:
    test: Expr
    then: Expr
    other: Expr
    line: int


@dataclass(frozen=True, slots=True, eq=False)
class Lambda:
    params: tuple[str, ...]
    body: tuple[Stmt, ...]
    line: int


@dataclass(frozen=True, slots=True)
class Dict:
    """Object or dict literal. A key is None for spreads and computed keys."""

    items: tuple[tuple[str | None, Expr], ...]
    line: int


@dataclass(frozen=True, slots=True)
class Other:
    kind: str
    children: tuple[Expr, ...]
    line: int


Expr = Name | Attr | Lit | Call | Binary | Not | Ternary | Lambda | Dict | Other


@dataclass(frozen=True, slots=True)
class Assign:
    target: Expr
    value: Expr
    line: int
    type: str | None = None


@dataclass(frozen=True, slots=True)
class If:
    test: Expr
    then: tuple[Stmt, ...]
    other: tuple[Stmt, ...]
    line: int


@dataclass(frozen=True, slots=True)
class Return:
    value: Expr | None
    line: int


@dataclass(frozen=True, slots=True)
class Raise:
    value: Expr | None
    line: int


@dataclass(frozen=True, slots=True)
class Eval:
    value: Expr
    line: int


@dataclass(frozen=True, slots=True)
class Block:
    """A loop, try, with or switch: its expressions, then its body, which may not run."""

    header: tuple[Expr, ...]
    body: tuple[Stmt, ...]
    line: int
    always: bool = False


Stmt = Assign | If | Return | Raise | Eval | Block


@dataclass(frozen=True, slots=True)
class Annotation:
    """A Java annotation or a Python or TypeScript decorator."""

    name: str
    args: tuple[Expr, ...]
    kwargs: tuple[tuple[str, Expr], ...]
    line: int
    expr: Expr | None = None

    def arg(self, *names: str) -> Expr | None:
        """The named argument, or the first positional one if "value" is accepted."""
        for key, value in self.kwargs:
            if key in names:
                return value
        return self.args[0] if self.args and "value" in names else None


@dataclass(frozen=True, slots=True)
class Param:
    name: str
    type: str | None
    annotations: tuple[Annotation, ...]
    default: Expr | None
    line: int
    # "*" for *args and "**" for **kwargs of Python.
    rest: str = ""


@dataclass(slots=True, eq=False)
class Func:
    name: str
    params: tuple[Param, ...]
    body: tuple[Stmt, ...] | None
    annotations: tuple[Annotation, ...]
    returns: str | None
    line: int
    end_line: int
    module: Module = field(repr=False)
    owner: Class | None = field(default=None, repr=False)
    broken: bool = False
    functions: dict[str, Func] = field(default_factory=dict, repr=False)

    def nested(self) -> Iterator[Func]:
        """This function and every named function inside it."""
        yield self
        for inner in self.functions.values():
            yield from inner.nested()

    @property
    def qualified(self) -> str:
        return f"{self.owner.name}.{self.name}" if self.owner else self.name


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    type: str | None
    value: Expr | None
    annotations: tuple[Annotation, ...]
    line: int


@dataclass(slots=True, eq=False)
class Class:
    name: str
    kind: str
    bases: tuple[Expr, ...]
    annotations: tuple[Annotation, ...]
    fields: dict[str, Field]
    methods: list[Func]
    line: int
    end_line: int
    module: Module = field(repr=False)
    broken: bool = False

    def base_names(self) -> list[str]:
        """Simple names of the superclasses, without generic arguments."""
        names = (simple_name(base) or "" for base in self.bases)
        return [n.partition("<")[0].strip().rpartition(".")[2] for n in names if n]

    def named(self, method: str) -> list[Func]:
        return [f for f in self.methods if f.name == method]


@dataclass(frozen=True, slots=True)
class Import:
    """Where a local name comes from. name is None when the whole module is imported."""

    source: str
    name: str | None


@dataclass(slots=True, eq=False)
class Module:
    path: str
    package: str = ""
    imports: dict[str, Import] = field(default_factory=dict)
    star_imports: list[str] = field(default_factory=list)
    classes: dict[str, Class] = field(default_factory=dict)
    functions: dict[str, Func] = field(default_factory=dict)
    variables: dict[str, Expr] = field(default_factory=dict)
    statements: list[Stmt] = field(default_factory=list)
    lines: list[str] = field(default_factory=list, repr=False)
    broken_lines: tuple[tuple[int, int], ...] = ()

    def overlaps_error(self, start: int, end: int) -> bool:
        return any(a <= end and b >= start for a, b in self.broken_lines)


def simple_name(expr: Expr | None) -> str | None:
    """The last identifier of a name, attribute or call: a.b.C(...) gives C."""
    while isinstance(expr, Call):
        expr = expr.func
    if isinstance(expr, Name):
        return expr.id
    return expr.name if isinstance(expr, Attr) else None


def children(expr: Expr) -> tuple[Expr, ...]:
    """Direct sub-expressions, without lambda bodies."""
    match expr:
        case Attr():
            return (expr.obj,)
        case Call():
            return (expr.func, *expr.args, *(v for _, v in expr.kwargs))
        case Binary():
            return (expr.left, expr.right)
        case Not():
            return (expr.value,)
        case Ternary():
            return (expr.test, expr.then, expr.other)
        case Dict():
            return tuple(v for _, v in expr.items)
        case Other():
            return expr.children
    return ()


def substitute(expr: Expr, env: dict[str, Expr]) -> Expr:
    """Replace names by the expressions they stand for, one level deep."""
    match expr:
        case Name():
            return env.get(expr.id, expr)
        case Attr():
            return Attr(substitute(expr.obj, env), expr.name, expr.line)
        case Call():
            args = tuple(substitute(a, env) for a in expr.args)
            kwargs = tuple((k, substitute(v, env)) for k, v in expr.kwargs)
            return Call(substitute(expr.func, env), args, expr.line, kwargs, expr.is_new)
        case Binary():
            left, right = substitute(expr.left, env), substitute(expr.right, env)
            return Binary(expr.op, left, right, expr.line)
        case Not():
            return Not(substitute(expr.value, env), expr.line)
        case Other():
            return Other(expr.kind, tuple(substitute(c, env) for c in expr.children), expr.line)
    return expr


def statement_exprs(stmt: Stmt) -> tuple[Expr, ...]:
    match stmt:
        case Assign():
            return (stmt.target, stmt.value)
        case If():
            return (stmt.test,)
        case Return() | Raise():
            return () if stmt.value is None else (stmt.value,)
        case Eval():
            return (stmt.value,)
        case Block():
            return stmt.header
    return ()


def walk_statements(body: tuple[Stmt, ...] | list[Stmt]) -> Iterator[Stmt]:
    stack = list(reversed(body))
    while stack:
        stmt = stack.pop()
        yield stmt
        if isinstance(stmt, If):
            stack.extend(reversed(stmt.other))
            stack.extend(reversed(stmt.then))
        elif isinstance(stmt, Block):
            stack.extend(reversed(stmt.body))


def walk(node: Expr | tuple[Stmt, ...] | list[Stmt]) -> Iterator[Expr]:
    """Every expression under a node, including lambda bodies."""
    stack: list[Expr]
    if isinstance(node, tuple | list):
        stack = [e for s in walk_statements(node) for e in statement_exprs(s)][::-1]
    else:
        stack = [node]
    while stack:
        expr = stack.pop()
        yield expr
        if isinstance(expr, Lambda):
            inner = [e for s in walk_statements(expr.body) for e in statement_exprs(s)]
            stack.extend(reversed(inner))
        stack.extend(reversed(children(expr)))


def text(expr: Expr | None) -> str:
    """Short source-like text for reports."""
    match expr:
        case None:
            return ""
        case Name():
            return expr.id
        case Attr():
            return f"{text(expr.obj)}.{expr.name}"
        case Lit():
            return repr(expr.value) if isinstance(expr.value, str) else str(expr.value)
        case Call():
            args = [text(a) for a in expr.args] + [f"{k}={text(v)}" for k, v in expr.kwargs]
            return f"{text(expr.func)}({', '.join(args)})"
        case Binary():
            return f"{text(expr.left)} {expr.op} {text(expr.right)}"
        case Not():
            return f"not {text(expr.value)}"
        case Ternary():
            return f"{text(expr.test)} ? {text(expr.then)} : {text(expr.other)}"
        case Lambda():
            return "<lambda>"
        case Dict():
            return "{...}"
        case Other():
            return ", ".join(text(c) for c in expr.children)
