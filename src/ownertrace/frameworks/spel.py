"""Parse the subset of the Spring Expression Language used in security annotations.

The result is ordinary IR, with "#id" and "@bean" as names, so that the ownership tracer
evaluates "#order.owner == authentication.name" the same way as Java code.
"""

from __future__ import annotations

import re

from ownertrace.lang import ir

_TOKEN = re.compile(
    r"\s*(?:(?P<str>'(?:[^']|'')*'|\"[^\"]*\")|(?P<num>\d+)[lL]?|(?P<name>[#@]?[A-Za-z_$][\w$]*)"
    r"|(?P<op>==|!=|<=|>=|&&|\|\||\?\.|[!<>().,\[\]{}?:+\-*/]))"
)
_WORDS = {"eq": "==", "ne": "!=", "AND": "and", "OR": "or", "&&": "and", "||": "or", "NOT": "not"}
_MAX = 4000


class SpelError(ValueError):
    """The expression uses syntax this parser does not know."""


def parse(source: str, line: int) -> ir.Expr:
    parser = _Parser(source, line)
    result = parser.ternary(0)
    if parser.peek() is not None:
        raise SpelError(source)
    return result


class _Parser:
    def __init__(self, source: str, line: int) -> None:
        self.source, self.line = source, line
        self.tokens: list[tuple[str, str]] = []
        self.at = 0
        position = 0
        source = source.rstrip()
        if len(source) > _MAX:
            raise SpelError("too long")
        while position < len(source):
            found = _TOKEN.match(source, position)
            if found is None or found.lastgroup is None:
                raise SpelError(source)
            kind, value = found.lastgroup, found[found.lastgroup]
            if kind != "str" and value in _WORDS:
                kind, value = "op", _WORDS[value]
            elif kind == "name" and value in ("and", "or", "not"):
                kind = "op"
            self.tokens.append((kind, value))
            position = found.end()

    def peek(self) -> str | None:
        if self.at >= len(self.tokens):
            return None
        kind, value = self.tokens[self.at]
        return value if kind == "op" else kind

    def next(self) -> str:
        if self.at >= len(self.tokens):
            raise SpelError(self.source)
        self.at += 1
        return self.tokens[self.at - 1][1]

    def expect(self, op: str) -> None:
        if self.peek() != op:
            raise SpelError(self.source)
        self.at += 1

    def ternary(self, depth: int) -> ir.Expr:
        if depth > 40:
            raise SpelError("too deep")
        test = self._level(0, depth)
        if self.peek() != "?":
            return test
        self.at += 1
        then = self.ternary(depth + 1)
        self.expect(":")
        return ir.Ternary(test, then, self.ternary(depth + 1), self.line)

    _LEVELS = (("or",), ("and",), ("==", "!=", "<", ">", "<=", ">="), ("+", "-", "*", "/"))

    def _level(self, level: int, depth: int) -> ir.Expr:
        if level == len(self._LEVELS):
            return self._unary(depth)
        left = self._level(level + 1, depth)
        while self.peek() in self._LEVELS[level]:
            op = self.next()
            left = ir.Binary(op, left, self._level(level + 1, depth), self.line)
        return left

    def _unary(self, depth: int) -> ir.Expr:
        if depth > 40:
            raise SpelError("too deep")
        if self.peek() in ("!", "not"):
            self.at += 1
            return ir.Not(self._unary(depth + 1), self.line)
        return self._postfix(self._primary(depth), depth)

    def _primary(self, depth: int) -> ir.Expr:
        kind = self.peek()
        if kind == "(":
            self.at += 1
            inner = self.ternary(depth + 1)
            self.expect(")")
            return inner
        if kind == "{":
            self.at += 1
            return ir.Other("list", tuple(self._list("}", depth)), self.line)
        value = self.next()
        if kind == "str":
            return ir.Lit(value[1:-1].replace("''", "'"), self.line)
        if kind == "num":
            return ir.Lit(int(value), self.line)
        if kind != "name":
            raise SpelError(self.source)
        if value in ("true", "false", "null"):
            return ir.Lit({"true": True, "false": False, "null": None}[value], self.line)
        if value == "T" and self.peek() == "(":
            self.at += 1
            names = [self.next()]
            while self.peek() == ".":
                self.at += 1
                names.append(self.next())
            self.expect(")")
            return ir.Name(names[-1], self.line)
        if self.peek() == "(":
            self.at += 1
            return ir.Call(ir.Name(value, self.line), tuple(self._list(")", depth)), self.line)
        return ir.Name(value, self.line)

    def _postfix(self, value: ir.Expr, depth: int) -> ir.Expr:
        while (op := self.peek()) in (".", "?.", "["):
            self.at += 1
            if op == "[":
                key = self.ternary(depth + 1)
                self.expect("]")
                if isinstance(key, ir.Lit) and isinstance(key.value, str):
                    value = ir.Attr(value, key.value, self.line)
                else:
                    value = ir.Other("index", (value, key), self.line)
                continue
            name = self.next()
            if not name.isidentifier():
                raise SpelError(self.source)
            value = ir.Attr(value, name, self.line)
            if self.peek() == "(":
                self.at += 1
                value = ir.Call(value, tuple(self._list(")", depth)), self.line)
        return value

    def _list(self, end: str, depth: int) -> list[ir.Expr]:
        items: list[ir.Expr] = []
        while self.peek() != end:
            if items:
                self.expect(",")
            items.append(self.ternary(depth + 1))
        self.at += 1
        return items
