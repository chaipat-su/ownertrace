"""Shared helpers for turning tree-sitter nodes into IR."""

from __future__ import annotations

from tree_sitter import Node

from ownertrace.lang import ir
from ownertrace.lang.parser import Parsed


class Lowering:
    """One file being lowered. Subclasses implement expr() and stmts() per language."""

    def __init__(self, path: str, parsed: Parsed) -> None:
        self.source = parsed.source
        self.root = parsed.tree.root_node
        self.module = ir.Module(
            path=path,
            lines=parsed.source.decode("utf-8", "replace").splitlines(),
            broken_lines=tuple((e.start, e.end) for e in parsed.errors),
        )

    def text(self, node: Node | None) -> str:
        if node is None:
            return ""
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def expr(self, node: Node | None) -> ir.Expr:
        raise NotImplementedError

    def exprs(self, nodes: list[Node]) -> tuple[ir.Expr, ...]:
        return tuple(self.expr(n) for n in nodes if not is_comment(n))

    def other(self, node: Node) -> ir.Other:
        return ir.Other(node.type, self.exprs(node.named_children), line(node))


def line(node: Node) -> int:
    return node.start_point.row + 1


def end_line(node: Node) -> int:
    return node.end_point.row + 1


def is_comment(node: Node) -> bool:
    return node.type in ("comment", "line_comment", "block_comment")


def named(node: Node | None) -> list[Node]:
    return [] if node is None else [c for c in node.named_children if not is_comment(c)]


def child(node: Node, *types: str) -> Node | None:
    return next((c for c in node.named_children if c.type in types), None)


def integer(source: str) -> ir.Literal:
    try:
        return int(source.rstrip("lLn").replace("_", ""), 0)
    except ValueError:
        return source
