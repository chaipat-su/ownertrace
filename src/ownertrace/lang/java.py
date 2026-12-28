"""Lower Java syntax trees to IR."""

from __future__ import annotations

from tree_sitter import Node

from ownertrace.lang import ir
from ownertrace.lang.lower import (
    Lowering,
    child,
    end_line,
    integer,
    is_comment,
    line,
    named,
)
from ownertrace.lang.parser import Parsed

_TYPES = {
    "class_declaration": "class",
    "interface_declaration": "interface",
    "enum_declaration": "enum",
    "record_declaration": "record",
    "annotation_type_declaration": "annotation",
}
_OPS = {"&&": "and", "||": "or"}


def lower_java(path: str, parsed: Parsed) -> ir.Module:
    return _Java(path, parsed).run()


class _Java(Lowering):
    def run(self) -> ir.Module:
        for node in named(self.root):
            if node.type == "package_declaration":
                self.module.package = self.text(child(node, "scoped_identifier", "identifier"))
            elif node.type == "import_declaration":
                self._import(node)
            elif node.type in _TYPES:
                self._class(node)
        return self.module

    def _import(self, node: Node) -> None:
        name = self.text(child(node, "scoped_identifier", "identifier"))
        static = any(c.type == "static" for c in node.children)
        if child(node, "asterisk"):
            self.module.star_imports.append(name)
        else:
            owner, _, last = name.rpartition(".")
            self.module.imports[last] = ir.Import(
                owner if static else name, last if static else None
            )

    def _class(self, node: Node) -> None:
        bases: list[ir.Expr] = []
        for clause in named(node):
            if clause.type in ("superclass", "super_interfaces", "extends_interfaces"):
                types = child(clause, "type_list") or clause
                bases += [ir.Name(self.text(t), line(t)) for t in named(types)]
        cls = ir.Class(
            name=self.text(node.child_by_field_name("name")),
            kind=_TYPES[node.type],
            bases=tuple(bases),
            annotations=self._annotations(node),
            fields={},
            methods=[],
            line=line(node),
            end_line=end_line(node),
            module=self.module,
        )
        cls.broken = self.module.overlaps_error(cls.line, cls.end_line)
        self.module.classes.setdefault(cls.name, cls)
        if node.type == "record_declaration":
            for p in self._params(node):
                cls.fields[p.name] = ir.Field(p.name, p.type, None, p.annotations, p.line)
        self._members(cls, node.child_by_field_name("body"))

    def _members(self, cls: ir.Class, body: Node | None) -> None:
        for node in named(body):
            if node.type in _TYPES:
                self._class(node)
            elif node.type == "enum_body_declarations":
                self._members(cls, node)
            elif node.type == "enum_constant":
                name = self.text(node.child_by_field_name("name"))
                args = self.exprs(named(node.child_by_field_name("arguments")))
                value = ir.Call(ir.Name(cls.name, line(node)), args, line(node), is_new=True)
                cls.fields[name] = ir.Field(name, cls.name, value, (), line(node))
            elif node.type in ("field_declaration", "constant_declaration"):
                kind = self.text(node.child_by_field_name("type"))
                for declarator in node.children_by_field_name("declarator"):
                    name = self.text(declarator.child_by_field_name("name"))
                    value_node = declarator.child_by_field_name("value")
                    cls.fields[name] = ir.Field(
                        name,
                        kind,
                        self.expr(value_node) if value_node else None,
                        self._annotations(node),
                        line(declarator),
                    )
            elif node.type in ("method_declaration", "constructor_declaration"):
                block = node.child_by_field_name("body")
                start, end = line(node), end_line(node)
                cls.methods.append(
                    ir.Func(
                        name=self.text(node.child_by_field_name("name")),
                        params=self._params(node),
                        body=self._block(block) if block else None,
                        annotations=self._annotations(node),
                        returns=self.text(node.child_by_field_name("type")) or None,
                        line=start,
                        end_line=end,
                        module=self.module,
                        owner=cls,
                        broken=self.module.overlaps_error(start, end),
                    )
                )

    def _params(self, node: Node) -> tuple[ir.Param, ...]:
        found = []
        for p in named(node.child_by_field_name("parameters")):
            if p.type == "formal_parameter":
                name, kind = p.child_by_field_name("name"), p.child_by_field_name("type")
            elif p.type == "spread_parameter":
                declarator = child(p, "variable_declarator")
                name = declarator.child_by_field_name("name") if declarator else None
                kind = next(
                    (c for c in named(p) if c.type not in ("modifiers", "variable_declarator")),
                    None,
                )
            else:
                continue
            found.append(
                ir.Param(
                    self.text(name), self.text(kind) or None, self._annotations(p), None, line(p)
                )
            )
        return tuple(found)

    def _annotations(self, node: Node) -> tuple[ir.Annotation, ...]:
        found = []
        for a in named(child(node, "modifiers")):
            if a.type not in ("annotation", "marker_annotation"):
                continue
            args: list[ir.Expr] = []
            kwargs: list[tuple[str, ir.Expr]] = []
            for item in named(a.child_by_field_name("arguments")):
                if item.type == "element_value_pair":
                    key = self.text(item.child_by_field_name("key"))
                    kwargs.append((key, self.expr(item.child_by_field_name("value"))))
                else:
                    args.append(self.expr(item))
            name = self.text(a.child_by_field_name("name")).rpartition(".")[2]
            found.append(ir.Annotation(name, tuple(args), tuple(kwargs), line(a)))
        return tuple(found)

    def _block(self, node: Node | None) -> tuple[ir.Stmt, ...]:
        if node is None:
            return ()
        if node.type in ("block", "constructor_body", "switch_block_statement_group"):
            return tuple(s for c in named(node) for s in self._stmt(c))
        return self._stmt(node)

    def _stmt(self, node: Node) -> tuple[ir.Stmt, ...]:
        at = line(node)
        field = node.child_by_field_name
        match node.type:
            case "local_variable_declaration":
                kind = self.text(field("type"))
                return tuple(
                    ir.Assign(
                        ir.Name(self.text(d.child_by_field_name("name")), line(d)),
                        self.expr(d.child_by_field_name("value")),
                        line(d),
                        None if kind == "var" else kind,
                    )
                    for d in node.children_by_field_name("declarator")
                )
            case "expression_statement":
                inner = next(iter(named(node)), None)
                if inner is not None and inner.type == "assignment_expression":
                    left = self.expr(inner.child_by_field_name("left"))
                    return (ir.Assign(left, self.expr(inner.child_by_field_name("right")), at),)
                return (ir.Eval(self.expr(inner), at),)
            case "if_statement":
                test = self.expr(field("condition"))
                return (
                    ir.If(
                        test,
                        self._block(field("consequence")),
                        self._block(field("alternative")),
                        at,
                    ),
                )
            case "return_statement" | "yield_statement":
                value = next(iter(named(node)), None)
                return (ir.Return(self.expr(value) if value else None, at),)
            case "throw_statement":
                return (ir.Raise(self.expr(next(iter(named(node)), None)), at),)
            case "enhanced_for_statement":
                item = ir.Assign(
                    ir.Name(self.text(field("name")), at),
                    ir.Other("element", (self.expr(field("value")),), at),
                    at,
                    self.text(field("type")),
                )
                return (ir.Block((), (item, *self._block(field("body"))), at),)
            case "block":
                return self._block(node)
            case (
                "class_declaration"
                | "record_declaration"
                | "interface_declaration"
                | "enum_declaration"
            ):
                return ()
        return (self._compound(node),)

    def _compound(self, node: Node) -> ir.Stmt:
        """Loops, try, switch, synchronized and anything newer."""
        header: list[ir.Expr] = []
        body: list[ir.Stmt] = []
        for c in named(node):
            if c.type.endswith("statement") or c.type in ("block", "local_variable_declaration"):
                body += self._block(c)
            elif c.type == "resource_specification":
                for r in named(c):
                    name, value = r.child_by_field_name("name"), r.child_by_field_name("value")
                    if name is not None and value is not None:
                        kind = self.text(r.child_by_field_name("type"))
                        body.append(
                            ir.Assign(
                                ir.Name(self.text(name), line(r)), self.expr(value), line(r), kind
                            )
                        )
            elif c.type in ("catch_clause", "finally_clause"):
                body.append(
                    ir.Block(
                        (), self._block(c.child_by_field_name("body") or child(c, "block")), line(c)
                    )
                )
            elif c.type == "switch_block":
                body += self._switch(c)
            else:
                header.append(self.expr(c))
        always = node.type in (
            "try_statement",
            "try_with_resources_statement",
            "synchronized_statement",
        )
        return ir.Block(tuple(header), tuple(body), line(node), always)

    def _switch(self, node: Node) -> list[ir.Stmt]:
        found: list[ir.Stmt] = []
        for rule in named(node):
            statements = [
                s for c in named(rule) if c.type != "switch_label" for s in self._block(c)
            ]
            found.append(ir.Block((), tuple(statements), line(rule)))
        return found

    def expr(self, node: Node | None) -> ir.Expr:
        if node is None:
            return ir.Other("missing", (), 0)
        at = line(node)
        field = node.child_by_field_name
        match node.type:
            case "identifier" | "type_identifier":
                return ir.Name(self.text(node), at)
            case "this":
                return ir.Name("this", at)
            case "super":
                return ir.Name("super", at)
            case "string_literal":
                return ir.Lit(self._string(node), at)
            case "true" | "false":
                return ir.Lit(node.type == "true", at)
            case "null_literal":
                return ir.Lit(None, at)
            case "decimal_integer_literal" | "hex_integer_literal":
                return ir.Lit(integer(self.text(node)), at)
            case "parenthesized_expression" | "condition":
                return self.expr(next(iter(named(node)), None))
            case "cast_expression":
                return self.expr(field("value"))
            case "field_access":
                return ir.Attr(self.expr(field("object")), self.text(field("field")), at)
            case "scoped_identifier" | "scoped_type_identifier":
                parts = self.text(node).split(".")
                result: ir.Expr = ir.Name(parts[0], at)
                for part in parts[1:]:
                    result = ir.Attr(result, part, at)
                return result
            case "class_literal":
                return ir.Attr(self.expr(next(iter(named(node)), None)), "class", at)
            case "method_invocation":
                name = self.text(field("name"))
                target = field("object")
                func: ir.Expr = (
                    ir.Attr(self.expr(target), name, at) if target else ir.Name(name, at)
                )
                return ir.Call(
                    func, self.exprs(named(field("arguments"))), line(field("name") or node)
                )
            case "object_creation_expression":
                kind = _erase(self.text(field("type")))
                args = self.exprs(named(field("arguments")))
                call = ir.Call(ir.Name(kind.rpartition(".")[2], at), args, at, is_new=True)
                body = child(node, "class_body")
                if body is None:
                    return call
                methods = [c for c in named(body) if c.type == "method_declaration"]
                lambdas = tuple(
                    ir.Lambda(
                        tuple(p.name for p in self._params(m)),
                        self._block(m.child_by_field_name("body")),
                        line(m),
                    )
                    for m in methods
                )
                return ir.Other("anonymous_class", (call, *lambdas), at)
            case "explicit_constructor_invocation":
                return ir.Other(node.type, self.exprs(named(field("arguments"))), at)
            case "binary_expression":
                op = self.text(field("operator"))
                return ir.Binary(
                    _OPS.get(op, op), self.expr(field("left")), self.expr(field("right")), at
                )
            case "unary_expression" if self.text(field("operator")) == "!":
                return ir.Not(self.expr(field("operand")), at)
            case "ternary_expression":
                return ir.Ternary(
                    self.expr(field("condition")),
                    self.expr(field("consequence")),
                    self.expr(field("alternative")),
                    at,
                )
            case "assignment_expression":
                return ir.Other("assignment", (self.expr(field("right")),), at)
            case "instanceof_expression":
                return ir.Other("instanceof", (self.expr(field("left")),), at)
            case "lambda_expression":
                return self._lambda(node)
            case "method_reference":
                parts_ = named(node)
                owner = self.expr(parts_[0]) if parts_ else ir.Other("missing", (), at)
                name = self.text(parts_[1]) if len(parts_) > 1 else "new"
                return ir.Other("method_reference", (ir.Attr(owner, name, at),), at)
            case "switch_expression":
                compound = self._compound(node)
                return ir.Call(ir.Lambda((), (compound,), at), (), at)
        return self.other(node)

    def _lambda(self, node: Node) -> ir.Lambda:
        params = node.child_by_field_name("parameters")
        names: tuple[str, ...]
        if params is None:
            names = ()
        elif params.type == "identifier":
            names = (self.text(params),)
        elif params.type == "inferred_parameters":
            names = tuple(self.text(p) for p in named(params))
        else:
            names = tuple(p.name for p in self._params(node))
        body = node.child_by_field_name("body")
        if body is not None and body.type == "block":
            return ir.Lambda(names, self._block(body), line(node))
        return ir.Lambda(names, (ir.Return(self.expr(body), line(body or node)),), line(node))

    def _string(self, node: Node) -> str:
        parts = []
        for c in node.named_children:
            if is_comment(c):
                continue
            part = self.text(c)
            if c.type == "escape_sequence":
                part = {"\\n": "\n", "\\t": "\t", '\\"': '"', "\\'": "'", "\\\\": "\\"}.get(
                    part, part
                )
            parts.append(part)
        return "".join(parts)


def _erase(kind: str) -> str:
    return kind.partition("<")[0].strip()
