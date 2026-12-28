"""Lower TypeScript syntax trees to IR."""

from __future__ import annotations

from tree_sitter import Node

from ownertrace.lang import ir
from ownertrace.lang.lower import Lowering, child, end_line, integer, line, named
from ownertrace.lang.parser import Parsed

_OPS = {"&&": "and", "||": "or", "===": "==", "!==": "!="}
_FUNCTIONS = ("arrow_function", "function_expression", "function")


def lower_typescript(path: str, parsed: Parsed) -> ir.Module:
    return _TypeScript(path, parsed).run()


class _TypeScript(Lowering):
    def run(self) -> ir.Module:
        for node in named(self.root):
            self._top(node, ())
        return self.module

    def _top(self, node: Node, decorators: tuple[ir.Annotation, ...]) -> None:
        match node.type:
            case "import_statement":
                self._import(node)
            case "export_statement":
                self._export(node)
            case (
                "class_declaration"
                | "abstract_class_declaration"
                | "interface_declaration"
                | "enum_declaration"
            ):
                self._class(node, decorators)
            case "function_declaration":
                func = self._func(node, None, ())
                self.module.functions[func.name] = func
            case "lexical_declaration" | "variable_declaration":
                for d in named(node):
                    name, value = d.child_by_field_name("name"), d.child_by_field_name("value")
                    if name is None or value is None:
                        continue
                    if value.type in _FUNCTIONS:
                        self.module.functions[self.text(name)] = self._func(
                            value, None, (), self.text(name)
                        )
                    else:
                        self.module.variables[self.text(name)] = self.expr(value)
            case _:
                self.module.statements += self._stmt(node)

    def _export(self, node: Node) -> None:
        source = node.child_by_field_name("source")
        if source is not None:
            path = self._string(source)
            clause = child(node, "export_clause")
            if clause is None:
                self.module.star_imports.append(path)
            for item in named(clause):
                name = self.text(item.child_by_field_name("name"))
                alias = item.child_by_field_name("alias")
                self.module.imports[self.text(alias) or name] = ir.Import(path, name)
            return
        decorators = tuple(self._decorator(d) for d in node.children_by_field_name("decorator"))
        target = node.child_by_field_name("declaration") or node.child_by_field_name("value")
        if target is not None:
            self._top(target, decorators)

    def _import(self, node: Node) -> None:
        source = self._string(node.child_by_field_name("source"))
        for item in named(child(node, "import_clause")):
            if item.type == "identifier":
                self.module.imports[self.text(item)] = ir.Import(source, "default")
            elif item.type == "namespace_import":
                self.module.imports[self.text(child(item, "identifier"))] = ir.Import(source, None)
            for spec in named(item) if item.type == "named_imports" else []:
                name = self.text(spec.child_by_field_name("name"))
                self.module.imports[self.text(spec.child_by_field_name("alias")) or name] = (
                    ir.Import(source, name)
                )

    def _decorator(self, node: Node) -> ir.Annotation:
        expr = self.expr(next(iter(named(node)), None))
        args = expr.args if isinstance(expr, ir.Call) else ()
        return ir.Annotation(ir.simple_name(expr) or "", args, (), line(node), expr)

    def _class(self, node: Node, decorators: tuple[ir.Annotation, ...]) -> None:
        own = tuple(self._decorator(d) for d in node.children_by_field_name("decorator"))
        bases: list[ir.Expr] = []
        heritage = child(node, "class_heritage")
        for clause in named(heritage):
            if clause.type == "extends_clause":
                bases.append(self.expr(clause.child_by_field_name("value")))
            else:
                bases += [ir.Name(self.text(t).partition("<")[0], line(t)) for t in named(clause)]
        for clause in named(node):
            if clause.type == "extends_type_clause":
                bases += [ir.Name(self.text(t).partition("<")[0], line(t)) for t in named(clause)]
        kind = node.type.removesuffix("_declaration").removeprefix("abstract_")
        cls = ir.Class(
            name=self.text(node.child_by_field_name("name")),
            kind=kind,
            bases=tuple(bases),
            annotations=(*decorators, *own),
            fields={},
            methods=[],
            line=line(node),
            end_line=end_line(node),
            module=self.module,
        )
        cls.broken = self.module.overlaps_error(cls.line, cls.end_line)
        self.module.classes[cls.name] = cls
        pending: list[ir.Annotation] = []
        for item in named(node.child_by_field_name("body")):
            if item.type == "decorator":
                pending.append(self._decorator(item))
                continue
            if item.type == "method_definition":
                method = self._func(item, cls, tuple(pending))
                cls.methods.append(method)
                if method.name == "constructor":
                    for p in named(item.child_by_field_name("parameters")):
                        if child(p, "accessibility_modifier") or self.text(p).startswith(
                            "readonly"
                        ):
                            name = self.text(p.child_by_field_name("pattern"))
                            param = next((q for q in method.params if q.name == name), None)
                            if param:
                                cls.fields[name] = ir.Field(
                                    name, param.type, None, param.annotations, param.line
                                )
            elif item.type in ("public_field_definition", "property_signature"):
                name = self.text(item.child_by_field_name("name"))
                value = item.child_by_field_name("value")
                marks = tuple(self._decorator(d) for d in item.children_by_field_name("decorator"))
                kind_text = self._type(item.child_by_field_name("type"))
                if value is not None and value.type in _FUNCTIONS:
                    cls.methods.append(self._func(value, cls, marks, name))
                else:
                    cls.fields[name] = ir.Field(
                        name,
                        kind_text,
                        self.expr(value) if value else None,
                        (*pending, *marks),
                        line(item),
                    )
            elif item.type == "enum_assignment":
                name = self._key(item.child_by_field_name("name")) or ""
                cls.fields[name] = ir.Field(
                    name, None, self.expr(item.child_by_field_name("value")), (), line(item)
                )
            elif item.type == "property_identifier":
                name = self.text(item)
                cls.fields[name] = ir.Field(name, None, None, (), line(item))
            pending = []

    def _func(
        self,
        node: Node,
        owner: ir.Class | None,
        decorators: tuple[ir.Annotation, ...],
        name: str | None = None,
    ) -> ir.Func:
        start, end = line(node), end_line(node)
        body = node.child_by_field_name("body")
        return ir.Func(
            name=name or self.text(node.child_by_field_name("name")),
            params=self._params(node),
            body=(*self._unpacked(node), *self._body(body)) if body else None,
            annotations=decorators,
            returns=self._type(node.child_by_field_name("return_type")),
            line=start,
            end_line=end,
            module=self.module,
            owner=owner,
            broken=self.module.overlaps_error(start, end),
        )

    def _params(self, node: Node) -> tuple[ir.Param, ...]:
        single = node.child_by_field_name("parameter")
        if single is not None:
            return (ir.Param(self.text(single), None, (), None, line(single)),)
        found = []
        for p in named(node.child_by_field_name("parameters")):
            pattern = p.child_by_field_name("pattern")
            if pattern is None:
                continue
            value = p.child_by_field_name("value")
            found.append(
                ir.Param(
                    self.text(pattern).lstrip("."),
                    self._type(p.child_by_field_name("type")),
                    tuple(self._decorator(d) for d in p.children_by_field_name("decorator")),
                    self.expr(value) if value else None,
                    line(p),
                )
            )
        return tuple(found)

    def _unpacked(self, node: Node) -> list[ir.Stmt]:
        """find({ id, userId }) starts with id = p.id; userId = p.userId."""
        found: list[ir.Stmt] = []
        for p in named(node.child_by_field_name("parameters")):
            pattern = p.child_by_field_name("pattern")
            if pattern is not None and pattern.type == "object_pattern":
                at = line(p)
                found += self._bind(pattern, ir.Name(self.text(pattern), at), at, None)
        return found

    def _type(self, node: Node | None) -> str | None:
        return self.text(node).lstrip(": ") or None

    def _body(self, node: Node | None) -> tuple[ir.Stmt, ...]:
        if node is None:
            return ()
        if node.type == "statement_block":
            return tuple(s for c in named(node) for s in self._stmt(c))
        if node.type == "else_clause":
            return tuple(s for c in named(node) for s in self._body(c))
        if node.type.endswith(("statement", "declaration")):
            return self._stmt(node)
        return (ir.Return(self.expr(node), line(node)),)

    def _stmt(self, node: Node) -> tuple[ir.Stmt, ...]:
        at = line(node)
        field = node.child_by_field_name
        match node.type:
            case "lexical_declaration" | "variable_declaration":
                found: list[ir.Stmt] = []
                for d in named(node):
                    name, value = d.child_by_field_name("name"), d.child_by_field_name("value")
                    if name is not None and value is not None:
                        kind = self._type(d.child_by_field_name("type"))
                        found += self._bind(name, self.expr(value), line(d), kind)
                return tuple(found)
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
                        test, self._body(field("consequence")), self._body(field("alternative")), at
                    ),
                )
            case "return_statement":
                value = next(iter(named(node)), None)
                return (ir.Return(self.expr(value) if value else None, at),)
            case "throw_statement":
                return (ir.Raise(self.expr(next(iter(named(node)), None)), at),)
            case "statement_block":
                return self._body(node)
            case "for_in_statement":
                element = ir.Other("element", (self.expr(field("right")),), at)
                left_node = field("left")
                bound = self._bind(left_node, element, at, None) if left_node else []
                return (ir.Block((), (*bound, *self._body(field("body"))), at),)
            case "function_declaration":
                func = self._func(node, None, ())
                names = tuple(p.name for p in func.params)
                return (
                    ir.Assign(ir.Name(func.name, at), ir.Lambda(names, func.body or (), at), at),
                )
            case (
                "class_declaration"
                | "interface_declaration"
                | "type_alias_declaration"
                | "empty_statement"
            ):
                return ()
        header: list[ir.Expr] = []
        body: list[ir.Stmt] = []
        for c in named(node):
            if c.type in ("catch_clause", "finally_clause", "switch_case", "switch_default"):
                inner_body = [
                    s
                    for i in named(c)
                    if i.type.endswith(("statement", "block", "declaration"))
                    for s in self._body(i)
                ]
                body.append(ir.Block((), tuple(inner_body), line(c)))
            elif c.type == "switch_body":
                body += self._stmt(c)
            elif c.type.endswith(("statement", "statement_block", "declaration")):
                body += self._body(c)
            else:
                header.append(self.expr(c))
        return (ir.Block(tuple(header), tuple(body), at, node.type == "try_statement"),)

    def _bind(self, target: Node, value: ir.Expr, at: int, kind: str | None) -> list[ir.Stmt]:
        """const { a, b: c } = v becomes a = v.a; c = v.b."""
        if target.type != "object_pattern":
            return [ir.Assign(self.expr(target), value, at, kind)]
        found: list[ir.Stmt] = []
        for item in named(target):
            if item.type == "shorthand_property_identifier_pattern":
                name = self.text(item)
                found.append(ir.Assign(ir.Name(name, at), ir.Attr(value, name, at), at))
            elif item.type == "pair_pattern":
                key = self._key(item.child_by_field_name("key"))
                inner = item.child_by_field_name("value")
                if key and inner is not None:
                    found += self._bind(inner, ir.Attr(value, key, at), at, None)
            elif item.type == "object_assignment_pattern":
                left = item.child_by_field_name("left")
                if left is not None:
                    name = self.text(left)
                    found.append(ir.Assign(ir.Name(name, at), ir.Attr(value, name, at), at))
            else:
                found.append(ir.Assign(self.expr(next(iter(named(item)), item)), value, at))
        return found

    def _key(self, node: Node | None) -> str | None:
        if node is None or node.type == "computed_property_name":
            return None
        return self._string(node) if node.type == "string" else self.text(node)

    def _string(self, node: Node | None) -> str:
        return "".join(self.text(c) for c in named(node))

    def expr(self, node: Node | None) -> ir.Expr:
        if node is None:
            return ir.Other("missing", (), 0)
        at = line(node)
        field = node.child_by_field_name
        match node.type:
            case (
                "identifier"
                | "type_identifier"
                | "shorthand_property_identifier"
                | "property_identifier"
            ):
                return ir.Name(self.text(node), at)
            case "this" | "super":
                return ir.Name(node.type, at)
            case "undefined" | "null":
                return ir.Lit(None, at)
            case "true" | "false":
                return ir.Lit(node.type == "true", at)
            case "string":
                return ir.Lit(self._string(node), at)
            case "template_string":
                if child(node, "template_substitution") is None:
                    return ir.Lit(self._string(node), at)
            case "number":
                return ir.Lit(integer(self.text(node)), at)
            case "member_expression":
                return ir.Attr(self.expr(field("object")), self.text(field("property")), at)
            case "subscript_expression":
                index = self.expr(field("index"))
                if isinstance(index, ir.Lit) and isinstance(index.value, str):
                    return ir.Attr(self.expr(field("object")), index.value, at)
            case (
                "parenthesized_expression"
                | "await_expression"
                | "as_expression"
                | "non_null_expression"
                | "satisfies_expression"
            ):
                return self.expr(next(iter(named(node)), None))
            case "call_expression":
                func = self.expr(field("function"))
                args = self.exprs(named(field("arguments")))
                return ir.Call(func, args, end_line(field("function") or node))
            case "new_expression":
                args = self.exprs(named(field("arguments")))
                return ir.Call(self.expr(field("constructor")), args, at, is_new=True)
            case "binary_expression":
                op = self.text(field("operator"))
                return ir.Binary(
                    _OPS.get(op, op), self.expr(field("left")), self.expr(field("right")), at
                )
            case "unary_expression" if self.text(field("operator")) == "!":
                return ir.Not(self.expr(field("argument")), at)
            case "ternary_expression":
                return ir.Ternary(
                    self.expr(field("condition")),
                    self.expr(field("consequence")),
                    self.expr(field("alternative")),
                    at,
                )
            case "assignment_expression":
                return ir.Other("assignment", (self.expr(field("right")),), at)
            case "arrow_function" | "function_expression" | "function":
                names = tuple(p.name for p in self._params(node))
                return ir.Lambda(names, (*self._unpacked(node), *self._body(field("body"))), at)
            case "object":
                items: list[tuple[str | None, ir.Expr]] = []
                for item in named(node):
                    if item.type == "pair":
                        key = self._key(item.child_by_field_name("key"))
                        items.append((key, self.expr(item.child_by_field_name("value"))))
                    elif item.type == "shorthand_property_identifier":
                        items.append((self.text(item), self.expr(item)))
                    elif item.type == "spread_element":
                        items.append((None, self.expr(next(iter(named(item)), None))))
                return ir.Dict(tuple(items), at)
        return self.other(node)
