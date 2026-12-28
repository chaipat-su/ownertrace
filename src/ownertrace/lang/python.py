"""Lower Python syntax trees to IR."""

from __future__ import annotations

from tree_sitter import Node

from ownertrace.lang import ir
from ownertrace.lang.lower import Lowering, child, end_line, integer, line, named
from ownertrace.lang.parser import Parsed


def lower_python(path: str, parsed: Parsed) -> ir.Module:
    return _Python(path, parsed).run()


class _Python(Lowering):
    def run(self) -> ir.Module:
        # Imports inside functions, common where two modules need each other.
        self._late: dict[str, ir.Import | None] = {}
        for node in named(self.root):
            self._top(node)
        module = self.module
        known = {**module.variables, **module.classes, **module.functions, **module.imports}
        for name, found in self._late.items():
            if found is not None and name not in known:
                module.imports[name] = found
        return module

    def _top(self, node: Node) -> None:
        if node.type in ("import_statement", "import_from_statement"):
            self._import(node)
        elif node.type in ("function_definition", "decorated_definition", "class_definition"):
            made = self._definition(node, None)
            if isinstance(made, ir.Func):
                self.module.functions[made.name] = made
            elif made is not None:
                self.module.classes[made.name] = made
        elif node.type in ("if_statement", "try_statement"):
            for c in named(node):
                if c.type == "block":
                    for inner in named(c):
                        self._top(inner)
        else:
            for stmt in self._stmt(node):
                self.module.statements.append(stmt)
                if isinstance(stmt, ir.Assign) and isinstance(stmt.target, ir.Name):
                    self.module.variables[stmt.target.id] = stmt.value

    def _late_import(self, node: Node) -> None:
        source = self.text(node.child_by_field_name("module_name"))
        for item in node.children_by_field_name("name"):
            name = self.text(item.child_by_field_name("name") or item)
            alias = item.child_by_field_name("alias")
            local = self.text(alias) if alias else name
            made = ir.Import(source, name)
            # The same name for two different things is not guessed.
            self._late[local] = made if self._late.get(local, made) == made else None

    def _import(self, node: Node) -> None:
        if node.type == "import_statement":
            for item in named(node):
                name = self.text(item.child_by_field_name("name") or item)
                alias = item.child_by_field_name("alias")
                local = self.text(alias) if alias else name.partition(".")[0]
                source = name if alias else local
                self.module.imports[local] = ir.Import(source, None)
            return
        source = self.text(node.child_by_field_name("module_name"))
        if child(node, "wildcard_import"):
            self.module.star_imports.append(source)
        for item in node.children_by_field_name("name"):
            name = self.text(item.child_by_field_name("name") or item)
            alias = item.child_by_field_name("alias")
            self.module.imports[self.text(alias) if alias else name] = ir.Import(source, name)

    def _definition(self, node: Node, owner: ir.Class | None) -> ir.Func | ir.Class | None:
        decorators: list[ir.Annotation] = []
        if node.type == "decorated_definition":
            for d in named(node):
                if d.type == "decorator":
                    decorators.append(self._decorator(d))
            inner = node.child_by_field_name("definition")
            if inner is None:
                return None
            node = inner
        if node.type == "class_definition":
            return self._class(node, tuple(decorators))
        return self._func(node, tuple(decorators), owner)

    def _decorator(self, node: Node) -> ir.Annotation:
        expr = self.expr(next(iter(named(node)), None))
        args = expr.args if isinstance(expr, ir.Call) else ()
        kwargs = expr.kwargs if isinstance(expr, ir.Call) else ()
        return ir.Annotation(ir.simple_name(expr) or "", args, kwargs, line(node), expr)

    def _class(self, node: Node, decorators: tuple[ir.Annotation, ...]) -> ir.Class:
        bases = [
            self.expr(b)
            for b in named(node.child_by_field_name("superclasses"))
            if b.type != "keyword_argument"
        ]
        cls = ir.Class(
            name=self.text(node.child_by_field_name("name")),
            kind="class",
            bases=tuple(
                b.children[0] if isinstance(b, ir.Other) and b.children else b for b in bases
            ),
            annotations=decorators,
            fields={},
            methods=[],
            line=line(node),
            end_line=end_line(node),
            module=self.module,
        )
        cls.broken = self.module.overlaps_error(cls.line, cls.end_line)
        for item in named(node.child_by_field_name("body")):
            if item.type in ("function_definition", "decorated_definition"):
                made = self._definition(item, cls)
                if isinstance(made, ir.Func):
                    cls.methods.append(made)
            elif item.type == "expression_statement":
                for stmt in self._stmt(item):
                    if isinstance(stmt, ir.Assign) and isinstance(stmt.target, ir.Name):
                        name = stmt.target.id
                        cls.fields[name] = ir.Field(name, stmt.type, stmt.value, (), stmt.line)
        # Instance attributes: self.x = <parameter or call>
        for method in cls.named("__init__"):
            types = {p.name: p.type for p in method.params}
            for stmt in ir.walk_statements(method.body or ()):
                if (
                    isinstance(stmt, ir.Assign)
                    and isinstance(stmt.target, ir.Attr)
                    and isinstance(stmt.target.obj, ir.Name)
                    and stmt.target.obj.id == "self"
                ):
                    kind = stmt.type
                    if isinstance(stmt.value, ir.Name):
                        kind = kind or types.get(stmt.value.id)
                    name = stmt.target.name
                    cls.fields.setdefault(name, ir.Field(name, kind, stmt.value, (), stmt.line))
        return cls

    def _func(
        self, node: Node, decorators: tuple[ir.Annotation, ...], owner: ir.Class | None
    ) -> ir.Func:
        start, end = line(node), end_line(node)
        func = ir.Func(
            name=self.text(node.child_by_field_name("name")),
            params=self._params(node.child_by_field_name("parameters")),
            body=self._block(node.child_by_field_name("body")),
            annotations=decorators,
            returns=self.text(node.child_by_field_name("return_type")) or None,
            line=start,
            end_line=end,
            module=self.module,
            owner=owner,
            broken=self.module.overlaps_error(start, end),
        )
        for item in named(node.child_by_field_name("body")):
            if item.type in ("function_definition", "decorated_definition"):
                made = self._definition(item, None)
                if isinstance(made, ir.Func):
                    func.functions[made.name] = made
        return func

    def _params(self, node: Node | None) -> tuple[ir.Param, ...]:
        found = []
        for p in named(node):
            splat = p
            if p.type == "typed_parameter":
                splat = child(p, "dictionary_splat_pattern", "list_splat_pattern") or p
            rest = {"dictionary_splat_pattern": "**", "list_splat_pattern": "*"}.get(splat.type, "")
            name = p.child_by_field_name("name") or (
                p if p.type == "identifier" else child(splat, "identifier")
            )
            if name is None:
                continue
            default = p.child_by_field_name("value")
            type_node = p.child_by_field_name("type")
            annotations: tuple[ir.Annotation, ...] = ()
            if type_node is not None:
                annotations = self._annotated(type_node)
            found.append(
                ir.Param(
                    self.text(name),
                    self.text(type_node) or None,
                    annotations,
                    self.expr(default) if default else None,
                    line(p),
                    rest,
                )
            )
        return tuple(found)

    def _annotated(self, node: Node) -> tuple[ir.Annotation, ...]:
        """Metadata of Annotated[T, Depends(f), ...] as annotations."""
        generic = child(node, "generic_type")
        if generic is None or not self.text(generic).startswith(
            ("Annotated[", "typing.Annotated[")
        ):
            return ()
        found = []
        for item in named(child(generic, "type_parameter"))[1:]:
            expr = self.expr(next(iter(named(item)), None))
            args = expr.args if isinstance(expr, ir.Call) else ()
            kwargs = expr.kwargs if isinstance(expr, ir.Call) else ()
            found.append(ir.Annotation(ir.simple_name(expr) or "", args, kwargs, line(item), expr))
        return tuple(found)

    def _block(self, node: Node | None) -> tuple[ir.Stmt, ...]:
        return tuple(s for c in named(node) for s in self._stmt(c))

    def _stmt(self, node: Node) -> tuple[ir.Stmt, ...]:
        at = line(node)
        field = node.child_by_field_name
        match node.type:
            case "expression_statement":
                return tuple(s for c in named(node) for s in self._expression(c))
            case "type_alias_statement":  # type CurrentUser = Annotated[User, Depends(f)]
                alias = self.expr(field("left"))
                return (ir.Assign(alias, self.expr(field("right")), at),)
            case "return_statement":
                value = next(iter(named(node)), None)
                return (ir.Return(self.expr(value) if value else None, at),)
            case "raise_statement":
                value = next(iter(named(node)), None)
                return (ir.Raise(self.expr(value) if value else None, at),)
            case "assert_statement":
                test = self.expr(next(iter(named(node)), None))
                return (ir.If(ir.Not(test, at), (ir.Raise(None, at),), (), at),)
            case "if_statement":
                return (self._if(node),)
            case "for_statement":
                item = ir.Assign(
                    self.expr(field("left")),
                    ir.Other("element", (self.expr(field("right")),), at),
                    at,
                )
                return (ir.Block((), (item, *self._block(field("body"))), at),)
            case "while_statement":
                return (ir.Block((self.expr(field("condition")),), self._block(field("body")), at),)
            case "with_statement":
                body: list[ir.Stmt] = []
                for item_node in named(child(node, "with_clause")):
                    value = item_node.child_by_field_name("value")
                    if value is not None and value.type == "as_pattern":
                        parts = named(value)
                        target = named(parts[-1])[0] if named(parts[-1]) else parts[-1]
                        body.append(ir.Assign(self.expr(target), self.expr(parts[0]), at))
                    else:
                        body.append(ir.Eval(self.expr(value), at))
                return (ir.Block((), (*body, *self._block(field("body"))), at, True),)
            case "try_statement":
                inner = list(self._block(field("body")))
                for c in named(node):
                    if c.type.endswith("_clause"):
                        inner.append(ir.Block((), self._block(child(c, "block")), line(c)))
                return (ir.Block((), tuple(inner), at, True),)
            case "function_definition" | "decorated_definition":
                made = self._definition(node, None)
                if not isinstance(made, ir.Func):
                    return ()
                value_ = ir.Lambda(tuple(p.name for p in made.params), made.body or (), at)
                return (ir.Assign(ir.Name(made.name, at), value_, at),)
            case "import_from_statement":
                self._late_import(node)
                return ()
            case "pass_statement" | "import_statement" | "class_definition":
                return ()
        header = [self.expr(c) for c in named(node) if not c.type.endswith(("block", "clause"))]
        blocks = [
            s for c in named(node) if c.type.endswith(("block", "clause")) for s in self._nested(c)
        ]
        return (ir.Block(tuple(header), tuple(blocks), at),)

    def _nested(self, node: Node) -> tuple[ir.Stmt, ...]:
        if node.type == "block":
            return self._block(node)
        found = [
            s for c in named(node) if c.type.endswith(("block", "clause")) for s in self._nested(c)
        ]
        return (ir.Block((), tuple(found), line(node)),)

    def _if(self, node: Node) -> ir.If:
        other: tuple[ir.Stmt, ...] = ()
        for clause in reversed(node.children_by_field_name("alternative")):
            if clause.type == "else_clause":
                other = self._block(clause.child_by_field_name("body"))
            else:
                test = self.expr(clause.child_by_field_name("condition"))
                then = self._block(clause.child_by_field_name("consequence"))
                other = (ir.If(test, then, other, line(clause)),)
        test = self.expr(node.child_by_field_name("condition"))
        return ir.If(test, self._block(node.child_by_field_name("consequence")), other, line(node))

    def _expression(self, node: Node) -> tuple[ir.Stmt, ...]:
        at = line(node)
        if node.type != "assignment":
            return (ir.Eval(self.expr(node), at),)
        value, kind = node.child_by_field_name("right"), node.child_by_field_name("type")
        target = self.expr(node.child_by_field_name("left"))
        made = self.expr(value) if value else ir.Other("missing", (), at)
        return (ir.Assign(target, made, at, self.text(kind) or None),)

    def expr(self, node: Node | None) -> ir.Expr:
        if node is None:
            return ir.Other("missing", (), 0)
        at = line(node)
        field = node.child_by_field_name
        match node.type:
            case "identifier":
                return ir.Name(self.text(node), at)
            case "attribute":
                return ir.Attr(self.expr(field("object")), self.text(field("attribute")), at)
            case "string":
                if child(node, "interpolation"):
                    return ir.Other(
                        "fstring",
                        self.exprs([c for c in named(node) if c.type == "interpolation"]),
                        at,
                    )
                return ir.Lit(
                    "".join(self.text(c) for c in named(node) if c.type == "string_content"), at
                )
            case "integer":
                return ir.Lit(integer(self.text(node)), at)
            case "true" | "false":
                return ir.Lit(node.type == "true", at)
            case "none":
                return ir.Lit(None, at)
            case "parenthesized_expression" | "await" | "type":
                return self.expr(next(iter(named(node)), None))
            case "call":
                made = self._call(node)
                parent = isinstance(made.func, ir.Name) and made.func.id == "super"
                return made.func if parent else made
            case "comparison_operator":
                return self._comparison(node)
            case "boolean_operator":
                op = self.text(field("operator"))
                return ir.Binary(op, self.expr(field("left")), self.expr(field("right")), at)
            case "binary_operator":
                op = self.text(field("operator"))
                return ir.Binary(op, self.expr(field("left")), self.expr(field("right")), at)
            case "not_operator":
                return ir.Not(self.expr(field("argument")), at)
            case "conditional_expression":
                parts = named(node)
                if len(parts) == 3:
                    return ir.Ternary(
                        self.expr(parts[1]), self.expr(parts[0]), self.expr(parts[2]), at
                    )
            case "lambda":
                names = tuple(p.name for p in self._params(field("parameters")))
                body = field("body")
                return ir.Lambda(names, (ir.Return(self.expr(body), at),), at)
            case "named_expression" | "keyword_argument":
                return self.expr(field("value"))
            case "dictionary":
                items: list[tuple[str | None, ir.Expr]] = []
                for pair in named(node):
                    if pair.type == "pair":
                        key = self.expr(pair.child_by_field_name("key"))
                        name = (
                            key.value
                            if isinstance(key, ir.Lit) and isinstance(key.value, str)
                            else None
                        )
                        items.append((name, self.expr(pair.child_by_field_name("value"))))
                    else:
                        items.append((None, self.expr(next(iter(named(pair)), None))))
                return ir.Dict(tuple(items), at)
            case "list_comprehension" | "generator_expression" | "set_comprehension":
                return self._comprehension(node)
        return self.other(node)

    def _call(self, node: Node) -> ir.Call:
        args: list[ir.Expr] = []
        kwargs: list[tuple[str, ir.Expr]] = []
        holder = node.child_by_field_name("arguments")
        items = (
            [holder]
            if holder is not None and holder.type == "generator_expression"
            else named(holder)
        )
        for a in items:
            if a.type == "keyword_argument":
                key = self.text(a.child_by_field_name("name"))
                kwargs.append((key, self.expr(a.child_by_field_name("value"))))
            else:
                args.append(self.expr(a))
        func = self.expr(node.child_by_field_name("function"))
        if isinstance(func, ir.Other) and func.kind == "subscript" and func.children:
            made = func.children[0]  # Repository[Order](session)
            if (ir.simple_name(made) or "")[:1].isupper():
                func = made
        at = (
            func.line
            if isinstance(func, ir.Name)
            else end_line(node.child_by_field_name("function") or node)
        )
        return ir.Call(func, tuple(args), at, tuple(kwargs))

    def _comparison(self, node: Node) -> ir.Expr:
        operands = [self.expr(c) for c in named(node)]
        ops = [self.text(o) for o in node.children_by_field_name("operators")]
        names = {"is": "==", "is not": "!=", "<>": "!="}
        result: ir.Expr | None = None
        for op, left, right in zip(ops, operands, operands[1:], strict=False):
            pair = ir.Binary(names.get(op, op), left, right, line(node))
            result = pair if result is None else ir.Binary("and", result, pair, line(node))
        return result or ir.Other("comparison", tuple(operands), line(node))

    def _comprehension(self, node: Node) -> ir.Expr:
        """[f(x) for x in xs if c] becomes xs.filter(x -> c).map(x -> f(x))."""
        at = line(node)
        result: ir.Expr | None = None
        names: tuple[str, ...] = ()
        for clause in named(node)[1:]:
            if clause.type == "for_in_clause":
                left = self.expr(clause.child_by_field_name("left"))
                names = tuple(e.id for e in ir.walk(left) if isinstance(e, ir.Name))
                source = self.expr(clause.child_by_field_name("right"))
                result = source if result is None else ir.Other("nested", (result, source), at)
            elif clause.type == "if_clause" and result is not None:
                test = self.expr(next(iter(named(clause)), None))
                body = ir.Lambda(names, (ir.Return(test, at),), at)
                result = ir.Call(ir.Attr(result, "filter", at), (body,), at)
        body = ir.Lambda(names, (ir.Return(self.expr(node.child_by_field_name("body")), at),), at)
        return ir.Call(ir.Attr(result or ir.Other("missing", (), at), "map", at), (body,), at)
