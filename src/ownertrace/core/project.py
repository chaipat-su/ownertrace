"""Index of a source tree: finds what a name, type or method call refers to.

There is no type checker here. Names are resolved through imports and declared types. If
more than one answer remains, the caller is told so and must not pick one.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

from ownertrace.core.model import LineRange, Skipped
from ownertrace.io.reader import SourceTree, UnsafePath
from ownertrace.lang import ir
from ownertrace.lang.java import lower_java
from ownertrace.lang.parser import ParserLimit, SourceParser
from ownertrace.lang.python import lower_python
from ownertrace.lang.typescript import lower_typescript

LANGUAGES = {"java": ".java", "python": ".py", "typescript": ".ts"}
_LOWER = {"java": lower_java, "python": lower_python, "typescript": lower_typescript}
_TEST_DIRS = {"test", "tests", "__tests__", "testFixtures", "androidTest"}
_TEST_FILES = re.compile(r"(^test_.*\.py|_test\.py|^conftest\.py|\.(spec|test|e2e-spec|d)\.ts)$")
_WRAPPERS = re.compile(r"[A-Za-z_][\w.]*")

Symbol = ir.Class | ir.Func | ir.Module
# Directory, text before and after the "*" of an import path, and where it points.
Alias = tuple[str, str, str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class Ambiguous:
    """Several project methods could be the target."""

    name: str
    options: tuple[ir.Func, ...] = ()


@dataclass(slots=True)
class Project:
    language: str
    modules: dict[str, ir.Module]
    partially_parsed: list[tuple[str, tuple[LineRange, ...]]] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    aliases: list[Alias] = field(default_factory=list)
    _classes: dict[str, list[ir.Class]] = field(default_factory=lambda: defaultdict(list))
    _stems: dict[str, list[ir.Module]] = field(default_factory=lambda: defaultdict(list))
    _subclasses: dict[int, list[ir.Class]] = field(default_factory=lambda: defaultdict(list))

    _targets: dict[tuple[str, str], list[ir.Module]] = field(default_factory=dict)
    _symbols: dict[tuple[str, str], Symbol | None] = field(default_factory=dict)
    _constants: dict[tuple[str, str], tuple[ir.Module, ir.Expr] | None] = field(
        default_factory=dict
    )

    def __post_init__(self) -> None:
        for module in self.modules.values():
            for cls in module.classes.values():
                self._classes[cls.name].append(cls)
            self._stems[_stem(module.path)].append(module)
        for cls in self.classes():
            for base in self.bases(cls):
                self._subclasses[id(base)].append(cls)

    def classes(self) -> Iterator[ir.Class]:
        for module in self.modules.values():
            yield from module.classes.values()

    @property
    def parsed_files(self) -> int:
        """Files read without any syntax error."""
        return len(self.modules) - len(self.partially_parsed)

    # Names

    def resolve(self, module: ir.Module, name: str) -> Symbol | None:
        """The project symbol a simple name refers to in this file."""
        # Files that re-export each other make the search expensive, and names repeat a lot.
        key = (module.path, name)
        if key not in self._symbols:
            self._symbols[key] = self._resolve(module, name, 0)
        return self._symbols[key]

    def _resolve(self, module: ir.Module, name: str, depth: int) -> Symbol | None:
        if name in module.classes:
            return module.classes[name]
        if name in module.functions:
            return module.functions[name]
        if depth > 5:
            return None
        found = module.imports.get(name)
        if found is not None:
            return self._imported(module, found, name, depth)
        if self.language == "java":
            return self._java_implicit(module, name)
        for source in module.star_imports:
            for target in self.modules_for(module, source):
                symbol = self._resolve(target, name, depth + 1)
                if symbol is not None:
                    return symbol
        return None

    def is_external(self, module: ir.Module, name: str) -> bool:
        """The name is imported, but from outside the tree."""
        return name in module.imports and self.resolve(module, name) is None

    def import_source(self, module: ir.Module, name: str) -> str | None:
        found = module.imports.get(name)
        return found.source if found else None

    def _imported(
        self, module: ir.Module, found: ir.Import, local: str, depth: int
    ) -> Symbol | None:
        if self.language == "java":
            package, _, last = found.source.rpartition(".")
            same = [c for c in self._classes[last] if c.module.package == package]
            # A nested class is imported as package.Outer.Inner.
            nested = [c for c in self._classes[last] if package.startswith(c.module.package + ".")]
            owner = nearest(module.path, same or nested)
            if owner is None or found.name is None:
                return owner
            return next(iter(owner.named(found.name)), None)
        targets = self.modules_for(module, found.source)
        if found.name is None:
            return targets[0] if targets else None
        for target in targets:
            if found.name == "default":
                return self._resolve(target, local, depth + 1) or next(
                    iter(target.classes.values()), None
                )
            symbol = self._resolve(target, found.name, depth + 1)
            if symbol is not None:
                return symbol
        if self.language == "python":
            separator = "" if found.source.endswith(".") else "."
            submodule = self.modules_for(module, f"{found.source}{separator}{found.name}")
            return submodule[0] if submodule else None
        return None

    def _java_implicit(self, module: ir.Module, name: str) -> ir.Class | None:
        candidates = self._classes.get(name, [])
        same = [c for c in candidates if c.module.package == module.package]
        starred = [
            c
            for c in candidates
            if c.module.package in module.star_imports
            or f"{c.module.package}.{_stem(c.module.path)}" in module.star_imports
        ]
        return nearest(module.path, same or starred)

    def modules_for(self, module: ir.Module, source: str) -> list[ir.Module]:
        """Files an import path can mean, best match first."""
        key = (module.path, source)
        if key not in self._targets:
            self._targets[key] = self._modules_for(module, source)
        return self._targets[key]

    def _modules_for(self, module: ir.Module, source: str) -> list[ir.Module]:
        if self.language == "python":
            dots = len(source) - len(source.lstrip("."))
            parts = [p for p in source.lstrip(".").split(".") if p]
            if dots:
                base = posixpath.dirname(module.path)
                for _ in range(dots - 1):
                    base = posixpath.dirname(base)
                return self._files(posixpath.join(base, *parts))
            return self._suffix(module, "/".join(parts))
        source = re.sub(r"\.(js|ts|tsx|mjs)$", "", source)
        if source.startswith("."):
            return self._files(
                posixpath.normpath(posixpath.join(posixpath.dirname(module.path), source))
            )
        for base, before, after, targets in self.aliases:
            if source.startswith(before) and source.endswith(after) and _inside(module.path, base):
                middle = source[len(before) : len(source) - len(after)]
                for target in targets:
                    if middle and "*" not in target:
                        continue
                    path = posixpath.normpath(posixpath.join(base, target.replace("*", middle)))
                    hits = self._files(re.sub(r"\.(js|ts|tsx|mjs)$", "", path))
                    if hits:
                        return hits
        found = self._suffix(module, source)
        if not found and source[:1] in "@~#" and "/" in source:
            found = self._suffix(module, source.partition("/")[2])
        return found

    def _files(self, base: str) -> list[ir.Module]:
        paths = [f"{base}.py", f"{base}/__init__.py", f"{base}.ts", f"{base}/index.ts"]
        return [self.modules[p] for p in paths if p in self.modules]

    def _suffix(self, module: ir.Module, tail: str) -> list[ir.Module]:
        if not tail:
            return []
        found = []
        for candidate in self._stems.get(tail.rpartition("/")[2], []):
            base = candidate.path.rpartition(".")[0]
            base = base.removesuffix("/__init__").removesuffix("/index")
            if base == tail or base.endswith("/" + tail):
                found.append(candidate)
        return sorted(found, key=lambda m: -_common(module.path, m.path))

    # Types and methods

    def type_class(self, module: ir.Module, declared: str | None) -> ir.Class | None:
        """The project class of a declared type: Optional<Order> gives Order."""
        result = None
        for name in _WRAPPERS.findall(declared or ""):
            symbol = self.resolve(module, name.rpartition(".")[2])
            if symbol is None and "." in name:
                symbol = self.resolve(module, name.partition(".")[0])
                if isinstance(symbol, ir.Module):
                    symbol = self.resolve(symbol, name.rpartition(".")[2])
            if isinstance(symbol, ir.Class):
                result = symbol
                if re.match(rf"{re.escape(name)}\s*[\[<]", (declared or "").strip()):
                    return symbol  # Repository[Order] is a repository, not an order.
        return result

    def bases(self, cls: ir.Class) -> list[ir.Class]:
        found = [self.resolve(cls.module, n) for n in cls.base_names()]
        return [c for c in found if isinstance(c, ir.Class) and c is not cls]

    def ancestry(self, cls: ir.Class) -> list[ir.Class]:
        """The class, then its project superclasses, nearest first."""
        found: list[ir.Class] = []
        queue = [cls]
        while queue and len(found) < 50:
            current = queue.pop(0)
            if not any(current is c for c in found):
                found.append(current)
                queue += self.bases(current)
        return found

    def external_bases(self, cls: ir.Class) -> list[str]:
        """Names of superclasses that are not in the tree."""
        return [
            name
            for c in self.ancestry(cls)
            for name in c.base_names()
            if not isinstance(self.resolve(c.module, name), ir.Class)
        ]

    def subclasses(self, cls: ir.Class) -> list[ir.Class]:
        found: list[ir.Class] = []
        queue = [cls]
        while queue and len(found) < 200:
            for child in self._subclasses.get(id(queue.pop(0)), []):
                if not any(child is c for c in found):
                    found.append(child)
                    queue.append(child)
        return found

    def field(self, cls: ir.Class, name: str) -> ir.Field | None:
        return next((c.fields[name] for c in self.ancestry(cls) if name in c.fields), None)

    def method(self, cls: ir.Class, name: str, count: int) -> ir.Func | Ambiguous | None:
        """The method a call runs. A sole implementation of an interface is followed."""
        declared = None
        for owner in self.ancestry(cls):
            matching = self._overloads(owner, name, count)
            if len(matching) > 1:
                return Ambiguous(f"{owner.name}.{name}", tuple(matching))
            if matching:
                declared = matching[0]
                if declared.body is not None and cls.kind != "interface":
                    return declared
                break
        if declared is None and cls.kind != "interface":
            return None
        found = [
            m for sub in self.subclasses(cls) for m in self._overloads(sub, name, count) if m.body
        ]
        if len(found) > 1:
            return Ambiguous(f"{cls.name}.{name}", tuple(found))
        return found[0] if found else declared

    def _overloads(self, cls: ir.Class, name: str, count: int) -> list[ir.Func]:
        methods = cls.named(name)
        if self.language != "java":
            return methods[-1:]
        return [m for m in methods if len(m.params) == count]

    # Constants

    def strings(self, module: ir.Module, expr: ir.Expr | None, depth: int = 0) -> list[str] | None:
        """Constant string values of an expression, or None if any part is unknown."""
        if expr is None or depth > 8:
            return None
        match expr:
            case ir.Lit(value=str() as value):
                return [value]
            case ir.Binary(op="+"):
                left = self.strings(module, expr.left, depth + 1)
                right = self.strings(module, expr.right, depth + 1)
                if left and right and len(left) == len(right) == 1:
                    return [left[0] + right[0]]
                return None
            case ir.Other(kind=kind) if "array" in kind or kind in ("list", "tuple", "set"):
                parts = [self.strings(module, c, depth + 1) for c in expr.children]
                if any(p is None for p in parts):
                    return None
                return [value for p in parts if p for value in p]
            case ir.Name():
                if expr.id in module.variables:
                    return self.strings(module, module.variables[expr.id], depth + 1)
                for cls in module.classes.values():
                    if expr.id in cls.fields:
                        return self.strings(module, cls.fields[expr.id].value, depth + 1)
                found = module.imports.get(expr.id)
                if found is not None and self.language == "java" and found.name:
                    owner = self._imported(module, ir.Import(found.source, None), expr.id, 0)
                    return self._member(owner, expr.id, depth)
                place = self.variable(module, expr.id)
                if place is not None:
                    return self.strings(place[0], place[1], depth + 1)
            case ir.Attr():
                name = expr.name
                target_expr = expr.obj
                if name in ("name", "value", "toString", "id") and isinstance(target_expr, ir.Attr):
                    return self.strings(module, target_expr, depth + 1)
                if isinstance(target_expr, ir.Name):
                    place = self.variable(module, target_expr.id)
                    if place is not None and isinstance(place[1], ir.Dict):
                        # export const permissions = { readOrder: "order:read" }
                        entry = next((v for k, v in place[1].items if k == name), None)
                        return self.strings(place[0], entry, depth + 1)
                owner_name = ir.simple_name(target_expr)
                owner_symbol = self.resolve(module, owner_name) if owner_name else None
                return self._member(owner_symbol, name, depth)
            case ir.Call(func=ir.Attr(name="name" | "toString" | "value") as func, args=()):
                return self.strings(module, func.obj, depth + 1)
            case ir.Call(func=ir.Attr(name="of" | "asList"), args=args):
                return self.strings(module, ir.Other("array", args, expr.line), depth + 1)
            case ir.Call(func=ir.Name(id="String" | "str" | "list" | "set"), args=(only,)):
                return self.strings(module, only, depth + 1)
        return None

    def variable(self, module: ir.Module, name: str) -> tuple[ir.Module, ir.Expr] | None:
        """The module-level constant a name refers to, and the file that defines it."""
        if self.language == "java":
            return None
        key = (module.path, name)
        if key not in self._constants:
            self._constants[key] = self._variable(module, name, 0)
        return self._constants[key]

    def _variable(
        self, module: ir.Module, name: str, depth: int
    ) -> tuple[ir.Module, ir.Expr] | None:
        if name in module.variables:
            return module, module.variables[name]
        if depth > 5:
            return None
        found = module.imports.get(name)
        places = [(found.source, found.name)] if found is not None and found.name else []
        # export * from "./roles", as in an index.ts
        places += [(source, name) for source in module.star_imports] if found is None else []
        for source, wanted in places:
            for target in self.modules_for(module, source):
                place = self._variable(target, wanted, depth + 1) if target is not module else None
                if place is not None:
                    return place
        return None

    def _member(self, owner: Symbol | None, name: str, depth: int) -> list[str] | None:
        if isinstance(owner, ir.Module):
            value = owner.variables.get(name)
            return self.strings(owner, value, depth + 1) if value else None
        if not isinstance(owner, ir.Class) or name not in owner.fields:
            return None
        value = owner.fields[name].value
        if owner.kind == "enum":
            if isinstance(value, ir.Lit) and isinstance(value.value, str):
                return [value.value]
            return [name]
        found = self.strings(owner.module, value, depth + 1)
        if found is None and any("Enum" in b for b in owner.base_names()):
            return [name]
        return found


def _inside(path: str, folder: str) -> bool:
    return folder in ("", ".") or path.startswith(folder + "/")


def _aliases(tree: SourceTree) -> list[Alias]:
    """compilerOptions.paths of every tsconfig, nearest folder first."""
    found: list[Alias] = []
    for path in tree.files(".json"):
        if not re.match(r"(ts|js)config[\w.-]*\.json$", path.rpartition("/")[2]):
            continue
        try:
            text = tree.read(path).decode("utf-8", "replace")
            options = json.loads(_strict(text))["compilerOptions"]
            folder = posixpath.dirname(path)
            base = posixpath.normpath(posixpath.join(folder, options.get("baseUrl") or "."))
            for key, targets in options["paths"].items():
                before, star, after = key.partition("*")
                if not all(isinstance(t, str) for t in targets) or not (star or before):
                    continue
                found.append((base, before, after, tuple(targets)))
        except (UnsafePath, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            continue
    return sorted(found, key=lambda a: (-len(a[0]), -len(a[1])))


def _packages(tree: SourceTree) -> list[Alias]:
    """import from "@shop/common", where that is the name of a package in this repository."""
    found: list[Alias] = []
    for path in tree.files(".json"):
        folder, _, name = path.rpartition("/")
        if name != "package.json" or not folder:
            continue
        try:
            package = json.loads(tree.read(path).decode("utf-8", "replace")).get("name")
        except (UnsafePath, ValueError, AttributeError, RecursionError):
            continue
        if isinstance(package, str) and package:
            source = posixpath.join(folder, "src")
            found.append(("", package, "", (f"{source}/index", f"{folder}/index")))
            inside = (f"{source}/*", f"{folder}/*")
            found.append(("", f"{package}/", "", inside))
    return found


def _strict(text: str) -> str:
    """tsconfig files allow comments and trailing commas."""
    tokens = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/|,(?=\s*[}\]])', re.S)
    return tokens.sub(lambda m: m[0] if m[0].startswith('"') else "", text)


def load(tree: SourceTree, language: str, parser: SourceParser) -> Project:
    modules: dict[str, ir.Module] = {}
    partial: list[tuple[str, tuple[LineRange, ...]]] = []
    unread: list[Skipped] = []
    for path in tree.files(LANGUAGES[language]):
        if is_test(path):
            continue
        try:
            parsed = parser.parse(tree.read(path), language)
            modules[path] = _LOWER[language](path, parsed)
        except UnsafePath as refused:
            unread.append(Skipped(path, str(refused)))
            continue
        except ParserLimit:
            unread.append(Skipped(path, "parser_limit_reached"))
            continue
        except RecursionError:
            unread.append(Skipped(path, "nesting_too_deep"))
            continue
        if parsed.errors:
            partial.append((path, parsed.errors))
    aliases = [*_aliases(tree), *_packages(tree)] if language == "typescript" else []
    return Project(language, modules, partial, unread, aliases)


def is_test(path: str) -> bool:
    parts = path.split("/")
    return bool(_TEST_DIRS.intersection(parts[:-1])) or bool(_TEST_FILES.search(parts[-1]))


def nearest(path: str, candidates: Sequence[ir.Class]) -> ir.Class | None:
    """Of same-named classes in a multi-module tree, the one closest to the user."""
    return max(candidates, key=lambda c: _common(path, c.module.path), default=None)


def _common(left: str, right: str) -> int:
    count = 0
    for a, b in zip(left.split("/"), right.split("/"), strict=False):
        if a != b:
            break
        count += 1
    return count


def _stem(path: str) -> str:
    base = path.rpartition(".")[0]
    name = base.rpartition("/")[2]
    if name in ("__init__", "index"):
        return posixpath.dirname(base).rpartition("/")[2]
    return name
