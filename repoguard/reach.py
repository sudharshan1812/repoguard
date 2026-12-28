"""Decide whether a project's own code can reach a vulnerable function.

Names are matched without type information, so the call graph has extra edges rather than missing ones.
Anything the syntax tree cannot settle becomes "unknown", never "unreachable".
"""
import ast
import sys
from dataclasses import dataclass, field

REACHABLE, UNKNOWN, UNREACHABLE = "reachable", "unknown", "unreachable"
DYNAMIC = {"eval", "exec", "globals", "locals", "vars", "__import__", "importlib.import_module", "runpy.run_path", "runpy.run_module",
           "pkgutil.resolve_name", "pydoc.locate"}


@dataclass
class Scope:
    """A function, or the top level of a module."""
    path: str
    name: str | None
    root: bool
    names: set = field(default_factory=set)
    uses: list = field(default_factory=list)  # (dotted name, line)


class Module(ast.NodeVisitor):
    def __init__(self, path, tree, library):
        self.path, self.library = path, library
        self.aliases, self.imported, self.stars = {}, set(), set()
        self.escapes, self.dynamic = [], []
        self.scopes = [Scope(path, None, True)]
        self.stack = [self.scopes[0]]
        self.classes = []
        # Imports first: a function may use a name that is imported further down.
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.imported.add(a.name)
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom):
                source = self.absolute(node)
                if not node.level:
                    self.imported.add(source)
                for a in node.names:
                    if a.name == "*":
                        self.stars.add(source)
                    else:
                        self.aliases[a.asname or a.name] = f"{source}.{a.name}"
        self.visit(tree)

    def absolute(self, node):
        """The full name of the module that `from … import` reads."""
        if not node.level:
            return node.module
        folder = self.path.split("/")[:-node.level]
        return ".".join([*folder, *filter(None, [node.module])])

    def dotted(self, node):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        return ".".join([self.aliases.get(node.id, node.id), *reversed(parts)])

    def visit_FunctionDef(self, node):
        for outer in [*node.decorator_list, *node.args.defaults, *filter(None, node.args.kw_defaults)]:
            self.visit(outer)
        root = (
            bool(node.decorator_list)
            or node.name.startswith("__")
            or bool(self.classes and self.classes[-1])  # may override a method its base class calls
            or (self.library and not node.name.startswith("_"))
        )
        scope = Scope(self.path, node.name, root)
        self.scopes.append(scope)
        self.stack.append(scope)
        for child in node.body:
            self.visit(child)
        self.stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.classes.append(bool(node.bases))
        self.generic_visit(node)
        self.classes.pop()

    def visit_ImportFrom(self, node):
        self.stack[-1].names.update(a.name for a in node.names)

    def visit_Attribute(self, node):
        scope = self.stack[-1]
        scope.names.add(node.attr)
        name = self.dotted(node)
        if name is None:
            self.generic_visit(node)
            return
        scope.uses.append((name, node.lineno))
        self.check_dynamic(name, node.lineno)
        if node.attr in ("__dict__", "__getattribute__"):
            self.escapes.append((name.rpartition(".")[0], node.lineno))
        while isinstance(node, ast.Attribute):
            node = node.value
        scope.names.add(node.id)

    def visit_Name(self, node):
        scope = self.stack[-1]
        scope.names.add(node.id)
        name = self.aliases.get(node.id)
        self.check_dynamic(name or node.id, node.lineno)
        if name:
            scope.uses.append((name, node.lineno))
            # A bare module name is being passed around, so its functions can be reached some other way.
            self.escapes.append((name, node.lineno))

    def visit_Constant(self, node):
        if isinstance(node.value, str) and node.value.isidentifier():
            self.stack[-1].names.add(node.value)

    def check_dynamic(self, name, line):
        """Naming one of these is enough. It may be called later under another name."""
        name = name.removeprefix("builtins.").removeprefix("__builtins__.")
        if name in DYNAMIC or name.startswith("sys.modules"):
            self.dynamic.append((name, line))


class Project:
    def __init__(self, files, library=False):
        self.modules, self.broken = [], []
        self.own = {}  # every name a file can be imported by, whatever folder the project runs from
        for path, source in files.items():
            try:
                self.modules.append(Module(path, ast.parse(source), library))
            except (SyntaxError, ValueError, RecursionError):
                self.broken.append(path)
        for m in self.modules:
            parts = m.path.removesuffix(".py").removesuffix("/__init__").split("/")
            for i in range(len(parts)):
                self.own.setdefault(".".join(parts[i:]), m)
        for m in self.modules:
            for s in m.scopes:
                s.uses = [(self.resolve(name), line) for name, line in s.uses]
            m.escapes = [(self.resolve(name), line) for name, line in m.escapes]
        scopes = [s for m in self.modules for s in m.scopes]
        by_name = {}
        for s in scopes:
            by_name.setdefault(s.name, []).append(s)
        todo = [s for s in scopes if s.root]
        self.live = {id(s) for s in todo}
        self.caller = {}
        for scope in todo:  # grows while looping, so the first path found is a shortest one
            for name in sorted(scope.names):
                for s in by_name.get(name, []):
                    if id(s) not in self.live:
                        self.live.add(id(s))
                        self.caller[id(s)] = scope
                        todo.append(s)

    def resolve(self, name):
        """Follow a name through the project's own files: compat.yaml.load becomes yaml.load."""
        for _ in range(10):  # files can import from each other in a circle
            parts = name.split(".")
            for i in range(len(parts) - 1, 0, -1):
                owner = self.own.get(".".join(parts[:i]))
                target = owner and owner.aliases.get(parts[i])
                if target:
                    break
            else:
                return name
            name = ".".join([target, *parts[i + 1:]])
        return name

    def outside(self):
        """Top-level names of imported modules that are neither Python's own nor part of the project."""
        names = {i.split(".")[0] for m in self.modules for i in m.imported}
        return {n for n in names if n not in sys.stdlib_module_names and n not in self.own
                and not any(o.startswith(n + ".") for o in self.own)}

    def path_to(self, scope, name):
        """The chain of calls from code that runs to the vulnerable function."""
        steps = [name]
        while scope:
            steps.append(f"{scope.name}()" if scope.name else scope.path)
            if scope.name and id(scope) not in self.caller:
                steps.append(scope.path)
            scope = self.caller.get(id(scope))
        return steps[::-1]

    def verdict(self, module, symbols, executed=None):
        """Return (verdict, evidence, call path). `executed` maps a path to the lines a test run covered."""
        verdict, evidence, hit = self._decide(module, symbols, executed)
        return verdict, evidence, self.path_to(*hit) if hit else []

    def _decide(self, module, symbols, executed):
        def inside(name, parent):
            return name == parent or name.startswith(parent + ".")

        hits = [(s, line, name) for m in self.modules for s in m.scopes for name, line in s.uses
                if any(inside(name, sym) for sym in symbols)]
        for s, line, name in hits:
            if line in (executed or {}).get(s.path, ()):
                return REACHABLE, f"{s.path}:{line} uses {name}, and your tests ran that line", (s, name)
        for s, line, name in hits:
            if id(s) in self.live:
                return REACHABLE, f"{s.path}:{line} uses {name}", (s, name)

        if self.broken:
            return UNKNOWN, f"{self.broken[0]} could not be parsed", None
        for m in self.modules:
            for star in m.stars:
                owner = self.own.get(star)
                if inside(star, module) or (owner and (owner.stars or any(inside(a, module) for a in owner.aliases.values()))):
                    return UNKNOWN, f"{m.path} imports everything from {star}", None
            for name, line in m.escapes:
                # Only a parent of a vulnerable function can lead to it.
                if any(inside(sym, name) for sym in symbols):
                    return UNKNOWN, f"{m.path}:{line} passes {name} around as a value", None
            for name, line in m.dynamic:
                return UNKNOWN, f"{m.path}:{line} uses {name}, which can reach any code", None
        if hits:
            s, line, name = hits[0]
            return UNREACHABLE, f"{s.path}:{line} uses {name} inside {s.name}(), which nothing calls", None
        if any(inside(i, module) for m in self.modules for i in m.imported):
            rest = "nothing uses it" if module in symbols else f"not {' or '.join(symbols)}"
            return UNREACHABLE, f"{module} is imported, but {rest}", None
        return UNKNOWN, f"{module} is never imported here, but another dependency may use it", None
