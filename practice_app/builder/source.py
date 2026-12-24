"""The code of one variant, as its developers would have it: only its own loopholes, and no hints.

The practice app has every loophole in its code and switches them on with a file. Reading that code
would give all the answers away. So the switches are worked out here, and only the branch that this
variant runs is kept. Comments, explanations and names that speak of loopholes are left out.
The result is only read, never run. The files that set the app up are short stand-ins.
"""

import ast
import copy
import inspect
import re
import subprocess
from pathlib import Path
from typing import Any

from practice_app.app import seed
from practice_app.app.flaws import FlawSet
from practice_app.app.naming import FIELDS, Naming

APP = Path(__file__).resolve().parents[1] / "app"
FOLDER = "src/clinic"
KEPT = {"lab.py": "backend.py", "permissions.py": "permissions.py", "verifiers.py": "verifiers.py",
        **{f"routes/{name}.py": f"routes/{name}.py"
           for name in ("accounts", "clinical", "lookups", "services")}}  # fmt: skip
_NAMES = {"Lab": "Backend", "lab": "backend", "raw": "query", "WEAK_SECRET": "DEVICE_SECRET",
          "Naming": "Fields", "read_items": "read"}  # fmt: skip
_MODULES = {"lab": "backend", "naming": "fields", "seed": "passwords"}
_HINTS = re.compile(r"(?i)planted|loophole|flaw|is_on|weak|practice|(?:RBAC|SQLI|JWT)-\d")
_STAND_INS = {
    "requirements.txt": "cryptography\nfastapi\nhttpx\npsycopg[binary]\npyjwt\nuvicorn\n",
    "README.md": "# Clinic records\n\nThe API of our clinic records.\n",
    f"{FOLDER}/__init__.py": "",
    f"{FOLDER}/routes/__init__.py": "",
    f"{FOLDER}/settings.py": """import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    dsn: str
    kiosk_ttl: int = 300

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(os.environ["DATABASE_URL"], int(os.environ.get("KIOSK_TTL", "300")))
""",
    f"{FOLDER}/db.py": """from collections.abc import Generator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row

Connection = psycopg.Connection[dict[str, Any]]


@contextmanager
def connect(dsn: str) -> Generator[Connection]:
    with Connection.connect(dsn, row_factory=dict_row, connect_timeout=5) as conn:
        yield conn
""",
    f"{FOLDER}/main.py": """import uvicorn
from fastapi import FastAPI

from clinic.backend import Backend
from clinic.routes import accounts, clinical, lookups, services
from clinic.settings import Settings


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="Clinic records API", version="1.0.0")
    backend = Backend(settings)
    for module in (accounts, lookups, clinical, services):
        module.add(app, backend)
    return app


if __name__ == "__main__":
    uvicorn.run(create_app(Settings.from_env()), host="127.0.0.1", port=8080)
""",
}


class _Resolve(ast.NodeTransformer):
    """Put in what this variant's switches and names are, and drop what can't run."""

    def __init__(self, flaws: FlawSet) -> None:
        self._flaws, self._names = flaws, Naming(flaws.seed)
        self._known: dict[str, bool] = {}

    def visit_Call(self, node: ast.Call) -> ast.AST:
        self.generic_visit(node)
        node.args = [a for a in node.args if not ast.unparse(a).endswith("settings.flaws")]
        match node:
            case ast.Call(func=ast.Attribute(attr="is_on"), args=[ast.Constant(value=str(entry))]):
                return ast.Constant(self._flaws.is_on(entry))
            case ast.Call(
                func=ast.Attribute(value=ast.Name(id="n"), attr="path" | "tag" | "field" as what),
                args=[ast.Constant(value=str(key))],
            ):
                return ast.Constant(getattr(self._names, what)(key))
            case ast.Call(func=ast.Name(id="Naming")):
                node.args = []
                return node
            case _:
                return node

    def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
        self.generic_visit(node)
        match node:
            case ast.BinOp(
                ast.Constant(value=str(left)), ast.Add(), ast.Constant(value=str(right))
            ):
                return ast.Constant(left + right)
            case _:
                return node

    def visit_Assign(self, node: ast.Assign) -> ast.AST | None:
        self.generic_visit(node)
        match node:
            case ast.Assign(targets=[ast.Name(id=name)], value=ast.Constant(value=bool(on))):
                self._known[name] = on
                return None
            case ast.Assign(targets=[ast.Attribute(attr="_flaws")]):
                return None
            case _:
                return node

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if isinstance(node.ctx, ast.Load) and node.id in self._known:
            return ast.Constant(self._known[node.id])
        return node

    def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
        self.generic_visit(node)
        match node:
            case ast.UnaryOp(op=ast.Not(), operand=ast.Constant(value=bool(on))):
                return ast.Constant(not on)
            case _:
                return node

    def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
        self.generic_visit(node)
        settles = isinstance(node.op, ast.Or)  # True settles an `or`, and False an `and`
        left: list[ast.expr] = []
        for value in node.values:
            if not isinstance(value, ast.Constant) or not isinstance(value.value, bool):
                left.append(value)
            elif value.value == settles:
                return ast.Constant(settles)
        if not left:
            return ast.Constant(not settles)
        return left[0] if len(left) == 1 else ast.BoolOp(node.op, left)

    def _branch(self, node: Any) -> Any:  # noqa: ANN401
        self.generic_visit(node)
        if isinstance(node.test, ast.Constant):
            return node.body if node.test.value else node.orelse
        return node

    visit_If = visit_IfExp = _branch

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST | None:
        if node.name == "is_on":
            return None
        node.args.args = [a for a in node.args.args if a.arg != "flaws"]
        outside, self._known = self._known, {}
        self.generic_visit(node)
        self._known = outside
        return node


class _Fill(ast.NodeTransformer):
    """Put expressions in the place of names."""

    def __init__(self, values: dict[str, ast.expr]) -> None:
        self._values = values

    def visit_Name(self, node: ast.Name) -> ast.AST:
        value = copy.deepcopy(self._values.get(node.id, node))
        if isinstance(value, ast.Name):
            value.ctx = node.ctx  # a name can be read here, or given a value
        return value


def _write_out_routes(tree: ast.Module) -> None:
    """Write the loop over the services as one route each, as most products have them."""
    from practice_app.app.routes.services import SUMMARIES

    add = next(n for n in tree.body if isinstance(n, ast.FunctionDef))
    route = next(n for n in add.body if isinstance(n, ast.FunctionDef))
    add.body = [n for n in add.body if n is not route and not isinstance(n, ast.For)]
    for kind, summary in SUMMARIES.items():
        filled = _Fill({
            "kind": ast.Constant(kind), "summary": ast.Constant(summary),
            "verify": ast.parse(f"lab.tokens.{kind}", mode="eval").body,
            "signed_in": ast.Name(f"signed_in_{kind}"),
        }).visit(copy.deepcopy(route))  # fmt: skip
        _, signed_in, read, call = filled.body
        read.name = f"read_{kind}"
        read.decorator_list = [call.value.func]
        add.body += [signed_in, read]


class _Tidy(ast.NodeTransformer):
    """No explanations, nothing after a return, and nothing that nobody uses."""

    def __init__(self, used: set[str], used_here: set[str]) -> None:
        self._used, self._used_here = used, used_here

    def generic_visit(self, node: ast.AST) -> ast.AST:
        super().generic_visit(node)
        body: Any = getattr(node, "body", None)
        if isinstance(body, list):
            kept: list[ast.stmt] = []
            for one in body:  # pyright: ignore[reportUnknownVariableType]
                if isinstance(one, ast.Expr) and isinstance(one.value, ast.Constant):
                    continue
                kept.append(one)  # pyright: ignore[reportUnknownArgumentType]
                if isinstance(one, ast.Return | ast.Raise):
                    break
            node.body = kept or [ast.Pass()]  # pyright: ignore[reportAttributeAccessIssue]
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST | None:
        needed = node.name in self._used or node.name == "add" or node.name.startswith("__")
        return self.generic_visit(node) if needed or node.decorator_list else None

    def visit_Assign(self, node: ast.Assign) -> ast.AST | None:
        match node.targets:
            case [ast.Name(id=name)] if name not in self._used:
                return None
            case _:
                return node

    def visit_ImportFrom(self, node: ast.ImportFrom | ast.Import) -> ast.AST | None:
        here = self._used_here
        node.names = [a for a in node.names if (a.asname or a.name).split(".")[0] in here]
        return node if node.names else None

    visit_Import = visit_ImportFrom


class _Rename(ast.NodeTransformer):
    def visit_Name(self, node: ast.Name) -> ast.AST:
        node.id = _NAMES.get(node.id, node.id)
        return node

    def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
        self.generic_visit(node)
        node.attr = _NAMES.get(node.attr, node.attr)
        return node

    def visit_arg(self, node: ast.arg) -> ast.AST:
        self.generic_visit(node)
        node.arg = _NAMES.get(node.arg, node.arg)
        return node

    def _definition(self, node: Any) -> ast.AST:  # noqa: ANN401
        self.generic_visit(node)
        node.name = _NAMES.get(node.name, node.name)
        return node

    visit_FunctionDef = visit_ClassDef = visit_alias = _definition

    def visit_ImportFrom(self, node: ast.ImportFrom) -> ast.AST:
        self.generic_visit(node)
        if node.module and node.module.startswith("practice_app.app"):
            words = node.module.split(".")[2:]
            node.module = ".".join(["clinic", *(_MODULES.get(w, w) for w in words)])
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str):
            node.value = node.value.replace("practice.test", "clinic.test")
        return node


def _used(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
    return found


def _fields(names: Naming) -> str:
    """The module that gives fields the names this product shows."""
    shown = {key: names.field(key) for key in FIELDS}
    methods = [inspect.getsource(f) for f in (Naming.field, Naming.show, Naming.read, Naming.model)]
    return (
        "from typing import Any, cast\n\nfrom pydantic import BaseModel, create_model\n\n"
        f"SHOWN = {shown!r}\n\n\nclass Naming:\n    def __init__(self) -> None:\n"
        "        self._fields = SHOWN\n\n" + "\n".join(methods)
    )


def source(flaws: FlawSet) -> dict[str, str]:
    """Path in the repository -> text."""
    names = Naming(flaws.seed)
    trees: dict[str, ast.Module] = {}
    for old, new in KEPT.items():
        tree = ast.parse((APP / old).read_text())
        if old == "routes/services.py":
            _write_out_routes(tree)
        trees[new] = _Resolve(flaws).visit(tree)
    trees["fields.py"] = ast.parse(_fields(names))
    trees["passwords.py"] = ast.parse("import hashlib\n\n" + inspect.getsource(seed.hash_password))
    while True:  # removing one function can make another one unused
        before = [ast.dump(tree) for tree in trees.values()]
        everywhere = set[str]().union(*map(_used, trees.values()))
        for tree in trees.values():
            _Tidy(everywhere, _used(tree)).visit(tree)
        if before == [ast.dump(tree) for tree in trees.values()]:
            break
    files = dict(_STAND_INS)
    for name, tree in trees.items():
        text = ast.unparse(ast.fix_missing_locations(_Rename().visit(tree))) + "\n"
        if hint := _HINTS.search(text):
            raise ValueError(f"{name} would give something away: {hint.group()}")
        files[f"{FOLDER}/{name}"] = text
    return files


def make_repository(flaws: FlawSet, folder: Path, extra: dict[str, str] | None = None) -> str:
    """Write the code into a new git repository, and return the ID of its only commit."""
    for name, text in {**source(flaws), **(extra or {})}.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def git(*words: str) -> str:
        who = ("-c", "user.name=Clinic", "-c", "user.email=dev@clinic.test")
        plain = ("-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null")
        return subprocess.run(
            ["git", *who, *plain, *words], cwd=folder, check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q", "-b", "main")
    git("add", "-A", "-f")
    git("commit", "-q", "-m", "The API")
    return git("rev-parse", "HEAD")
