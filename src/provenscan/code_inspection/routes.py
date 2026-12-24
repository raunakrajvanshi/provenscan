"""Which pages of the product a line of code belongs to. The code is parsed, never run.

This works by name: a page uses a function if that name appears in the page's code, or in code that
the page uses. It can name a page too many, so a lead only says where to look.
"""

import ast
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from provenscan.code_inspection.snapshot import Snapshot

_VERBS = ("get", "post", "put", "patch", "delete")
_COMMON = {"get", "read", "add", "all", "one", "run", "main", "items", "keys", "update", "pop"}
"""Too ordinary to say which function is meant."""
_Function = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True)
class _Part:
    """A function, or an assignment that others use by name."""

    file: str
    name: str
    first: int
    last: int
    uses: frozenset[str] = field(repr=False)
    endpoints: tuple[str, ...] = ()
    within: tuple[int, int] | None = None
    """For a name inside a function: the lines where that name means this."""

    def seen_from(self, other: "_Part") -> bool:
        if self.within is None:
            return True
        first, last = self.within
        return self.file == other.file and first <= other.first and other.last <= last


def _text(node: ast.AST | None, known: dict[str, str]) -> str | None:
    """The value of a path that is written down, also if it's joined from known parts."""
    match node:
        case ast.Constant(value=str(text)):
            return text
        case ast.Name(id=name):
            return known.get(name)
        case ast.BinOp(left=left, op=ast.Add(), right=right):
            parts = [_text(left, known), _text(right, known)]
        case ast.JoinedStr(values=values):
            parts = [_text(v.value if isinstance(v, ast.FormattedValue) else v, known)
                     for v in values]  # fmt: skip
        case _:
            return None
    return None if None in parts else "".join(part or "" for part in parts)


def _known(tree: ast.Module) -> dict[str, str]:
    """Names that are given one text, once."""
    found: dict[str, str] = {}
    twice: set[str] = set()
    nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and len(n.targets) == 1]
    for node in sorted(nodes, key=lambda n: n.lineno):
        if isinstance(target := node.targets[0], ast.Name):
            if target.id in found:
                twice.add(target.id)
            text = _text(node.value, found)
            if text is None and isinstance(node.value, ast.Call):  # APIRouter(prefix="/notes")
                given = {k.arg: _text(k.value, found) for k in node.value.keywords}
                text = given.get("prefix") or given.get("url_prefix")
            if text is not None:
                found[target.id] = text
    return {name: text for name, text in found.items() if name not in twice}


def _endpoints(function: _Function, known: dict[str, str]) -> Iterator[str]:
    for one in function.decorator_list:
        if not (isinstance(one, ast.Call) and isinstance(one.func, ast.Attribute)):
            continue
        given = {k.arg: k.value for k in one.keywords}
        path = _text(one.args[0] if one.args else given.get("path"), known)
        verb = one.func.attr
        if path is None or verb not in (*_VERBS, "route", "api_route"):
            continue
        router = one.func.value.id if isinstance(one.func.value, ast.Name) else ""
        path = known.get(router, "") + path
        verbs = [verb]
        if verb not in _VERBS:
            names = getattr(given.get("methods"), "elts", [])
            verbs = [text for item in names if (text := _text(item, known))] or ["get"]
        yield from (f"{v.upper()} {path}" for v in verbs)


def _uses(nodes: Iterable[ast.AST]) -> frozenset[str]:
    found: set[str] = set()
    for node in (inner for one in nodes for inner in ast.walk(one)):
        if isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
    return frozenset(found)


def _parts(name: str, tree: ast.Module) -> Iterator[_Part]:
    known = _known(tree)

    def look(parent: ast.AST, within: tuple[int, int] | None) -> Iterator[_Part]:
        for node in ast.iter_child_nodes(parent):
            first, last = getattr(node, "lineno", 0), getattr(node, "end_lineno", 0)
            if isinstance(node, _Function):
                start = min([first, *(d.lineno for d in node.decorator_list)])
                yield _Part(name, node.name, start, last,
                            _uses([*node.body, *node.decorator_list, node.args]),
                            tuple(_endpoints(node, known)), within)  # fmt: skip
                yield from look(node, (start, last))
                continue
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        yield _Part(name, target.id, first, last, _uses([node.value]), (), within)
                    elif isinstance(target, ast.Attribute):  # such as self.key
                        yield _Part(name, target.attr, first, last, _uses([node.value]))
            # What a class holds is used through its objects, from anywhere.
            yield from look(node, None if isinstance(node, ast.ClassDef) else within)

    yield from look(tree, None)


class Pages:
    """Every page of the product that the approved code shows."""

    def __init__(self, snapshot: Snapshot) -> None:
        self._parts: list[_Part] = []
        for name in sorted(n for n in snapshot.files if n.endswith(".py")):
            try:
                self._parts += _parts(name, ast.parse(snapshot.read(name)))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue  # the scanner says which files it couldn't read
        self._named: dict[str, list[_Part]] = defaultdict(list)
        for part in self._parts:
            if part.name not in _COMMON:
                self._named[part.name].append(part)
        self._reach = {id(p): self._reached(p) for p in self._parts if p.endpoints}

    def _reached(self, page: _Part) -> set[int]:
        """Everything that this page uses. It never goes on into another page."""
        found, waiting = {id(page)}, [page]
        while waiting:
            user = waiting.pop()
            for name in user.uses:
                for part in self._named.get(name, ()):
                    if id(part) not in found and not part.endpoints and part.seen_from(user):
                        found.add(id(part))
                        waiting.append(part)
        return found

    def at(self, file: str, line: int) -> tuple[str, ...]:
        """The pages that use this line, or nothing if that can't be seen."""
        around = [p for p in self._parts if p.file == file and p.first <= line <= p.last]
        # The smallest part comes first. The function around all pages belongs to none of them.
        for part in sorted(around, key=lambda p: p.last - p.first):
            if part.endpoints:
                return part.endpoints
            pages = [p for p in self._parts if p.endpoints and id(part) in self._reach[id(p)]]
            if pages:
                return tuple(sorted({one for page in pages for one in page.endpoints}))
        return ()

    @property
    def endpoints(self) -> tuple[str, ...]:
        return tuple(sorted({one for part in self._parts for one in part.endpoints}))
