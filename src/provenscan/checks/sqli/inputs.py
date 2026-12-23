"""Every place where the product takes a value, and which of the tests fit it."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Literal, cast
from urllib.parse import parse_qsl

from provenscan.checks.rbac.api import Route
from provenscan.checks.rbac.table import Access
from provenscan.checks.shared import as_dict

Location = Literal["path", "query", "header", "cookie", "body"]
Kind = Literal["text", "sort", "number", "shape", "login", "stored"]
_READS = ("GET", "HEAD")
_SORT = re.compile(r"(?:^|_)(?:sort|order|orderby|direction|dir|column|col)(?:_|$)", re.IGNORECASE)
_SHAPE = re.compile(
    r"(?:^|_)(?:page|limit|offset|size|count|per|top|skip|id|ids|filter|group|groupby)(?:_|$)",
    re.IGNORECASE,
)
_PASSWORD = re.compile(r"pass(?:word|wd|code|phrase)?$|^pwd$", re.IGNORECASE)
_NAME = re.compile(r"user|login|email|name|account", re.IGNORECASE)
# These belong to the web itself, so a value that is seen in them isn't an input of the product.
_ORDINARY = {"accept", "content-type", "content-length", "user-agent", "host", "authorization"}


@dataclass(frozen=True)
class InputField:
    route: Route
    location: Location
    name: str
    type: str = "string"
    sample: str = ""
    """An ordinary value from the API document or the owner's records, if there is one."""
    observed: bool = False
    """Seen in a request, but missing from the API document."""

    def __str__(self) -> str:
        seen = ", seen in a request" if self.observed else ""
        return f"{self.route.endpoint} {self.location} {self.name}{seen}"

    @property
    def words(self) -> str:
        """`sortBy` and `sort-by` both read as `sort_by`."""
        return re.sub(r"(?<=[a-z])(?=[A-Z])", "_", self.name).replace("-", "_").lower()

    @property
    def kind(self) -> Kind:
        """Sort fields, numbers and IDs aren't written between quotes, so they need other tests."""
        if self.location == "body":
            return "stored"
        if _SORT.search(self.words):
            return "sort"
        if self.type in ("integer", "number"):
            return "number"
        if self.location == "path" or _SHAPE.search(self.words):
            return "shape"
        return "text"

    @property
    def why_not(self) -> str:
        """Why code won't test this one, or an empty string."""
        if self.route.method not in _READS:
            return "its request can change data"
        if self.location == "cookie":
            return "a cookie can't be sent together with a test account"
        if self.type in ("boolean", "array", "object"):
            return f"code can't test a value of the type {self.type}"
        if len(self.route.params) > 1:
            return "its path needs more than one value"
        return ""


@dataclass(frozen=True)
class LoginForm:
    route: Route
    name: str
    password: str


def _schema_sample(schema: dict[str, Any]) -> str:
    enum = cast(list[object], schema.get("enum") or [])
    options: list[object] = [schema.get("default"), schema.get("example"), *enum]
    found = [one for one in options if isinstance(one, str | int) and not isinstance(one, bool)]
    return str(found[0]) if found else ""


def _type(schema: dict[str, Any]) -> str:
    options = [schema, *map(as_dict, schema.get("anyOf", []))]
    return next((str(o["type"]) for o in options if o.get("type", "null") != "null"), "string")


def _known_id(route: Route, access: Access) -> str:
    return next((str(r.id) for r in access.records if r.resource == route.resource), "")


def _field(route: Route, raw: dict[str, Any], access: Access) -> InputField | None:
    location, name, schema = raw.get("in"), str(raw.get("name", "")), as_dict(raw.get("schema"))
    if location not in ("path", "query", "header", "cookie") or not name:
        return None
    sample = str(raw.get("example") or "") or _schema_sample(schema)
    if location == "path" and not sample:
        sample = _known_id(route, access)
    return InputField(route, location, name, _type(schema), sample)


def read_inputs(
    document: dict[str, Any], routes: Sequence[Route], access: Access
) -> list[InputField]:
    """From the API document. `observe` adds what it leaves out."""
    paths, found = as_dict(document.get("paths")), list[InputField]()
    for route in routes:
        item = as_dict(paths.get(route.path))
        operation = as_dict(item.get(route.method.lower()))
        for raw in (*item.get("parameters", []), *operation.get("parameters", [])):
            if field := _field(route, as_dict(raw), access):
                found.append(field)
        named = {field.name for field in found if field.route is route}
        found += [InputField(route, "path", name, sample=_known_id(route, access))
                  for name in route.params if name not in named]  # fmt: skip
        found += [InputField(route, "body", name, kind) for name, kind in route.body.items()]
    return found


def observe(
    known: Sequence[InputField], routes: Sequence[Route], method: str, path: str,
    query: Mapping[str, str], headers: Mapping[str, str],
) -> list[InputField]:  # fmt: skip
    """Inputs in a real request that the API document doesn't mention."""
    plain, _, tail = path.partition("?")
    route = next((r for r in routes if r.method == method and _fits(r.path, plain)), None)
    route = route or Route(method, plain)
    values = {("query", n): v for n, v in (dict(parse_qsl(tail)) | dict(query)).items()} | {
        ("header", n): v for n, v in headers.items() if n.lower() not in _ORDINARY
    }
    have = {(f.route.endpoint, f.location, f.name.lower()) for f in known}
    return [
        InputField(route, "query" if where == "query" else "header", name, "string", value, True)
        for (where, name), value in values.items()
        if (route.endpoint, where, name.lower()) not in have
    ]


def _fits(template: str, path: str) -> bool:
    pattern = "".join(
        "[^/]+" if part.startswith("{") else re.escape(part)
        for part in re.split(r"(\{[^{}]+\})", template)
    )
    return bool(re.fullmatch(pattern, path))


def login_forms(routes: Sequence[Route]) -> list[LoginForm]:
    """Every route that takes a name and a password, not only the best known one."""
    found: list[LoginForm] = []
    for route in routes:
        passwords = [name for name in route.body if _PASSWORD.search(name)]
        names = [name for name in route.body if _NAME.search(name) and name not in passwords]
        if route.method == "POST" and len(passwords) == 1 and names and len(route.body) == 2:
            found.append(LoginForm(route, names[0], passwords[0]))
    return found


def with_sample(field: InputField, value: str | None) -> InputField:
    return replace(field, sample=value) if value else field
