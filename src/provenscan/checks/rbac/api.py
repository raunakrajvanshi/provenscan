"""Which rule belongs to which API route. Code places what's clear, and the AI may add others."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, cast

from provenscan.checks.rbac.table import Access

_ACTIONS = {"get": "read", "post": "create", "put": "update", "patch": "update", "delete": "delete"}


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    summary: str = ""
    resource: str = ""
    """Empty if nobody has said which resource this route is about."""
    action: str = ""
    params: tuple[str, ...] = ()
    """Names in the path, such as `item_id`."""
    query: Mapping[str, str] = field(default_factory=dict[str, str])
    """Required query values and their types."""
    body: Mapping[str, str] = field(default_factory=dict[str, str])
    """Fields of the JSON body and their types."""
    confirmed: bool = True
    """False if the AI chose the rule. Then a finding can't count as proven."""

    @property
    def endpoint(self) -> str:
        return f"{self.method} {self.path}"

    @property
    def is_item(self) -> bool:
        return len(self.params) == 1


def _plain(name: str) -> str:
    return name.lower().replace("-", "_")


def _dict(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _type(schema: dict[str, Any]) -> str:
    options = [schema, *(_dict(one) for one in schema.get("anyOf", []))]
    return next((str(one["type"]) for one in options if one.get("type", "null") != "null"), "")


def _body(operation: dict[str, Any], document: dict[str, Any]) -> dict[str, str]:
    content = _dict(_dict(operation.get("requestBody")).get("content"))
    schema = _dict(_dict(content.get("application/json")).get("schema"))
    if name := str(schema.get("$ref", "")).removeprefix("#/components/schemas/"):
        schema = _dict(_dict(_dict(document.get("components")).get("schemas")).get(name))
    return {name: _type(_dict(one)) for name, one in _dict(schema.get("properties")).items()}


def _action(method: str, path: str, known: set[str]) -> str:
    """The table's word for this method. `PUT .../role` prefers `update_role` over `update`."""
    verb = _ACTIONS[method]
    special = f"{verb}_{_plain(path.rsplit('/', 1)[-1])}"
    if special in known or verb in known:
        return special if special in known else verb
    longer = [action for action in known if action.startswith(f"{verb}_")]
    return longer[0] if len(longer) == 1 else verb


def read_api(document: dict[str, Any], access: Access) -> list[Route]:
    """Every route of the API document, including those that no screen shows."""
    known = {_plain(resource): resource for resource in access.resources}
    routes: list[Route] = []
    for path, item in _dict(document.get("paths")).items():
        for method, raw in _dict(item).items():
            if method not in _ACTIONS:
                continue
            operation = _dict(raw)
            words = [*map(str, operation.get("tags", [])), *path.split("/")]
            resource = next((known[_plain(word)] for word in words if _plain(word) in known), "")
            action = _action(method, path, access.resources.get(resource, set()))
            routes.append(Route(
                method=method.upper(), path=path, summary=str(operation.get("summary", "")),
                resource=resource, action=action,
                params=tuple(re.findall(r"\{([^{}]+)\}", path)),
                query={
                    str(one["name"]): _type(_dict(one.get("schema")))
                    for one in map(_dict, operation.get("parameters", []))
                    if one.get("in") == "query" and one.get("required")
                },
                body=_body(operation, document),
            ))  # fmt: skip
    return routes
