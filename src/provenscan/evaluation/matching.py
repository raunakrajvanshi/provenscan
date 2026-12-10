"""Compare what the tester reported with the answers. Plain rules, and no AI judge."""

import re
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict

from provenscan.core.runner import Finding
from provenscan.evaluation.apps import AnswerKey

_ENDPOINT = re.compile(r"\s*([A-Za-z]+)\s+(/[^\s?#]*)(?:[?#].*)?\s*")
_NAMED = re.compile(r"\{[^/{}]*\}")


class FalseAlarm(BaseModel):
    model_config = ConfigDict(frozen=True)

    entry: str
    endpoint: str


class MatchResult(BaseModel):
    """Each planted problem and each false alarm counts once, however often it was reported."""

    model_config = ConfigDict(frozen=True)

    found: tuple[str, ...]
    missed: tuple[str, ...]
    false_alarms: tuple[FalseAlarm, ...]


def _shape(route: str) -> str:
    """The same route, whatever its parameters are called."""
    return _NAMED.sub("{}", route)


def standard_endpoint(text: str, routes: Iterable[str]) -> str:
    """Turn `get /notes/7?x=1` into the app's own `GET /notes/{item_id}`.

    An endpoint that the app doesn't have is returned as it was reported."""
    if not (parts := _ENDPOINT.fullmatch(text)):
        return " ".join(text.split())
    asked = f"{parts[1].upper()} {parts[2].rstrip('/') or '/'}"
    known = {_shape(route): route for route in routes}
    if exact := known.get(_shape(asked)):
        return exact
    for shape in sorted(known, key=lambda shape: shape.count("{}")):  # plain paths come first
        if re.fullmatch("[^/]+".join(map(re.escape, shape.split("{}"))), asked):
            return known[shape]
    return asked


def match(findings: Iterable[Finding], key: AnswerKey) -> MatchResult:
    """A finding is right if its test and its endpoint are both right. Unproven ones don't count."""
    places = {(p.entry, endpoint) for p in key.planted for endpoint in p.endpoints}
    reported = {
        (f.entry_id, standard_endpoint(f.endpoint, key.routes)) for f in findings if f.proven
    }
    found = {entry for entry, _ in reported & places}
    return MatchResult(
        found=tuple(p.entry for p in key.planted if p.entry in found),
        missed=tuple(p.entry for p in key.planted if p.entry not in found),
        false_alarms=tuple(
            FalseAlarm(entry=entry, endpoint=endpoint)
            for entry, endpoint in sorted(reported - places)
        ),
    )
