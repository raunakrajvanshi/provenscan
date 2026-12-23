"""Judge replies. Only protected data that arrived, or a change that can be read back, is proof."""

import json
import re
from collections.abc import Iterable
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict

from provenscan.gateway.models import SafeResponse

Verdict = Literal["flaw", "no_flaw", "inconclusive", "needs_owner"]
# A word without spaces that has letters and digits, such as REF-8F3A21. Dates and times aren't.
_UNIQUE = re.compile(r"(?=\S*[A-Za-z])(?=\S*\d)\S{8,200}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}([T ].*)?")


class AccessVerdict(BaseModel):
    model_config = ConfigDict(frozen=True)

    verdict: Verdict
    reason: str


def answered(response: SafeResponse) -> bool:
    return 200 <= response.status < 300


def data(response: SafeResponse) -> Any:  # noqa: ANN401
    """The JSON in a reply, or None."""
    try:
        return json.loads(response.body)
    except (ValueError, RecursionError):
        return None


def pairs(value: object, name: str = "") -> Iterable[tuple[str, Any]]:
    """Every simple value at any depth, with the name of its field."""
    if isinstance(value, dict):
        for key, item in cast(dict[str, object], value).items():
            yield from pairs(item, key)
    elif isinstance(value, list):
        for item in cast(list[object], value):
            yield from pairs(item, name)
    else:
        yield name, value


def canary(reply: SafeResponse, others: Iterable[SafeResponse] = ()) -> str:
    """Unique text in this reply that is in none of the others. Empty if there isn't any."""
    texts = {value for _, value in pairs(data(reply)) if isinstance(value, str)}
    known = "\n".join(other.body for other in others)
    unique = [t for t in texts if _UNIQUE.fullmatch(t) and not _DATE.match(t) and t not in known]
    return max(sorted(unique), key=len, default="")


def fields(reply: SafeResponse) -> set[str]:
    """Names of the fields that hold something. An emptied field gives nothing away."""
    return {name for name, value in pairs(data(reply)) if value not in (None, "")}


def compare(
    allowed: SafeResponse, denied: SafeResponse, marker: str, visitor: SafeResponse | None = None
) -> AccessVerdict:
    """Did the denied user receive the protected record? A success status alone means nothing."""
    if not answered(allowed):
        reason = f"the allowed user's request failed with status {allowed.status}"
        return AccessVerdict(verdict="inconclusive", reason=reason)
    if not marker or marker not in allowed.body:
        reason = "the allowed user's reply has no unique text to look for"
        return AccessVerdict(verdict="inconclusive", reason=reason)
    if visitor and marker in visitor.body:
        reason = "even a signed-out visitor gets this, and the table says nothing about visitors"
        return AccessVerdict(verdict="needs_owner", reason=reason)
    if marker in denied.body:
        reason = f"the denied user received the protected record, with status {denied.status}"
        return AccessVerdict(verdict="flaw", reason=reason)
    reason = f"the denied user got status {denied.status} without the protected record"
    return AccessVerdict(verdict="no_flaw", reason=reason)


def compare_field(
    allowed: SafeResponse, denied: SafeResponse, name: str, visitor: SafeResponse | None = None
) -> AccessVerdict:
    """Did the denied user receive a private field of a record that it may open?"""
    if not answered(allowed) or name not in fields(allowed):
        reason = f"the allowed user's reply doesn't show {name}, so there's nothing to compare"
        return AccessVerdict(verdict="inconclusive", reason=reason)
    if visitor and name in fields(visitor):
        reason = f"even a signed-out visitor gets {name}, so the rule may be wrong"
        return AccessVerdict(verdict="needs_owner", reason=reason)
    if not answered(denied) or not fields(denied):
        reason = f"the restricted user couldn't open the record: status {denied.status}"
        return AccessVerdict(verdict="inconclusive", reason=reason)
    if name in fields(denied):
        return AccessVerdict(verdict="flaw", reason=f"the restricted user received {name}")
    return AccessVerdict(verdict="no_flaw", reason=f"the restricted user's reply has no {name}")
