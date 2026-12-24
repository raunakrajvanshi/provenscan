"""How to repeat one proof without an AI. Each check module makes these, and module 10 uses them."""

import re
from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field

_PARAMETER = re.compile(r"\{[^/{}]*\}|<[^/<>]*>|:\w+")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Hints(_Strict):
    """Better input from the AI. Code still decides what is sent."""

    query: Mapping[str, str] = Field(default_factory=dict[str, str])
    body: str | None = None
    value: str | None = None
    quote: str | None = None
    """Words of the owner's documents, which code has found there."""


class SeenInput(_Strict):
    """An input that the API document leaves out, as it was first seen."""

    method: str
    path: str
    query: Mapping[str, str] = Field(default_factory=dict[str, str])
    headers: Mapping[str, str] = Field(default_factory=dict[str, str])


class ProofRecipe(_Strict):
    """Names one exact case. Tokens, marks and test records are made again each time."""

    test: str
    """The test that ran."""
    finds: str
    """The catalogue entry that it reported, which can be a more direct one."""
    endpoint: str
    case: str
    """The case in the check's own words. Its number isn't used, because it can change."""
    hints: Hints = Hints()
    seen: SeenInput | None = None


def shape(endpoint: str) -> str:
    """The same text for `GET /notes/{id}`, `GET /notes/<int:n>` and `get /notes/{note_id}/`."""
    verb, _, path = endpoint.partition(" ")
    return f"{verb.upper()} {_PARAMETER.sub('{}', path).rstrip('/') or '/'}"
