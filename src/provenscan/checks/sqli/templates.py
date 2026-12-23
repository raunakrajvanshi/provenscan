"""The only database text that ProvenScan may send. A person approves it, and code checks it again.

The AI never writes a test value. It can only suggest the plain word that goes into a template."""

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, cast
from urllib.parse import unquote_plus

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

SET_ID = "SQL-TEMPLATES"
MOST_COLUMNS = 8
SLOTS: Mapping[str, str] = {
    "sample": r"[A-Za-z0-9](?:[A-Za-z0-9 _.@:+]|-(?!-)){0,59}",
    "column": r"[A-Za-z_][A-Za-z0-9_]{0,59}",
    "number": r"[0-9]{1,12}",
    "seconds": r"[0-2]",
    "nulls": rf"NULL(?:, NULL){{0,{MOST_COLUMNS - 1}}}",
    "cells": rf"(?:NULL, ){{0,{MOST_COLUMNS - 1}}}'PS-[0-9A-F]{{10}}'"
    rf"(?:, NULL){{0,{MOST_COLUMNS - 1}}}",
}
_SLOT = re.compile(r"\{(\w+)\}")
# Whatever a reviewer approves, these can never be in a template.
_NEVER = re.compile(
    r"\b(?:insert|update|delete|merge|replace|drop|alter|create|truncate|grant|revoke|copy|into"
    r"|exec|execute|call|do|set|declare|begin|commit|lock|vacuum|attach|load\w*|xp_\w+|lo_\w+"
    r"|dblink\w*|information_schema|sys\w*|current_\w+|session_user|user|version|database|or)\b"
    r"|;|/\*|\\|@@|\|\|",
    re.IGNORECASE,
)
_FROM = re.compile(r"\bfrom\s+(?!pg_sleep\(\{seconds\}\))", re.IGNORECASE)
_PG = re.compile(r"\bpg_(?!sleep\(\{seconds\}\))", re.IGNORECASE)
# Signs that a value is more than an ordinary word, number or sentence.
_COMMAND = re.compile(
    r"['\"`;\\()]|--|/\*|\|\||\b(?:union|select|sleep|pg_\w+|waitfor|benchmark|having|case\s+when)\b",
    re.IGNORECASE,
)


class TemplateError(Exception):
    """This text isn't an approved test."""


class Template(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    tests: tuple[str, ...] = Field(min_length=1)
    text: str = Field(min_length=1, max_length=200)
    why: str = Field(min_length=20)

    @model_validator(mode="after")
    def _harmless(self) -> "Template":
        if unknown := set(_SLOT.findall(self.text)) - set(SLOTS):
            raise ValueError(f"unknown parts: {', '.join(sorted(unknown))}")
        if _NEVER.search(self.text) or _FROM.search(self.text) or _PG.search(self.text):
            raise ValueError("a template may not change data, read a table or widen a condition")
        return self

    @property
    def pattern(self) -> re.Pattern[str]:
        """Matches only this template with allowed parts. A repeated part must stay the same."""
        found, seen = "", set[str]()
        for index, part in enumerate(_SLOT.split(self.text)):
            if index % 2 == 0:
                found += re.escape(part)
            elif part in seen:
                found += f"(?P={part})"
            else:
                seen.add(part)
                found += f"(?P<{part}>{SLOTS[part]})"
        return re.compile(found)


class TemplateSet(BaseModel):
    """Approved as a whole, and any change cancels the approval."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=f"^{SET_ID}$")
    version: int = Field(ge=1)
    templates: tuple[Template, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _once(self) -> "TemplateSet":
        if len({t.id for t in self.templates}) != len(self.templates):
            raise ValueError("two templates have the same ID")
        return self

    @property
    def digest(self) -> str:
        text = json.dumps(self.model_dump(mode="json"), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    def as_text(self) -> str:
        rows = [f"{t.id} ({', '.join(t.tests)})\n  {t.text}\n  {t.why}" for t in self.templates]
        return "\n\n".join([f"{self.id}, version {self.version}", *rows])

    def build(self, name: str, **parts: object) -> str:
        """Fill in one template. The result must match it again, or nothing is sent."""
        template = next((t for t in self.templates if t.id == name), None)
        if not template:
            raise TemplateError(f"there is no template called {name}")
        try:
            text = _SLOT.sub(lambda slot: str(parts[slot[1]]), template.text)
        except KeyError as missing:
            raise TemplateError(f"{name} needs {missing}") from None
        if not template.pattern.fullmatch(text):
            raise TemplateError(f"these parts aren't allowed in {name}")
        return text

    def which(self, value: str) -> str:
        """The template that this value comes from, or an empty string."""
        return next((t.id for t in self.templates if t.pattern.fullmatch(value)), "")


def nulls(count: int) -> str:
    return ", ".join(["NULL"] * count)


def cells(count: int, place: int, marker: str) -> str:
    return ", ".join(f"'{marker}'" if n == place else "NULL" for n in range(count))


def is_sample(value: str) -> bool:
    return bool(re.fullmatch(SLOTS["sample"], value)) and not _COMMAND.search(value)


def _strings(value: object) -> list[str]:
    if isinstance(value, dict):
        whole = cast(dict[str, object], value)
        return [text for one in (*whole, *whole.values()) for text in _strings(one)]
    if isinstance(value, list):
        return [text for one in cast(list[object], value) for text in _strings(one)]
    return [value] if isinstance(value, str) else []


def looks_like_command(value: str) -> bool:
    """Read it as the product might, with up to three layers of encoding."""
    for _ in range(3):
        if _COMMAND.search(value):
            return True
        value = unquote_plus(value)
    return bool(_COMMAND.search(value))


def body_values(body: str | None) -> list[str]:
    """Every text in a JSON body, or the whole body if it's something else."""
    if not body:
        return []
    try:
        return _strings(json.loads(body))
    except (ValueError, RecursionError):
        return [body]


def read_templates(path: Path) -> TemplateSet:
    raw: Any = yaml.safe_load(path.read_text())
    return TemplateSet.model_validate(raw)
