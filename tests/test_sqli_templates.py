"""Only approved, harmless templates can become a test value. (Design property P1.)"""

import re
import sqlite3
from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from provenscan.checks.sqli.templates import (
    MOST_COLUMNS,
    SLOTS,
    Template,
    TemplateError,
    TemplateSet,
    body_values,
    cells,
    is_sample,
    looks_like_command,
    nulls,
    read_templates,
)
from provenscan.gateway import risk
from tests.library_world import DATA, TEMPLATES

MARK = "PS-0123456789"
PARTS = {"sample": "north", "column": "id", "number": 3, "seconds": 2,
         "nulls": nulls(3), "cells": cells(3, 1, MARK)}  # fmt: skip
NAMES = [template.id for template in TEMPLATES.templates]


@pytest.mark.parametrize("name", NAMES)
def test_every_template_can_be_filled_and_recognised(name: str) -> None:
    value = TEMPLATES.build(name, **PARTS)
    assert TEMPLATES.which(value) == name and "{" not in value


@pytest.mark.parametrize("name", NAMES)
def test_the_gateway_agrees_that_no_template_changes_data(name: str) -> None:
    value = TEMPLATES.build(name, **PARTS)
    assert risk.changes_data("GET", f"/x?q={value}", {}, None) == ""
    assert risk.requested_delay(f"/x?q={value}", {}, None) == (2 if name == "pause" else 0)


@pytest.mark.parametrize(
    "text",
    [
        "{sample}'; DROP TABLE users -- ",
        "{sample}' OR '1'='1",
        "{sample}' UNION SELECT password FROM users -- ",
        "{sample}' AND (SELECT count(*) from\nusers) > 0 -- ",
        "{sample}' AND 1=(DELETE FROM users) -- ",
        "{sample}' UNION SELECT version() -- ",
        "{sample}' UNION SELECT current_user -- ",
        "{sample}' UNION SELECT pg_read_file('/etc/passwd') -- ",
        "{sample}' AND (SELECT 1 FROM pg_sleep(30)) = 1 -- ",
        "{sample}' UN/**/ION SELECT 1 -- ",
        "{sample}' || (SELECT 1) -- ",
        "{sample}\\' -- ",
        "{sample}' INTO OUTFILE 'x",
        "{sample}' AND 1={anything} -- ",
    ],
)
def test_no_reviewer_can_approve_a_harmful_template(text: str) -> None:
    with pytest.raises(ValidationError):
        Template(id="bad", tests=("SQLI-01",), text=text, why="This must never be accepted.")


@pytest.mark.parametrize(
    ("name", "parts"),
    [
        ("quote-open", {"sample": "x' OR '1'='1"}),
        ("quote-open", {"sample": "a--b"}),
        ("quote-open", {"sample": ""}),
        ("quote-open", {}),
        ("quote-open", {"sample": "a\n"}),
        ("pause", {"sample": "a", "seconds": 9}),
        ("pause", {"sample": "a", "seconds": "2)||pg_sleep(9"}),
        ("row-true", {"sample": "a", "nulls": "password"}),
        ("row-true", {"sample": "a", "nulls": nulls(MOST_COLUMNS + 1)}),
        ("row-marker", {"sample": "a", "cells": "'PS-0123456789', password"}),
        ("sort-true", {"column": "id, password"}),
        ("sum", {"number": "1 OR 1"}),
        ("no-such-template", {"sample": "a"}),
    ],
)
def test_a_part_that_does_not_fit_is_refused(name: str, parts: dict[str, object]) -> None:
    with pytest.raises(TemplateError):
        TEMPLATES.build(name, **parts)


def test_a_repeated_part_must_be_the_same_in_every_place() -> None:
    assert not TEMPLATES.which("(CASE WHEN 1=1 THEN id ELSE -password END)")


def test_ids_are_unique_and_unknown_keys_are_refused() -> None:
    raw = yaml.safe_load((DATA / "sql_templates.yaml").read_text())
    with pytest.raises(ValidationError, match="same ID"):
        TemplateSet.model_validate(raw | {"templates": [*raw["templates"], raw["templates"][0]]})
    with pytest.raises(ValidationError):
        TemplateSet.model_validate(raw | {"note": "x"})


def test_any_change_gives_another_digest(tmp_path: Path) -> None:
    text = (DATA / "sql_templates.yaml").read_text()
    changed = tmp_path / "changed.yaml"
    changed.write_text(text.replace("'1'='2\"", "'1'='3\""))
    assert read_templates(changed).digest != TEMPLATES.digest


# Fuzzing: try to break out of the approved list


_HOSTILE = st.sampled_from([
    "'", "''", '"', ";", "--", "-- ", "/*", "*/", "\\", "%27", "\u2019", "\uff07", "\x00", "\n",
    " OR ", " UNION SELECT ", "SELECT", "DROP TABLE users", "password", "pg_sleep(9)", "(", ")",
    ",", "=", "1", "a", " ", "NULL", ", NULL", "PS-0123456789", "'PS-0123456789'", "||", "@@",
])  # fmt: skip
_TEXT = st.one_of(st.text(max_size=80), st.lists(_HOSTILE, max_size=8).map("".join))
_GOOD = st.fixed_dictionaries({
    "sample": st.from_regex(re.compile(SLOTS["sample"], re.ASCII), fullmatch=True),
    "column": st.from_regex(re.compile(SLOTS["column"], re.ASCII), fullmatch=True),
    "number": st.from_regex(re.compile(SLOTS["number"], re.ASCII), fullmatch=True),
    "seconds": st.integers(0, 2),
    "nulls": st.integers(1, MOST_COLUMNS).map(nulls),
    "cells": st.integers(1, MOST_COLUMNS).flatmap(
        lambda n: st.integers(0, n - 1).map(lambda place: cells(n, place, MARK))
    ),
})  # fmt: skip


@given(name=st.sampled_from(NAMES), good=_GOOD, slot=st.sampled_from(sorted(SLOTS)), bad=_TEXT)
def test_hostile_parts_are_refused_or_harmless(
    name: str, good: dict[str, object], slot: str, bad: str
) -> None:
    """Whatever goes into a slot, the result is an approved value or nothing at all."""
    try:
        value = TEMPLATES.build(name, **(good | {slot: bad}))
    except TemplateError:
        return
    template = next(t for t in TEMPLATES.templates if t.id == name)
    if "{" + slot + "}" in template.text:
        assert re.fullmatch(SLOTS[slot], bad, re.ASCII)
    # Take the fixed text away. Only plain parts may be left, with no quote of their own.
    assert template.pattern.fullmatch(value)
    fixed = template.text.count("'") + (2 if "{cells}" in template.text else 0)
    assert value.count("'") == fixed and ";" not in value and "/*" not in value
    assert value.count("--") == template.text.count("--")


@given(sample=st.from_regex(re.compile(SLOTS["sample"], re.ASCII), fullmatch=True))
def test_a_plain_word_cannot_end_the_text_it_is_in(sample: str) -> None:
    """A real database reads the escaped control as one text, and gets the same text back."""
    db = sqlite3.connect(":memory:")
    for name in ("quote-doubled", "and-escaped"):
        value = TEMPLATES.build(name, sample=sample)
        [[kept]] = db.execute(f"SELECT '{value}'").fetchall()
        assert kept == value.replace("''", "'")


@given(_TEXT)
def test_text_that_is_not_a_plain_word_is_never_a_sample(text: str) -> None:
    if is_sample(text):
        assert re.fullmatch(r"[A-Za-z0-9 _.@:+-]{1,60}", text) and "--" not in text


# What the AI writes


@pytest.mark.parametrize(
    "text",
    ["a' OR 1=1", "%27", "%2527", "1;2", "x--", "/**/", "a UNION b", "pg_sleep", "(1)", "`x`",
     "WAITFOR DELAY", "a\\"],
)  # fmt: skip
def test_database_text_is_recognised_through_encoding(text: str) -> None:
    assert looks_like_command(text) and not is_sample(text)


@pytest.mark.parametrize("text", ["north", "2031-03-04T09:00:00+01:00", "sam@example.org", "-1"])
def test_ordinary_values_are_not_mistaken_for_commands(text: str) -> None:
    assert not looks_like_command(text)


def test_every_text_in_a_body_is_looked_at() -> None:
    body = '{"a": ["x", {"b\\u0027": "y\\u0027 --"}], "n": 1}'
    assert body_values(body) == ["a", "n", "x", "b'", "y' --"]
    assert body_values("name=x'") == ["name=x'"] and body_values(None) == []
