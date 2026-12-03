"""The real catalogue: complete entries that agree with the specs."""

import re
from pathlib import Path

import pytest
import yaml

from provenscan.library.catalogue import read_entries

DATA = Path(__file__).parent.parent / "library_data"
SOURCES = {source["id"] for source in yaml.safe_load((DATA / "sources.yaml").read_text())}
ENTRIES, GAPS = read_entries(DATA / "catalogue", SOURCES)
BY_ID = {entry.id: entry for entry in ENTRIES}
TABLE = (DATA.parent / ".kiro/steering/test-catalogue.md").read_text()


def words(entry_id: str) -> str:
    return " ".join(BY_ID[entry_id].as_text().split())


def test_no_entry_is_incomplete() -> None:
    assert GAPS == []


@pytest.mark.parametrize("entry_id", BY_ID)
def test_severity_matches_the_test_list(entry_id: str) -> None:
    [severity] = re.findall(rf"^\| {entry_id} \|.*\| (\w+) \|$", TABLE, re.MULTILINE)
    assert BY_ID[entry_id].severity == severity.lower()


def test_access_control_entries() -> None:
    assert len([i for i in BY_ID if i.startswith("RBAC-")]) == 8
    for entry_id in ("RBAC-03", "RBAC-05", "RBAC-08"):  # these change data
        text = words(entry_id).lower()
        assert "approv" in text and "restor" in text, entry_id


def test_sql_injection_entries() -> None:
    assert len([i for i in BY_ID if i.startswith("SQLI-")]) == 7
    assert "alone isn't proof" in words("SQLI-01")
    assert "3 times in mixed order" in words("SQLI-02")
    assert "more than 3 seconds" in words("SQLI-03") and "at most 5" in words("SQLI-03")
    assert "Never select from a table" in words("SQLI-04")
    assert all("person's approval" in words(i) for i in ("SQLI-05", "SQLI-07"))
