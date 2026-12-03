"""The real catalogue: complete entries that agree with the specs."""

import re
from pathlib import Path

import pytest
import yaml

from provenscan.library.catalogue import ENTRY_IDS, read_entries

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


def test_forged_token_entries() -> None:
    assert "alg: none" in words("JWT-01") and "nOnE" in words("JWT-01")
    switched = words("JWT-02")
    assert "using the exact text of the app's public key as the secret" in switched
    assert "a randomly signed token must be rejected" in switched
    assert "signature" in words("JWT-03") and "role" in words("JWT-03")
    assert "offline" in words("JWT-04")
    assert all(name in words("JWT-05") for name in ("kid", "jwk", "jku", "x5u"))
    assert "Never use an address on the internet" in words("JWT-05")


def test_token_lifetime_entries() -> None:
    assert "after its end time" in words("JWT-06")
    assert "after sign-out" in words("JWT-07") and "design risk" in words("JWT-07")
    assert "iss" in words("JWT-08") and "aud" in words("JWT-08")


def test_every_test_has_an_entry() -> None:
    assert tuple(sorted(BY_ID)) == tuple(sorted(ENTRY_IDS)) and len(BY_ID) == 23
