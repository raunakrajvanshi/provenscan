import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from practice_app.app.flaws import ENTRY_IDS as PRACTICE_IDS
from provenscan.library.catalogue import (
    ENTRY_IDS,
    Catalogue,
    LibraryError,
    approve,
    read_approvals,
    read_entries,
)

ROOT = Path(__file__).parent.parent
NOW = datetime(2031, 3, 3, tzinfo=UTC)
WORDS = "Twenty or more letters here."
GOOD: dict[str, Any] = {
    "id": "JWT-01", "title": "A title", "area": "jwt", "description": WORDS, "applies_when": WORDS,
    "safe_steps": [WORDS], "proof": WORDS, "control": WORDS, "fix": WORDS, "severity": "critical",
    "sources": ["rfc-8725"], "version": 1,
}  # fmt: skip


def write(folder: Path, **changes: Any) -> None:  # noqa: ANN401
    data = {k: v for k, v in (GOOD | changes).items() if v is not None}
    (folder / "JWT-01.yaml").write_text(yaml.safe_dump(data))


def reasons(folder: Path, *, approved: bool = False) -> dict[str, str]:
    entries, gaps = read_entries(folder, {"rfc-8725"})
    path = folder / "approvals"
    if approved:
        approve(path, entries, {e.id for e in entries}, "Sam Security", NOW)
    return {gap.id: gap.reason for gap in Catalogue(entries, read_approvals(path), gaps).gaps}


def test_the_test_list_is_the_same_everywhere() -> None:
    table = (ROOT / ".kiro/steering/test-catalogue.md").read_text()
    assert list(ENTRY_IDS) == re.findall(r"^\| ((?:RBAC|SQLI|JWT)-\d\d) ", table, re.MULTILINE)
    assert set(ENTRY_IDS) == set(PRACTICE_IDS) and len(ENTRY_IDS) == 23


@pytest.mark.parametrize("field", [f for f in GOOD if f != "id"])
def test_an_entry_without_a_field_is_a_gap(tmp_path: Path, field: str) -> None:
    write(tmp_path, **{field: None})
    assert reasons(tmp_path)["JWT-01"] == f"incomplete: {field}"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"proof": "too short"}, "incomplete: proof"),
        ({"safe_steps": []}, "incomplete: safe_steps"),
        ({"severity": "terrible"}, "incomplete: severity"),
        ({"extra": 1}, "incomplete: extra"),
        ({"sources": ["my-blog"]}, "unknown sources: my-blog"),
        ({"id": "JWT-02"}, "the ID isn't in the test list or isn't the file name"),
    ],
)
def test_wrong_entries_are_gaps(tmp_path: Path, change: dict[str, Any], reason: str) -> None:
    write(tmp_path, **change)
    assert reasons(tmp_path)["JWT-01"] == reason


def test_unreadable_and_missing_entries_are_gaps(tmp_path: Path) -> None:
    (tmp_path / "JWT-01.yaml").write_text("id: [")
    found = reasons(tmp_path)
    assert found["JWT-01"] == "incomplete: the file can't be read"
    assert found["JWT-02"] == "there is no entry" and len(found) == 23


def test_only_the_approved_words_count(tmp_path: Path) -> None:
    write(tmp_path)
    assert reasons(tmp_path)["JWT-01"] == "not approved by a security reviewer"
    assert "JWT-01" not in reasons(tmp_path, approved=True)
    write(tmp_path, proof=WORDS + " Changed later.")
    assert reasons(tmp_path)["JWT-01"] == "changed since it was approved"
    assert "JWT-01" not in reasons(tmp_path, approved=True)


def test_an_approval_names_the_person_the_version_and_the_time(tmp_path: Path) -> None:
    write(tmp_path)
    entries, _ = read_entries(tmp_path, {"rfc-8725"})
    path = tmp_path / "approvals"
    approve(path, entries, {"JWT-01"}, "Sam Security", NOW)
    [approval] = read_approvals(path)
    assert (approval.by, approval.version, approval.at) == ("Sam Security", 1, NOW)
    with pytest.raises(LibraryError, match="name"):
        approve(path, entries, {"JWT-01"}, " ", NOW)
    with pytest.raises(LibraryError, match="no complete entry for: JWT-02"):
        approve(path, entries, {"JWT-01", "JWT-02"}, "Sam Security", NOW)


def test_outside_sources_are_the_pinned_versions() -> None:
    register = yaml.safe_load((ROOT / "library_data/sources.yaml").read_text())
    guides = ROOT / "library_data/guides"
    for source in register:
        assert all(source[field] for field in ("title", "publisher", "version", "licence", "url"))
        found = hashlib.sha256((guides / source["file"]).read_bytes()).hexdigest()
        assert found == source["sha256"], source["id"]
    on_disk = {str(path.relative_to(guides)) for path in guides.glob("*/*")}
    assert on_disk == {source["file"] for source in register}
