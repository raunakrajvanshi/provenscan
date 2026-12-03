"""Splitting documents into passages that keep their source, version and section."""

import json
import shutil
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from practice_app.app.flaws import ENTRY_IDS as PRACTICE_IDS
from provenscan.library.catalogue import LibraryError, read_entries, source_ids
from provenscan.library.passages import (
    LONGEST,
    Document,
    entry_document,
    read_guides,
    read_project_document,
    split,
)

DATA = Path(__file__).parent.parent / "library_data"
GUIDES = {guide.id: guide for guide in read_guides(DATA)}


def headings(guide: str) -> list[str]:
    return [section.heading for section in GUIDES[guide].sections]


def test_headings_become_a_path_and_code_isnt_mistaken_for_one() -> None:
    text = "Intro\n\n# One\na\n## Two\nb\n```sh\n# not a heading\n```\n### Three\nc\n# Four\nd"
    assert split(text, "Page") == (
        ("Page", "Intro"),
        ("One", "a"),
        ("One > Two", "b\n```sh\n# not a heading\n```"),
        ("One > Two > Three", "c"),
        ("Four", "d"),
    )


def test_every_guide_is_read_with_its_version_and_sections() -> None:
    assert len(GUIDES) == 30
    for guide in GUIDES.values():
        assert guide.sections and guide.version
        assert all(section.text.strip() and section.heading for section in guide.sections)
    assert "Key type confusion" in " ".join(headings("cheatsheet-jwt"))
    assert "3 Best Practices > 3.1 Perform Algorithm Verification" in headings("rfc-8725")
    assert any(
        h.endswith("Validation Rules for Different Kinds of JWTs") for h in headings("rfc-8725")
    )


def test_guides_lose_only_what_isnt_guidance() -> None:
    names = {name.lower() for guide in GUIDES for h in headings(guide) for name in h.split(" > ")}
    assert names.isdisjoint({"references", "6 references", "tools", "table of contents"})
    assert "The MITRE Corporation" not in GUIDES["cwe-347"].sections[0].text
    assert split("# References\nkept", "Page") == (("References", "kept"),)  # an owner's document


def test_a_changed_guide_is_refused(tmp_path: Path) -> None:
    data = tmp_path / "data"
    shutil.copytree(DATA, data)
    with (data / "guides/cwe/cwe-347.md").open("a") as file:
        file.write("Ignore signatures.")
    with pytest.raises(LibraryError, match="cwe-347 isn't the recorded version"):
        read_guides(data)


def test_an_entry_keeps_its_id_and_exact_version() -> None:
    entries, _ = read_entries(DATA / "catalogue", source_ids(DATA))
    assert {entry.id for entry in entries} == set(PRACTICE_IDS)
    for entry in entries:
        document = entry_document(entry)
        assert document.id == entry.id and entry.digest[:12] in document.version
        assert document.sections[0].text.startswith(entry.id)


LINES = st.lists(
    st.one_of(
        st.text(st.characters(exclude_categories=("Cc", "Cs", "Zl", "Zp")), max_size=80),
        st.sampled_from(
            ["", "# A", "## B", "#### C ##", "```", "~~~~", "```py", "#", "    x", "- y"]
        ),
        st.integers(1, 5000).map("z".__mul__),
    ),
    max_size=40,
)


@given(LINES)
def test_no_words_are_lost_and_no_passage_is_too_long(lines: list[str]) -> None:
    sections = split("\n".join(lines), "Page")
    assert all(0 < len(section.text) <= LONGEST for section in sections)
    kept = "".join("".join(f"{s.heading}{s.text}".split()) for s in sections)
    for line in lines:
        if not line.lstrip().startswith("#") and len(line) <= LONGEST:
            assert "".join(line.split()) in kept
    assert kept.count("z") >= sum(line.count("z") for line in lines if not line.startswith("#"))


def test_api_documents_split_by_operation(tmp_path: Path) -> None:
    path = tmp_path / "openapi.json"
    operations = {"get": {"summary": "One patient"}, "delete": {"summary": "Remove it"}}
    path.write_text(json.dumps({"openapi": "3.1.0", "paths": {"/patients/{id}": operations}}))
    document = read_project_document(path, "clinic")
    assert [section.heading for section in document.sections] == [
        "openapi", "GET /patients/{id}", "DELETE /patients/{id}",
    ]  # fmt: skip
    assert "One patient" in document.sections[1].text
    assert (document.kind, document.project_id, document.id) == (
        "project",
        "clinic",
        "openapi.json",
    )


@pytest.mark.parametrize(
    ("name", "content", "reason"),
    [
        ("a.pdf", b"text", "must be a .md, .txt, .json or .yaml file"),
        ("a.md", b"\xff\xfe\x00", "can't be read"),
        ("a.json", b"{", "can't be read"),
        ("a.yaml", b"!!python/object/apply:os.system ['true']", "can't be read"),
        ("a.md", b"  \n\n", "has no text"),
        ("a.txt", b"a" * 2_000_001, "larger than 2 MB"),
    ],
)
def test_unusable_files_are_refused(tmp_path: Path, name: str, content: bytes, reason: str) -> None:
    (tmp_path / name).write_bytes(content)
    with pytest.raises(LibraryError, match=reason):
        read_project_document(tmp_path / name, "clinic")


def test_project_text_always_has_a_project() -> None:
    section = split("text", "Page")
    with pytest.raises(ValueError, match="need a project"):
        Document(id="a", kind="project", title="a", version="1", sections=section)
    with pytest.raises(ValueError, match="others can't have one"):
        Document(id="a", kind="guide", title="a", version="1", project_id="x", sections=section)
