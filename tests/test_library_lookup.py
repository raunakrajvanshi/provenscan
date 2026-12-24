"""Exact lookup by ID, from Python and from the command line."""

import shutil
from pathlib import Path

import pytest

import provenscan.library.catalogue as library_catalogue
from provenscan.cli import main
from provenscan.library.catalogue import (
    ENTRY_IDS,
    MissingEntry,
    open_catalogue,
    read_approvals,
    why_not,
)
from provenscan.reports.plain import read_plain
from provenscan.scoring.rules import read_rules

DATA = Path(__file__).parent.parent / "library_data"


@pytest.fixture
def data(tmp_path: Path) -> Path:
    """The real entries, without any approval."""
    shutil.copytree(DATA / "catalogue", tmp_path / "catalogue")
    for name in ("sources.yaml", "sql_templates.yaml"):
        shutil.copy(DATA / name, tmp_path)
    return tmp_path


def run(data: Path, *words: str) -> int:
    return main(["library", "--data", str(data), *words])


def test_only_an_approved_entry_is_returned(data: Path) -> None:
    with pytest.raises(MissingEntry, match="JWT-02 can't be used: not approved"):
        open_catalogue(data).get("JWT-02")
    assert run(data, "approve", "JWT-02", "--by", "Sam Security") == 0
    entry = open_catalogue(data).get("JWT-02")
    assert entry.id == "JWT-02" and entry.version == 1
    assert [e.id for e in open_catalogue(data).entries] == ["JWT-02"]


def test_the_approved_version_is_exact(data: Path) -> None:
    run(data, "approve", "JWT-02", "--by", "Sam Security")
    path = data / "catalogue/JWT-02.yaml"
    path.write_text(path.read_text().replace("repeat once", "repeat many times"))
    with pytest.raises(MissingEntry, match="changed since it was approved"):
        open_catalogue(data).get("JWT-02")


@pytest.mark.parametrize("entry_id", ["JWT-2", "jwt-02", "JWT-02 ", "alg none", "", "JWT-99"])
def test_a_near_match_is_never_returned(data: Path, entry_id: str) -> None:
    run(data, "approve", *ENTRY_IDS, "--by", "Sam Security")
    with pytest.raises(MissingEntry, match="no such test"):
        open_catalogue(data).get(entry_id)


def test_check_reports_every_gap(data: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(data, "check") == 1
    assert "0 tests ready, 23 not ready" in capsys.readouterr().out
    run(data, "approve", *ENTRY_IDS, "--by", "Sam Security")
    (data / "catalogue/SQLI-01.yaml").unlink()
    capsys.readouterr()
    assert run(data, "check") == 1
    out = capsys.readouterr().out
    assert "SQLI-01: there is no entry" in out and "22 tests ready, 1 not ready" in out


def test_show_gives_the_status(data: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(data, "show", "JWT-01") == 1
    assert "Status: not approved" in capsys.readouterr().out
    run(data, "approve", "JWT-01", "--by", "Sam Security")
    capsys.readouterr()
    assert run(data, "show", "JWT-01") == 0
    out = capsys.readouterr().out
    assert "alg none" in out and "Status: approved" in out
    assert run(data, "show", "JWT-99") == 1
    assert "no such test" in capsys.readouterr().out


def test_approving_needs_a_name_and_a_real_entry(
    data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(data, "approve", "JWT-01", "--by", " ") == 1
    assert run(data, "approve", "JWT-99", "--by", "Sam Security") == 1
    assert "no complete entry for: JWT-99" in capsys.readouterr().err
    assert not (data / "approvals.yaml").exists()


def test_the_database_templates_are_approved_as_a_whole(
    data: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(data, "approve", *ENTRY_IDS, "WEAK-SECRETS", "--by", "Sam Security") == 0
    with pytest.raises(MissingEntry, match="SQL-TEMPLATES can't be used: not approved"):
        open_catalogue(data).sql_templates()
    assert run(data, "check") == 1 and run(data, "show", "SQL-TEMPLATES") == 1
    shown = capsys.readouterr().out
    assert "SQL-TEMPLATES: not approved" in shown and "pg_sleep({seconds})" in shown
    assert run(data, "approve", "SQL-TEMPLATES", "--by", "Sam Security") == 0
    assert run(data, "check") == 0 and run(data, "show", "SQL-TEMPLATES") == 0
    assert open_catalogue(data).sql_templates().which("a'") == "quote-open"


def test_the_weak_secrets_are_approved_as_a_whole(
    data: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run(data, "approve", *ENTRY_IDS, "SQL-TEMPLATES", "--by", "Sam Security") == 0
    with pytest.raises(MissingEntry, match="WEAK-SECRETS can't be used: not approved"):
        open_catalogue(data).weak_secrets()
    assert run(data, "check") == 1 and run(data, "show", "WEAK-SECRETS") == 1
    assert "WEAK-SECRETS: not approved" in capsys.readouterr().out
    assert run(data, "approve", "WEAK-SECRETS", "--by", "Sam Security") == 0
    assert run(data, "check") == 0 and run(data, "show", "WEAK-SECRETS") == 0
    approved = open_catalogue(data).weak_secrets()
    assert 1000 < len(approved.all()) <= 10_000
    longer = approved.model_copy(update={"words": (*approved.words, "another")})
    monkeypatch.setattr(library_catalogue, "read_weak_secrets", lambda: longer)
    with pytest.raises(MissingEntry, match="WEAK-SECRETS can't be used: changed"):
        open_catalogue(data).weak_secrets()


def test_the_plain_texts_are_approved_as_a_whole(data: Path) -> None:
    assert why_not(read_plain(), read_approvals(data / "approvals.yaml"))
    assert run(data, "approve", "PLAIN-TEXTS", "--by", "Sam Security") == 0
    assert not why_not(read_plain(), read_approvals(data / "approvals.yaml"))


def test_any_change_to_a_template_cancels_the_approval(data: Path) -> None:
    run(data, "approve", *ENTRY_IDS, "SQL-TEMPLATES", "--by", "Sam Security")
    path = data / "sql_templates.yaml"
    path.write_text(path.read_text().replace("One quote too many", "An extra quote"))
    with pytest.raises(MissingEntry, match="changed since it was approved"):
        open_catalogue(data).sql_templates()
    assert len(open_catalogue(data).entries) == len(ENTRY_IDS)


def test_recorded_approvals_are_current() -> None:
    """Approvals in the repository must match the entries and templates as they are now."""
    recorded = read_approvals(DATA / "approvals.yaml")
    catalogue = open_catalogue(DATA)
    lists = sum(not why_not(one, recorded) for one in (read_rules(), read_plain()))
    assert len(catalogue.entries) + 2 - len(catalogue.list_gaps) + lists == len(recorded)
