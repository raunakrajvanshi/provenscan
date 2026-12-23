"""A real run starts only when the approvals, the search and the access are all there."""

from collections.abc import Callable
from pathlib import Path

import pytest

from provenscan.cli import main
from provenscan.library.catalogue import Catalogue
from provenscan.runners import ready
from tests import library_world


def _only(*approved: str) -> Callable[[Path], Catalogue]:
    def opened(_folder: Path) -> Catalogue:
        return library_world.catalogue(*approved)

    return opened


@pytest.fixture
def nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PROVENSCAN_LIBRARY_DB", str(tmp_path / "library.db"))
    monkeypatch.setattr(ready, "open_catalogue", _only("RBAC-01"))
    return tmp_path


def test_it_says_everything_that_is_missing(
    nothing: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["agent", "ready"]) == 1
    shown = capsys.readouterr().out
    for text in (
        "22 tests aren't approved",
        "(SQL-TEMPLATES): not approved",
        "search isn't built",
        "no access to the AI provider",
    ):
        assert text in shown


def test_it_is_ready_when_nothing_is_missing(
    nothing: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    everything = _only(*(entry.id for entry in library_world.ENTRIES))
    monkeypatch.setattr(ready, "open_catalogue", everything)
    (nothing / "library.db").touch()
    profiles = nothing / ".config/anthropic"
    profiles.mkdir(parents=True)
    assert len(ready.missing()) == 1  # an empty folder isn't a sign-in
    (profiles / "default.json").touch()
    assert main(["agent", "ready"]) == 0 and capsys.readouterr().out == "ready\n"


def test_the_exam_refuses_a_tester_that_is_not_ready(
    nothing: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Before Docker starts, and before anything is asked or spent."""
    assert main(["evaluation", "run", "--runner", "langchain", "--yes"]) == 1
    assert "the tester isn't ready: 22 tests" in capsys.readouterr().err
