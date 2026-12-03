"""The real search model, with the network off."""

import socket
from pathlib import Path

import pytest

from provenscan.cli import main
from provenscan.library.embedding import LocalEmbedder
from provenscan.library.measure import TARGET, best_threshold, counts, groups, run_questions
from tests.library_world import DATA

pytestmark = pytest.mark.search_model


def test_build_add_and_search_without_the_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(*_: object) -> None:
        raise AssertionError("the library used the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    notes = tmp_path / "notes.md"
    notes.write_text("# Sign-in\nStaff sessions finish after twenty minutes without activity.")
    db = ["library", "--db", str(tmp_path / "library.db")]
    assert main([*db, "build"]) == 0
    assert main([*db, "add", "--project", "clinic", "--file", str(notes)]) == 0
    assert "30 guides are ready" in capsys.readouterr().out
    question = ["search", "idle timeout for employees", "--project", "clinic"]
    assert main([*db, *question]) == 0
    assert "Idle Timeout" in capsys.readouterr().out
    assert main([*db, *question, "--kind", "project"]) == 0
    assert "notes.md | Sign-in" in capsys.readouterr().out
    assert main([*db, "forget", "--project", "clinic"]) == 0
    assert "documents deleted for clinic: 1" in capsys.readouterr().out
    assert main([*db, *question, "--kind", "project"]) == 1
    assert b"twenty minutes" not in (tmp_path / "library.db").read_bytes()


def test_search_finds_a_right_passage_often_enough() -> None:
    made = groups(run_questions(DATA, LocalEmbedder()))
    for group in made:
        hits, answered, _, _ = counts(group.test, group.least)
        assert hits / answered >= TARGET, group.name
        assert group.least == best_threshold(group.tuning), group.name
