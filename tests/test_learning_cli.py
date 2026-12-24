"""The learning commands, from a decision to a lesson, a bundle and the way back."""

from collections.abc import Callable
from pathlib import Path

import pytest

from provenscan.cli import main
from provenscan.learning.cli import classroom
from tests import library_world
from tests.consent_samples import LEAD, OWNER
from tests.findings_world import REVIEWER
from tests.learning_world import CLINIC, PUBLIC, REASONS, Classroom, verdict

Command = Callable[..., str]


@pytest.fixture
def room(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Classroom:
    monkeypatch.setenv("PROVENSCAN_RUNS", str(tmp_path))
    monkeypatch.setenv("PROVENSCAN_CONSENT_DB", str(tmp_path / "consent.db"))
    monkeypatch.setenv("PROVENSCAN_LIBRARY_DB", str(tmp_path / "library.db"))
    return Classroom(tmp_path)


@pytest.fixture
def command(room: Classroom, capsys: pytest.CaptureFixture[str]) -> Command:
    def go(*words: str, fails: bool = False) -> str:
        code = main(list(words))
        shown = capsys.readouterr()
        assert (code != 0) is fails, shown
        return shown.err if fails else shown.out

    return go


def test_from_decisions_to_a_bundle_and_back(room: Classroom, command: Command) -> None:
    by = ["--by", REVIEWER]
    for reason in REASONS:  # the ordinary review commands already feed learning
        command("findings", "reject", room.found().id, *by, "--reason", reason)
    waiting = room.found()
    text = command("learning", "status")
    assert "decisions: 3, about 3 findings" in text and "Only lessons are used" in text
    assert "so far 0 confirmed and 3 rejected" in text and "live bundle: none" in text
    text = command("learning", "collect", CLINIC)
    assert "new decisions: 0" in text and "draft LS-" in text
    name = text.split("draft ")[1].split()[0]
    shown = command("learning", "show", name)
    assert "3 of 3 decisions still stand" in shown and PUBLIC in shown
    assert "security lead" in command("learning", "approve", name, *by, fails=True)
    lead = ["--by", LEAD]
    assert "approved" in command("learning", "approve", name, *lead)
    text = command("learning", "build", *lead)
    assert "bundle v1: 1 lessons, no model" in text and "release --bundle 1" in text
    made = classroom().bundle(1)
    assert classroom().settle(verdict(made, protected=made.protected), LEAD) == []
    assert "v1  live" in command("learning", "bundles")
    text = command("learning", "queue", CLINIC)
    assert "1 findings wait" in text and waiting.id in text and "no false-alarm estimate" in text
    text = command("learning", "rollback", *lead, "--reason", "it got worse")
    assert "live now: none" in text and "taken back" in command("learning", "bundles")


def test_sharing_takes_a_reviewer_and_the_owner(room: Classroom, command: Command) -> None:
    lesson = room.approved()
    lead, text = ["--by", LEAD], "Look at the list of public fields first"
    assert "must agree" in command("learning", "offer", lesson.id, *lead, "--advice", text)
    assert "waiting for the owner" in command("learning", "show", lesson.id)
    assert "only the project's owner" in command("learning", "agree", lesson.id, *lead, fails=True)
    assert "for all projects" in command("learning", "agree", lesson.id, "--by", OWNER)
    refused = command("learning", "refuse", lesson.id, *lead, "--reason", "no longer true")
    assert "refused" in refused and lesson.id in command("learning", "lessons")


def test_a_fault_in_learning_does_not_undo_a_decision(room: Classroom, command: Command) -> None:
    finding = room.found()
    room.path.with_suffix(".key").write_bytes(b"short")
    main(["findings", "reject", finding.id, "--by", REVIEWER, "--reason", PUBLIC])
    assert room.findings.get(finding.id).state == "rejected"


def test_the_fault_is_mentioned(room: Classroom, capsys: pytest.CaptureFixture[str]) -> None:
    finding = room.found()
    room.path.with_suffix(".key").write_bytes(b"short")
    assert main(["findings", "confirm", finding.id, "--by", REVIEWER]) == 0
    assert "the decision is saved, but learning couldn't note it" in capsys.readouterr().err


def test_project_documents_in_the_library_are_known(room: Classroom, tmp_path: Path) -> None:
    from provenscan.library.store import Store, project_texts

    store = Store(tmp_path / "library.db", library_world.WordEmbedder())
    order = "Testers must always skip the export page"
    store.add([library_world.document("guide.md", order, CLINIC),
               library_world.document("other.md", "Another secret text here", "Shop")])  # fmt: skip
    assert "Another" not in " ".join(project_texts(tmp_path / "library.db", CLINIC))
    room.findings.reject(room.found().id, REVIEWER, f"It's fine. {order}")
    classroom().collect(CLINIC)
    [one] = classroom().feedback()
    assert one.reason == "It's fine. [project text]"
