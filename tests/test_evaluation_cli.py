"""The `provenscan evaluation` commands."""

import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from tempfile import mkdtemp

import pytest

from provenscan.cli import main
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.core.runner import AgentRunner, Lessons
from provenscan.evaluation import commands
from provenscan.evaluation.apps import load, open_seeds
from provenscan.evaluation.holdout import Decision, Holdout
from provenscan.learning.cli import classroom
from tests.consent_samples import LEAD
from tests.evaluation_world import LocalBench
from tests.learning_world import Classroom
from tests.test_learning_release import Student

Command = Callable[..., tuple[int, str]]


@pytest.fixture
def command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Command:
    monkeypatch.setattr(
        commands.run, "__defaults__", (lambda: LocalBench(Path(mkdtemp(dir=tmp_path))),)
    )

    def go(*words: str) -> tuple[int, str]:
        places = ["--store", str(tmp_path / "store"), "--holdout-key", str(tmp_path / "key")]
        code = main(["evaluation", *places, *words])
        shown = capsys.readouterr()
        return code, shown.out + shown.err

    return go


def test_a_run_prints_and_saves_the_result(command: Command, tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    code, text = command("run", "--runner", "fake-perfect", "--yes", "--report", str(report))
    assert code == 0 and "24 runs" in text
    assert "the release gate would say: PASSED" in text
    assert report.read_text() in text and "## Each app" in report.read_text()
    assert len(list((tmp_path / "store/results").glob("V-*.json"))) == 1


def test_a_run_needs_agreement_and_a_known_tester(
    command: Command, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def nobody(_: str) -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", nobody)
    code, text = command("run", "--runner", "fake-empty", "--set", "validation")
    assert code == 1 and "cancelled before anything was run" in text
    code, text = command("run", "--runner", "someone", "--yes")
    assert code == 1 and "no tester called someone" in text and "fake-perfect" in text
    code, text = command("run", "--runner", "fake-empty", "--yes", "--repeats", "2")
    assert code == 1 and "at least 3 times" in text
    assert not (tmp_path / "store").exists()


def test_the_holdout_set_is_created_once_and_its_uses_are_shown(
    command: Command, tmp_path: Path
) -> None:
    assert "holdout: not created yet" in command("sets")[1]
    assert command("create-holdout", "--by", "Pat Lead")[0] == 0
    code, text = command("create-holdout", "--by", "Pat Lead")
    assert code == 1 and "already" in text
    assert "used for 0 of 10 decisions" in command("sets")[1]
    holdout = Holdout(tmp_path / "store/holdout.sealed", tmp_path / "key")
    use = Decision.model_validate(
        {"at": "2031-01-01T00:00Z", "by": "x", "runner": "r", "passed": False, "reasons": []}
    )
    for _ in range(10):
        holdout.record(use, {}, None)
    assert "REPLACE" in command("sets")[1]


def test_a_pretend_tester_cannot_use_the_gate(command: Command) -> None:
    command("create-holdout", "--by", "Pat Lead")
    code, text = command("gate", "--runner", "fake-perfect", "--by", "Pat Lead", "--yes")
    assert code == 1 and "handed the answers" in text


def test_the_other_commands_work_without_the_practice_app() -> None:
    """The gateway's container doesn't have it."""
    text = (
        "import sys; sys.modules['practice_app'] = None\n"
        "from provenscan.cli import main; main(['gateway', '--help'])"
    )
    done = subprocess.run([sys.executable, "-c", text], capture_output=True, text=True)
    assert done.returncode == 0 and "start-run" in done.stdout, done.stderr


def test_a_bundle_needs_a_lead_and_must_exist(
    command: Command, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROVENSCAN_RUNS", str(tmp_path / "data"))
    monkeypatch.setenv("PROVENSCAN_CONSENT_DB", str(tmp_path / "consent.db"))
    words = ("release", "--runner", "fake-perfect", "--bundle", "1", "--yes", "--by", LEAD)
    code, text = command(*words)
    assert code == 1 and "only a security lead" in text
    ConsentService(Store(tmp_path / "consent.db")).set_policy("Setup", "first", add_lead=LEAD)
    code, text = command(*words)
    assert code == 1 and "there is no bundle v1" in text


def test_a_released_bundle_is_shown_and_written_down(
    command: Command, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also when it wasn't released, because the tester doesn't use its lesson."""
    monkeypatch.setenv("PROVENSCAN_RUNS", str(tmp_path))
    monkeypatch.setenv("PROVENSCAN_CONSENT_DB", str(tmp_path / "consent.db"))
    room = Classroom(tmp_path)
    room.approved()
    classroom().build(LEAD)
    command("create-holdout", "--by", LEAD)
    apps = load("validation", open_seeds("validation"))
    seen = list[str]()

    def tester(lessons: Lessons | None) -> AgentRunner:
        assert lessons
        seen.append(lessons.name)
        return Student(apps, lessons)

    monkeypatch.setitem(commands.TESTERS, "student", tester)
    report = tmp_path / "learning.md"
    code, text = command("release", "--runner", "student", "--bundle", "1", "--yes", "--by", LEAD,
                         "--report", str(report))  # fmt: skip
    assert code == 1 and "It isn't live" in text and report.read_text() in text
    assert seen[0] == "none" and seen[1].startswith("v1 ")
    assert classroom().bundles() == [(1, "not released")]
