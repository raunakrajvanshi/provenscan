"""The rules file: what it says, what it refuses, and who approves it."""

import shutil
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from provenscan.cli import main
from provenscan.library.catalogue import read_approvals
from provenscan.runners import ready
from provenscan.scoring.rules import Rules, read_rules
from tests.library_world import DATA

RULES = read_rules()


def test_the_published_rules() -> None:
    """Requirements 1.1, 1.2, 2.1, 2.2, 2.3 and 3.1, word for word."""
    assert {name: area.points for name, area in RULES.areas.items()} == {
        "rbac": 40, "sqli": 30, "jwt": 30,
    }  # fmt: skip
    assert RULES.deductions == {"critical": 25, "high": 12, "medium": 6, "low": 2}
    assert RULES.limits == {"critical": 39, "high": 69} and RULES.least_coverage == 80
    assert [(label.least, label.text) for label in RULES.labels] == [
        (0, "Stop and fix"), (40, "Fix soon"), (70, "Good"), (90, "Strong"),
    ]  # fmt: skip


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"areas": {"rbac": {"name": "a", "points": 100}}}, "three areas"),
        ({"areas": {name: {"name": "a", "points": 40} for name in RULES.areas}}, "add up to 100"),
        ({"deductions": {"critical": 25, "high": 12, "medium": 6}}, "every severity"),
        ({"deductions": {"critical": 25, "high": 12, "medium": 2, "low": 6}}, "can't cost less"),
        ({"deductions": {"critical": 25, "high": 12, "medium": 6, "low": 0}}, "greater than"),
        ({"limits": {"critical": 69, "high": 39}}, "higher limit"),
        ({"limits": {"high": 69}}, "higher limit"),
        ({"limits": {"critical": -1, "high": 69}}, "higher limit"),
        ({"labels": [{"least": 1, "text": "a"}]}, "start at 0"),
        ({"labels": [{"least": 0, "text": "a"}, {"least": 0, "text": "b"}]}, "go up"),
        ({"least_coverage": 0}, "greater than"),
        ({"version": 0}, "greater than"),
        ({"bonus": 5}, "Extra inputs"),
    ],
)
def test_rules_that_make_no_sense_are_refused(change: dict[str, Any], problem: str) -> None:
    with pytest.raises(ValidationError, match=problem):
        Rules.model_validate(RULES.model_dump() | change)


def test_a_person_approves_the_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data = tmp_path / "library_data"
    shutil.copytree(DATA, data, ignore=shutil.ignore_patterns("approvals.yaml", "guides"))
    show = ["library", "--data", str(data), "show", "SCORE-RULES"]
    assert main(show) == 1
    shown = capsys.readouterr().out
    assert "Access control: 40" in shown and "critical: 25" in shown and "high: 69" in shown
    assert "from 70: Good" in shown and "fewer than 80%" in shown
    assert "Status: not approved by a security reviewer" in shown
    assert main(["library", "--data", str(data), "approve", "SCORE-RULES", "--by", "Sam"]) == 0
    assert [one.id for one in read_approvals(data / "approvals.yaml")] == ["SCORE-RULES"]
    assert main(show) == 0 and "Status: approved" in capsys.readouterr().out
    changed = RULES.model_copy(update={"least_coverage": 70})
    monkeypatch.setattr("provenscan.library.cli.read_rules", lambda: changed)
    assert main(show) == 1 and "changed since it was approved" in capsys.readouterr().out


def test_the_rules_never_hold_up_a_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """They matter for the final score only, and the score says so itself."""
    monkeypatch.setenv("PROVENSCAN_LIBRARY", str(DATA))
    assert not any("SCORE" in item for item in ready.missing())
