"""The findings commands, on a desk with one real proven finding."""

from pathlib import Path

import pytest

from provenscan.cli import main
from provenscan.core.planner import Ledger
from tests.clinic_world import ClinicWorld
from tests.findings_world import REVIEWER, Desk


@pytest.fixture
def name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("PROVENSCAN_RUNS", str(tmp_path))
    monkeypatch.setenv("PROVENSCAN_CONSENT_DB", str(tmp_path / "consent.db"))
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    desk.find("RBAC-01")
    return desk.prove()[0].id


def test_a_finding_can_be_read_and_reviewed(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    by = ["--by", REVIEWER]
    assert main(["findings", "list", "clinic"]) == 0
    assert f"{name}  RBAC-01" in capsys.readouterr().out
    assert main(["findings", "show", name]) == 0
    shown = capsys.readouterr().out
    assert "proven at" in shown and "    proof " in shown and "    control " in shown
    assert main(["findings", "reject", name, *by, "--reason", "public"]) == 0
    assert main(["findings", "confirm", name, *by]) == 1
    assert "rejected before" in capsys.readouterr().err
    more = ["--severity", "low", "--reason", "only\x1b[2J names"]
    assert main(["findings", "confirm", name, *by, *more]) == 0
    assert main(["findings", "severity", name, "medium", *by, "--reason", "more"]) == 0
    assert "RBAC-01 medium, confirmed" in capsys.readouterr().out
    assert main(["findings", "history", name]) == 0
    history = capsys.readouterr().out
    assert "severity medium -> confirmed" in history and "\x1b" not in history


def test_mistakes_are_explained(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    by = ["--by", REVIEWER, "--reason", "why"]
    assert main(["findings", "show", "F-0"]) == 1
    assert main(["findings", "merge", name, name, *by]) == 1
    assert main(["findings", "split", name, "--endpoint", "GET /x", *by]) == 1
    errors = capsys.readouterr().err
    assert "no finding with ID F-0" in errors and "same finding" in errors
    assert "doesn't have all of these" in errors


def test_what_still_waits(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["findings", "waiting", "clinic", "R-1"]) == 1
    assert "no run has been recorded" in capsys.readouterr().err
    ledger = Ledger(tmp_path / "runs.db")
    ledger.start("R-1", ["JWT-07"], "x")
    ledger.finish("R-1", "JWT-07", "not_applicable", "no sign-out")
    assert main(["findings", "waiting", "clinic", "R-1"]) == 1
    assert f"{name} (RBAC-01) needs a review" in capsys.readouterr().out
    assert main(["findings", "confirm", name, "--by", REVIEWER]) == 0
    accept = ["--accept", "--by", REVIEWER, "--reason", "right"]
    assert main(["agent", "review", "R-1", "JWT-07", *accept]) == 0
    assert main(["findings", "waiting", "clinic", "R-1"]) == 0
    assert "can be final" in capsys.readouterr().out
