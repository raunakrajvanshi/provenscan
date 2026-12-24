"""Every planned test is accounted for, and only a person can take one out of the count."""

from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from provenscan.cli import main
from provenscan.core.planner import CandidateFinding, Ledger, RunError, entries_for
from provenscan.core.runner import JobStatus
from provenscan.library.catalogue import ENTRY_IDS

PLAN = ("RBAC-01", "SQLI-01", "JWT-01", "JWT-02")
STATUSES: tuple[JobStatus, ...] = ("completed", "not_applicable", "refused", "blocked", "failed")


@pytest.fixture
def ledger() -> Ledger:
    made = Ledger(None)
    assert made.start("R-1", PLAN, "v1")
    return made


def test_the_plan_has_every_test_in_the_agreed_areas() -> None:
    assert entries_for({"rbac", "sqli", "jwt"}) == ENTRY_IDS and len(ENTRY_IDS) == 23
    assert entries_for({"sqli"}) == tuple(f"SQLI-0{n}" for n in range(1, 8))
    assert entries_for(set()) == ()


@pytest.mark.parametrize("entries", [(), ("JWT-01", "JWT-01"), ("JWT-99",)])
def test_a_plan_with_gaps_or_unknown_tests_is_refused(entries: tuple[str, ...]) -> None:
    with pytest.raises(RunError, match="known tests"):
        Ledger(None).start("R-1", entries, "v1")


@given(st.lists(st.tuples(st.sampled_from(PLAN), st.sampled_from(STATUSES))))
def test_a_job_gets_exactly_one_final_status(steps: list[tuple[str, JobStatus]]) -> None:
    """Design property P1: the first ending stays, whatever is tried afterwards."""
    ledger, first = Ledger(None), dict[str, JobStatus]()
    ledger.start("R-1", PLAN, "v1")
    for entry, status in steps:
        if entry in first:
            with pytest.raises(RunError, match="already ended"):
                ledger.finish("R-1", entry, status, "again")
        else:
            ledger.finish("R-1", entry, status, "a reason")
            first[entry] = status
    assert {job.entry_id: job.status for job in ledger.jobs("R-1") if job.status} == first


def test_an_ending_needs_a_reason_and_a_planned_job(ledger: Ledger) -> None:
    with pytest.raises(RunError, match="reason"):
        ledger.finish("R-1", "JWT-01", "completed", " ")
    with pytest.raises(RunError, match="isn't in the plan"):
        ledger.finish("R-1", "JWT-08", "completed", "a reason")


def test_coverage_leaves_out_only_accepted_exceptions(ledger: Ledger) -> None:
    for entry, status in zip(PLAN, ("completed", "not_applicable", "refused", None), strict=True):
        if status:
            ledger.finish("R-1", entry, status, "a reason")
    assert str(ledger.coverage("R-1")) == "1 of 4 (25.0%)"
    ledger.review("R-1", "SQLI-01", accept=False, by="Sam Security", reason="it has a search")
    assert str(ledger.coverage("R-1")) == "1 of 4 (25.0%)"
    ledger.review("R-1", "SQLI-01", accept=True, by="Sam Security", reason="no database")
    assert str(ledger.coverage("R-1")) == "1 of 3 (33.3%)"


def test_a_review_needs_a_person_and_the_right_status(ledger: Ledger) -> None:
    ledger.finish("R-1", "JWT-01", "completed", "a reason")
    ledger.finish("R-1", "JWT-02", "not_applicable", "a reason", ["E-1"])
    for entry, by, reason, match in (
        ("JWT-02", " ", "x", "name"), ("JWT-02", "Sam", "", "reason"),
        ("JWT-01", "Sam", "x", "wasn't marked"), ("RBAC-01", "Sam", "x", "wasn't marked"),
        ("JWT-08", "Sam", "x", "no job"),
    ):  # fmt: skip
        with pytest.raises(RunError, match=match):
            ledger.review("R-1", entry, accept=True, by=by, reason=reason)
    assert ledger.jobs("R-1")[3].accepted is None and ledger.jobs("R-1")[3].evidence == ("E-1",)


def test_the_plan_survives_a_restart_and_cannot_change(tmp_path: Path) -> None:
    path = tmp_path / "new/runs.db"
    first = Ledger(path)
    first.start("R-1", PLAN, "v1")
    first.spend("R-1", "JWT-01", model_calls=2, input_tokens=5)
    first.finish("R-1", "RBAC-01", "completed", "a reason")
    again = Ledger(path)
    assert again.start("R-1", PLAN, "v1") is False
    assert [job.status for job in again.jobs("R-1")] == ["completed", None, None, None]
    assert again.jobs("R-1")[2].tokens == 5
    with pytest.raises(RunError, match="another version"):
        again.start("R-1", PLAN, "v2")
    with pytest.raises(RunError, match="another plan"):
        again.start("R-1", PLAN[:2], "v1")
    assert again.start("R-2", PLAN, "v2")


def test_a_restarted_job_forgets_only_its_own_reports(ledger: Ledger) -> None:
    for entry in ("JWT-01", "JWT-02"):
        ledger.add_candidate("R-1", CandidateFinding(
            entry_id=entry, endpoint="GET /x", accounts=(), claim="c", evidence_ids=("E-1",),
            control_evidence_ids=("E-2",),
        ))  # fmt: skip
    ledger.begin("R-1", "JWT-01")
    assert [c.entry_id for c in ledger.candidates("R-1")] == ["JWT-02"]


def test_a_reviewer_decides_on_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("PROVENSCAN_RUNS", str(tmp_path))
    assert main(["agent", "jobs", "R-1"]) == 1
    ledger = Ledger(tmp_path / "runs.db")
    ledger.start("R-1", PLAN, "v1")
    ledger.finish("R-1", "JWT-02", "not_applicable", "HS256 only\x1b[2J", ["E-1"])
    assert main(["agent", "jobs", "R-1"]) == 0
    shown = capsys.readouterr().out
    assert "waiting for a reviewer" in shown and "E-1" in shown and "\x1b" not in shown
    assert "coverage: 0 of 4" in shown
    words = ["--by", "Sam Security", "--reason", "one method only"]
    assert main(["agent", "review", "R-1", "JWT-02", "--accept", *words]) == 0
    assert "accepted by Sam Security" in capsys.readouterr().out
    assert main(["agent", "review", "R-1", "JWT-01", "--accept", *words]) == 1
    assert main(["agent", "jobs", "R-9"]) == 1


def test_a_forgotten_run_leaves_nothing_behind(tmp_path: Path) -> None:
    path = tmp_path / "runs.db"
    ledger = Ledger(path)
    for run in ("R-1", "R-2"):
        ledger.start(run, ["RBAC-01"], "x")
        ledger.finish(run, "RBAC-01", "completed", f"private-{run}")
        ledger.add_check(run, "RBAC-01", "case", f'{{"reply": "private-{run}"}}')
        ledger.add_leftover(run, "RBAC-01", f"private-{run}")
    assert ledger.forget("R-1") == 4 and ledger.forget("R-1") == 0
    assert (ledger.jobs("R-1"), ledger.checks("R-1"), ledger.leftovers("R-1")) == ([], [], [])
    assert ledger.jobs("R-2") and ledger.checks("R-2") and ledger.leftovers("R-2")
    kept = path.read_bytes()
    assert b"private-R-1" not in kept and b"private-R-2" in kept
    assert ledger.start("R-1", ["RBAC-01"], "x")
