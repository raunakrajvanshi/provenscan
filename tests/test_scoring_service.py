"""From a run to a kept score: real findings of the stand-in clinic, and the commands."""

import asyncio
import shutil
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from provenscan.cli import main
from provenscan.code_inspection.cli import inspector
from provenscan.code_inspection.leads import new_lead
from provenscan.code_inspection.service import CodeRecord
from provenscan.consent.store import Store, TamperedError
from provenscan.core.planner import Ledger
from provenscan.core.runner import JobStatus
from provenscan.findings.service import FindingsService
from provenscan.library.catalogue import ENTRY_IDS, approve
from provenscan.scoring.rules import Rules, read_rules
from provenscan.scoring.score import ScoreError
from provenscan.scoring.service import SavedScore, ScoreService
from provenscan.versions import tests_version as version_of
from tests import library_world
from tests.clinic_world import ClinicWorld
from tests.consent_samples import START
from tests.findings_world import REVIEWER, Desk, Scripted, claim, versions
from tests.scoring_world import found

RULES = read_rules()


@dataclass
class Office:
    """A project with one run, in which every test was completed."""

    folder: Path
    entries: Sequence[str] = ENTRY_IDS
    endings: dict[str, JobStatus] = field(default_factory=dict[str, JobStatus])
    now: datetime = START

    def __post_init__(self) -> None:
        self.ledger = Ledger(self.folder / "runs.db")
        self.findings = FindingsService(
            Store(self.folder / "findings.db"), library_world.catalogue(*ENTRY_IDS),
            clock=lambda: self.now,
        )  # fmt: skip
        self.run("R-1")

    def run(self, name: str) -> None:
        self.ledger.start(name, self.entries, "x")
        for entry in self.entries:
            self.ledger.finish(name, entry, self.endings.get(entry, "completed"), "tried")

    def service(self, rules: Rules = RULES, not_approved: str = "") -> ScoreService:
        store = Store(self.folder / "scores.db", about="scores")
        return ScoreService(
            store, self.findings, self.ledger, rules, not_approved, clock=lambda: self.now
        )

    def make(self, run: str = "R-1") -> SavedScore:
        self.now += timedelta(minutes=1)
        return self.service().make("clinic", run, "product_docs")


@pytest.fixture
def office(tmp_path: Path) -> Office:
    return Office(tmp_path)


def test_from_a_proven_problem_to_its_fix(tmp_path: Path) -> None:
    """The real checks, replays and retest behind a score."""
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    office = Office(tmp_path)
    office.findings = desk.service
    desk.find("RBAC-01")
    assert office.make().result.total == 100 and office.make().result.status == "draft"
    [finding] = desk.prove()
    first = office.make().result
    assert first.status == "draft" and finding.severity == "critical" and first.total == 39
    assert first.deductions[0].finding_id == finding.id
    desk.service.confirm(finding.id, REVIEWER)
    assert (office.make().result.total, office.make().result.status) == (39, "final")
    desk.flaws()
    assert desk.retest(desk.service.get(finding.id)).state == "fixed"
    assert (office.make().result.total, office.make().result.status) == (100, "final")
    totals = [(one.result.total, one.result.status) for one in office.service().history("clinic")]
    assert totals == [(100, "draft"), (39, "draft"), (39, "final"), (100, "final")]


def test_claims_that_nobody_took_in_make_it_a_draft(office: Office) -> None:
    """Otherwise a run full of problems could get a final 100."""
    office.ledger.add_candidate("R-1", claim())
    made = office.make().result
    assert made.status == "draft"
    assert made.waiting == ("RBAC-01 at GET /notes/{id} was claimed, but not collected",)
    office.findings.collect(office.ledger, "R-1", "clinic", versions())
    assert "must still be repeated" in office.make().result.waiting[0]


def test_ai_only_claims_never_count(office: Office) -> None:
    office.ledger.add_candidate("R-1", claim(code=False))
    office.findings.collect(office.ledger, "R-1", "clinic", versions())
    made = office.make().result
    assert (made.total, made.status, made.deductions) == (100, "final", ())


def test_all_endpoints_of_a_problem_cost_once(office: Office) -> None:
    for endpoint in ("GET /notes/{id}", "PATCH /notes/{id}", "DELETE /notes/{id}"):
        office.ledger.add_candidate("R-1", claim(endpoint))
    office.findings.collect(office.ledger, "R-1", "clinic", versions())
    desk = Desk(ClinicWorld(office.folder))
    desk.service, desk.replayer = office.findings, Scripted()
    desk.prove()
    [deduction] = office.make().result.deductions
    assert deduction.points == 25 and deduction.endpoints == 3


@pytest.mark.parametrize("status", ["refused", "blocked", "failed"])
def test_a_test_that_did_not_finish_well_is_missing(tmp_path: Path, status: JobStatus) -> None:
    made = Office(tmp_path, endings={"JWT-05": status}).make().result
    assert [(one.entry_id, one.reason) for one in made.missing] == [("JWT-05", f"{status}: tried")]
    assert (made.completed, made.counted, made.total) == (22, 23, 100)


def test_an_unfinished_run_is_a_draft(office: Office) -> None:
    office.ledger.start("R-2", ENTRY_IDS, "x")
    for entry in ENTRY_IDS[1:]:
        office.ledger.finish("R-2", entry, "completed", "tried")
    made = office.make("R-2").result
    assert (made.status, made.missing[0].reason) == ("draft", "not finished")


def test_not_applicable_needs_a_person(tmp_path: Path) -> None:
    jwt = [entry for entry in ENTRY_IDS if entry.startswith("JWT")]
    office = Office(tmp_path, endings=dict.fromkeys(jwt, "not_applicable"))
    assert office.make().result.status == "incomplete"

    def decide(entry: str, accept: bool) -> None:
        office.findings.decide_test(
            office.ledger, "R-1", entry, accept=accept, by=REVIEWER, reason="no tokens"
        )

    for entry in jwt:
        decide(entry, True)
    made = office.make().result
    assert (made.status, made.total, made.counted) == ("final", 100, 15)
    assert [area.applies for area in made.areas] == [True, True, False]
    decide(jwt[0], False)
    made = office.make().result
    assert made.status == "incomplete" and made.missing[0].reason == "no tokens"


def test_areas_that_were_never_planned_are_missing(tmp_path: Path) -> None:
    """The owner agreed to access checks only, and 100 for a third of the tests would mislead."""
    entries = [entry for entry in ENTRY_IDS if entry.startswith("RBAC")]
    made = Office(tmp_path, entries=entries).make().result
    assert (made.status, made.completed, made.counted) == ("incomplete", 8, 23)
    assert made.missing[-1].reason == "it wasn't part of this run" and len(made.missing) == 15


def test_without_approved_rules_every_score_is_a_draft(office: Office) -> None:
    made = office.service(not_approved="not approved").make("clinic", "R-1", "product_docs")
    assert made.result.status == "draft" and made.result.total == 100
    assert made.result.waiting == ("SCORE-RULES can't be used for a final score: not approved",)


def test_code_only_leads_are_kept_with_the_score(office: Office) -> None:
    lead = found("critical", name="L-1", state="unproven", code_only=True)
    make = office.service().make
    made = make("clinic", "R-1", "product_docs_code", [lead])
    assert made.result.total == 100 and made.result.leads == (lead,)
    assert made.result.option == "product_docs_code"
    with pytest.raises(ScoreError, match="only code-only leads"):
        make("clinic", "R-1", "product_docs", [found("low")])


# Keeping scores


def test_old_scores_keep_their_rules(office: Office) -> None:
    old = office.make()
    harder = RULES.model_copy(update={"least_coverage": 90})
    with pytest.raises(ScoreError, match="they are still version 1. Raise the version"):
        office.service(harder).make("clinic", "R-1", "product_docs")
    with pytest.raises(ScoreError, match="still version 1"):  # also for another project
        office.service(harder).make("other", "R-1", "product_docs")
    newer = office.service(harder.model_copy(update={"version": 2}))
    new = newer.make("clinic", "R-1", "product_docs")
    assert newer.history("clinic") == [old, new]
    assert [one.result.rules_version for one in newer.history("clinic")] == [1, 2]
    with pytest.raises(ScoreError, match="still version 1"):  # it was used before version 2
        office.service(harder).make("clinic", "R-1", "product_docs")


def test_nothing_is_kept_twice(office: Office) -> None:
    first = office.make()
    assert office.make() == first and office.service().history("clinic") == [first]
    office.run("R-2")
    assert office.make("R-2") != first and len(office.service().history("clinic")) == 2
    assert office.make("R-1").run_id == "R-1" and len(office.service().history("clinic")) == 3
    assert office.service().history("other") == []


def test_a_summary_does_not_say_what_was_found(office: Office) -> None:
    lead = found("critical", name="L-1", state="unproven", code_only=True)
    office.service(not_approved="x").make("clinic", "R-1", "product_docs_code", [lead])
    office.run("R-2")
    other = office.make("R-2")
    assert office.service().forget({"R-1"}) == 1 and office.service().forget({"R-1"}) == 0
    first, second = office.service().history("clinic")
    assert first.trimmed and first.result.total == 100 and second == other
    assert first.result.leads == first.result.waiting == first.result.deductions == ()


def test_a_changed_score_is_noticed(office: Office) -> None:
    office.make()
    with sqlite3.connect(office.folder / "scores.db") as db:
        db.execute("DROP TRIGGER history_no_update")
        db.execute("UPDATE history SET body = replace(body, '100', '90')")
    with pytest.raises(TamperedError, match="scores history was altered"):
        office.service().history("clinic")


def test_an_unknown_run_gives_nothing(office: Office) -> None:
    with pytest.raises(ScoreError, match="no run with ID R-9"):
        office.service().make("clinic", "R-9", "product_docs")
    assert office.service().history("clinic") == []


# The commands

PROJECT = "Clinic booking app"


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """A real permission, gateway run and proven finding. The other tests are just completed."""
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    for name, path in {
        "RUNS": "", "LIBRARY": "", "GATEWAY_DB": "gateway.db", "CONSENT_DB": "consent.db",
    }.items():  # fmt: skip
        monkeypatch.setenv(f"PROVENSCAN_{name}", str(tmp_path / path))
    job = desk.job()
    desk.world.go("RBAC-01")
    desk.service.collect(desk.world.ledger(), job.run_id, PROJECT, versions())
    asyncio.run(desk.service.prove(
        desk.world.job(app=PROJECT, allowed=desk.allowed), desk.replayer, versions()
    ))  # fmt: skip
    ledger = Ledger(tmp_path / "runs.db")
    ledger.start(job.run_id, ENTRY_IDS, "x")
    for entry in ENTRY_IDS[:-1]:
        ledger.finish(job.run_id, entry, "completed", "tried")
    ledger.finish(job.run_id, ENTRY_IDS[-1], "blocked", "held\x1b[2J back")
    return job.run_id


def test_a_score_can_be_made_and_read(run: str, capsys: pytest.CaptureFixture[str]) -> None:
    """Only the run is named. The project and the option come from its permission."""
    assert main(["score", "make", run]) == 0
    made = capsys.readouterr().out
    assert f"'{PROJECT}': 39 out of 100, Stop and fix (draft)" in made
    assert "Access control: 15 of 40" in made and "RBAC-01 critical" in made
    assert "limited to 39 by an open critical problem, otherwise 75" in made
    assert "22 of 23 tests (95.6%)" in made and "missing JWT-08: 'blocked: held" in made
    assert "needs a review" in made and "SCORE-RULES can't be used for a final score" in made
    assert f"run {run}" in made and "option product_docs, rules version 1" in made
    assert "\x1b" not in made
    assert main(["score", "show", PROJECT]) == 0 and capsys.readouterr().out == made
    assert main(["score", "history", PROJECT]) == 0
    assert "39 out of 100, Stop and fix (draft), rules version 1" in capsys.readouterr().out


def test_leads_from_the_code_are_compared_first_and_take_no_points(
    run: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    findings = FindingsService(Store(tmp_path / "findings.db", about="findings"))
    [finding] = findings.findings(PROJECT)
    assert main(["score", "make", run]) == 0
    before = capsys.readouterr().out
    leads = (
        new_lead(1, "RBAC-01", "src/a.py", 7, "no check", finding.endpoints, "rule"),
        new_lead(2, "SQLI-01", "src/b.py", 9, "built from text", ("GET /x",), "rule"),
    )
    record = CodeRecord(run_id=run, project=PROJECT, consent_id="C-1", commit="a" * 40,
                        folders=("src",), leads=leads)  # fmt: skip
    inspector().save(record, "scan", "2 leads")
    assert main(["score", "make", run]) == 1 and "sources.yaml" in capsys.readouterr().err
    shutil.copy(library_world.DATA / "sources.yaml", tmp_path)
    for name in ("catalogue", "guides"):
        shutil.copytree(library_world.DATA / name, tmp_path / name)
    assert main(["score", "make", run]) == 0
    assert capsys.readouterr().out.split("\n")[0] == before.split("\n")[0]
    [place] = findings.get(finding.id).code
    assert (place.file, place.line) == ("src/a.py", 7)
    with Store(tmp_path / "scores.db", about="scores").open() as history:
        last = history.entries(PROJECT)[-1].body["result"]
    assert [(one["id"], one["code_only"]) for one in last["leads"]] == [("L-2", True)]


def test_a_score_keeps_the_version_of_the_tests(run: str, tmp_path: Path) -> None:
    assert main(["score", "make", run]) == 0
    with Store(tmp_path / "scores.db", about="scores").open() as history:
        [entry] = history.entries(PROJECT)
    assert entry.body["tests_version"] == version_of(tmp_path)


def test_a_final_score_needs_approved_rules_too(
    run: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    [finding] = FindingsService(Store(tmp_path / "findings.db")).findings(PROJECT)
    assert main(["findings", "confirm", finding.id, "--by", REVIEWER]) == 0
    assert main(["score", "make", run]) == 0 and "(draft)" in capsys.readouterr().out
    approve(tmp_path / "approvals.yaml", [RULES], [RULES.id], "Sam Security", START)
    assert main(["score", "make", run]) == 0
    final = capsys.readouterr().out
    assert "39 out of 100, Stop and fix\n" in final and "not final" not in final


def test_an_incomplete_check_says_so(run: str, tmp_path: Path,
                                     capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    with sqlite3.connect(tmp_path / "runs.db") as db:
        db.execute("UPDATE jobs SET status = 'failed' WHERE entry_id LIKE 'JWT%'")
    assert main(["score", "make", run]) == 1
    shown = capsys.readouterr().out
    assert "no score, because the check is incomplete" in shown and "out of 100" not in shown
    assert "fewer than 80%" in shown and "missing JWT-01" in shown and "RBAC-01" in shown


def test_mistakes_are_explained(
    run: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for args in (["make", "R-9"], ["make", ""], ["show", "other"], ["history", "other"]):
        assert main(["score", *args]) == 1
    errors = capsys.readouterr().err
    assert errors.count("no run with ID") == 2 and errors.count("no score for 'other'") == 2
    monkeypatch.setenv("PROVENSCAN_GATEWAY_DB", str(tmp_path / "nothing.db"))
    assert main(["score", "make", run]) == 1
    assert "no run has been recorded yet" in capsys.readouterr().err
    assert not (tmp_path / "nothing.db").exists()
