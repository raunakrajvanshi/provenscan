"""What the pages show: the stored score, and nothing that contradicts it."""

import shutil
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from provenscan.code_inspection.service import CodeRecord
from provenscan.findings.models import CodePlace, FindingError
from provenscan.library.catalogue import ENTRY_IDS
from provenscan.reports.data import ProjectSummary, project_id
from provenscan.reports.people import ReportError
from provenscan.reports.plain import PLAIN_FILE, PlainTexts, read_plain
from provenscan.versions import tests_version as version_of
from tests import library_world
from tests.consent_samples import OWNER
from tests.findings_world import REVIEWER
from tests.report_world import OTHER, PROJECT, ReportWorld

PLACE = CodePlace(file="src/a.py", line=3, commit="a" * 40)


@pytest.fixture
def world(tmp_path: Path) -> ReportWorld:
    return ReportWorld(tmp_path)


# One project


def test_a_report_shows_the_stored_score(world: ReportWorld) -> None:
    world.check(without=["JWT-08"])
    [stored], report = world.office().history(PROJECT), world.report()
    assert report.score == stored and not report.changed_since and not report.deleted
    [finding] = report.findings
    [deduction] = stored.result.deductions
    assert (finding.id, finding.severity, finding.points) == (
        deduction.finding_id, "critical", deduction.points,
    )  # fmt: skip
    assert (finding.state, finding.reviewer) == ("confirmed", REVIEWER)
    assert finding.endpoints and finding.proofs[0].outcome == "proven" and finding.sources
    evidence = finding.proofs[0].evidence
    assert evidence and {one.part for one in evidence.exchanges} == {"control", "proof"}
    assert finding.test and finding.test.control and finding.test.fix and finding.test.safe_steps
    assert report.main_reason == (
        "A critical problem is open. Until it's fixed, the score can't be higher than 39."
        " Without this limit it would be 75."
    )
    assert [one.entry_id for one in report.tests] == list(ENTRY_IDS)
    [missing] = report.not_tested
    assert (missing.entry_id, missing.ending, missing.reason) == (
        "JWT-08", "blocked", "held <b>back</b>",
    )  # fmt: skip


def test_the_score_is_not_calculated_again(world: ReportWorld) -> None:
    [finding] = world.check()
    world.findings.set_severity(finding.id, "low", REVIEWER, "only names")
    report = world.report()
    assert report.changed_since
    assert (report.findings[0].severity, report.findings[0].points) == ("critical", 25)
    assert report.score and report.score.result.total == 39
    world.score()
    assert not world.report().changed_since and world.report().findings[0].severity == "low"


def test_a_finding_that_was_rejected_since(world: ReportWorld) -> None:
    [finding] = world.check(confirm=False)
    assert world.report().findings[0].state == "proven"
    world.findings.reject(finding.id, REVIEWER, "these are public")
    report = world.report()
    assert report.changed_since and report.findings[0].state == "rejected" and not report.others
    world.score()
    report = world.report()
    assert not report.changed_since and report.findings == ()
    [other] = report.others
    assert (other.id, other.state, other.reason) == (finding.id, "rejected", "these are public")
    assert report.main_reason == "No problems were found in the tested areas."


def test_an_incomplete_check(world: ReportWorld) -> None:
    world.check(without=[one for one in ENTRY_IDS if one.startswith("JWT")])
    report = world.report()
    assert report.score and report.score.result.total is None
    assert report.main_reason.startswith("There is no score, because ")
    assert len(report.not_tested) == 8


def test_tests_that_do_not_apply(world: ReportWorld) -> None:
    world.check()
    ledger, run = world.ledger(), "R-more"
    ledger.start(run, ENTRY_IDS[:-1], "x")
    for entry in ENTRY_IDS[:-1]:
        gone = entry in ("JWT-05", "JWT-06", "JWT-07")
        ledger.finish(run, entry, "not_applicable" if gone else "completed", "no tokens")
    for entry, accept in (("JWT-05", True), ("JWT-06", False)):
        world.findings.decide_test(ledger, run, entry, accept=accept, by=REVIEWER, reason="seen")
    saved = world.office().history(PROJECT)[-1].model_copy(update={"run_id": run})
    ended = {one.entry_id: (one.ending, one.reason, one.known)
             for one in world.reports._tests(saved)}  # pyright: ignore[reportPrivateUsage]  # fmt: skip
    assert ended["JWT-05"] == (f"not applicable, accepted by {REVIEWER}", "seen", True)
    assert ended["JWT-06"] == (f"not applicable, rejected by {REVIEWER}", "seen", False)
    assert ended["JWT-07"] == ("not applicable, waiting for a reviewer", "no tokens", False)
    assert ended["JWT-08"] == ("not planned", "it wasn't part of this run", False)
    assert ended["JWT-01"] == ("completed", "", True)


def test_a_project_without_a_score(world: ReportWorld) -> None:
    report = world.report()
    assert report.score is None and report.main_reason == "There is no score yet."


def test_lost_records_are_not_hidden(world: ReportWorld) -> None:
    world.check()
    world.ledger().forget(world.live.run)
    with pytest.raises(ReportError, match="records of run .* are missing"):
        world.report()


def test_the_place_in_the_code(world: ReportWorld) -> None:
    [finding] = world.check()
    linked = world.findings.link_code(finding.id, [PLACE, PLACE], "code inspection")
    assert linked.code == (PLACE,) and linked.state == "confirmed"
    report = world.report()
    assert report.findings[0].code == (PLACE,) and not report.changed_since
    world.findings.reject(finding.id, REVIEWER, "public")
    with pytest.raises(FindingError, match="is rejected, so no code can be linked"):
        world.findings.link_code(finding.id, [PLACE], "code inspection")


@pytest.mark.parametrize("wrong", [{"line": 0}, {"file": ""}, {"commit": "main"}])
def test_a_place_in_the_code_is_exact(wrong: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        CodePlace.model_validate(PLACE.model_dump() | wrong)


# Every project


def summary(world: ReportWorld, project: str = PROJECT) -> ProjectSummary:
    return next(one for one in world.reports.summaries() if one.project == project)


def test_a_summary(world: ReportWorld) -> None:
    before = summary(world)
    assert (before.status, before.total, before.consent) == ("not checked", None, "active")
    world.check(without=["JWT-08"])
    [stored], after = world.office().history(PROJECT), summary(world)
    assert (after.status, after.total, after.label) == ("final", 39, "Stop and fix")
    assert (after.completed, after.counted, after.option) == (22, 23, "product_docs")
    assert (after.checked_at, after.compare, after.change) == (stored.at, "first", None)
    assert (after.rules_version, after.tests_version) == (1, "t1")


def test_the_change_since_the_last_check(world: ReportWorld) -> None:
    [finding] = world.check()
    world.findings.set_severity(finding.id, "low", REVIEWER, "only names")
    world.score()
    assert summary(world).compare == "first"  # the same run twice isn't progress
    low = world.office().history(PROJECT)[-1].result.total or 0
    world.findings.reject(finding.id, REVIEWER, "public")
    world.live.run = world.desk.job().run_id
    world.run(world.live.run)
    world.score()
    assert summary(world).total == 100 and summary(world).change == 100 - low > 0


@pytest.mark.parametrize("what", ["tests", "unknown tests", "rules", "no number"])
def test_what_cannot_be_compared(world: ReportWorld, what: str) -> None:
    if what == "unknown tests":
        world.tests_version = ""
    world.check()
    world.live.run = world.desk.job().run_id
    world.run(world.live.run, ENTRY_IDS[:8] if what == "no number" else ())
    if what == "tests":
        world.tests_version = "t2"
    if what == "rules":
        world.rules = world.rules.model_copy(update={"version": 2})
    world.score()
    found = summary(world)
    assert found.change is None
    assert found.compare == {"rules": "other rules", "no number": "no number"}.get(
        what, "other tests"
    )


def test_a_paused_run_hides_the_number(world: ReportWorld) -> None:
    world.check()
    with world.live.records.open() as db:
        db.set_state(world.live.run, "paused")
    found = summary(world)
    assert (found.status, found.total, found.label, found.change) == ("paused", None, "", None)


def test_an_old_paused_run_does_not(world: ReportWorld) -> None:
    """Its permission is over, so it will never go on."""
    world.check()
    with world.live.records.open() as db:
        db.set_state(world.live.run, "paused")
    world.consent.withdraw(world.live.consent_id, OWNER, "enough")
    assert summary(world).status == "final" and summary(world).consent == "withdrawn"


def test_projects_are_in_order_of_name(world: ReportWorld) -> None:
    world.check()
    for project in ("zebra", "Apple", "banana"):
        world.permission(project, approve=False)
    names = [one.project for one in world.reports.summaries()]
    assert names == ["Apple", "banana", PROJECT, "zebra"]
    assert summary(world, "Apple").consent == "draft"


def test_a_draft_does_not_change_what_is_shown(world: ReportWorld) -> None:
    world.permission(PROJECT, approve=False)
    assert summary(world).consent == "active"


def test_a_project_is_found_by_its_id_only(world: ReportWorld) -> None:
    reports = world.reports
    assert reports.find(project_id(PROJECT)) == PROJECT and project_id(PROJECT).startswith("P-")
    assert reports.find(PROJECT) is None and reports.find(project_id(OTHER)) is None


def test_a_summary_has_no_place_for_details() -> None:
    """P1: a new field needs a decision about who may see it."""
    assert set(ProjectSummary.model_fields) == {
        "project", "project_id", "status", "total", "label", "change", "compare", "completed",
        "counted", "option", "consent", "checked_at", "rules_version", "tests_version",
    }  # fmt: skip


# Texts and versions


def test_every_test_has_a_plain_text() -> None:
    texts = read_plain()
    assert set(texts.texts) == set(ENTRY_IDS)
    for one in texts.texts.values():
        words = f" {one.name} {one.could_happen} {one.who} {one.ask_for} ".casefold()
        for term in ("jwt", "rbac", "sql", "endpoint", "claim", "payload", "api", "idor", "hs256"):
            assert f" {term}" not in words, (term, one.name)


@pytest.mark.parametrize("change", ["missing", "more", "empty"])
def test_plain_texts_must_be_complete(change: str) -> None:
    data = yaml.safe_load(PLAIN_FILE.read_text())
    if change == "missing":
        del data["texts"]["JWT-01"]
    if change == "more":
        data["texts"]["JWT-99"] = data["texts"]["JWT-01"]
    if change == "empty":
        data["texts"]["JWT-01"]["who"] = " "
    with pytest.raises(ValidationError):
        PlainTexts.model_validate(data)


def test_any_change_of_a_plain_text_has_another_digest() -> None:
    texts = read_plain()
    one = texts.texts["JWT-01"].model_copy(update={"who": "The people next door"})
    assert texts.model_copy(update={"texts": texts.texts | {"JWT-01": one}}).digest != texts.digest


def test_the_report_says_that_the_texts_are_not_approved(tmp_path: Path) -> None:
    world = ReportWorld(tmp_path, not_approved="not approved")
    world.check()
    assert world.report().plain_not_approved == "not approved"


def test_the_version_of_the_tests(tmp_path: Path) -> None:
    """It changes with a test, but an approval doesn't make scores incomparable."""
    data = tmp_path / "library"
    shutil.copytree(library_world.DATA, data, ignore=shutil.ignore_patterns("approvals.yaml"))
    first = version_of(data)
    (data / "approvals.yaml").write_text("[]")
    assert version_of(data) == first and len(first) == 12
    for path in (data / "sql_templates.yaml", next(iter((data / "catalogue").glob("*.yaml")))):
        before = version_of(data)
        path.write_text(path.read_text() + "\n# changed\n")
        assert version_of(data) != before


def test_the_newest_code_inspection_is_in_the_report(world: ReportWorld) -> None:
    world.check()
    record = CodeRecord(run_id=world.live.run, project=PROJECT, consent_id="C-1",
                        commit="a" * 40, folders=("src",), files=3)  # fmt: skip
    assert world.report().code is None
    world.code.save(record, "inspect", "a test")
    assert world.report().code == record
