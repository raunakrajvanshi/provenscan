"""Details are deleted when their agreed time is over, and the score summary stays."""

import re
import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest

from provenscan.code_inspection.service import CodeInspector, CodeRecord
from provenscan.consent.store import DELETED
from provenscan.findings.models import FindingError
from provenscan.library.catalogue import ENTRY_IDS
from provenscan.reports.people import ReportError
from tests.consent_samples import OWNER
from tests.report_world import OTHER, PROJECT, ReportWorld

DAY = timedelta(days=1)


@pytest.fixture
def world(tmp_path: Path) -> ReportWorld:
    world = ReportWorld(tmp_path)
    world.check()
    return world


def over(world: ReportWorld) -> None:
    """The permission ends after 7 days, and details are kept for 30 more."""
    world.live.now = world.consent.get(world.live.consent_id).details.ends_at + 30 * DAY


def traces(world: ReportWorld) -> list[Path]:
    return list((world.folder / "traces").iterdir())


def test_nothing_is_deleted_before_the_agreed_time(world: ReportWorld) -> None:
    before = world.report()
    over(world)
    world.live.wait(-1)
    assert world.agreed.runs_over() == set() and world.cleanup.run() == []
    assert world.report() == before and traces(world)


def test_everything_but_the_summary_is_deleted(world: ReportWorld) -> None:
    [finding] = world.findings.findings(PROJECT)
    evidence, [score] = finding.proofs[0].evidence, world.office().history(PROJECT)
    over(world)
    notes = world.cleanup.run()
    assert len(notes) == 6 and all(int(note.rpartition(" ")[2]) > 0 for note in notes)

    assert world.findings.findings(PROJECT) == [] and traces(world) == []
    with pytest.raises(FindingError):
        world.findings.evidence(evidence)
    assert world.ledger().jobs(world.live.run) == []
    [left] = world.office().history(PROJECT)
    assert left == score.summary() and left.trimmed and left.result.deductions == ()
    assert (left.result.total, left.result.label) == (39, "Stop and fix")
    assert left.result.areas == score.result.areas
    with world.live.records.open() as db:
        assert db.verify()[0] == len(db.entries())
        assert [one for one in db.entries() if one["event"] == "request"]  # what we did stays
    assert world.consent.get(world.live.consent_id).state == "expired"


def test_deleted_details_are_in_no_file(world: ReportWorld) -> None:
    """Also not in the free space of a database."""
    [finding] = world.findings.findings(PROJECT)
    found = world.findings.evidence(finding.proofs[0].evidence)
    replies = " ".join(one.reply for one in found.exchanges)
    private = re.findall(r"REF-\w+", replies)[0]

    def files_with(word: str) -> set[str]:
        files = [*world.folder.glob("*"), *world.folder.glob("traces/*")]
        return {one.name for one in files if one.is_file() and word.encode() in one.read_bytes()}

    assert files_with(finding.id) == {"findings.db", "scores.db"}
    assert files_with(private) == {"findings.db", "gateway.db"}
    over(world)
    world.cleanup.run()
    assert files_with(finding.id) == files_with(private) == set()


def test_a_second_cleanup_has_nothing_to_do(world: ReportWorld) -> None:
    over(world)
    assert world.cleanup.run() and world.cleanup.run() == []
    with world.live.records.open() as db:
        assert [one["run"] for one in db.entries() if one["event"] == "forget"] == [world.live.run]


def test_a_withdrawal_starts_the_count(world: ReportWorld) -> None:
    world.consent.withdraw(world.live.consent_id, OWNER, "we changed our mind")
    world.live.now += 30 * DAY - timedelta(seconds=1)
    assert world.cleanup.run() == []
    world.live.wait(1)
    assert world.cleanup.run() and world.report().deleted


def test_the_permission_says_how_long(tmp_path: Path) -> None:
    world = ReportWorld(tmp_path)
    world.live.consent_id = world.permission(PROJECT, keep_details_days=1)
    world.check()
    ends = world.consent.get(world.live.consent_id).details.ends_at
    world.live.now = ends + DAY - timedelta(seconds=1)
    assert world.cleanup.run() == []
    world.live.wait(1)
    assert world.live.run in world.agreed.runs_over() and world.cleanup.run()


def test_a_newer_permission_keeps_the_findings_but_not_the_old_evidence(
    world: ReportWorld,
) -> None:
    """The finding is still open and still needed. How it was proven back then isn't kept."""
    [finding] = world.findings.findings(PROJECT)
    over(world)
    world.live.now -= DAY
    world.permission(PROJECT)
    world.live.now += DAY
    assert world.agreed.projects_over() == set()
    assert world.cleanup.run()
    [left] = world.findings.findings(PROJECT)
    assert left == finding
    with pytest.raises(FindingError):
        world.findings.evidence(finding.proofs[0].evidence)


def test_old_evidence_is_hidden_before_it_is_deleted(world: ReportWorld) -> None:
    """The project is still being tested, but the first permission's time is over."""
    over(world)
    world.live.now -= DAY
    world.live.consent_id = world.permission(PROJECT)
    world.live.now += DAY
    assert world.agreed.projects_over() == set()
    assert world.report().deleted and world.report().findings == ()  # the first run's score
    world.live.run = world.desk.job().run_id
    world.run(world.live.run)
    world.score()
    report = world.report()
    assert not report.deleted and report.findings[0].endpoints
    [finding] = world.findings.findings(PROJECT)
    assert world.findings.evidence(finding.proofs[0].evidence)  # it's still there
    assert [one.evidence for one in report.findings[0].proofs] == [None]


def test_a_draft_keeps_nothing_alive(world: ReportWorld) -> None:
    over(world)
    world.permission(PROJECT, approve=False)
    assert world.agreed.projects_over() == {PROJECT} and world.cleanup.run()
    assert world.findings.findings(PROJECT) == []


def test_other_projects_are_left_alone(world: ReportWorld) -> None:
    old, before = world.live.run, world.live.consent_id
    over(world)
    world.live.now -= DAY
    world.live.consent_id = world.permission(OTHER)
    run = world.desk.job().run_id
    world.run(run)
    kept = world.office().make(OTHER, run, "product_docs")
    world.live.now += DAY
    assert old in world.agreed.runs_over() and run not in world.agreed.runs_over()
    assert world.cleanup.run() and before
    assert len(world.ledger().jobs(run)) == len(ENTRY_IDS)
    assert world.office().history(OTHER) == [kept] and not kept.trimmed


def test_one_damaged_file_does_not_save_the_rest(world: ReportWorld) -> None:
    with sqlite3.connect(world.folder / "findings.db") as db:
        db.execute("DROP TRIGGER history_no_update")
        db.execute("UPDATE history SET by = 'Mallory'")
    over(world)
    with pytest.raises(ReportError, match="couldn't be deleted.*records of findings"):
        world.cleanup.run()
    assert world.office().history(PROJECT)[0].trimmed and traces(world) == []
    assert world.ledger().jobs(world.live.run) == []


def test_a_run_without_a_permission_stops_the_cleanup(world: ReportWorld) -> None:
    """Something is wrong then, and nobody can say how long its details may be kept."""
    with sqlite3.connect(world.folder / "gateway.db") as db:
        db.execute("UPDATE runs SET consent_id = 'C-gone' WHERE id = ?", (world.live.run,))
    with pytest.raises(ReportError, match=f"no permission: {world.live.run}"):
        world.cleanup.run()


def test_what_is_over_is_not_shown_even_if_it_is_still_there(world: ReportWorld) -> None:
    over(world)
    report = world.report()
    assert world.findings.findings(PROJECT) and report.deleted
    assert not (report.findings or report.tests or report.others or report.changed_since)
    assert report.score and report.score.result.deductions == ()
    assert "39" in report.main_reason
    shown = report.model_dump_json()
    world.cleanup.run()
    assert world.report().model_dump_json() == shown


def test_deletions_are_written_down(world: ReportWorld) -> None:
    over(world)
    world.cleanup.run()
    with world.findings._store.open() as history:  # pyright: ignore[reportPrivateUsage]
        notes = history.entries(DELETED)
    assert {(one.by, one.reason) for one in notes} == {("code", "the agreed time is over")}


def test_records_and_forgotten_copies_of_the_code_are_deleted(
    world: ReportWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = world.live.run
    record = CodeRecord(run_id=run, project=PROJECT, consent_id="C-1", commit="a" * 40,
                        folders=("src",))  # fmt: skip
    world.code.save(record, "inspect", "a test")

    def two(_: CodeInspector) -> int:
        return 2

    monkeypatch.setattr(CodeInspector, "clean_up", two)
    assert world.cleanup.run() == ["copies of code that were left behind: 2"]
    over(world)
    assert "records of code inspections: 1" in world.cleanup.run()
    assert world.code.record(run) is None


def test_what_was_learned_from_a_project_goes_with_it(world: ReportWorld) -> None:
    assert world.learning.collect(PROJECT) == 1
    over(world)
    assert "decisions and lessons for learning: 1" in world.cleanup.run()
    assert world.learning.feedback() == []
