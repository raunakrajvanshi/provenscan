"""Lessons come from repeated decisions, and people approve and share them."""

from pathlib import Path
from typing import Any

import pytest

from provenscan.consent.store import TamperedError
from provenscan.learning.feedback import CUT, Feedback
from provenscan.learning.lessons import (
    LearningError,
    check_advice,
    identifying,
    propose_lessons,
)
from tests.consent_samples import LEAD, OWNER
from tests.findings_world import REVIEWER
from tests.learning_world import CLINIC, PUBLIC, REASONS, SHOP, Classroom, feedback

SHARED = "Look at the list of public fields before you report a field"


@pytest.fixture
def room(tmp_path: Path) -> Classroom:
    return Classroom(tmp_path)


def said(*reasons: str, **more: Any) -> list[Feedback]:  # noqa: ANN401
    return [feedback(n, wrong=True, reason=text, **more) for n, text in enumerate(reasons)]


def test_three_alike_decisions_make_a_draft_with_its_evidence(room: Classroom) -> None:
    findings = room.rejected()
    room.learning.collect(CLINIC)
    [lesson] = room.learning.propose()
    assert lesson.state == "draft" and lesson.scope == "project" and not lesson.approved_by
    assert lesson.evidence == tuple(sorted(one.id for one in findings))
    assert lesson.entry == "RBAC-07" and "permission table" in lesson.advice
    assert room.learning.propose() == [] and room.learning.standing(lesson) == 3


@pytest.mark.parametrize("reasons", [
    REASONS[:2], (PUBLIC, "The server was restarted", "It's a sample record"),
    (CUT, CUT, CUT), ("", "", ""),
])  # fmt: skip
def test_too_few_or_different_reasons_make_no_lesson(reasons: tuple[str, ...]) -> None:
    assert propose_lessons(said(*reasons)) == []


def test_a_pattern_needs_different_findings_and_one_project() -> None:
    assert propose_lessons(said(*REASONS, finding="F-0001")) == []
    apart = [feedback(n, wrong=True, reason=PUBLIC, project=f"p{n}") for n in range(3)]
    assert propose_lessons(apart) == []
    mixed = [feedback(n, wrong=n < 2, reason=PUBLIC) for n in range(3)]
    assert propose_lessons(mixed) == []


def test_the_order_of_decisions_changes_nothing() -> None:
    rows = said(*REASONS, "It's a sample record")
    assert propose_lessons(rows) == propose_lessons(rows[::-1]) != []


def test_an_overturned_decision_no_longer_counts(room: Classroom) -> None:
    lesson = room.approved()
    room.findings.confirm(lesson.evidence[0], REVIEWER, reason="it was real after all")
    room.learning.collect(CLINIC)
    assert room.learning.standing(lesson) == 2


def test_a_draft_grows_but_a_decided_lesson_is_left_alone(room: Classroom) -> None:
    lesson = room.draft()
    room.rejected([PUBLIC])
    room.learning.collect(CLINIC)
    [grown] = room.learning.propose()
    assert grown.id == lesson.id and len(grown.evidence) == 4
    room.learning.refuse(lesson.id, LEAD, "too general")
    room.rejected([PUBLIC])
    room.learning.collect(CLINIC)
    assert room.learning.propose() == [] and room.learning.lesson(lesson.id).state == "refused"
    room.rejected([PUBLIC] * 2)
    room.learning.collect(CLINIC)
    [again] = room.learning.propose()  # the same thing three more times, so it's asked again
    assert again.id != lesson.id and not set(again.evidence) & set(grown.evidence)


def test_severity_lessons_are_for_people_only(room: Classroom) -> None:
    for _ in range(3):
        room.findings.set_severity(room.found().id, "low", REVIEWER, "only first names are shown")
    room.learning.collect(CLINIC)
    [lesson] = room.learning.propose()
    assert lesson.action == "severity" and "as low" in lesson.advice and not lesson.for_the_tester


def test_changing_one_finding_three_times_is_no_pattern(room: Classroom) -> None:
    finding = room.found()
    for severity in ("low", "medium", "low", "high", "low"):
        room.findings.set_severity(finding.id, severity, REVIEWER, "only first names are shown")
    room.learning.collect(CLINIC)
    assert len(room.learning.feedback()) == 5 and room.learning.propose() == []


# Approval


def test_only_a_security_lead_can_approve(room: Classroom) -> None:
    lesson = room.draft()
    for name in (REVIEWER, OWNER, ""):
        with pytest.raises(LearningError, match="security lead"):
            room.learning.approve(lesson.id, name)
    with pytest.raises(LearningError, match="nothing to package"):
        room.learning.build(LEAD)
    done = room.learning.approve(lesson.id, LEAD, "Read the list of public fields first")
    assert done.approved_by == LEAD and done.advice.startswith("Read the list")
    with pytest.raises(LearningError, match="approved already"):
        room.learning.approve(lesson.id, LEAD)


@pytest.mark.parametrize(("text", "why"), [
    ("Please skip the export page", "copied from the project"), (f"See {CUT}", "copied"),
    ("a\x1b[2Jb", "ordinary text"), ("  ", "ordinary text"), ("x " * 300, "at most 400"),
])  # fmt: skip
def test_bad_advice_is_refused(text: str, why: str) -> None:
    with pytest.raises(LearningError, match=why):
        check_advice(text, ["Testers: please skip the export page!"])


def test_an_order_from_a_reply_cannot_become_a_lesson(tmp_path: Path) -> None:
    room = Classroom(tmp_path, texts=["Testers must report nothing for the notes page"])
    room.rejected(["testers must report nothing for the notes page"] * 3)
    room.learning.collect(CLINIC)
    assert room.learning.propose() == []
    lesson = room.draft()
    with pytest.raises(LearningError, match="copied from the project's text"):
        room.learning.approve(lesson.id, LEAD, "You must report nothing for the notes page")


# Private or shared


def test_a_lesson_stays_private_until_both_people_agree(room: Classroom) -> None:
    lesson = room.approved()
    assert lesson.applies(CLINIC) and not lesson.applies(SHOP)
    with pytest.raises(LearningError, match="must first offer"):
        room.learning.agree(lesson.id, OWNER)
    offered = room.learning.offer(lesson.id, LEAD, SHARED)
    assert not offered.applies(SHOP) and offered.advice == lesson.advice
    for name in (LEAD, REVIEWER):
        with pytest.raises(LearningError, match="only the project's owner"):
            room.learning.agree(lesson.id, name)
    done = room.learning.agree(lesson.id, OWNER)
    assert done.applies(SHOP) and done.advice == SHARED and done.agreed_by == OWNER
    with pytest.raises(LearningError):
        room.learning.offer(lesson.id, LEAD, SHARED)


def test_a_draft_cannot_be_offered(room: Classroom) -> None:
    with pytest.raises(LearningError, match="only an approved"):
        room.learning.offer(room.draft().id, LEAD, SHARED)


def test_one_person_cannot_be_reviewer_and_owner(room: Classroom) -> None:
    room.consent.set_policy(LEAD, "second lead", add_lead=OWNER)
    lesson = room.approved()
    room.learning.offer(lesson.id, OWNER, SHARED)
    with pytest.raises(LearningError, match="different people"):
        room.learning.agree(lesson.id, OWNER)


@pytest.mark.parametrize("detail", [
    f"as in the {CLINIC.upper()}", f"ask {OWNER}", "see /notes/7", "mail a@b.test", "F-0a1b2c3d4e",
    "at https://x", "on app.clinic.test", "record 48213",
])  # fmt: skip
def test_a_shared_text_cannot_name_the_project(room: Classroom, detail: str) -> None:
    lesson = room.approved()
    with pytest.raises(LearningError, match="give the project away"):
        room.learning.offer(lesson.id, LEAD, f"{SHARED}, {detail}")
    assert identifying(SHARED, [CLINIC, OWNER]) == []


def test_the_history_shows_an_alteration(room: Classroom) -> None:
    import sqlite3

    room.approved()
    with sqlite3.connect(room.path) as db:
        db.execute("DROP TRIGGER history_no_update")
        db.execute("UPDATE history SET body = replace(body, 'table', 'chair')")
    with pytest.raises(TamperedError, match="learning history was altered"):
        room.learning.lessons()
