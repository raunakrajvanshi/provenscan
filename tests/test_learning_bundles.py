"""A bundle goes live only if it's better, and goes back in one step."""

import ast
from collections.abc import Callable
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from provenscan.learning import bundle as bundles
from provenscan.learning.bundle import (
    PROTECTED,
    Active,
    Bundle,
    Rates,
    Share,
    no_better,
    protected_version,
    why_not,
)
from provenscan.learning.lessons import LearningError
from provenscan.learning.service import lessons_for_a_run
from provenscan.versions import ROOT
from tests.consent_samples import LEAD, OWNER, START
from tests.findings_world import REVIEWER
from tests.learning_world import CLINIC, PUBLIC, SHOP, Classroom, rates, verdict

SHARED = "Look at the list of public fields before you report a field"
SAME = rates((8, 10), (8, 10))


@pytest.fixture
def room(tmp_path: Path) -> Classroom:
    room = Classroom(tmp_path)
    room.approved()
    return room


# What is in it


def test_a_bundle_is_one_numbered_package(room: Classroom) -> None:
    [lesson] = room.learning.lessons()
    first, second = room.learning.build(LEAD), room.learning.build(LEAD)
    assert (first.version, second.version) == (1, 2) and first.digest == second.digest
    assert first.lessons == (lesson,) and first.model is None and "at least 50" in first.model_note
    assert room.learning.bundle(1) == first
    assert room.learning.bundles() == [(1, "not tested yet"), (2, "not tested yet")]


def test_a_live_bundle_never_changes(room: Classroom) -> None:
    before = room.release()
    room.learning.refuse(before.lessons[0].id, LEAD, "we saw a mistake")
    assert room.learning.live().bundle == before
    with pytest.raises(LearningError, match="nothing to package"):
        room.learning.build(LEAD)


def test_only_a_lead_can_build_release_or_go_back(room: Classroom) -> None:
    made = room.learning.build(LEAD)
    steps: list[Callable[[str], Any]] = [
        room.learning.build, lambda by: room.learning.settle(verdict(made), by),
        lambda by: room.learning.rollback(by, "why"),
    ]  # fmt: skip
    for step in steps:
        for name in (REVIEWER, OWNER, " "):
            with pytest.raises(LearningError, match="security lead"):
                step(name)
    assert room.learning.live().bundle is None


@pytest.mark.parametrize("part", [
    {"catalogue": ["RBAC-01"]}, {"gateway": {"rate": 1000}}, {"consent": "always"},
    {"score_rules": {}}, {"files": {"src/provenscan/gateway/engine.py": ""}},
])  # fmt: skip
def test_a_bundle_has_no_place_for_a_protected_part(room: Classroom, part: dict[str, Any]) -> None:
    """Design property P3."""
    body = room.learning.build(LEAD).model_dump(mode="json")
    assert Bundle.model_validate(body)
    with pytest.raises(ValidationError):
        Bundle.model_validate(body | part)
    with pytest.raises(ValidationError):
        Bundle.model_validate(body | {"lessons": [body["lessons"][0] | part]})


def test_a_bundle_cannot_hold_a_lesson_without_an_approval(room: Classroom) -> None:
    body = room.learning.build(LEAD).model_dump(mode="json")
    for change in ({"state": "draft"}, {"state": "refused"}, {"approved_by": ""}):
        with pytest.raises(ValidationError):
            Bundle.model_validate(body | {"lessons": [body["lessons"][0] | change]})


def test_learning_changes_no_protected_file(tmp_path: Path) -> None:
    before = protected_version()
    room = Classroom(tmp_path)
    room.approved()
    room.release()
    room.learning.rollback(LEAD, "a test")
    room.learning.forget([CLINIC])
    assert protected_version() == before


def test_any_change_of_a_protected_file_is_noticed(tmp_path: Path) -> None:
    assert all((ROOT / name).exists() or "approvals" in name for name in PROTECTED)
    seen = {protected_version(tmp_path)}
    for name in ("library_data/catalogue/rbac-01.yaml", "library_data/approvals.yaml",
                 "src/provenscan/gateway/scope.py", "src/provenscan/consent/service.py",
                 "src/provenscan/scoring/rules.yaml", "src/provenscan/sealed.py"):  # fmt: skip
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        for text in ("a", "b"):
            (tmp_path / name).write_text(text)
            seen.add(protected_version(tmp_path))
    assert len(seen) == 13


def test_learning_cannot_reach_the_gateway_the_score_or_any_answers() -> None:
    folder = Path(bundles.__file__).parent
    for path in folder.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            names = [node.module or ""] if isinstance(node, ast.ImportFrom) else (
                [one.name for one in node.names] if isinstance(node, ast.Import) else []
            )  # fmt: skip
            for name in names:
                assert not name.startswith((
                    "provenscan.gateway", "provenscan.scoring", "provenscan.evaluation",
                    "provenscan.library.catalogue", "practice_app", "pickle", "joblib",
                )), (path.name, name)  # fmt: skip


# Better or not


@pytest.mark.parametrize(("with_it", "good"), [
    (rates((9, 10), (8, 10)), True), (rates((8, 10), (9, 10)), True), (SAME, False),
    (rates((9, 10), (7, 10)), False), (rates((7, 10), (10, 10)), False),
    (rates((8001, 10000), (8, 10)), True), (rates((9, 10), (7999, 10000)), False),
    (rates((9, 10), (0, 0)), False),
    (rates((8, 10), (0, 0)), False), (rates((80, 100), (80, 100)), False),
])  # fmt: skip
def test_one_rate_must_rise_and_none_may_fall(with_it: Rates, good: bool) -> None:
    assert (no_better(SAME, with_it) == []) is good


def test_the_first_real_report_is_an_improvement() -> None:
    assert no_better(rates((0, 10), (0, 0)), rates((1, 10), (1, 1))) == []


shares = st.tuples(st.integers(0, 9), st.integers(0, 9)).map(
    lambda x: Share(part=min(x), whole=max(x))
)
both = st.builds(Rates, found=shares, real=shares)


@given(both, both, st.booleans())
def test_a_bundle_that_fails_the_gate_never_goes_live(
    without: Rates, with_it: Rates, exam: bool
) -> None:
    """Design property P2, for the rule itself."""
    made = Bundle(version=1, protected="p", made_by=LEAD, made_at=START)
    given_ = verdict(made, without=without, with_it=with_it, exam_passed=exam)
    if not why_not(made, given_, 0, "p"):
        assert exam

        def rate(share: Share) -> Fraction:
            return share.rate or Fraction(0)

        assert rate(with_it.found) >= rate(without.found)
        assert rate(with_it.real) >= rate(without.real)
        assert (rate(with_it.found), rate(with_it.real)) != (
            rate(without.found), rate(without.real)
        )  # fmt: skip


@pytest.mark.parametrize(("changes", "why"), [
    ({"exam_passed": False}, "final exam"), ({"with_it": SAME}, "neither"),
    ({"digest": "0"}, "another bundle"), ({"compared_with": 4}, "gone live since"),
    ({"protected": "p2"}, "have changed"), ({"reasons": ("it left the scope",)}, "left the scope"),
])  # fmt: skip
def test_a_failed_bundle_stays_out_for_good(
    room: Classroom, changes: dict[str, Any], why: str
) -> None:
    """Design property P2, in the store."""
    made = room.learning.build(LEAD)
    assert why in "; ".join(room.learning.settle(verdict(made, **changes), LEAD))
    assert room.learning.live() == Active() and room.learning.bundles() == [(1, "not released")]
    with pytest.raises(LearningError, match="tested already"):
        room.learning.settle(verdict(made), LEAD)
    assert "tested already" in room.learning.why_untestable(1)


def test_a_change_of_the_rules_after_packaging_needs_a_new_bundle(room: Classroom) -> None:
    made = room.learning.build(LEAD)
    assert room.learning.why_untestable(1) == ""
    room.protected = "p2"
    assert "have changed" in room.learning.why_untestable(1)
    assert "have changed" in room.learning.settle(verdict(made), LEAD)[0]


def test_a_bundle_without_advice_for_the_tester_is_not_tried(tmp_path: Path) -> None:
    room = Classroom(tmp_path)
    for _ in range(3):
        room.findings.set_severity(room.found().id, "low", REVIEWER, "only first names are shown")
    room.learning.collect(CLINIC)
    [lesson] = room.learning.propose()
    room.learning.approve(lesson.id, LEAD)
    assert "no advice for the tester" in room.learning.why_untestable(
        room.learning.build(LEAD).version
    )
    room.found()
    assert room.learning.queue(CLINIC)[1] == {}


# Going back


def test_going_back_takes_one_step(room: Classroom) -> None:
    one, two = room.release(), room.release()
    assert room.learning.live().bundle == two
    assert room.learning.rollback(LEAD, "more false alarms").bundle == one
    assert room.learning.bundles() == [(1, "live"), (2, "taken back")]
    assert room.learning.rollback(LEAD, "these too") == Active()
    with pytest.raises(LearningError, match="no bundle is live"):
        room.learning.rollback(LEAD, "again")
    three = room.learning.build(LEAD)
    assert not room.learning.settle(verdict(three), LEAD) and room.learning.live().bundle == three


def test_going_back_needs_a_reason(room: Classroom) -> None:
    room.release()
    with pytest.raises(LearningError, match="reason"):
        room.learning.rollback(LEAD, " ")
    assert room.learning.live().bundle


def test_a_bundle_that_cannot_load_is_replaced_by_the_one_before(room: Classroom) -> None:
    one, two = room.release(), room.release()
    store = room.learning._store  # pyright: ignore[reportPrivateUsage]
    with store.open() as history:  # as an older version of the program could have written it
        history.append("B-2", START, "x", "x", "x", two.model_dump(mode="json") | {"new": 1})
    live = room.learning.live()
    assert live.bundle == one and live.name == f"v1 {one.digest} (bundle v2 can't be loaded)"
    with store.open() as history:
        history.append("B-1", START, "x", "x", "x", {})
    assert room.learning.live().bundle is None and "v1" in room.learning.live().name


def test_with_a_damaged_history_the_tester_works_without_lessons(room: Classroom) -> None:
    room.release()
    assert lessons_for_a_run(lambda: room.learning).bundle
    room.path.with_suffix(".key").write_bytes(b"x" * 32)
    from provenscan.consent.store import Store

    room.learning._store = Store(room.path, about="learning")  # pyright: ignore[reportPrivateUsage]
    found = lessons_for_a_run(lambda: room.learning)
    assert found.bundle is None and "altered" in found.name
    assert found.about("RBAC-07", CLINIC) == ()


# Private lessons


def test_private_lessons_reach_only_their_own_project(room: Classroom) -> None:
    lesson = room.release().lessons[0]
    live = room.learning.live()
    assert live.about("RBAC-07", CLINIC) == (lesson.advice,)
    assert live.about("RBAC-07", SHOP) == live.about("RBAC-01", CLINIC) == ()
    assert Active(live.bundle, everywhere=True).about("RBAC-07", "x") == (lesson.advice,)


def test_the_tester_never_gets_lessons_about_severity(room: Classroom) -> None:
    for _ in range(3):
        room.findings.set_severity(room.found().id, "low", REVIEWER, "only first names are shown")
    room.learning.collect(CLINIC)
    [lesson] = room.learning.propose()
    room.learning.approve(lesson.id, LEAD)
    assert len(room.release().lessons) == 2
    assert not any("as low" in one for one in room.learning.live().about("RBAC-07", CLINIC))
    [note] = room.learning.queue(CLINIC)[1]["RBAC-07"]
    assert "as low" in note


def test_a_shared_lesson_reaches_everyone_with_the_agreed_words(room: Classroom) -> None:
    [lesson] = room.learning.lessons()
    room.learning.offer(lesson.id, LEAD, SHARED)
    room.learning.agree(lesson.id, OWNER)
    room.release()
    assert room.learning.live().about("RBAC-07", SHOP) == (SHARED,)


def test_deleting_a_project_takes_its_private_lessons_out_of_every_bundle(
    room: Classroom, tmp_path: Path
) -> None:
    room.permission(SHOP, "Sue Shopowner")
    room.rejected([f"{PUBLIC} zebra"] * 3, SHOP, entry="SQLI-01")
    room.learning.collect(SHOP)
    [other] = room.learning.propose()
    room.learning.approve(other.id, LEAD)
    room.release()
    assert room.learning.forget([]) == 0
    assert room.learning.forget([SHOP]) > 0 and room.learning.forget([SHOP]) == 0
    live = room.learning.live()
    assert live.bundle and [one.project for one in live.bundle.lessons] == [CLINIC]
    assert {one.project for one in room.learning.feedback()} == {CLINIC}
    assert b"zebra" not in room.path.read_bytes() and SHOP.encode() not in room.path.read_bytes()


def test_a_shared_lesson_stays_without_a_way_back(room: Classroom) -> None:
    [lesson] = room.learning.lessons()
    room.learning.offer(lesson.id, LEAD, SHARED)
    room.learning.agree(lesson.id, OWNER)
    room.release()
    room.learning.forget([CLINIC])
    [left] = room.learning.lessons()
    assert left.advice == SHARED and left.project == "" and left.evidence == ()
    assert room.learning.live().about("RBAC-07", SHOP) == (SHARED,)
    data = room.path.read_bytes()
    assert not any(one.encode() in data for one in (CLINIC, OWNER, lesson.evidence[0], PUBLIC))
