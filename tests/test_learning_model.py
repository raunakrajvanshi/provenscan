"""The false-alarm model needs enough data, is tested fairly, and only orders and labels."""

import json
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import given
from hypothesis import strategies as st

from provenscan.findings.models import SEVERITIES, Finding
from provenscan.learning import false_alarms
from provenscan.learning.false_alarms import (
    FilterModel,
    HeldOut,
    NotEnoughData,
    queue,
    train_filter,
)
from provenscan.learning.feedback import Features
from tests.consent_samples import LEAD
from tests.learning_world import CLINIC, Classroom, feedback, many


def trained(rows: Sequence[object] | None = None) -> FilterModel:
    model = train_filter(many() if rows is None else rows)  # type: ignore[arg-type]
    assert isinstance(model, FilterModel), model
    return model


def test_it_learns_from_enough_decisions() -> None:
    model = trained()
    assert (model.confirmed, model.rejected) == (40, 20)
    assert model.tested.helps and model.tested.projects == 3 and model.tested.findings == 60
    assert model.tested.marked == model.tested.right == model.tested.false_alarms == 20
    alarm, real = feedback(0, wrong=True).features, feedback(1, wrong=False).features
    assert alarm and real and model.doubt(alarm) > 0.5 > model.doubt(real)


@pytest.mark.parametrize(("rows", "why"), [
    (many(49), "at least 50"), ([], "at least 50"),
    ([feedback(n, wrong=False, project=f"p{n % 2}") for n in range(80)], "both confirmed"),
    ([feedback(n, wrong=True, project=f"p{n % 2}") for n in range(80)], "both confirmed"),
    (many(60, projects=1), "at least 2 projects"),
    ([one.model_copy(update={"features": None}) for one in many()], "at least 50"),
    ([one.model_copy(update={"finding": "F-1"}) for one in many()], "at least 50"),
])  # fmt: skip
def test_without_enough_data_it_says_so(rows: list[object], why: str) -> None:
    model = train_filter(rows)  # type: ignore[arg-type]
    assert isinstance(model, NotEnoughData) and why in str(model)


def test_fifty_are_enough() -> None:
    assert trained(many(50)).tested.findings == 50


def test_a_project_is_never_in_training_and_test_at_once() -> None:
    rows, seen = many(), list[int]()
    real = false_alarms._fit  # pyright: ignore[reportPrivateUsage]

    def fit(data: Sequence[object], wrong: Sequence[bool]) -> object:
        seen.append(len(data))
        return real(data, wrong)  # type: ignore[arg-type]

    with patch.object(false_alarms, "_fit", fit):
        train_filter(rows)
    sizes = [sum(one.project == f"p{n}" for one in rows) for n in range(3)]
    assert sorted(seen) == sorted([60, *(60 - size for size in sizes)])


def test_a_habit_of_one_project_does_not_look_like_skill() -> None:
    """In p0 a small difference means a false alarm, and in p1 it means the opposite."""
    rows = [
        feedback(n, wrong=(n % 2 == 0) == (n < 40), project=f"p{int(n >= 40)}",
                 features=Features(entry="RBAC-07", strength=0.2, control=1, consistency=1,
                                   difference=0.05 if n % 2 == 0 else 0.8))
        for n in range(80)
    ]  # fmt: skip
    model = trained(rows)
    assert not model.tested.helps


def test_mislabelled_decisions_make_a_model_that_is_not_used() -> None:
    """Labels that have nothing to do with the finding."""
    rows = [
        feedback(n, wrong=n % 2 == 0, project=f"p{n % 3}",
                 features=feedback(n, wrong=n % 5 < 2).features)
        for n in range(60)
    ]  # fmt: skip
    assert not trained(rows).tested.helps


def test_a_useless_model_is_left_out_of_a_bundle(tmp_path: Path) -> None:
    room = Classroom(tmp_path)
    room.approved()
    weak = trained().model_copy(update={"tested": trained().tested.model_copy(
        update={"error": 0.3, "guess_error": 0.3})})  # fmt: skip
    with patch("provenscan.learning.service.train_filter", lambda _: weak):  # pyright: ignore
        bundle = room.learning.build(LEAD)
    assert bundle.model is None and "no better" in bundle.model_note
    with patch("provenscan.learning.service.train_filter", lambda _: trained()):  # pyright: ignore
        assert room.learning.build(LEAD).model == trained()


def test_the_saved_model_is_plain_numbers() -> None:
    model = trained()
    text = json.loads(model.model_dump_json())
    assert all(isinstance(value, float) for value in text["weights"].values())
    assert FilterModel.model_validate(text) == model == trained(many()[::-1])
    unknown = Features(entry="JWT-01", strength=0, difference=0, control=0, consistency=0)
    assert 0 < model.doubt(unknown) < 1 and model.why(unknown) == []


def test_a_mark_is_explained() -> None:
    model = FilterModel(
        start=-1, weights={"RBAC-07": 2, "difference": -4, "control": 1}, confirmed=1, rejected=1,
        tested=HeldOut(findings=2, projects=2, false_alarms=1, marked=0, right=0, error=0,
                      guess_error=1),
    )  # fmt: skip
    numbers = Features(entry="RBAC-07", strength=1, difference=0, control=1, consistency=1)
    assert model.why(numbers) == ["the test RBAC-07", "how the control went"]
    against = numbers.model_copy(update={"entry": "JWT-01", "difference": 1, "control": 0})
    assert model.why(against) == []  # nothing speaks for a false alarm


# The queue


@pytest.fixture(scope="module")
def sample(tmp_path_factory: pytest.TempPathFactory) -> Finding:
    return Classroom(tmp_path_factory.mktemp("sample")).found()


numbers = st.builds(
    Features, entry=st.sampled_from(["RBAC-07", "JWT-03"]), strength=st.floats(0, 1),
    difference=st.floats(0, 1), control=st.floats(0, 1), consistency=st.floats(0, 1),
)  # fmt: skip


@given(st.lists(st.tuples(st.sampled_from(SEVERITIES), st.none() | numbers), max_size=12),
       st.booleans())  # fmt: skip
def test_the_queue_holds_every_finding_exactly_once(
    sample: Finding, rows: list[tuple[str, Features | None]], with_model: bool
) -> None:
    """Design property P1."""
    findings = [sample.model_copy(update={"id": f"F-{n}", "severity": severity})
                for n, (severity, _) in enumerate(rows)]  # fmt: skip
    known = {one.id: numbers for one, (_, numbers) in zip(findings, rows, strict=True)}
    done = queue(findings, known, MODEL if with_model else None)
    assert sorted(one.finding.id for one in done) == sorted(one.id for one in findings)
    assert all(one.finding in findings for one in done)
    order = [SEVERITIES.index(one.finding.severity) for one in done]
    assert order == sorted(order)
    if not with_model:
        assert not any(one.label for one in done)


MODEL = trained()


def test_likely_false_alarms_come_last_within_a_severity(tmp_path: Path) -> None:
    room = Classroom(tmp_path)
    room.approved()
    with patch("provenscan.learning.service.train_filter", lambda _: MODEL):  # pyright: ignore
        room.release()
    from tests.learning_world import replay

    alike = room.found(using=replay("the same", "the same"))
    real = room.found(using=replay("qqqq", "zzzz"))
    waiting, _, note = room.learning.queue(CLINIC)
    assert [one.finding.id for one in waiting] == [real.id, alike.id] and note == ""
    assert waiting[0].label == "" and waiting[1].label.startswith("likely a false alarm (")
    assert {one.state for one in room.findings.findings(CLINIC)} == {"rejected", "proven"}


def test_without_a_model_the_queue_says_so_and_shows_lessons(tmp_path: Path) -> None:
    room = Classroom(tmp_path)
    room.found()
    waiting, _, note = room.learning.queue(CLINIC)
    assert len(waiting) == 1 and "at least 50" in note
