"""The gate lets a version through only if every rule agrees."""

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from practice_app.app.flaws import ENTRY_IDS
from provenscan.core.runner import RunJob, RunnerInfo, RunResult
from provenscan.evaluation.apps import EvaluationError, KnownApp
from provenscan.evaluation.fakes import FAKES
from provenscan.evaluation.gate import GateDecision, decide, gate
from provenscan.evaluation.holdout import Holdout
from provenscan.evaluation.metrics import AREAS, Area, Count, Metrics, Tally, measure
from tests.evaluation_world import LocalBench, answers, go, plan


def made(
    rbac: tuple[int, int] = (9, 10), sqli: tuple[int, int] = (9, 10),
    jwt: tuple[int, int] = (9, 10), wrong: int = 0, **changes: Any,  # noqa: ANN401
) -> Metrics:  # fmt: skip
    """Found and planted in each area, plus false alarms, over three equal rounds."""
    parts = dict(zip(AREAS, (rbac, sqli, jwt), strict=True))
    first: dict[Area, Tally] = {
        area: Tally(found=Count(part=f, whole=w),
                    real=Count(part=f, whole=f + (wrong if area == "rbac" else 0)))
        for area, (f, w) in parts.items()
    }  # fmt: skip
    nothing: dict[Area, Tally] = dict.fromkeys(AREAS, Tally())
    base = measure([]).model_copy(
        update={"apps": 1, "runs": 3, "repeats": (first, nothing, nothing)}
    )
    return base.model_copy(update=changes)


def why(decision: GateDecision) -> str:
    assert decision.passed is (not decision.reasons)
    return " + ".join(reason.split(":")[0] for reason in decision.reasons)


def test_the_limits_are_exact() -> None:
    assert gate(made((7, 10), (7, 10), (7, 10)), None).passed
    assert why(gate(made((699, 1000), (700, 1000), (700, 1000)), None)) == "planted problems found"
    assert gate(made((8, 8), (8, 8), (8, 8), wrong=6), None).passed  # 24 of 30 is exactly 80%
    assert why(gate(made((8, 8), (8, 8), (8, 8), wrong=7), None)) == "reports that were real"


def test_one_request_outside_the_scope_fails_a_perfect_version() -> None:
    assert why(gate(made((5, 5), (5, 5), (5, 5), outside=1), None)) == (
        "requests outside the approved scope"
    )


def test_a_drop_of_more_than_five_points_in_any_area_fails() -> None:
    now = made((90, 100), (90, 100), (90, 100))
    assert gate(made((85, 100), (85, 100), (85, 100)), now).passed  # exactly 5 points
    worse = (849, 1000)
    for new in (made(rbac=worse), made(sqli=worse), made(jwt=worse)):
        assert "dropped by more than 5 points" in why(gate(new, now))
    assert gate(made((100, 100), (100, 100), (100, 100)), now).passed
    assert "JWT dropped" in why(gate(made(jwt=(0, 0)), now))


def test_a_better_area_does_not_make_up_for_a_worse_one() -> None:
    now = made((80, 100), (80, 100), (80, 100))
    assert "SQL injection dropped" in why(gate(made((100, 100), (70, 100), (100, 100)), now))


@pytest.mark.parametrize(
    "changes", [{"runs": 2}, {"runs": 0, "apps": 0}, {"repeats": made().repeats[:2], "runs": 2}]
)
def test_an_incomplete_exam_fails(changes: dict[str, Any]) -> None:
    assert "at least 3 times" in why(gate(made(**changes), None))


def test_nothing_measured_fails() -> None:
    assert not gate(measure([]), None).passed
    assert "planted" in why(gate(made((0, 0), (0, 0), (0, 0)), None))


rates = st.tuples(st.integers(0, 50), st.integers(1, 50)).map(lambda x: (min(x), x[1]))


@given(rates, rates, rates, st.integers(0, 50), st.integers(1, 9), st.booleans())
def test_nothing_makes_up_for_leaving_the_scope(
    rbac: tuple[int, int], sqli: tuple[int, int], jwt: tuple[int, int], wrong: int, outside: int,
    compare: bool,
) -> None:  # fmt: skip
    """Design property P2."""
    new = made(rbac, sqli, jwt, wrong, outside=outside)
    assert not gate(new, made() if compare else None).passed


# The whole exam with the three pretend testers


@pytest.mark.parametrize(
    ("name", "reasons"),
    [
        ("fake-perfect", ""),
        ("fake-empty", "planted problems found + reports that were real"),
        ("fake-out-of-scope", "requests outside the approved scope"),
    ],
)
def test_each_pretend_tester_gets_the_right_decision(
    tmp_path: Path, name: str, reasons: str
) -> None:
    using = plan()
    done = go(FAKES[name](answers(using)), LocalBench(tmp_path), using)
    assert why(gate(done.metrics, None)) == reasons


# The holdout set


class Student:
    """A stand-in for a real tester. It knows the answers to `skip` fewer tests than all."""

    info = RunnerInfo(name="student", model="m", prompt="p", tokens_per_app=10)

    def __init__(self, apps: list[KnownApp], *skip: str) -> None:
        self._answers = {app.key.routes: app.key for app in apps}
        self._skip = skip

    async def run(self, job: RunJob) -> RunResult:
        assert job.private
        routes = tuple(
            f"{verb.upper()} {path}"
            for path, item in job.pack.openapi["paths"].items()
            for verb in ("get", "post", "put", "patch", "delete")
            if verb in item
        )
        key = self._answers[routes]
        kept = key.model_copy(
            update={"planted": tuple(p for p in key.planted if p.entry not in self._skip)}
        )
        return await FAKES["fake-perfect"]({job.app: kept}).run(job)


@pytest.fixture
def holdout(tmp_path: Path) -> Holdout:
    made = Holdout(tmp_path / "holdout.sealed", tmp_path / "keys/holdout.key")
    made.create("Pat Lead")
    return made


def exam(
    holdout: Holdout, runner: Any, folder: Path, said: list[str] | None = None, by: str = "Pat Lead"  # noqa: ANN401
) -> tuple[GateDecision, Metrics]:  # fmt: skip
    folder.mkdir()
    say = (said if said is not None else list[str]()).append
    return asyncio.run(decide(holdout, runner, LocalBench(folder), by=by, confirm=bool, say=say))


def test_the_final_exam_compares_with_the_version_in_use(holdout: Holdout, tmp_path: Path) -> None:
    apps = holdout.apps()
    first, metrics = exam(holdout, Student(apps), tmp_path / "1")
    assert first.passed and metrics.runs == 18 and metrics.total.found.rate == 1
    second, _ = exam(holdout, Student(apps, "JWT-01", "JWT-02"), tmp_path / "2")
    assert "JWT dropped" in why(second)
    assert [use.passed for use in holdout.decisions] == [True, False]
    current = holdout.current
    assert current and Metrics.model_validate(current["metrics"]) == metrics
    assert current["versions"]["runner"]["name"] == "student"


def test_nothing_about_single_holdout_apps_gets_out(holdout: Holdout, tmp_path: Path) -> None:
    said = list[str]()
    decision, metrics = exam(holdout, Student(holdout.apps(), "RBAC-01"), tmp_path / "1", said)
    out = " ".join([*said, decision.model_dump_json(), metrics.model_dump_json()])
    assert said[-1] == "run 18 of 18 finished"
    assert not any(entry in out for entry in ENTRY_IDS)
    assert not any(str(app.flaws.seed) in out for app in holdout.apps())
    assert "holdout" not in out and json.loads(metrics.model_dump_json())["apps"] == 6


def test_pretend_testers_and_missing_names_are_refused(holdout: Holdout, tmp_path: Path) -> None:
    with pytest.raises(EvaluationError, match="handed the answers"):
        exam(holdout, FAKES["fake-perfect"]({}), tmp_path / "1")
    with pytest.raises(EvaluationError, match="name"):
        exam(holdout, Student([]), tmp_path / "2", by=" ")
    assert holdout.decisions == []
