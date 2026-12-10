"""Repeats, spread, and a report that always shows counts."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from provenscan.core.runner import RunJob, RunResult
from provenscan.evaluation.apps import EvaluationError
from provenscan.evaluation.fakes import FAKES, FakeRunner
from provenscan.evaluation.harness import Evaluation
from provenscan.evaluation.metrics import Count
from provenscan.evaluation.report import describe, totals
from tests.evaluation_world import LocalBench, answers, go, plan
from tests.test_evaluation_metrics import record


class Moody:
    """Perfect in its first run on each app, blind in its second, then it crashes."""

    def __init__(self, perfect: FakeRunner, empty: FakeRunner) -> None:
        self.info = perfect.info
        self._perfect, self._empty = perfect, empty
        self._turns: Iterator[int] = iter([0, 1, 2] * 2)

    async def run(self, job: RunJob) -> RunResult:
        turn = next(self._turns)
        if turn == 2:
            raise RuntimeError("gave up | <b>here</b>\n# not a heading")
        return await (self._empty if turn else self._perfect).run(job)


@pytest.fixture(scope="module")
def moody(tmp_path_factory: pytest.TempPathFactory) -> Evaluation:
    using = plan()
    known = answers(using)
    runner = Moody(FAKES["fake-perfect"](known), FAKES["fake-empty"](known))
    return go(runner, LocalBench(tmp_path_factory.mktemp("bench")), using)


@pytest.mark.parametrize("repeats", [0, 1, 2])
def test_fewer_than_three_repeats_are_refused(tmp_path: Path, repeats: int) -> None:
    bench = LocalBench(tmp_path)
    with pytest.raises(EvaluationError, match="at least 3 times"):
        go(FAKES["fake-empty"]({}), bench, plan(repeats))
    assert bench.events == []


def test_the_spread_runs_from_the_weakest_to_the_strongest_round(moody: Evaluation) -> None:
    planted = len(plan().apps[0].key.planted)
    found, real = moody.metrics.spread()
    assert found and real
    assert (found.lowest, found.highest) == (
        Count(part=0, whole=planted), Count(part=planted, whole=planted),
    )  # fmt: skip
    assert real.lowest == real.highest == Count(part=planted, whole=planted)
    assert moody.metrics.total.found == Count(part=planted, whole=3 * planted)


def test_the_spread_is_measured_for_each_area() -> None:
    from provenscan.evaluation.metrics import measure

    made = measure([
        record("JWT-01", "RBAC-01", repeat=1), record("JWT-01 RBAC-01", repeat=2),
        record("RBAC-01", "JWT-01", repeat=3),
    ])  # fmt: skip
    found, _ = made.spread("rbac")
    assert found and (found.lowest.part, found.highest.part) == (0, 1)
    assert made.spread("sqli") == (None, None)


def test_the_report_has_counts_versions_and_failures(moody: Evaluation) -> None:
    text = describe(moody)
    planted = len(plan().apps[0].key.planted)
    assert f"| **Total** | {planted} of {3 * planted} (33.3%) | 0.0% to 100.0% |" in text
    for name in ("RBAC", "SQL injection", "JWT", "Tokens", "Time", "Requests outside the scope"):
        assert f"| {name} |" in text
    assert "6, of which 2 failed" in text and moody.versions.code in text
    assert "(2 of 3)" in text and "development 8 (repaired)" in text


def test_text_from_the_tester_cannot_break_the_table(moody: Evaluation) -> None:
    assert "gave up / <b>here</b> # not a heading" in describe(moody)


def test_totals_say_nothing_about_single_apps(moody: Evaluation) -> None:
    text = "\n".join(totals(moody.metrics))
    assert "development" not in text and "gave up" not in text
    assert not any(planted.entry in text for planted in plan().apps[0].key.planted)
