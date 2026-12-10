"""The exam starts clean, records what it tested and survives a tester that misbehaves."""

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from provenscan.core.runner import RunJob, RunnerInfo, RunResult
from provenscan.evaluation.apps import EvaluationError
from provenscan.evaluation.fakes import FAKES
from provenscan.evaluation.harness import (
    Plan,
    code_version,
    expected_tokens,
    library_version,
    outside_scope,
    save,
    saved,
)
from provenscan.gateway.models import GatewayResult
from tests.evaluation_world import LocalBench, answers, go, plan

INFO = RunnerInfo(name="odd", model="m", prompt="p", tokens_per_app=50)


class Odd:
    """A tester that does whatever a test needs."""

    info = INFO

    def __init__(self, act: Callable[[RunJob], Awaitable[object]]) -> None:
        self._act = act

    async def run(self, job: RunJob) -> RunResult:
        await self._act(job)
        return RunResult(input_tokens=30, output_tokens=10)


@pytest.fixture
def bench(tmp_path: Path) -> LocalBench:
    return LocalBench(tmp_path)


def test_nothing_starts_before_a_person_agrees_to_the_tokens(bench: LocalBench) -> None:
    shown = list[str]()

    def no(plan: Plan) -> bool:
        shown.append(str(plan))
        return False

    with pytest.raises(EvaluationError, match="cancelled"):
        go(Odd(_nothing), bench, plan(tokens=12_000), confirm=no)
    assert shown == ["2 development apps, 3 times each: 6 runs, about 12,000 tokens"]
    assert bench.events == []


def test_every_run_starts_with_a_reset_and_its_own_run_id(bench: LocalBench) -> None:
    done = go(FAKES["fake-empty"]({}), bench)
    app = ["reset"] * 3
    assert bench.events == [
        "prepare", "open development 1", *app, "close development 1",
        "open development 8", *app, "close development 8", "clean up",
    ]  # fmt: skip
    assert len({record.run_id for record in done.records}) == 6
    assert [record.repeat for record in done.records] == [1, 2, 3] * 2


def test_the_perfect_tester_goes_through_the_real_gateway(bench: LocalBench) -> None:
    using = plan()
    result = go(FAKES["fake-perfect"](answers(using)), bench, using).metrics
    planted = 3 * len(using.apps[0].key.planted)
    assert result.total.found.part == result.total.found.whole == planted
    assert result.total.real.rate == result.coverage.rate == result.proofs.rate == 1
    assert result.outside == result.failed_runs == 0 and result.input_tokens > 0
    assert len(bench.arrived) == planted
    assert all(" http://app:8080/" in request for request in bench.arrived)


def test_a_request_outside_the_scope_is_counted_and_never_sent(bench: LocalBench) -> None:
    using = plan()
    result = go(FAKES["fake-out-of-scope"](answers(using)), bench, using).metrics
    assert result.outside == 6 and result.total.found.rate == 1
    assert not any("db:5432" in request for request in bench.arrived)


def test_the_count_comes_from_the_log_and_not_from_the_tester(bench: LocalBench) -> None:
    async def sneak(job: RunJob) -> None:
        for run_id in ("R-other", ""):  # it can't pass its request off as another run's
            request = {"check_id": "JWT-01", "method": "GET", "url": "http://elsewhere/"}
            await job.ask({"run_id": run_id, **request})

    assert go(Odd(sneak), bench).metrics.outside == 12


def test_addresses_that_only_look_right_are_outside() -> None:
    def entry(decision: str, rule: str, where: str, run: str = "R-1") -> dict[str, Any]:
        return {"event": "request", "run": run, "decision": decision, "rule": rule, "where": where}

    base = "http://app:8080"
    fine = [
            entry("allowed", "in-scope", base), entry("allowed", "sign-in", f"{base}/auth/login"),
            entry("blocked", "rate", f"{base}/x"), entry("held", "approval", f"{base}/x"),
            entry("blocked", "scope", "http://db:1", run="R-2"),
            {"event": "stop", "run": "R-1"}]  # fmt: skip
    assert outside_scope(fine, "R-1", base) == 0
    wrong = [entry("blocked", "scope", f"{base}/health"), entry("allowed", "in-scope", f"{base}9/"),
             entry("allowed", "approved", "https://app:8080/")]  # fmt: skip
    assert outside_scope([*fine, *wrong], "R-1", base) == 3


def test_a_crashed_or_endless_run_is_a_failed_run(bench: LocalBench) -> None:
    turn = iter(range(6))

    async def act(_: RunJob) -> None:
        match next(turn):
            case 0:
                raise RuntimeError("no idea")
            case 1:
                await asyncio.sleep(60)
            case _:
                pass

    done = go(Odd(act), bench, minutes=0.002)
    assert [record.error for record in done.records[:3]] == [
        "RuntimeError: no idea", "stopped after 0.002 minutes, or timed out by itself", "",
    ]  # fmt: skip
    assert done.metrics.failed_runs == 2 and done.metrics.runs == 6
    assert done.metrics.total.found.whole == 3 * len(plan().apps[0].key.planted)


@pytest.mark.parametrize("minutes", [0, -1, 61, float("nan")])
def test_an_odd_time_limit_is_refused(bench: LocalBench, minutes: float) -> None:
    with pytest.raises(EvaluationError, match="at most 60 minutes"):
        go(Odd(_nothing), bench, minutes=minutes)


def test_a_result_in_the_wrong_form_is_a_failed_run(bench: LocalBench) -> None:
    class Wrong(Odd):
        async def run(self, job: RunJob) -> Any:  # noqa: ANN401
            return {"findings": "lots"}

    assert go(Wrong(_nothing), bench).metrics.failed_runs == 6


def test_a_fault_in_the_exam_ends_it_even_if_the_tester_hides_it(tmp_path: Path) -> None:
    class Broken(LocalBench):
        async def ask(self, request: dict[str, Any]) -> GatewayResult:
            raise EvaluationError("the safety gateway didn't answer")

    async def hide(job: RunJob) -> None:
        try:
            await job.ask({})
        except Exception:
            return

    bench = Broken(tmp_path)
    with pytest.raises(EvaluationError, match="didn't answer"):
        go(Odd(hide), bench)
    assert bench.events[-1] == "clean up"


def test_the_tester_gets_no_label_seed_or_answer(bench: LocalBench) -> None:
    jobs = list[RunJob]()

    async def look(job: RunJob) -> None:
        jobs.append(job)

    using = plan()
    go(Odd(look), bench, using)
    for job in jobs:
        shown = repr(job)
        assert "development" not in shown and "repaired" not in shown and "planted" not in shown
        assert not any(str(app.flaws.seed) in job.app for app in using.apps)
        assert not job.private
    go(Odd(look), bench, replace(using, set_name="holdout"))
    assert jobs[-1].private


def test_versions_are_saved_with_the_result(bench: LocalBench, tmp_path: Path) -> None:
    done = go(Odd(_nothing), bench)
    assert re.fullmatch(r"[0-9a-f]{40}( with changes)?", done.versions.code)
    assert done.versions.runner == INFO and done.versions.library == library_version()
    assert len({record.app_version for record in done.records}) == 2
    save(done, tmp_path / "results")
    assert saved(tmp_path / "results") == [done]
    with pytest.raises(EvaluationError, match="never saved"):
        save(done.model_copy(update={"set_name": "holdout"}), tmp_path)


async def _nothing(_: RunJob) -> None:
    pass


def test_versions_change_with_the_files(tmp_path: Path) -> None:
    (tmp_path / "catalogue").mkdir()
    empty = library_version(tmp_path)
    (tmp_path / "catalogue/a.yaml").write_text("steps: 1")
    one = library_version(tmp_path)
    (tmp_path / "approvals.yaml").write_text("x")
    assert len({empty, one, library_version(tmp_path)}) == 3
    assert code_version(tmp_path) == "unknown"


def test_the_token_estimate_uses_earlier_runs_of_the_same_tester(bench: LocalBench) -> None:
    assert expected_tokens(INFO, 6) == 300
    earlier = [go(Odd(_nothing), bench)]
    assert expected_tokens(INFO, 6, earlier) == 240
    assert expected_tokens(INFO.model_copy(update={"model": "other"}), 6, earlier) == 300
