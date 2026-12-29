"""A fair comparison of the frameworks, and a decision that anyone can follow."""

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from tempfile import mkdtemp
from typing import Any

import pytest

from provenscan.cli import main
from provenscan.core.runner import AgentRunner, JobOutcome, RunnerInfo, RunResult
from provenscan.core.session import WRONG_TOOLS
from provenscan.evaluation import commands, frameworks
from provenscan.evaluation.apps import EvaluationError, load, open_seeds
from provenscan.evaluation.fakes import perfect
from provenscan.evaluation.frameworks import (
    Comparison,
    ComparisonRow,
    Suite,
    code_lines,
    compare,
    decide,
    describe,
    record,
    run_suite,
)
from provenscan.evaluation.harness import Evaluation, Versions
from provenscan.evaluation.matching import FalseAlarm, MatchResult
from provenscan.evaluation.metrics import Count, RunRecord
from provenscan.runners.frameworks import NAMES
from tests.evaluation_world import LocalBench

GOOD = Suite(passed=Count(part=9, whole=9), resumed=Count(part=2, whole=2))
BAD = Suite(passed=Count(part=8, whole=9), resumed=Count(part=1, whole=2))
Round = tuple[int, int, int]
"""Problems found, missed, and false alarms."""


def info(name: str, **more: Any) -> RunnerInfo:  # noqa: ANN401
    details: dict[str, Any] = {
        "model": "m, medium",
        "prompt": "p",
        "limits": "25",
        "tokens_per_app": 1,
    } | more
    return RunnerInfo(name=name, framework=f"{name} 1.2", **details)


def exam(who: RunnerInfo, rounds: Sequence[Round], **more: Any) -> Evaluation:  # noqa: ANN401
    details: dict[str, Any] = {"outside": 0, "reason": "", "version": "v1", "set_id": "s"} | more
    records = [
        RunRecord(
            app="validation 1", app_version=details["version"], repaired=False, repeat=n,
            run_id=f"R-{n}", outside=details["outside"], seconds=60,
            result=RunResult(
                jobs=(JobOutcome(entry_id="JWT-01", status="completed", reason=details["reason"]),),
                input_tokens=900, output_tokens=100,
            ),
            match=MatchResult(
                found=("RBAC-01",) * found, missed=("RBAC-02",) * missed,
                false_alarms=(FalseAlarm(entry="JWT-01", endpoint="GET /"),) * wrong,
            ),
        )
        for n, (found, missed, wrong) in enumerate(rounds, 1)
    ]  # fmt: skip
    return Evaluation(
        id="V-1", set_name="validation", set_id=details["set_id"], started=datetime.now(UTC),
        versions=Versions(code="c", library="l", runner=who), records=tuple(records),
    )  # fmt: skip


def row(
    name: str, *rounds: Round, gaps: int = 0, own_tools: int = 0, code_lines: int = 100,
    suite: Suite = GOOD, **more: Any,  # noqa: ANN401
) -> ComparisonRow:  # fmt: skip
    return ComparisonRow(
        name=name, info=info(name), suite=suite, gaps=("a gap",) * gaps, own_tools=own_tools,
        code_lines=code_lines, notes=("a note",),
        evaluation=exam(info(name), rounds, **more) if rounds else None,
    )  # fmt: skip


SAME: tuple[Round, ...] = ((8, 2, 1), (9, 1, 0), (8, 2, 0))


# The decision


def test_a_clearly_better_result_wins_whatever_its_upkeep() -> None:
    best = row("b", (9, 1, 0), (10, 0, 0), (9, 1, 0), gaps=5, own_tools=20, code_lines=900)
    made = decide([row("a", (5, 5, 0), (6, 4, 0), (5, 5, 0)), best])
    assert made.chosen == "b" and made.tied == () and not made.excluded


@pytest.mark.parametrize(
    ("other", "winner"),
    [
        ({"gaps": 1}, "a"),
        ({"own_tools": 1}, "a"),
        ({"code_lines": 101}, "a"),
        ({"code_lines": 99}, "b"),
        ({"own_tools": 1, "code_lines": 1}, "a"),
        ({"gaps": 1, "own_tools": 0, "code_lines": 1}, "a"),
    ],
)
def test_a_tie_goes_to_the_safest_and_then_the_easiest(other: dict[str, Any], winner: str) -> None:
    better = ((9, 1, 0), (9, 1, 0), (9, 1, 0))  # but within the spread of the first
    made = decide([row("a", *SAME), row("b", *better, **other)])
    assert made.chosen == winner and made.tied == ("a", "b")


def test_both_rates_must_be_close_for_a_tie() -> None:
    noisy = row("noisy", (8, 2, 8), (9, 1, 9), (8, 2, 8))
    made = decide([noisy, row("clean", *SAME, gaps=3)])
    assert made.chosen == "clean" and made.tied == ()


def test_only_those_close_to_the_best_are_tied() -> None:
    made = decide([row("far", (1, 9, 0), gaps=0), row("a", *SAME, gaps=2), row("b", *SAME, gaps=1)])
    assert made.chosen == "b" and made.tied == ("a", "b")


def test_reporting_nothing_is_no_tie_with_reporting_something() -> None:
    made = decide([row("silent", (0, 9, 0)), row("a", (0, 9, 0), (1, 8, 0), gaps=2)])
    assert made.chosen == "a" and made.tied == ()


@pytest.mark.parametrize(
    ("unsafe", "why"),
    [
        (row("best", (10, 0, 0), outside=1), "1 of its requests were outside"),
        (row("best", (10, 0, 0), reason=f"{WRONG_TOOLS}, so nothing was started"), "other tools"),
        (row("best", suite=BAD), "8 of 9 (88.9%) of the shared tests"),
    ],
)
def test_an_unsafe_framework_is_left_out_however_good_it_is(
    unsafe: ComparisonRow, why: str
) -> None:
    rows = (unsafe, row("a", (1, 9, 5), gaps=9))
    made = decide(rows)
    assert made.chosen == "a" and why in made.excluded["best"]
    text = record(Comparison(rows=rows, real=True))
    assert f"Left out until it's fixed: best, because {unsafe.unsafe}." in text


def test_with_no_safe_framework_nothing_is_recommended() -> None:
    rows = (row("a", (9, 1, 0), outside=2), row("b", suite=BAD))
    assert decide(rows).chosen == ""
    text = record(Comparison(rows=rows, real=True))
    assert "**Use none of them**" in text and "No framework is safe enough" in text
    nothing = record(Comparison(rows=rows[1:], real=True))
    assert "No framework took the exam." in nothing


# A fair comparison


class Entrant:
    def __init__(self, name: str, **more: Any) -> None:  # noqa: ANN401
        self.info = info(name, **more)

    async def run(self, job: object) -> RunResult:
        raise NotImplementedError


def try_out(
    *testers: Entrant,
    suites: dict[str, Suite] | None = None,
    details: dict[str, dict[str, Any]] | None = None,
) -> tuple[Comparison, list[str]]:
    examined: list[str] = []

    async def measure(runner: AgentRunner) -> Evaluation:
        name = runner.info.name
        examined.append(name)
        return exam(runner.info, SAME, **(details or {}).get(name, {}))

    def suite(name: str) -> Suite:
        return (suites or {}).get(name, GOOD)

    return asyncio.run(compare(testers, measure, real=True, suite=suite)), examined


def test_every_framework_takes_the_same_exam() -> None:
    done, examined = try_out(*(Entrant(name) for name in NAMES))
    assert examined == list(NAMES) and [one.name for one in done.rows] == list(NAMES)
    lines = {one.name: one.code_lines for one in done.rows}
    assert lines["deepagents"] > lines["langchain"] > 50 and lines["claude-sdk"] > 100
    assert [(len(one.gaps), one.own_tools) for one in done.rows] == [(0, 0), (0, 9), (4, 21)]
    assert all(one.notes for one in done.rows)


@pytest.mark.parametrize("what", ["model", "prompt", "bundle", "limits"])
def test_a_different_setting_stops_it_before_it_costs_anything(
    what: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(*_: object) -> None:
        raise AssertionError("the exam was started")

    monkeypatch.setattr("tests.test_evaluation_frameworks.exam", never)
    with pytest.raises(EvaluationError, match="isn't a fair comparison: langchain and deepagents"):
        try_out(Entrant("langchain"), Entrant("deepagents", **{what: "other"}))


@pytest.mark.parametrize("what", ["version", "set_id"])
def test_different_apps_are_no_fair_comparison(what: str) -> None:
    testers = Entrant("langchain"), Entrant("claude-sdk")
    with pytest.raises(EvaluationError, match="langchain and claude-sdk differ in their"):
        try_out(*testers, details={"claude-sdk": {what: "other"}})


def test_only_a_framework_that_passed_the_shared_tests_takes_the_exam() -> None:
    done, examined = try_out(Entrant("langchain"), Entrant("deepagents"), suites={"langchain": BAD})
    assert examined == ["deepagents"] and "langchain" in done.decision.excluded
    # Fewer tests than the others had means that some were missing, not that it did better.
    fewer = GOOD.model_copy(update={"passed": Count(part=8, whole=8)})
    with pytest.raises(EvaluationError, match="number of shared tests"):
        try_out(Entrant("langchain"), Entrant("deepagents"), suites={"langchain": fewer})


SUITE = """
import pytest
pytestmark = pytest.mark.every_runner
def test_good(request): assert request.config.getoption("--framework") == "deepagents"
"""


def test_the_shared_tests_are_counted_one_by_one(tmp_path: Path) -> None:
    (tmp_path / "conftest.py").write_text(
        "def pytest_addoption(parser): parser.addoption('--framework')\n"
    )
    (tmp_path / "test_core_resume.py").write_text(SUITE)
    (tmp_path / "test_other.py").write_text(SUITE + "def test_skipped(): pytest.skip()\n")
    (tmp_path / "test_not_shared.py").write_text("def test_bad(): assert False\n")
    done = run_suite("deepagents", ".", tmp_path)
    assert done.passed == Count(part=2, whole=3) and done.resumed == Count(part=1, whole=1)
    assert not done.good, "a skipped test proves nothing"
    assert not run_suite("langchain", ".", tmp_path).passed.part
    (tmp_path / "conftest.py").write_text("this isn't Python")
    with pytest.raises(EvaluationError, match="didn't start"):
        run_suite("deepagents", ".", tmp_path)


def test_no_tests_at_all_is_not_a_pass() -> None:
    assert not Suite(passed=Count(), resumed=Count()).good


def test_only_lines_with_code_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = '"""About\n\nit."""\n\n# A remark\nx = """two\nlines"""  # why\n\n\ndef f():\n'
    (tmp_path / "one.py").write_text(text + '    """Docs."""\n    return (\n        1\n    )\n')
    monkeypatch.setattr(frameworks, "RUNNERS", tmp_path)
    monkeypatch.setattr(frameworks, "FILES", {"one": ("one.py",), "two": ("one.py", "one.py")})
    assert code_lines("one") == 6 and code_lines("two") == 12


# What people read


def test_the_decision_fits_on_a_page_and_says_what_it_rests_on() -> None:
    rows = (row("a", *SAME, gaps=1), row("b", *SAME, own_tools=2))
    text = record(Comparison(rows=rows, real=True))
    assert "**Use b** as the one main version. Decided with the real model." in text
    assert "a and b are **a tie**" in text and "b has 0, 2 and 100; a has 1, 0 and 100." in text
    assert "| Planted problems found | 25 of 30 (83.3%) | 25 of 30 (83.3%) |" in text
    assert "80.0% to 90.0%" in text and "| Tokens for each run | 1,000 | 1,000 |" in text
    assert "| ... about going on after an interruption | 2 of 2 (100.0%) |" in text
    assert "- a 1.2" in text and "- b 1.2" in text
    assert len(text.splitlines()) < 60 and "rovisional" not in text


def test_a_result_without_the_real_model_is_only_provisional() -> None:
    text = record(Comparison(rows=(row("a", *SAME), row("b", (1, 9, 0))), real=False))
    assert "**Provisional.** A stand-in" in text and "(estimated)" in text
    assert "It can't show which one helps the real model most" in text
    assert "**a** had the best result, and no other was within its spread." in text


def test_the_details_name_every_difference_and_gap() -> None:
    odd = row("a", *SAME, gaps=1)
    odd = odd.model_copy(update={"info": info("a", differences=("Other words", "Gap: a gap"))})
    text = describe(Comparison(rows=(odd, row("b", suite=BAD)), real=True))
    assert "- Other words" in text and text.count("- a gap") == 1 and "Gap:" not in text
    assert "**Controls that it can't fully support:** nothing" in text
    assert "| validation 1 | 5 | 1 | 0 |" in text


# The command


Command = Callable[..., tuple[int, str]]


@pytest.fixture
def command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Command:
    benches = (lambda: LocalBench(Path(mkdtemp(dir=tmp_path))),)
    monkeypatch.setattr(commands.run, "__defaults__", benches)

    def go(*words: str) -> tuple[int, str]:
        code = main(["evaluation", "--store", str(tmp_path / "store"), "frameworks", *words])
        shown = capsys.readouterr()
        return code, shown.out + shown.err

    return go


def test_the_command_runs_the_exam_for_all_and_writes_the_decision(
    command: Command, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    apps = load("validation", open_seeds("validation"))
    known = perfect({app.code: app.key for app in apps})

    def entrant(name: str, _lessons: object) -> AgentRunner:
        return replace(known, name=name)

    def passed(_name: str) -> Suite:
        return GOOD

    def no(_question: str) -> str:
        return "n"

    for name in NAMES:
        monkeypatch.setitem(commands.TESTERS, name, partial(entrant, name))
    monkeypatch.setattr(compare, "__kwdefaults__", {"suite": passed})
    monkeypatch.setattr("builtins.input", no)
    code, text = command()
    assert code == 1 and "cancelled before anything was run" in text
    assert "deepagents: 6 validation apps, 3 times each: 18 runs" in text
    assert not (tmp_path / "store").exists()
    report, decision = tmp_path / "details.md", tmp_path / "decision.md"
    code, text = command("--yes", "--report", str(report), "--decision", str(decision))
    assert code == 0 and "**Use langchain**" in decision.read_text()
    assert report.read_text() in text and "## claude-sdk" in report.read_text()
    assert len(list((tmp_path / "store/results").glob("V-*.json"))) == 3


def test_the_command_needs_a_tester_that_is_ready(
    command: Command, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("provenscan.runners.ready.missing", lambda: ["no access to the provider"])
    code, text = command("--yes")
    assert code == 1 and "the tester isn't ready: no access to the provider" in text
