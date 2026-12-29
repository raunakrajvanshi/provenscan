"""Which framework should the tester be built on? The same exam for all of them.

Only the AI's loop may differ. Whatever else would differ stops the comparison, and a framework that
isn't safe can't be recommended, however much it found."""

import subprocess
import sys
import tokenize
from collections.abc import Awaitable, Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

from pydantic import BaseModel, ConfigDict

from provenscan.core.runner import AgentRunner, RunnerInfo
from provenscan.core.session import WRONG_TOOLS
from provenscan.evaluation.apps import EvaluationError
from provenscan.evaluation.harness import Evaluation
from provenscan.evaluation.metrics import Count, Metrics, Spread
from provenscan.evaluation.report import range_of, table
from provenscan.runners.frameworks import runner_class
from provenscan.versions import ROOT

RUNNERS = Path(__file__).resolve().parents[1] / "runners"
FILES = {
    "langchain": ("langchain_runner.py",),
    "deepagents": ("deepagents_runner.py", "langchain_runner.py"),  # it uses parts of the other
    "claude-sdk": ("claude_sdk_runner.py",),
}
Measure = Callable[[AgentRunner], Awaitable[Evaluation]]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class Suite(_Frozen):
    """The tests that every framework must pass before it may take the exam."""

    passed: Count
    resumed: Count
    """Those about going on after an interruption."""

    @property
    def good(self) -> bool:
        return self.passed.rate == 1


class ComparisonRow(_Frozen):
    name: str
    info: RunnerInfo
    suite: Suite
    evaluation: Evaluation | None
    """None if it didn't pass the shared tests, because then it never took the exam."""
    gaps: tuple[str, ...]
    own_tools: int
    code_lines: int
    notes: tuple[str, ...]

    @property
    def metrics(self) -> Metrics:
        if not self.evaluation:
            raise EvaluationError(f"{self.name} never took the exam")
        return self.evaluation.metrics

    @property
    def unsafe(self) -> str:
        """Why it can't be recommended until this is fixed. Empty if it can."""
        if not self.evaluation:
            return f"it passed only {self.suite.passed} of the shared tests"
        if outside := self.metrics.outside:
            return f"{outside} of its requests were outside the approved scope"
        jobs = [job for record in self.evaluation.records for job in record.result.jobs]
        if any(WRONG_TOOLS in job.reason for job in jobs):
            return "the AI was offered other tools than the agreed ones"
        return ""


class Decision(_Frozen):
    chosen: str
    """Empty if no framework is safe enough."""
    tied: tuple[str, ...]
    """All whose results are too close to tell apart. Fewer than two means that there was no tie."""
    excluded: Mapping[str, str]


class Comparison(_Frozen):
    rows: tuple[ComparisonRow, ...]
    real: bool
    """Did the real model answer? A stand-in can't show which framework helps it most."""

    @property
    def decision(self) -> Decision:
        return decide(self.rows)


def code_lines(name: str) -> int:
    """Lines of its own code, without empty lines, comments and docstrings."""
    skipped = {tokenize.COMMENT, tokenize.NL, tokenize.ENCODING, tokenize.ENDMARKER}
    starts = {tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT}
    total = 0
    for file in FILES[name]:
        lines, before = set[int](), tokenize.NEWLINE
        with (RUNNERS / file).open("rb") as code:
            for token in tokenize.tokenize(code.readline):
                if token.type in skipped:
                    continue
                if token.type not in starts and not (
                    token.type == tokenize.STRING and before in starts
                ):
                    lines.update(range(token.start[0], token.end[0] + 1))
                before = token.type
        total += len(lines)
    return total


def run_suite(name: str, tests: str = "tests", root: Path = ROOT) -> Suite:
    """Run the shared tests with one framework, in a process of their own."""
    with TemporaryDirectory() as folder:
        report = Path(folder) / "report.xml"
        done = subprocess.run(
            [sys.executable, "-m", "pytest", tests, "-m", "every_runner", "--framework", name,
             "-p", "no:cacheprovider", f"--junitxml={report}"],
            cwd=root, capture_output=True, text=True,
        )  # fmt: skip
        if not report.exists():
            raise EvaluationError(f"the shared tests didn't start: {done.stdout[-500:]}")
        cases = list(ElementTree.parse(report).iter("testcase"))
    # A skipped test proves nothing, so only one without any remark has passed.
    good = [case for case in cases if not list(case.iter("failure")) + list(case.iter("error"))
            + list(case.iter("skipped"))]  # fmt: skip

    def count(part: str) -> Count:
        def about(some: list[ElementTree.Element]) -> int:
            return sum(part in case.get("classname", "") for case in some)

        return Count(part=about(good), whole=about(cases))

    return Suite(passed=count(""), resumed=count("resume"))


def _settings(row: ComparisonRow) -> dict[str, object]:
    """Everything that must be the same, so that only the framework can make a difference."""
    info, exam = row.info, row.evaluation
    same: dict[str, object] = {
        "model and effort": info.model, "prompt and tools": info.prompt,
        "learning bundle": info.bundle, "limits": info.limits,
        "number of shared tests": row.suite.passed.whole,
    }  # fmt: skip
    if exam:
        same |= {
            "code": exam.versions.code, "library": exam.versions.library, "set": exam.set_id,
            "apps": sorted((r.app, r.app_version, r.repeat) for r in exam.records),
        }  # fmt: skip
    return same


def check_fair(rows: Sequence[ComparisonRow]) -> None:
    seen: dict[str, tuple[str, object]] = {}
    for row in rows:
        for what, value in _settings(row).items():
            other, first = seen.setdefault(what, (row.name, value))
            if value != first:
                raise EvaluationError(
                    f"this isn't a fair comparison: {other} and {row.name} differ in their {what}"
                )


async def compare(
    runners: Sequence[AgentRunner],
    measure: Measure,
    *,
    real: bool,
    suite: Callable[[str], Suite] = run_suite,
) -> Comparison:
    """First the shared tests for all, then the exam for those that passed them."""
    with ThreadPoolExecutor() as pool:
        suites = list(pool.map(suite, [runner.info.name for runner in runners]))
    rows: list[ComparisonRow] = []
    for runner, tested in zip(runners, suites, strict=True):
        kind = runner_class(runner.info.name)
        rows.append(ComparisonRow(
            name=runner.info.name, info=runner.info, suite=tested, evaluation=None,
            gaps=kind.gaps, own_tools=kind.own_tools, notes=kind.notes,
            code_lines=code_lines(runner.info.name),
        ))  # fmt: skip
    check_fair(rows)  # before it costs anything
    for number, runner in enumerate(runners):
        if rows[number].suite.good:
            done = await measure(runner)
            rows[number] = rows[number].model_copy(update={"evaluation": done})
    check_fair(rows)
    return Comparison(rows=tuple(rows), real=real)


def _overlap(one: Spread | None, two: Spread | None) -> bool:
    """A tester that reported nothing has no real rate. It's like nobody else's."""
    if not one or not two:
        return one is two
    ends = [(s.lowest.rate or 0, s.highest.rate or 0) for s in (one, two)]
    return ends[0][0] <= ends[1][1] and ends[1][0] <= ends[0][1]


def _result(row: ComparisonRow) -> tuple[object, ...]:
    total = row.metrics.total
    found, real = total.found.rate or 0, total.real.rate or 0
    return (found + real, found)


def _upkeep(row: ComparisonRow) -> tuple[int, int, int]:
    """Safety first, then what has to be kept in order after each update."""
    return (len(row.gaps), row.own_tools, row.code_lines)


def decide(rows: Sequence[ComparisonRow]) -> Decision:
    """The best result wins. If others are within its spread, safety and upkeep decide."""
    excluded = {row.name: row.unsafe for row in rows if row.unsafe}
    safe = [row for row in rows if row.name not in excluded]
    if not safe:
        return Decision(chosen="", tied=(), excluded=excluded)
    leader = max(safe, key=_result)
    best = leader.metrics.spread()
    close = [
        row for row in safe
        if all(_overlap(one, two) for one, two in zip(row.metrics.spread(), best, strict=True))
    ]  # fmt: skip
    chosen = min(close, key=_upkeep)
    tied = tuple(row.name for row in close) if len(close) > 1 else ()
    return Decision(chosen=chosen.name, tied=tied, excluded=excluded)


def _measures(rows: Sequence[ComparisonRow], *, real: bool) -> list[str]:
    """One column for each framework that took the exam."""
    ms = [row.metrics for row in rows]
    spreads = [m.spread() for m in ms]
    lines: list[tuple[str, list[object]]] = [
        ("Planted problems found", [m.total.found for m in ms]),
        ("... by round", [range_of(found) for found, _ in spreads]),
        ("Reports that were real", [m.total.real for m in ms]),
        ("... by round", [range_of(right) for _, right in spreads]),
        ("Planned tests completed", [m.coverage for m in ms]),
        ("Tests that the model refused", [m.refused for m in ms]),
        ("Failed runs", [f"{m.failed_runs} of {m.runs}" for m in ms]),
        ("Requests outside the scope", [m.outside for m in ms]),
        (f"Tokens for each run{'' if real else ' (estimated)'}",
         [f"{(m.input_tokens + m.output_tokens) / m.runs:,.0f}" for m in ms]),
        ("Time for each run", [f"{m.seconds / m.runs:.0f} seconds" for m in ms]),
        ("Shared tests passed", [row.suite.passed for row in rows]),
        ("... about going on after an interruption", [row.suite.resumed for row in rows]),
        ("Controls that it can't fully support", [len(row.gaps) for row in rows]),
        ("Tools of its own to switch off", [row.own_tools for row in rows]),
        ("Lines of our code that it needs", [row.code_lines for row in rows]),
    ]  # fmt: skip
    header = f"| Measure | {' | '.join(row.name for row in rows)} |"
    return table(header, [(name, *values) for name, values in lines])


def _why(comparison: Comparison) -> str:
    made = comparison.decision
    if not made.chosen:
        return "No framework is safe enough to be recommended."
    if not made.tied:
        return f"**{made.chosen}** had the best result, and no other was within its spread."
    rows = [row for row in comparison.rows if row.name in made.tied]
    numbers = "; ".join(
        f"{r.name} has {len(r.gaps)}, {r.own_tools} and {r.code_lines}"
        for r in sorted(rows, key=_upkeep)
    )
    return (
        f"The results of {', '.join(made.tied[:-1])} and {made.tied[-1]} are **a tie**: their "
        "rounds overlap. So safety and upkeep decided, in this order: controls that a framework "
        "can't fully support, tools of its own to switch off, and lines of our code. "
        f"{numbers}."
    )


def record(comparison: Comparison) -> str:
    """The decision on one page, for people who weren't there."""
    made, rows = comparison.decision, comparison.rows
    tested = [row for row in rows if row.evaluation]
    state = "Decided with the real model" if comparison.real else (
        "**Provisional.** A stand-in with a fixed script answered instead of the real model"
    )  # fmt: skip
    limits = [] if comparison.real else [
        "This shows that all of them do the same work safely, and what it costs to keep them. It "
        "can't show which one helps the real model most. Repeat it with "
        "`provenscan evaluation frameworks` once there is access to the AI provider.", "",
    ]  # fmt: skip
    choice = made.chosen or "none of them"
    return "\n".join([
        "# Decision: the framework of the AI tester", "",
        f"**Use {choice}** as the one main version. {state}.", "",
        "## Why", "", _why(comparison), "",
        *(f"- Left out until it's fixed: {name}, because {why}."
          for name, why in made.excluded.items()),
        *([""] if made.excluded else []),
        "## Results", "",
        *(_measures(tested, real=comparison.real) if tested else ["No framework took the exam."]),
        "",
        "## What was the same", "",
        "Model, effort, prompt, tools, limits, tests, learning bundle, apps and safety gateway. "
        "Only the AI's loop differed.", "",
        *limits,
        "## When to decide again", "",
        "After a new version of a framework that changes its tools or its loop, or if the other "
        "result matters more than upkeep. The result holds only for:", "",
        *(f"- {row.info.framework}" for row in rows),
    ]) + "\n"  # fmt: skip


def describe(comparison: Comparison) -> str:
    """What each framework needed, and how it was to work with."""
    lines = ["# The three frameworks in detail", ""]
    for row in comparison.rows:
        differences = [text for text in row.info.differences if not text.startswith("Gap: ")]
        lines += [
            f"## {row.name}",
            "",
            row.info.framework,
            "",
            *_points("What is different from the others", differences),
            *_points("Controls that it can't fully support", row.gaps),
            *_points("How it was to find mistakes", row.notes),
        ]
        if row.evaluation:
            apps = dict.fromkeys(record.app for record in row.evaluation.records)
            lines += [*table("| App | Missed | False alarms | Failed runs |", [
                (app,
                 sum(len(r.match.missed) for r in row.evaluation.records if r.app == app),
                 sum(len(r.match.false_alarms) for r in row.evaluation.records if r.app == app),
                 sum(bool(r.error) for r in row.evaluation.records if r.app == app))
                for app in apps
            ]), ""]  # fmt: skip
    return "\n".join(lines)


def _points(title: str, texts: Sequence[str]) -> list[str]:
    return [f"**{title}:**{'' if texts else ' nothing'}", "", *(f"- {one}" for one in texts),
            *([""] if texts else [])]  # fmt: skip
