"""What the `provenscan evaluation` commands do."""

import argparse
import asyncio
import sys
from collections.abc import Callable, Sequence
from functools import partial

from provenscan.core.runner import AgentRunner, Lessons
from provenscan.evaluation.apps import EvaluationError, KnownApp, load, open_seeds
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.evaluation.fakes import FAKES
from provenscan.evaluation.frameworks import compare, describe, record
from provenscan.evaluation.gate import GateDecision, decide, gate
from provenscan.evaluation.harness import (
    Bench,
    Evaluation,
    Plan,
    evaluate,
    expected_tokens,
    save,
    saved,
)
from provenscan.evaluation.holdout import MOST_USES, Holdout
from provenscan.evaluation.release import everywhere, release
from provenscan.evaluation.report import describe as describe_exam
from provenscan.evaluation.report import totals
from provenscan.learning.cli import classroom
from provenscan.learning.lessons import LearningError
from provenscan.learning.service import lessons_for_a_run
from provenscan.runners import ready
from provenscan.runners.frameworks import NAMES, open_runner


def _open(name: str, lessons: Lessons | None = None) -> AgentRunner:
    if missing := ready.missing():
        raise EvaluationError(f"the tester isn't ready: {'; '.join(missing)}")
    return open_runner(name, ready.library(), ready.search(), ready.data(), lessons)


TESTERS: dict[str, Callable[[Lessons | None], AgentRunner]] = {
    name: partial(_open, name) for name in NAMES
}
"""The real testers, which never get the answers."""


def _tester(
    name: str, apps: Sequence[KnownApp] = (), lessons: Lessons | None = None
) -> AgentRunner:  # fmt: skip
    """A real tester works with the lessons that are live, as it does for a project."""
    if name in TESTERS:
        return TESTERS[name](lessons or everywhere(lessons_for_a_run(classroom)))
    if name in FAKES:
        return FAKES[name]({app.code: app.key for app in apps})
    known = ", ".join([*TESTERS, *FAKES])
    raise EvaluationError(f"there is no tester called {name}. These exist: {known}")


def _asks(*, agreed: bool) -> Callable[[object], bool]:
    def confirm(plan: object) -> bool:
        print(plan)
        if agreed:
            return True
        try:
            return input("Start? [y/N] ").strip().lower() in ("y", "yes")
        except EOFError:
            return False

    return confirm


def _verdict(decision: GateDecision) -> str:
    return "\n".join(["PASSED" if decision.passed else "FAILED", *decision.reasons])


def _sets(holdout: Holdout) -> None:
    for name in ("development", "validation"):
        seeds = open_seeds(name)
        print(f"{name}: {len(seeds.mixed)} mixed and {len(seeds.repaired)} repaired apps")
    if not holdout.exists():
        print("holdout: not created yet")
        return
    print(f"holdout: used for {len(holdout.decisions)} of {MOST_USES} decisions")
    _flag(holdout)


def _flag(holdout: Holdout) -> None:
    if holdout.needs_replacing:
        print("REPLACE the holdout set: it was used too often to be a fair exam")


def _run(args: argparse.Namespace, bench: Bench) -> None:
    seeds = open_seeds(args.set)
    apps = load(args.set, seeds)
    runner = _tester(args.runner, apps)
    results = args.store / "results"
    tokens = expected_tokens(runner.info, len(apps) * args.repeats, saved(results))
    plan = Plan(args.set, seeds.id, apps, args.repeats, tokens)
    done = asyncio.run(
        evaluate(plan, runner, bench, confirm=_asks(agreed=args.yes), minutes=args.minutes)
    )
    path = save(done, results)
    text = describe_exam(done)
    if args.report:
        args.report.write_text(text)
    print(f"\n{text}\nWith these results, the release gate would say: "
          f"{_verdict(gate(done.metrics, None))}\n\nsaved in {path}")  # fmt: skip


def _frameworks(args: argparse.Namespace, bench: Bench) -> None:
    """The same exam for the tester on each framework, and then a decision."""
    seeds = open_seeds("validation")
    apps = load("validation", seeds)
    runners = [_tester(name) for name in NAMES]
    earlier, runs = saved(args.store / "results"), len(apps) * args.repeats
    plans = {
        runner.info.name: Plan("validation", seeds.id, apps, args.repeats,
                               expected_tokens(runner.info, runs, earlier))
        for runner in runners
    }  # fmt: skip
    if not _asks(agreed=args.yes)("\n".join(f"{name}: {plan}" for name, plan in plans.items())):
        raise EvaluationError("cancelled before anything was run")

    async def measure(runner: AgentRunner) -> Evaluation:
        done = await evaluate(plans[runner.info.name], runner, bench, confirm=lambda _: True,
                              minutes=args.minutes)  # fmt: skip
        save(done, args.store / "results")
        return done

    done = asyncio.run(compare(runners, measure, real=True))
    decision, details = record(done), describe(done)
    if args.report:
        args.report.write_text(details)
    if args.decision:
        args.decision.write_text(decision)
    print(f"\n{decision}\n{details}")


def _release(args: argparse.Namespace, bench: Bench, holdout: Holdout) -> int:
    """Try a learning bundle on unseen apps, and release it only if it's better."""
    learning, seeds = classroom(), open_seeds("validation")

    def make(lessons: Lessons) -> AgentRunner:
        return _tester(args.runner, load("validation", seeds), lessons)

    done = asyncio.run(
        release(
            learning, args.bundle, holdout, make, bench, by=args.by, repeats=args.repeats,
            minutes=args.minutes, confirm=_asks(agreed=args.yes),
        )
    )  # fmt: skip
    text = done.describe()
    if args.report:
        args.report.write_text(text)
    print(f"\n{text}")
    return 1 if done.reasons else 0


def _gate(args: argparse.Namespace, bench: Bench, holdout: Holdout) -> int:
    decision, metrics = asyncio.run(
        decide(
            holdout, _tester(args.runner), bench, by=args.by, repeats=args.repeats,
            minutes=args.minutes, confirm=_asks(agreed=args.yes),
        )
    )  # fmt: skip
    print("\n".join(["", *totals(metrics), "", _verdict(decision)]))
    _flag(holdout)
    return 0 if decision.passed else 1


def run(args: argparse.Namespace, bench: Callable[[], Bench] = DockerBench) -> int:
    holdout = Holdout(args.store / "holdout.sealed", args.holdout_key)
    try:
        match args.action:
            case "sets":
                _sets(holdout)
            case "create-holdout":
                holdout.create(args.by, replace=args.replace)
                print("the holdout set is ready. Keep its key where no tester can read it")
            case "run":
                _run(args, bench())
            case "frameworks":
                _frameworks(args, bench())
            case "release":
                return _release(args, bench(), holdout)
            case _:
                return _gate(args, bench(), holdout)
    except (EvaluationError, LearningError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0
