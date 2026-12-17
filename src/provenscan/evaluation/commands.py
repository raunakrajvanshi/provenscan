"""What the `provenscan evaluation` commands do."""

import argparse
import asyncio
import sys
from collections.abc import Callable, Sequence

from provenscan.core.runner import AgentRunner
from provenscan.evaluation.apps import EvaluationError, KnownApp, load, open_seeds
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.evaluation.fakes import FAKES
from provenscan.evaluation.gate import GateDecision, decide, gate
from provenscan.evaluation.harness import Bench, Plan, evaluate, expected_tokens, save, saved
from provenscan.evaluation.holdout import MOST_USES, Holdout
from provenscan.evaluation.report import describe, totals
from provenscan.runners import ready


def _langchain() -> AgentRunner:
    if missing := ready.missing():
        raise EvaluationError(f"the tester isn't ready: {'; '.join(missing)}")
    from provenscan.runners.langchain_runner import open_runner

    return open_runner(ready.library(), ready.search(), ready.data())


TESTERS: dict[str, Callable[[], AgentRunner]] = {"langchain": _langchain}
"""The real testers, which never get the answers."""


def _tester(name: str, apps: Sequence[KnownApp] = ()) -> AgentRunner:
    if name in TESTERS:
        return TESTERS[name]()
    if name in FAKES:
        return FAKES[name]({app.code: app.key for app in apps})
    known = ", ".join([*TESTERS, *FAKES])
    raise EvaluationError(f"there is no tester called {name}. These exist: {known}")


def _asks(*, agreed: bool) -> Callable[[Plan], bool]:
    def confirm(plan: Plan) -> bool:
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
    text = describe(done)
    if args.report:
        args.report.write_text(text)
    print(f"\n{text}\nWith these results, the release gate would say: "
          f"{_verdict(gate(done.metrics, None))}\n\nsaved in {path}")  # fmt: skip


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
            case _:
                return _gate(args, bench(), holdout)
    except EvaluationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0
