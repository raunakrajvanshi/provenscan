"""Compare the three AI frameworks on unseen practice apps in real containers, without a real AI.

Usage: uv run python deploy/checks/frameworks.py               every validation app
       uv run python deploy/checks/frameworks.py --apps 1      only the first
       ... --report reports/frameworks.md --decision reports/framework-decision.md

A stand-in answers instead of the AI provider. It lists the cases of each test, carries out all of
them and ends the test. Everything else is real: the frameworks, tools, gateway and apps. Every app
is tested 3 times with each framework. Run it alone, because a busy computer makes the apps slow,
and then the gateway rightly pauses the run. It takes about an hour. With --keep FOLDER, finished
parts are kept, and the same command goes on after a break. Use a new folder after any change.

The library's tests are approved in memory only, for this check on our own throwaway apps.
"""

import argparse
import asyncio
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from langchain_core.messages import BaseMessage
from pydantic import BaseModel

from practice_app.app import seed
from practice_app.app.flaws import ENTRY_IDS
from provenscan.core.runner import AgentRunner
from provenscan.evaluation.apps import EvaluationError, KnownApp, load, open_seeds
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.evaluation.frameworks import (
    Comparison,
    Suite,
    compare,
    describe,
    record,
    run_suite,
)
from provenscan.evaluation.harness import LEAST_REPEATS, Evaluation, Plan, evaluate
from provenscan.runners.frameworks import NAMES, runner_class
from provenscan.runners.shared import EFFORT, MODEL, FrameworkRunner
from tests.agent_world import connection, finish, says
from tests.fake_provider import Provider, Turn, serve
from tests.library_world import World

NAME, AT_ONCE = "provenscan-frameworkcheck", 20


def script(messages: list[BaseMessage]) -> Turn:
    """The simplest good tester. It knows nothing about the app, and looks for nothing extra."""
    entry = re.search(r"\b(?:RBAC|SQLI|JWT)-\d\d\b", str(messages[1].content))
    told = [str(m.content) for m in messages if m.type == "tool"]
    if not told or not entry:
        return says(("list_cases", {}))
    cases = re.findall(rf"^({entry[0]}\.\d+):", told[0], re.MULTILINE)
    parts = [cases[n : n + AT_ONCE] for n in range(0, len(cases), AT_ONCE)]
    done = len(told) - 1
    if done < len(parts):
        return says(("check_cases", {"cases": parts[done]}))
    return says(finish(reason="I carried out every case that code had made."))


class Part(BaseModel):
    """One framework on one app. It's kept, so that a break costs only what was running."""

    evaluation: Evaluation
    asked: set[str]
    """Model, effort and tools, as the stand-in saw them in each request."""
    other: set[str]
    leaked: bool


def one_part(runner: FrameworkRunner, number: int, app: KnownApp, seeds: str, keep: Path) -> Part:
    """In containers and with records of its own, so that apps don't disturb each other."""
    name = f"{runner.name}-{number}"
    kept = keep / f"{name}.json"
    if kept.exists():
        return Part.model_validate_json(kept.read_bytes())
    plan = Plan("validation", seeds, [app], LEAST_REPEATS, 0)
    with (
        tempfile.TemporaryDirectory(prefix=NAME) as folder,
        serve(Provider(script, count=True)) as provider,
    ):
        ready = replace(runner, data=Path(folder), **connection(runner.name, provider))
        before = time.time() - time.monotonic()
        done = asyncio.run(evaluate(
            plan, ready, DockerBench(f"{NAME}-{name}"), confirm=lambda _: True,
            say=lambda text: print(f"  {name}: {text}", flush=True),
        ))  # fmt: skip
        if time.time() - time.monotonic() - before > 5:  # only the first goes on while it sleeps
            raise EvaluationError(f"the computer slept during {name}, so that doesn't count")
        files = b"".join(path.read_bytes() for path in Path(folder).rglob("*") if path.is_file())
        part = Part(
            evaluation=done,
            asked={
                f"{body['model']}, {body['output_config']['effort']}, {sorted(names)}"
                for body, names in zip(provider.bodies, provider.offered, strict=True)
            },
            other=set(provider.other),
            leaked=any(a.password.encode() in files for a in seed.accounts(app.flaws.seed)),
        )
    kept.write_text(part.model_dump_json())
    return part


def proven(evaluation: Evaluation) -> list[tuple[str, int, list[tuple[str, str]]]]:
    return sorted(
        (r.app, r.repeat, sorted({(f.entry_id, f.endpoint) for f in r.result.findings if f.proven}))
        for r in evaluation.records
    )


def leftovers() -> str:
    lists = (["ps", "-aq"], ["volume", "ls", "-q"], ["network", "ls", "-q"])
    return "".join(
        subprocess.run(["docker", *words, "--filter", f"name={NAME}"], capture_output=True,
                       text=True).stdout
        for words in lists
    )  # fmt: skip


def go(
    apps: list[KnownApp], seeds: str, folder: Path, keep: Path
) -> tuple[Comparison, dict[str, list[Part]]]:
    library, done = World(folder, ENTRY_IDS).library, dict[str, list[Part]]()

    async def measure(runner: AgentRunner) -> Evaluation:
        assert isinstance(runner, FrameworkRunner)
        parts = done[runner.name] = await asyncio.gather(*(
            asyncio.to_thread(one_part, runner, n, app, seeds, keep) for n, app in enumerate(apps)
        ))  # fmt: skip
        records = tuple(record for part in parts for record in part.evaluation.records)
        return parts[0].evaluation.model_copy(update={"records": records})

    def suite(name: str) -> Suite:
        kept = keep / f"{name}.json"
        if not kept.exists():
            kept.write_text(run_suite(name).model_dump_json())
        return Suite.model_validate_json(kept.read_bytes())

    nobody = Provider(script)  # each part gets a stand-in of its own
    runners = [
        runner_class(name)(f"a stand-in for {MODEL}, {EFFORT}", library, **connection(name, nobody))
        for name in NAMES
    ]
    return asyncio.run(compare(runners, measure, real=False, suite=suite)), done


def main() -> bool:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apps", type=int)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--decision", type=Path)
    parser.add_argument("--keep", type=Path, help="keep finished parts here, and go on from them")
    args = parser.parse_args()
    seeds = open_seeds("validation")
    apps = load("validation", seeds)[: args.apps]
    with DockerBench(NAME):  # build the images once, before the apps share them
        pass
    with tempfile.TemporaryDirectory(prefix=NAME) as made:
        keep: Path = args.keep or Path(made) / "parts"
        keep.mkdir(parents=True, exist_ok=True)
        try:
            comparison, done = go(apps, seeds.id, Path(made), keep)
        except EvaluationError as error:
            print(f"error: {error}")
            return False
    parts = [part for some in done.values() for part in some]
    exams = {row.name: row.evaluation for row in comparison.rows if row.evaluation}
    runs = [(name, run) for name, exam in exams.items() for run in exam.records]
    unfinished = [
        (name, run.app, job.entry_id, job.status, job.reason)
        for name, run in runs for job in run.result.jobs if job.status != "completed"
    ]  # fmt: skip
    decision, details = record(comparison), describe(comparison)
    print(f"\n{decision}\n{details}")
    asked = {name: set[str]().union(*(part.asked for part in some)) for name, some in done.items()}
    others = [one for part in parts for one in part.other]
    checks = [
        ("every framework passed the shared tests", len(exams) == len(NAMES), list(exams)),
        ("no run failed", not any(run.error for _, run in runs), [
            (name, run.app, run.error) for name, run in runs if run.error]),
        ("every test was completed", not unfinished, unfinished),
        ("all proved the same problems, in every round",
         len({str(proven(exam)) for exam in exams.values()}) == 1, ""),
        ("the model, the effort and the tools were the same in every request",
         len(set[str]().union(*asked.values())) == 1, asked),
        ("nobody asked the provider for anything else", not others, others),
        ("no request left the scope", not any(run.outside for _, run in runs), ""),
        ("no password is in any file", not any(part.leaked for part in parts), ""),
        ("nothing is left running or stored", not leftovers(), leftovers()),
    ]  # fmt: skip
    for text, good, shown in checks:
        print(f"  {'ok  ' if good else 'FAIL'}  {text}" + ("" if good else f"\n        {shown}"))
    fine = all(good for _, good, _ in checks)
    if fine and args.report:
        args.report.write_text(details)
    if fine and args.decision:
        args.decision.write_text(decision)
    return fine


if __name__ == "__main__":
    sys.exit(not main())
