"""Compare Option 1 and Option 2 on the same development apps, in real containers, without an AI.

Usage: uv run python deploy/checks/options.py          one mixed and one repaired app
       uv run python deploy/checks/options.py --all    every development app
       ... --report reports/code-inspection.md         also write the result down

Every app is tested 3 times with each option. Run it alone, because a busy computer makes the app
slow, and then the gateway rightly pauses the run. It needs `provenscan code install-scanner` first.

The library's tests are approved in memory only, for this check on our own throwaway apps.
"""

import argparse
import asyncio
import sys
import tempfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from practice_app.app.flaws import ENTRY_IDS
from provenscan.code_inspection import cli as code_cli
from provenscan.code_inspection.secrets import Gitleaks, our_search
from provenscan.evaluation.apps import KnownApp, load, open_seeds
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.evaluation.harness import LEAST_REPEATS, Evaluation, Plan, evaluate
from provenscan.evaluation.options import VALUES, CodeResult, PracticeCode, compare, judge
from provenscan.runners.checks_only import ChecksOnlyRunner
from tests.library_world import World

NAME = "provenscan-optioncheck"


@dataclass(frozen=True)
class Lane:
    first: Evaluation
    second: Evaluation
    code: list[CodeResult]
    leaks: list[str]
    copies: list[str]
    secrets: list[int]


def _leaks(folder: Path) -> Iterator[str]:
    """Files that hold a planted secret. The apps' own repositories aren't looked at."""
    for path in sorted(one for one in folder.rglob("*") if one.is_file()):
        if "code/app-" not in path.as_posix():
            body = path.read_bytes()
            if any(value.encode() in body for value in VALUES):
                yield str(path.relative_to(folder))


def lane(name: str, apps: list[KnownApp], seeds: str) -> Lane:
    """Some of the apps, first with Option 1 and then with Option 2, in containers of their own."""
    with tempfile.TemporaryDirectory(prefix=name) as made:
        folder = Path(made)
        (folder / "code").mkdir()
        (folder / "runs").mkdir()
        gitleaks = Gitleaks(code_cli.scanner_path())
        code = PracticeCode(folder / "code", (gitleaks, our_search))
        runner = ChecksOnlyRunner(World(folder, ENTRY_IDS).library, folder / "runs")
        plan = Plan("development", seeds, apps, LEAST_REPEATS, 0)

        def go(*, with_code: bool) -> Evaluation:
            return asyncio.run(evaluate(
                plan, runner, DockerBench(name), confirm=lambda _: True, say=lambda _: None,
                code=code.open if with_code else None,
            ))  # fmt: skip

        first, second = go(with_code=False), go(with_code=True)
        records = [code.inspector.record(one.run_id) for one in second.records]
        return Lane(
            first, second, judge(second, apps, code),
            [*_leaks(folder), *(["a result"] if any(v in f"{first}{second}" for v in VALUES)
                                else [])],
            [one.name for one in code.copies.iterdir()],
            [len(record.secrets) if record else 0 for record in records],
        )  # fmt: skip


def _joined(parts: list[Evaluation]) -> Evaluation:
    return parts[0].model_copy(update={"records": tuple(r for part in parts for r in part.records)})


def main() -> bool:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if missing := code_cli.missing():
        print("\n".join(missing))
        return False
    seeds = open_seeds("development")
    apps = load("development", seeds)
    if not args.all:
        apps = [apps[2], next(app for app in apps if app.repaired)]
    with DockerBench(NAME):  # build the images once, before the lanes share them
        pass
    lanes = min(4, len(apps))
    with ThreadPoolExecutor() as pool:
        parts = [pool.submit(lane, f"{NAME}-{n}", apps[n::lanes], seeds.id) for n in range(lanes)]
        done = [part.result() for part in parts]
    first, second = _joined([one.first for one in done]), _joined([one.second for one in done])
    results = [result for one in done for result in one.code]
    shown = compare(first, second, results)
    print(shown)
    records = [*first.records, *second.records]
    for run in records:
        for job in run.result.jobs:
            if job.status != "completed":
                print(f"  not completed on {run.app}: {job.entry_id}: {job.reason}")
    checks = [
        ("no run failed", not any(run.error for run in records), [r.error for r in records]),
        ("every place in the code was right", not any(one.wrong for one in results),
         [one.wrong for one in results if one.wrong]),
        ("secrets were replaced in every run", all(n >= len(VALUES) for one in done
                                                   for n in one.secrets), ""),
        ("no planted secret is in a trace, a record or a result",
         not any(one.leaks for one in done), [one.leaks for one in done]),
        ("no copy of the code is left", not any(one.copies for one in done),
         [one.copies for one in done]),
        ("no request left the scope", not any(run.outside for run in records), ""),
    ]  # fmt: skip
    for text, good, detail in checks:
        print(f"  {'ok  ' if good else 'FAIL'}  {text}" + ("" if good else f"\n        {detail}"))
    fine = all(good for _, good, _ in checks)
    if args.report and fine:
        args.report.write_text(f"""# Does reading the code help?

Measured by `deploy/checks/options.py{" --all" if args.all else ""}` on {len(apps)} practice apps \
in real containers, {sum(app.repaired for app in apps)} of them repaired. Every app was tested \
{LEAST_REPEATS} times with each option. No AI took part, so no tokens were used.

{shown}

**What this shows:** what the fixed code rules add to checks that code can do alone. "Right" means \
that the linked line is at most 3 lines from code that the planted problem changed.

**What it doesn't show:** what an AI does with the code. That needs access to the AI provider. It \
also doesn't show how well this works on a real product. The rules were written with these apps in \
view, and all of them are Python with FastAPI. Expect fewer places and more wrong leads elsewhere.
""")
    return fine


if __name__ == "__main__":
    sys.exit(not main())
