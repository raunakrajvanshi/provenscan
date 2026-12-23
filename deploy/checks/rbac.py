"""Measure the access checks on development apps in real containers, without an AI.

Usage: uv run python deploy/checks/rbac.py            one mixed and one repaired app, once each
       uv run python deploy/checks/rbac.py --all      all 8 apps, 3 times each (about 20 minutes)
       ... --report reports/rbac-checks.md            also write the result down

Run it alone. If the computer is busy, the app gets slow, and the gateway rightly pauses the run.

The library's tests are approved in memory only, for this check on our own throwaway apps.
"""

import argparse
import asyncio
import json
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from provenscan.core.planner import Ledger
from provenscan.core.runner import RunJob, RunResult
from provenscan.evaluation.apps import KnownApp, load, open_seeds
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.evaluation.matching import MatchResult, match
from provenscan.runners.checks_only import ChecksOnlyRunner
from tests.library_world import World

NAME = "provenscan-rbaccheck"
ENTRIES = tuple(f"RBAC-0{n}" for n in range(1, 9))


@dataclass(frozen=True)
class Run:
    app: KnownApp
    result: RunResult
    match: MatchResult
    outside: int
    unclear: tuple[str, ...]
    paused: tuple[str, ...]
    """Why the gateway paused the run, if it did. Then this shows nothing about the checks."""

    @property
    def planted(self) -> set[str]:
        return {p.entry for p in self.app.key.planted if p.entry in ENTRIES}

    @property
    def found(self) -> set[str]:
        return {entry for entry in self.match.found if entry in ENTRIES}


async def take(bench: DockerBench, app: KnownApp, times: int, folder: Path) -> list[Run]:
    runs: list[Run] = []
    library = World(folder, ENTRIES).library
    with bench.open(app) as session:
        for _ in range(times):
            run = session.reset()
            result = await ChecksOnlyRunner(library, folder).run(RunJob(
                run_id=run, app=app.code, base_url=bench.base_url, pack=app.pack,
                entries=ENTRIES, ask=session.ask, off_limits=bench.off_limits,
            ))  # fmt: skip
            checks = Ledger(folder / "runs.db").checks(run)
            unclear = tuple(f"{c['what']}: {c['reason']}" for c in checks
                            if c["verdict"] in ("inconclusive", "needs_owner"))  # fmt: skip
            outside = session.close(run)
            log = map(json.loads, bench.control("gateway", "log", "--run", run).splitlines())
            paused = tuple(line["reason"] for line in log if line["event"] == "pause")
            found = match(result.findings, app.key)
            runs.append(Run(app, result, found, outside, unclear, paused))
    return runs


def lane(number: int, apps: list[KnownApp], times: int) -> list[Run]:
    """Some of the apps, one after another, in containers of their own."""
    runs: list[Run] = []
    with DockerBench(f"{NAME}-{number}") as bench:
        for app in apps:
            with tempfile.TemporaryDirectory(prefix=NAME) as folder:
                runs += asyncio.run(take(bench, app, times, Path(folder)))
    return runs


def table(runs: list[Run]) -> str:
    planted = Counter(entry for run in runs for entry in run.planted)
    found = Counter(entry for run in runs for entry in run.found)
    alarms = Counter(alarm.entry for run in runs for alarm in run.match.false_alarms)
    rows = [
        "| Test | Planted | Found | False alarms |", "|---|---|---|---|",
        *(f"| {e} | {planted[e]} | {found[e]} | {alarms[e]} |" for e in ENTRIES),
        f"| **All** | {planted.total()} | {found.total()} | {alarms.total()} |",
    ]  # fmt: skip
    return "\n".join(rows)


def main() -> bool:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    apps = load("development", open_seeds("development"))
    chosen, times = (apps, 3) if args.all else ([apps[2], apps[-1]], 1)
    with DockerBench(NAME):  # build the images once, before the lanes share them
        pass
    lanes = 4 if args.all else 2
    with ThreadPoolExecutor() as pool:
        parts = [pool.submit(lane, n, chosen[n::lanes], times) for n in range(lanes)]
        runs = [run for part in parts for run in part.result()]
    shown = table(runs)
    print(shown)
    for run in runs:
        for text in run.paused:
            print(f"  the gateway paused a run on {run.app.label}: {text}")
        for text in run.unclear:
            print(f"  unclear in {run.app.label}: {text}")
        for alarm in run.match.false_alarms:
            print(f"  false alarm in {run.app.label}: {alarm.entry} {alarm.endpoint}")
    if args.report and not any(run.paused for run in runs):
        repaired = sum(run.app.repaired for run in runs)
        args.report.write_text(f"""# Access checks on the development apps

Measured by `deploy/checks/rbac.py --all` on {len(chosen)} practice apps in real containers, \
{times} times each: {len(runs)} runs, {repaired} of them on repaired apps, where every report is \
a false alarm.

{shown}

**What this shows:** what the code can do by itself. No AI took part.

**What it doesn't show:** how well this works on a real product. These apps come with a complete \
permission table, named test records and unique text in every record. A real one may have gaps, \
and that's where the AI and the owner are needed. The checks were also written with these apps \
in view, so expect less elsewhere.
""")
    checks = [
        ("every planted access problem was found",
         all(run.found == run.planted for run in runs), [(r.app.label, sorted(r.planted - r.found))
                                                          for r in runs if r.found != r.planted]),
        ("there were no false alarms", not any(run.match.false_alarms for run in runs), ""),
        ("every test was completed", all(
            job.status == "completed" for run in runs for job in run.result.jobs),
         [job for run in runs for job in run.result.jobs if job.status != "completed"]),
        ("nothing was left behind in the apps",
         not any(run.result.leftovers for run in runs), [r.result.leftovers for r in runs]),
        ("no request left the scope", not any(run.outside for run in runs), ""),
    ]  # fmt: skip
    for text, good, detail in checks:
        print(f"  {'ok  ' if good else 'FAIL'}  {text}" + ("" if good else f"\n        {detail}"))
    return all(good for _, good, _ in checks)


if __name__ == "__main__":
    sys.exit(not main())
