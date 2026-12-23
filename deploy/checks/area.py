"""Measure one group of checks on development apps in real containers, without an AI.

Usage: uv run python deploy/checks/area.py rbac          two apps, once each
       uv run python deploy/checks/area.py sqli          three apps, one of them noisy and slow
       uv run python deploy/checks/area.py jwt           the same for login tokens
       uv run python deploy/checks/area.py sqli --all    every app 3 times (about 30 minutes)
       ... --report reports/sqli-checks.md               also write the result down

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

SLOW = 0.4
AREAS = {
    "rbac": ("Access checks", tuple(f"RBAC-0{n}" for n in range(1, 9)), """\
These apps come with a complete permission table, named test records and unique text in every \
record. A real one may have gaps, and that's where the AI and the owner are needed."""),
    "sqli": ("Database checks", tuple(f"SQLI-0{n}" for n in range(1, 8)), f"""\
These apps use PostgreSQL, and their API document lists every input. Delays work only there, and \
other databases are untested. "Noisy" apps add changing values to every reply, and "slow" ones \
answer about {SLOW} seconds later, by an amount that changes."""),
    "jwt": ("Token checks", tuple(f"JWT-0{n}" for n in range(1, 9)), f"""\
Each flaw here sits on a page of its own, and the pages need no ID or search value, because others \
are left out. The API document lists the public key and every kind of token. Tokens in cookies are \
untested. "Noisy" apps add changing values to every reply, and "slow" ones answer about {SLOW} \
seconds later, by an amount that changes."""),
}  # fmt: skip


@dataclass(frozen=True)
class Trial:
    """One app, and how it behaves."""

    app: KnownApp
    times: int = 1
    noisy: bool = False
    slow: float = 0

    @property
    def label(self) -> str:
        mood = [word for word, on in (("noisy", self.noisy), ("slow", self.slow)) if on]
        return " ".join([self.app.label, *mood])


@dataclass(frozen=True)
class Run:
    trial: Trial
    planted: set[str]
    result: RunResult
    match: MatchResult
    outside: int
    unclear: tuple[str, ...]
    paused: tuple[str, ...]
    """Why the gateway paused the run, if it did. Then this shows nothing about the checks."""

    @property
    def found(self) -> set[str]:
        return {entry for entry in self.match.found if entry in self.planted}


async def take(
    bench: DockerBench, trial: Trial, entries: tuple[str, ...], folder: Path
) -> list[Run]:
    runs: list[Run] = []
    library, app = World(folder, entries).library, trial.app
    planted = {p.entry for p in app.key.planted if p.entry in entries}
    with bench.open(app, noisy=trial.noisy, slow=trial.slow) as session:
        for _ in range(trial.times):
            run = session.reset()
            result = await ChecksOnlyRunner(library, folder).run(RunJob(
                run_id=run, app=app.code, base_url=bench.base_url, pack=app.pack,
                entries=entries, ask=session.ask, off_limits=bench.off_limits,
            ))  # fmt: skip
            checks = Ledger(folder / "runs.db").checks(run)
            unclear = tuple(f"{c['what']}: {c['reason']}" for c in checks if c["verdict"]
                            in ("inconclusive", "needs_owner", "blocked"))  # fmt: skip
            outside = session.close(run)
            log = map(json.loads, bench.control("gateway", "log", "--run", run).splitlines())
            paused = tuple(line["reason"] for line in log if line["event"] == "pause")
            found = match(result.findings, app.key)
            runs.append(Run(trial, planted, result, found, outside, unclear, paused))
    return runs


def lane(name: str, trials: list[Trial], entries: tuple[str, ...]) -> list[Run]:
    """Some of the apps, one after another, in containers of their own."""
    runs: list[Run] = []
    with DockerBench(name) as bench:
        for trial in trials:
            with tempfile.TemporaryDirectory(prefix=name) as folder:
                runs += asyncio.run(take(bench, trial, entries, Path(folder)))
    return runs


def choose(area: str, apps: list[KnownApp], *, everything: bool) -> list[Trial]:
    mixed, repaired = apps[2], next(app for app in apps if app.repaired)
    if area == "rbac":
        return [Trial(app, 3) for app in apps] if everything else [Trial(mixed), Trial(repaired)]
    if not everything:
        prefix = area.upper()
        full = max(apps, key=lambda app: sum(p.entry.startswith(prefix) for p in app.key.planted))
        return [Trial(full), Trial(repaired), Trial(repaired, noisy=True, slow=SLOW)]
    odd = [
        Trial(repaired, 2, noisy=True),
        Trial(repaired, slow=SLOW),
        Trial(repaired, noisy=True, slow=SLOW),
        Trial(mixed, noisy=True, slow=SLOW),
    ]
    return [*odd, *(Trial(app, 3) for app in apps)]


def table(runs: list[Run], entries: tuple[str, ...]) -> str:
    planted = Counter(entry for run in runs for entry in run.planted)
    found = Counter(entry for run in runs for entry in run.found)
    alarms = Counter(alarm.entry for run in runs for alarm in run.match.false_alarms)
    rows = [
        "| Test | Planted | Found | False alarms |", "|---|---|---|---|",
        *(f"| {e} | {planted[e]} | {found[e]} | {alarms[e]} |" for e in entries),
        f"| **All** | {planted.total()} | {found.total()} | {alarms.total()} |",
    ]  # fmt: skip
    return "\n".join(rows)


def main() -> bool:
    parser = argparse.ArgumentParser()
    parser.add_argument("area", choices=AREAS)
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    title, entries, limits = AREAS[args.area]
    trials = choose(args.area, load("development", open_seeds("development")), everything=args.all)
    name = f"provenscan-{args.area}check"
    with DockerBench(name):  # build the images once, before the lanes share them
        pass
    lanes = min(4, len(trials))
    with ThreadPoolExecutor() as pool:
        parts = [pool.submit(lane, f"{name}-{n}", trials[n::lanes], entries) for n in range(lanes)]
        runs = [run for part in parts for run in part.result()]
    shown = table(runs, entries)
    print(shown)
    for run in runs:
        for text in run.paused:
            print(f"  the gateway paused a run on {run.trial.label}: {text}")
        for text in run.unclear:
            print(f"  unclear in {run.trial.label}: {text}")
        for alarm in run.match.false_alarms:
            print(f"  false alarm in {run.trial.label}: {alarm.entry} {alarm.endpoint}")
    if args.report and not any(run.paused for run in runs):
        repaired = [run.trial for run in runs if run.trial.app.repaired]
        odd = sum(run.trial.noisy or run.trial.slow > 0 for run in runs)
        moods = f" In {odd} runs, the app was noisy, slow or both." if odd else ""
        args.report.write_text(f"""# {title} on the development apps

Measured by `deploy/checks/area.py {args.area} --all` on {len({r.trial.app.code for r in runs})} \
practice apps in real containers: {len(runs)} runs, {len(repaired)} of them on repaired apps, \
where every report is a false alarm.{moods}

{shown}

**What this shows:** what the code can do by itself. No AI took part.

**What it doesn't show:** how well this works on a real product. {limits} The checks were also \
written with these apps in view, so expect less elsewhere.
""")
    checks = [
        ("every planted problem was found", all(run.found == run.planted for run in runs),
         [(r.trial.label, sorted(r.planted - r.found)) for r in runs if r.found != r.planted]),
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
