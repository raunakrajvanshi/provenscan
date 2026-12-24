"""Try a learning bundle on unseen apps in real containers, without an AI.

Usage: uv run python deploy/checks/learning.py
       ... --report reports/learning.md        also write the result down

It makes decisions, a lesson and a bundle in a temporary folder, and takes the bundle through the
real release step. This tester works without an AI, so it doesn't read lessons. The honest result
is therefore "no better", and the bundle must stay out. Run it alone (about 40 minutes).

The library's tests are approved in memory only, for this check on our own throwaway apps.
"""

import argparse
import asyncio
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from practice_app.app.flaws import ENTRY_IDS
from provenscan.core.runner import AgentRunner, Lessons, RunJob, RunnerInfo, RunResult
from provenscan.evaluation.apps import KnownApp, load, open_seeds
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.evaluation.harness import LEAST_REPEATS, Evaluation, Plan, evaluate
from provenscan.evaluation.holdout import Holdout
from provenscan.evaluation.release import release
from provenscan.learning.bundle import protected_version
from provenscan.runners.checks_only import ChecksOnlyRunner
from tests.consent_samples import LEAD
from tests.learning_world import Classroom
from tests.library_world import World

NAME = "provenscan-learningcheck"


@dataclass(frozen=True)
class Named:
    """The checks without an AI. It says which bundle it was given, but it can't use it."""

    inside: ChecksOnlyRunner
    lessons: Lessons

    @property
    def info(self) -> RunnerInfo:
        return self.inside.info.model_copy(update={"bundle": self.lessons.name})

    async def run(self, job: RunJob) -> RunResult:
        return await self.inside.run(job)


async def side_by_side(runner: AgentRunner, apps: list[KnownApp], seeds: str) -> Evaluation:
    """Each app has containers of its own, so they don't disturb each other."""

    def one(number: int, app: KnownApp) -> Evaluation:
        plan = Plan("validation", seeds, [app], LEAST_REPEATS, 0)
        name = f"{NAME}-{number}{'b' if runner.info.bundle != 'none' else 'a'}"
        return asyncio.run(evaluate(plan, runner, DockerBench(name), confirm=lambda _: True,
                                    say=lambda _: None))  # fmt: skip

    parts = await asyncio.gather(
        *(asyncio.to_thread(one, n, app) for n, app in enumerate(apps))
    )  # fmt: skip
    return parts[0].model_copy(update={"records": tuple(r for part in parts for r in part.records)})


def main() -> bool:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    seeds, before = open_seeds("validation"), protected_version()
    known = load("validation", seeds)
    apps = [next(a for a in known if not a.repaired), next(a for a in known if a.repaired)]
    with DockerBench(NAME):  # build the images once, before the apps share them
        pass
    with tempfile.TemporaryDirectory(prefix=NAME) as made:
        folder = Path(made)
        for name in ("room", "library", "runs"):
            (folder / name).mkdir()
        room = Classroom(folder / "room")
        room.protected = before
        lesson = room.approved()
        bundle = room.learning.build(LEAD)
        # A throwaway exam, only because the release step wants one. It must stay unused.
        exam = Holdout(folder / "exam.sealed", folder / "exam.key")
        exam.create(LEAD)
        inside = ChecksOnlyRunner(World(folder / "library", ENTRY_IDS).library, folder / "runs")
        started: list[str] = []

        def make(lessons: Lessons) -> AgentRunner:
            started.append(lessons.name)
            return Named(inside, lessons)

        done = asyncio.run(release(
            room.learning, bundle.version, exam, make, DockerBench(NAME), by=LEAD,
            confirm=lambda _: True, measure=lambda runner: side_by_side(runner, apps, seeds.id),
        ))  # fmt: skip
        shown, live = done.describe(), room.learning.live()
        uses, state = len(exam.decisions), dict(room.learning.bundles())[bundle.version]
    print(shown)
    records = [*done.without.records, *done.with_it.records]
    checks = [
        ("no run failed", not any(run.error for run in records), [r.error for r in records]),
        ("both had the same apps, without and with the bundle",
         started == ["none", f"v1 {bundle.digest}"], started),
        ("without an improvement it isn't released", bool(done.reasons) and not live.bundle, ""),
        ("its result is kept", state == "not released", state),
        ("it didn't use up the final exam", uses == 0, uses),
        ("tests, gateway, consent and score rules are unchanged", before == protected_version(),
         ""),
        ("no request left the scope", not any(run.outside for run in records), ""),
    ]  # fmt: skip
    for text, good, detail in checks:
        print(f"  {'ok  ' if good else 'FAIL'}  {text}" + ("" if good else f"\n        {detail}"))
    fine = all(good for _, good, _ in checks)
    if args.report and fine:
        args.report.write_text(f"""{shown.replace("# Learning", "# Does learning help? Learning")}
**What this shows:** the release step works on real apps, and a bundle that changes nothing stays \
out. Its one lesson, from three invented decisions, was: "{lesson.advice}"

**What it doesn't show:** that learning helps. This tester works without an AI, so it can't read \
lessons, and the same result was expected. A real answer needs access to the AI provider, a \
reviewer's real decisions, and the final exam.

**The false-alarm model:** there is none yet. It needs at least 50 reviewed findings of at least \
2 projects, with both outcomes. The practice apps have given no false alarms so far.

Measured by `deploy/checks/learning.py`. No tokens were used.
""")
    return fine


if __name__ == "__main__":
    sys.exit(not main())
