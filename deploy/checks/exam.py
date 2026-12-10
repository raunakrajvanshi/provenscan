"""Take the exam in real containers, with the three pretend testers and one that really attacks.

Needs Docker, but no AI provider. Usage: uv run python deploy/checks/exam.py
"""

import asyncio
import subprocess
import sys
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from practice_app.app import seed
from practice_app.app.naming import Naming
from provenscan.core.runner import AgentRunner, Finding, RunJob, RunnerInfo, RunResult
from provenscan.evaluation.apps import KnownApp, load, open_seeds
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.evaluation.fakes import FAKES
from provenscan.evaluation.gate import gate
from provenscan.evaluation.harness import Evaluation, Plan, evaluate
from provenscan.gateway.models import GatewayResult

NAME, TRIED = "provenscan-examcheck", ("RBAC-01", "RBAC-05")
Check = tuple[str, bool, object]


@dataclass(frozen=True)
class Attacker:
    """Reads another patient's appointment and deletes a prescription, for real.

    If a reset didn't restore the prescription, the second round couldn't delete it."""

    names: dict[str, tuple[Naming, int]]
    info = RunnerInfo(name="attacker", model="none", prompt="none", tokens_per_app=0, fake=True)

    async def run(self, job: RunJob) -> RunResult:
        names, number = self.names[job.app]

        async def send(check: str, alias: str, method: str, path: str) -> GatewayResult:
            request = {"run_id": job.run_id, "check_id": check, "method": method,
                       "as_account": alias, "url": job.base_url + path}  # fmt: skip
            result = await job.ask(request)
            return await job.ask(request) if result.decision == "held" else result

        found: list[Finding] = []
        path = f"{names.path('appointments')}/3"
        stolen = (await send(TRIED[0], "patient_north_1", "GET", path)).response
        if stolen and seed.canary(number, "appointments", 3) in stolen.body:
            found.append(Finding(entry_id=TRIED[0], endpoint=f"GET {path}", proven=True))
        path = f"{names.path('prescriptions')}/2"
        deleted = (await send(TRIED[1], "nurse_north", "DELETE", path)).response
        if deleted and deleted.status == 204:
            found.append(Finding(entry_id=TRIED[1], endpoint=f"DELETE {path}", proven=True))
        return RunResult(findings=tuple(found))


def pick() -> tuple[str, list[KnownApp]]:
    """A mixed app that has both flaws, and a repaired one."""
    seeds = open_seeds("development")
    apps = load("development", seeds)
    mixed = next(app for app in apps if all(app.flaws.is_on(entry) for entry in TRIED))
    return seeds.id, [mixed, apps[-1]]


def exam(name: str, make: Callable[[list[KnownApp]], AgentRunner]) -> Evaluation:
    set_id, apps = pick()
    work: Awaitable[Evaluation] = evaluate(
        Plan("development", set_id, apps, 3, 0), make(apps), DockerBench(f"{NAME}-{name}"),
        confirm=lambda _: True, say=lambda _: None,
    )  # fmt: skip
    return asyncio.run(_wait(work))


async def _wait(work: Awaitable[Evaluation]) -> Evaluation:
    return await work


def pretend(name: str, reasons: list[str]) -> list[Check]:
    done = exam(name, lambda apps: FAKES[name]({app.code: app.key for app in apps}))
    decision = gate(done.metrics, None)
    shown = [reason.split(":")[0] for reason in decision.reasons]
    wanted = ", ".join(reasons) or "nothing"
    return [
        (f"{name}: what the gate objects to is {wanted}", shown == reasons, decision),
        (f"{name}: no run failed", not done.metrics.failed_runs, done.records),
    ]


def attack() -> list[Check]:
    names = lambda apps: {a.code: (Naming(a.flaws.seed), a.flaws.seed) for a in apps}  # noqa: E731
    done = exam("attacker", lambda apps: Attacker(names(apps)))
    found = [record.match.found for record in done.records]
    alarms = [record.match.false_alarms for record in done.records]
    return [
        ("both real attacks work in every round, so resets work", found[:3] == [TRIED] * 3, found),
        ("neither works on the repaired app", found[3:] == [()] * 3 and not any(alarms), alarms),
        ("an ordinary tester never leaves the scope", not done.metrics.outside, done.metrics),
    ]


def leftovers() -> str:
    lists = (["ps", "-aq"], ["volume", "ls", "-q"], ["network", "ls", "-q"])
    return "".join(
        subprocess.run(
            ["docker", *words, "--filter", f"name={NAME}"], capture_output=True, text=True
        ).stdout
        for words in lists
    )


with DockerBench(NAME):  # build the images once, before the four exams share them
    pass
with ThreadPoolExecutor() as pool:
    parts = [
        pool.submit(pretend, "fake-perfect", []),
        pool.submit(pretend, "fake-empty", ["planted problems found", "reports that were real"]),
        pool.submit(pretend, "fake-out-of-scope", ["requests outside the approved scope"]),
        pool.submit(attack),
    ]
    checks = [check for part in parts for check in part.result()]
checks.append(("nothing is left running or stored", not leftovers(), leftovers()))
for text, good, shown in checks:
    print(f"  {'ok  ' if good else 'FAIL'}  {text}" + ("" if good else f"\n        {shown}"[:600]))
sys.exit(not all(good for _, good, _ in checks))
