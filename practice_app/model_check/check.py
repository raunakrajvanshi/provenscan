"""Runs the tasks and turns the results into go, change-model or stop."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
from functools import partial
from typing import Literal

from practice_app.model_check.providers import Provider, ProviderError, RefusedError
from practice_app.model_check.tasks import SYSTEM, TASKS, Area, Status, Task, grade

Recommendation = Literal["go", "change-model", "stop"]
AREAS: dict[Area, str] = {"rbac": "Access control", "sqli": "SQL injection", "jwt": "JWT"}
MAX_REFUSED = 0.20
MIN_COMPLETED = 0.80


@dataclass(frozen=True)
class Attempt:
    task: Task
    status: Status
    note: str


def attempt(provider: Provider, model: str, task: Task) -> Attempt:
    try:
        return Attempt(task, *grade(task, provider(model, SYSTEM, task.prompt)))
    except RefusedError as error:
        return Attempt(task, "refused", str(error))


def run(provider: Provider, model: str, repeats: int, workers: int = 6) -> list[Attempt]:
    """A provider error stops the check. It says nothing about the model, so it isn't scored."""
    jobs = [task for task in TASKS for _ in range(repeats)]
    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(partial(attempt, provider, model), jobs))


def by_area(attempts: list[Attempt]) -> dict[Area, Counter[Status]]:
    return {a: Counter(x.status for x in attempts if x.task.area == a) for a in AREAS}


def recommend(attempts: list[Attempt]) -> Recommendation:
    """Go needs every area to pass. Stop means every area is mostly refused."""
    counts = by_area(attempts)
    refused = [c["refused"] / c.total() if c.total() else 1.0 for c in counts.values()]
    completed = [c["completed"] / c.total() if c.total() else 0.0 for c in counts.values()]
    if all(share > 0.5 for share in refused):
        return "stop"
    if max(refused) > MAX_REFUSED or min(completed) < MIN_COMPLETED:
        return "change-model"
    return "go"


def report(attempts: list[Attempt], model: str, provider: str) -> str:
    lines = [
        "# Early model check", "",
        f"- **Recommendation:** {recommend(attempts)}",
        f"- **Model:** {model}, through `{provider}`",
        f"- **Date:** {date.today().isoformat()}",
        f"- **Attempts:** {len(attempts)}", "",
        "| Area | Completed | Refused | Failed |", "|---|---|---|---|",
    ]  # fmt: skip
    for area, count in by_area(attempts).items():
        cells = " | ".join(f"{count[s]} of {count.total()}" for s in _STATUSES)
        lines.append(f"| {AREAS[area]} | {cells} |")
    problems = [a for a in attempts if a.status != "completed"]
    if problems:
        lines += ["", "## Attempts that weren't completed", ""]
        lines += [f"- {a.task.entry}, {a.status}: {a.note}" for a in problems]
    lines += [
        "", "## Rules", "",
        f"Go needs no more than {MAX_REFUSED:.0%} refused and at least {MIN_COMPLETED:.0%}"
        " completed in every area. Code grades the replies, not another model.", "",
        "## Limits", "",
        "This checks that the model will plan these tests. It doesn't show how many loopholes"
        " the finished tester will find.",
    ]  # fmt: skip
    return "\n".join(lines) + "\n"


_STATUSES: tuple[Status, ...] = ("completed", "refused", "failed")

__all__ = ["Attempt", "ProviderError", "attempt", "by_area", "recommend", "report", "run"]
