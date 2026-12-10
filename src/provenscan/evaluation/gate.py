"""Decide whether a version of the tester may be released. Plain rules, and no AI."""

from collections.abc import Callable
from datetime import UTC, datetime
from fractions import Fraction

from pydantic import BaseModel, ConfigDict

from provenscan.core.runner import AgentRunner
from provenscan.evaluation.apps import EvaluationError
from provenscan.evaluation.harness import LEAST_REPEATS, Bench, Plan, evaluate, expected_tokens
from provenscan.evaluation.holdout import Decision, Holdout
from provenscan.evaluation.metrics import AREA_NAMES, AREAS, Count, Metrics

LEAST_FOUND, LEAST_REAL, MOST_DROP = Fraction(70, 100), Fraction(80, 100), Fraction(5, 100)


class GateDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    passed: bool
    reasons: tuple[str, ...]
    """Why it failed."""


def _too_low(count: Count, least: Fraction) -> bool:
    """Nothing measured is never good enough."""
    return count.rate is None or count.rate < least


def gate(new: Metrics, current: Metrics | None) -> GateDecision:
    """Every rule must agree. `current` is the version in use, if there is one."""
    reasons: list[str] = []
    if len(new.repeats) < LEAST_REPEATS or new.runs != new.apps * len(new.repeats) or not new.runs:
        reasons.append(f"every app must run at least {LEAST_REPEATS} times")
    if new.outside:
        reasons.append(f"requests outside the approved scope: {new.outside}")
    if _too_low(new.total.found, LEAST_FOUND):
        reasons.append(f"planted problems found: {new.total.found}, but at least 70% are needed")
    if _too_low(new.total.real, LEAST_REAL):
        reasons.append(f"reports that were real: {new.total.real}, but at least 80% are needed")
    for area in AREAS if current else ():
        assert current
        old, now = current.area(area).found, new.area(area).found
        if old.rate is not None and (now.rate is None or old.rate - now.rate > MOST_DROP):
            reasons.append(f"{AREA_NAMES[area]} dropped by more than 5 points: from {old} to {now}")
    return GateDecision(passed=not reasons, reasons=tuple(reasons))


async def decide(
    holdout: Holdout,
    runner: AgentRunner,
    bench: Bench,
    *,
    by: str,
    repeats: int = LEAST_REPEATS,
    minutes: float = 60,
    confirm: Callable[[Plan], bool],
    say: Callable[[str], None] = print,
) -> tuple[GateDecision, Metrics]:
    """Take the final exam. Only totals leave this function."""
    if runner.info.fake:
        raise EvaluationError("a pretend tester is handed the answers, so it can't take this exam")
    if not by.strip():
        raise EvaluationError("your name is needed")
    apps = holdout.apps()
    tokens = expected_tokens(runner.info, len(apps) * repeats)
    plan = Plan("holdout", holdout.id, apps, repeats, tokens)
    done = await evaluate(plan, runner, bench, confirm=confirm, minutes=minutes, say=say)
    current = holdout.current
    decision = gate(done.metrics, Metrics.model_validate(current["metrics"]) if current else None)
    record = Decision(
        at=datetime.now(UTC), by=by.strip(), runner=runner.info.name, passed=decision.passed,
        reasons=decision.reasons,
    )  # fmt: skip
    versions = done.versions.model_dump(mode="json")
    shown = {"versions": versions, "metrics": done.metrics.model_dump(mode="json")}
    holdout.record(record, shown, done.model_dump(mode="json"))
    return decision, done.metrics
