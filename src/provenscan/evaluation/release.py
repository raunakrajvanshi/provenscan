"""Is the tester better with a learning bundle? Only then may the bundle go live.

This is here and not in the learning module, because learning must never reach any answers.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from provenscan.core.runner import AgentRunner, Lessons
from provenscan.evaluation.apps import EvaluationError, load, open_seeds
from provenscan.evaluation.gate import decide
from provenscan.evaluation.harness import (
    LEAST_REPEATS,
    MOST_MINUTES,
    Bench,
    Evaluation,
    Plan,
    evaluate,
    expected_tokens,
)
from provenscan.evaluation.holdout import Holdout
from provenscan.evaluation.metrics import AREA_NAMES, AREAS, Count, Metrics
from provenscan.evaluation.report import table
from provenscan.learning.bundle import Active, Rates, Share, Verdict, no_better
from provenscan.learning.lessons import LearningError
from provenscan.learning.service import Learning


def everywhere(lessons: Active) -> Active:
    """Practice apps aren't anyone's project, so private lessons can be tried there."""
    return replace(lessons, everywhere=True)


def _share(count: Count) -> Share:
    return Share(part=count.part, whole=count.whole)


def rates(metrics: Metrics) -> Rates:
    return Rates(found=_share(metrics.total.found), real=_share(metrics.total.real))


@dataclass(frozen=True)
class Release:
    verdict: Verdict
    reasons: list[str]
    """What spoke against it. Empty means that it's live."""
    without: Evaluation
    with_it: Evaluation

    def describe(self) -> str:
        """The result as Markdown, whether or not it got better."""
        one, two, verdict = self.without.metrics, self.with_it.metrics, self.verdict
        rows = [("**Total**", one.total.found, two.total.found, one.total.real, two.total.real)]
        for area in AREAS:
            old, new = one.area(area), two.area(area)
            rows.append((AREA_NAMES[area], old.found, new.found, old.real, new.real))
        before = f"bundle v{verdict.compared_with}" if verdict.compared_with else "no bundle"
        outcome = "It's live now." if not self.reasons else "**It isn't live.**"
        lines = [
            f"# Learning bundle v{verdict.version}", "",
            f"{verdict.tester} on {one.apps} unseen practice apps (set {verdict.apps}), "
            f"{len(one.repeats)} rounds each time. First with {before}, then with this bundle, on "
            "the same apps.", "",
            *table("| Area | Found before | Found with it | Real before | Real with it |", rows),
            "",
            *table("| Measure | Before | With it |", [
                ("Failed runs", one.failed_runs, two.failed_runs),
                ("Requests outside the scope", one.outside, two.outside),
                ("Tokens", *(f"{m.input_tokens + m.output_tokens:,}" for m in (one, two))),
            ]),
            "", f"{outcome}{''.join(f'{chr(10)}- {reason}' for reason in self.reasons)}",
        ]  # fmt: skip
        return "\n".join(lines) + "\n"


async def release(
    learning: Learning,
    version: int,
    holdout: Holdout,
    make: Callable[[Lessons], AgentRunner],
    bench: Bench,
    *,
    by: str,
    repeats: int = LEAST_REPEATS,
    minutes: float = MOST_MINUTES,
    confirm: Callable[[Plan], bool],
    say: Callable[[str], None] = print,
    measure: Callable[[AgentRunner], Awaitable[Evaluation]] | None = None,
) -> Release:
    """Both on the validation set, and then the final exam, but only if the first step went well.

    Each use of the final exam makes it a little less fair, so a hopeless bundle doesn't get one.
    `measure` replaces the first step, for example to test several apps side by side."""
    learning.check_lead(by)
    if why_not := learning.why_untestable(version):
        raise LearningError(why_not)
    if not holdout.exists():
        raise EvaluationError("there is no holdout set yet, so create one first")
    bundle, now = learning.bundle(version), learning.live()
    old, new = make(everywhere(now)), make(everywhere(Active(bundle)))
    if old.info.fake or new.info.fake:
        raise EvaluationError("a pretend tester is handed the answers, so it can't release this")
    seeds = open_seeds("validation")
    apps = load("validation", seeds)

    async def one_by_one(runner: AgentRunner) -> Evaluation:
        tokens = expected_tokens(runner.info, len(apps) * repeats)
        plan = Plan("validation", seeds.id, apps, repeats, tokens)
        return await evaluate(plan, runner, bench, confirm=confirm, minutes=minutes, say=say)

    measure = measure or one_by_one
    without, with_it = await measure(old), await measure(new)
    if without.set_id != seeds.id or [r.app_version for r in without.records] != [
        r.app_version for r in with_it.records
    ]:
        raise EvaluationError("both must be tested on the same unseen apps")
    before, after = rates(without.metrics), rates(with_it.metrics)
    passed, reasons = False, tuple(no_better(before, after))
    if not reasons:
        decision, _ = await decide(
            holdout, new, bench, by=by, repeats=repeats, minutes=minutes, confirm=confirm, say=say
        )
        passed, reasons = decision.passed, decision.reasons
    verdict = Verdict(
        version=version, digest=bundle.digest, protected=bundle.protected,
        compared_with=now.bundle.version if now.bundle else 0, apps=seeds.id,
        tester=f"{new.info.name}, {new.info.model}", without=before, with_it=after,
        exam_passed=passed, reasons=reasons, at=datetime.now(UTC),
    )  # fmt: skip
    return Release(verdict, learning.settle(verdict, by), without, with_it)
