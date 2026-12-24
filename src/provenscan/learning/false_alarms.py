"""A small model on this computer that estimates whether a finding is a false alarm.

It's a logistic regression, saved as plain numbers. So anyone can read it, and loading it runs no
code. scikit-learn is needed only for training.
"""

import math
from collections.abc import Iterable, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from provenscan.findings.models import SEVERITIES, Finding
from provenscan.learning.feedback import Features, Feedback, verdicts

LEAST = 50
MARK = 0.5
_NUMBERS = {
    "strength": "how many proofs worked", "difference": "how different the replies were",
    "control": "how the control went", "consistency": "how many proofs could be repeated",
}  # fmt: skip


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class HeldOut(_Strict):
    """How it did on projects that it wasn't trained on. Each project was left out once."""

    findings: int
    projects: int
    false_alarms: int
    marked: int
    """How many it called a likely false alarm."""
    right: int
    """How many of those were false alarms."""
    error: float
    """The mean square of its mistakes. Smaller is better."""
    guess_error: float
    """The same for a guess that is always the average."""

    @property
    def helps(self) -> bool:
        return self.error < self.guess_error


class FilterModel(_Strict):
    start: float
    weights: Mapping[str, float]
    confirmed: int = Field(ge=1)
    rejected: int = Field(ge=1)
    tested: HeldOut

    def doubt(self, one: Features) -> float:
        """From 0 to 1: how likely it is that a reviewer rejects this."""
        total = self.start + sum(self.weights.get(k, 0) * v for k, v in _inputs(one).items())
        return 1 / (1 + math.exp(-max(-50.0, min(50.0, total))))

    def why(self, one: Features) -> list[str]:
        """What spoke most for a false alarm. An unknown test says nothing."""
        parts = {k: self.weights.get(k, 0) * v for k, v in _inputs(one).items()}
        named = sorted((-value, name) for name, value in parts.items() if value > 0)
        return [_NUMBERS.get(name, f"the test {name}") for _, name in named[:2]]


class NotEnoughData(_Strict):
    confirmed: int
    rejected: int
    reason: str

    def __str__(self) -> str:
        return f"{self.reason} (so far {self.confirmed} confirmed and {self.rejected} rejected)"


def _inputs(one: Features) -> dict[str, float]:
    return {one.entry: 1.0} | {name: getattr(one, name) for name in _NUMBERS}


def _fit(
    data: Sequence[Mapping[str, float]], wrong: Sequence[bool]
) -> tuple[float, dict[str, float]]:
    """If there is only one outcome, all it can say is the average."""
    if len(set(wrong)) < 2:
        return (50.0 if wrong[0] else -50.0), {}
    from sklearn.linear_model import LogisticRegression  # pyright: ignore

    names = sorted({name for row in data for name in row})
    model = LogisticRegression(max_iter=1000)
    model.fit([[row.get(name, 0.0) for name in names] for row in data], wrong)  # pyright: ignore
    weights = [float(value) for value in model.coef_[0]]  # pyright: ignore
    return float(model.intercept_[0]), dict(zip(names, weights, strict=True))  # pyright: ignore


def _test(rows: Sequence[Feedback]) -> HeldOut:
    """Findings of one project look alike, so a project is never in training and test at once."""
    marked = right = 0
    error = guess = 0.0
    projects = sorted({one.project for one in rows})
    for project in projects:
        learn = [one for one in rows if one.project != project]
        start, weights = _fit([_inputs(one.features) for one in learn if one.features],
                              [one.action == "reject" for one in learn])  # fmt: skip
        average = sum(one.action == "reject" for one in learn) / len(learn)
        for one in rows:
            if one.project != project or not one.features:
                continue
            total = start + sum(weights.get(k, 0) * v for k, v in _inputs(one.features).items())
            doubt = 1 / (1 + math.exp(-max(-50.0, min(50.0, total))))
            wrong = one.action == "reject"
            marked += doubt >= MARK
            right += doubt >= MARK and wrong
            error += (doubt - wrong) ** 2
            guess += (average - wrong) ** 2
    return HeldOut(
        findings=len(rows), projects=len(projects), marked=marked, right=right,
        false_alarms=sum(one.action == "reject" for one in rows),
        error=round(error / len(rows), 6), guess_error=round(guess / len(rows), 6),
    )  # fmt: skip


def train_filter(feedback: Iterable[Feedback]) -> FilterModel | NotEnoughData:
    rows = [one for one in verdicts(feedback) if one.features]
    wrong = [one.action == "reject" for one in rows]
    rejected, confirmed = sum(wrong), len(rows) - sum(wrong)

    def not_yet(reason: str) -> NotEnoughData:
        return NotEnoughData(confirmed=confirmed, rejected=rejected, reason=reason)

    if len(rows) < LEAST:
        return not_yet(f"at least {LEAST} reviewed findings are needed")
    if not rejected or not confirmed:
        return not_yet("both confirmed and rejected findings are needed")
    if len({one.project for one in rows}) < 2:
        return not_yet("findings of at least 2 projects are needed to test the model fairly")
    start, weights = _fit([_inputs(one.features) for one in rows if one.features], wrong)
    return FilterModel(start=start, weights=weights, confirmed=confirmed, rejected=rejected,
                       tested=_test(rows))  # fmt: skip


class Queued(BaseModel):
    """A finding in the review queue, with what learning adds to it."""

    model_config = ConfigDict(frozen=True)

    finding: Finding
    doubt: float | None = None
    why: tuple[str, ...] = ()

    @property
    def label(self) -> str:
        """Always an estimate, and never a decision."""
        if self.doubt is None or self.doubt < MARK:
            return ""
        because = f", because of {' and '.join(self.why)}" if self.why else ""
        return f"likely a false alarm ({self.doubt:.0%}){because}"


def queue(
    findings: Iterable[Finding], known: Mapping[str, Features | None], model: FilterModel | None
) -> list[Queued]:
    """Every finding, exactly once. Severity comes first, so a doubt can't bury a serious one."""
    found: list[Queued] = []
    for finding in findings:
        numbers = known.get(finding.id)
        if model and numbers:
            why = tuple(model.why(numbers))
            found.append(Queued(finding=finding, doubt=model.doubt(numbers), why=why))
        else:
            found.append(Queued(finding=finding))
    return sorted(found, key=lambda one: (
        SEVERITIES.index(one.finding.severity), one.doubt or 0, one.finding.found_at,
        one.finding.id,
    ))  # fmt: skip
