"""The score: fixed rules and whole numbers, with no AI, database, network or clock."""

from collections import Counter
from collections.abc import Iterable
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from provenscan.consent.models import Option
from provenscan.findings.models import SEVERITIES, Severity, State
from provenscan.scoring.rules import Name, Rules

How = Literal["completed", "missing", "undecided", "not_applicable"]
OPEN = ("proven", "confirmed")
"""Only these count. A draft may have proven ones, but a final score has only confirmed ones."""


class ScoreError(Exception):
    """There can't be a score. The message says why."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScoredFinding(_Strict):
    """One problem. It counts once, however many endpoints it affects."""

    id: str
    entry_id: str
    severity: str
    state: State
    endpoints: int = Field(default=1, ge=1)
    code_only: bool = False
    """Seen only in the code. It's listed, but it costs nothing."""

    @model_validator(mode="after")
    def _one_or_the_other(self) -> "ScoredFinding":
        if self.code_only and self.state in OPEN:
            raise ValueError("a problem that was proven on the product isn't a code-only lead")
        return self


class Ending(_Strict):
    """How one test ended. `undecided` is "not applicable" that no person has accepted."""

    entry_id: str
    how: How
    reason: str = ""


class Coverage(_Strict):
    tests: tuple[Ending, ...]
    """Every test that there is, also those that weren't planned."""
    option: Option
    waiting: tuple[str, ...] = ()
    """What a person or a replay still has to do."""


class AreaPoints(_Strict):
    area: Name
    name: str
    weight: int
    points: int
    applies: bool = True


class Deduction(_Strict):
    finding_id: str
    entry_id: str
    area: Name
    severity: Severity
    points: int
    """What the rules take. An area stops at 0, so all of them together can take less."""
    endpoints: int


class Limit(_Strict):
    most: int
    because: Severity


class ScoreResult(_Strict):
    status: Literal["draft", "final", "incomplete"]
    total: int | None = None
    label: str = ""
    raw: int | None = None
    """The total before the limit."""
    limit: Limit | None = None
    areas: tuple[AreaPoints, ...] = ()
    deductions: tuple[Deduction, ...] = ()
    completed: int
    counted: int
    """Every test, except those that a person accepted as not applicable."""
    missing: tuple[Ending, ...] = ()
    reasons: tuple[str, ...] = ()
    """Why there is no score."""
    waiting: tuple[str, ...] = ()
    """Why it's a draft, or would be one."""
    option: Option
    leads: tuple[ScoredFinding, ...] = ()
    rules_version: int

    @model_validator(mode="after")
    def _no_number_if_incomplete(self) -> "ScoreResult":
        incomplete = self.status == "incomplete"
        if incomplete != (self.total is None) or (incomplete and (self.areas or self.label)):
            raise ValueError("an incomplete result has no score, and every other one has")
        if self.status == "final" and self.waiting:
            raise ValueError("it can't be final while something waits")
        return self


def _area(entry_id: str, rules: Rules) -> Name:
    name = entry_id.partition("-")[0].lower()
    if name not in rules.areas:
        raise ScoreError(f"{entry_id} belongs to no area of the score")
    return name


def _level(finding: ScoredFinding) -> Severity:
    if finding.severity not in SEVERITIES:
        raise ScoreError(f"{finding.id} has an unknown severity: {finding.severity!r}")
    return finding.severity


def _once(what: str, names: Iterable[str]) -> None:
    if twice := sorted(name for name, count in Counter(names).items() if count > 1):
        raise ScoreError(f"{what} given more than once: {', '.join(twice)}")


def score(findings: Iterable[ScoredFinding], coverage: Coverage, rules: Rules) -> ScoreResult:
    """The same input always gives the same result, in whatever order it comes."""
    findings = sorted(findings, key=lambda one: one.id)
    tests = sorted(coverage.tests, key=lambda one: one.entry_id)
    _once("findings", (one.id for one in findings))
    _once("tests", (one.entry_id for one in tests))
    # Everything is looked at, so that a mistake in what doesn't count is seen as well.
    places: dict[str, tuple[Name, Severity]] = {
        one.id: (_area(one.entry_id, rules), _level(one)) for one in findings
    }
    endings: dict[Name, list[How]] = {name: [] for name in rules.areas}
    for test in tests:
        endings[_area(test.entry_id, rules)].append(test.how)
    # An area is left out only if a person has accepted that for every one of its tests.
    left_out: set[Name] = {
        name for name, seen in endings.items() if seen and set(seen) == {"not_applicable"}
    }

    deductions = [
        Deduction(
            finding_id=one.id, entry_id=one.entry_id, area=places[one.id][0],
            severity=places[one.id][1], points=rules.deductions[places[one.id][1]],
            endpoints=one.endpoints,
        )
        for one in findings
        if one.state in OPEN
    ]  # fmt: skip
    deductions.sort(key=lambda one: (SEVERITIES.index(one.severity), one.area, one.finding_id))
    if wrong := [one for one in deductions if one.area in left_out]:
        names = ", ".join(one.finding_id for one in wrong)
        raise ScoreError(
            f"{rules.areas[wrong[0].area].name} was accepted as not applicable, but it has open"
            f" findings: {names}. One of the two must be wrong"
        )

    counted = [test for test in tests if test.how != "not_applicable"]
    completed = sum(test.how == "completed" for test in counted)
    # Whoever forgets to say what waits still gets a draft.
    waiting = coverage.waiting or (
        *(f"{one.id} isn't reviewed" for one in findings if one.state == "proven"),
        *(f"{one.id} isn't repeated" for one in findings if one.state == "candidate"),
        *(f'{one.entry_id} is "not applicable", but nobody has accepted that'
          for one in tests if one.how == "undecided"),
    )  # fmt: skip
    applying: list[Name] = [name for name in rules.areas if name not in left_out]
    reasons = [
        f"no test of this area was completed: {rules.areas[name].name}"
        for name in applying
        if "completed" not in endings[name]
    ]
    if not applying:
        reasons = ["no area applies"]
    elif 100 * completed < rules.least_coverage * len(counted):
        reasons.insert(0, f"fewer than {rules.least_coverage}% of the tests were completed")
    result = ScoreResult(
        status="incomplete", deductions=tuple(deductions), completed=completed,
        counted=len(counted), missing=tuple(one for one in counted if one.how != "completed"),
        reasons=tuple(reasons), waiting=waiting, option=coverage.option,
        leads=tuple(one for one in findings if one.code_only), rules_version=rules.version,
    )  # fmt: skip
    if reasons:
        return result

    areas = tuple(
        AreaPoints(area=name, name=area.name, weight=area.points, points=0, applies=False)
        if name in left_out
        else AreaPoints(area=name, name=area.name, weight=area.points, points=max(
            0, area.points - sum(one.points for one in deductions if one.area == name)
        ))
        for name, area in rules.areas.items()
    )  # fmt: skip
    points, weights = sum(one.points for one in areas), sum(a.weight for a in areas if a.applies)
    raw = (200 * points + weights) // (2 * weights)  # rounded, with halves up
    worst: Severity | None = next(
        (one.severity for one in deductions if one.severity in rules.limits), None
    )
    limit = Limit(most=rules.limits[worst], because=worst) if worst else None
    total = min(raw, limit.most) if limit else raw
    return ScoreResult.model_validate({
        **dict(result), "status": "draft" if waiting else "final", "total": total, "raw": raw,
        "label": rules.label(total), "limit": limit, "areas": areas,
    })  # fmt: skip
