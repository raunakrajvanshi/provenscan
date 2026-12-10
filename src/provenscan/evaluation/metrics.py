"""Turn matched results into counts and rates. Every rate keeps the counts behind it."""

from collections.abc import Iterable, Sequence
from fractions import Fraction
from typing import Literal

from pydantic import BaseModel, ConfigDict

from practice_app.app.flaws import ENTRY_IDS
from provenscan.core.runner import JobOutcome, RunResult
from provenscan.evaluation.matching import MatchResult

Area = Literal["rbac", "sqli", "jwt"]
AREAS: tuple[Area, ...] = ("rbac", "sqli", "jwt")
AREA_NAMES: dict[Area, str] = {"rbac": "RBAC", "sqli": "SQL injection", "jwt": "JWT"}


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class RunRecord(_Frozen):
    """One run against one app, compared with its answers."""

    app: str
    app_version: str
    repaired: bool
    repeat: int
    run_id: str
    error: str = ""
    """Why the tester stopped early. Its findings from that run don't count."""
    result: RunResult = RunResult()
    match: MatchResult
    outside: int
    """Requests outside the approved scope, counted from the gateway's log."""
    seconds: float


class Count(_Frozen):
    part: int = 0
    whole: int = 0

    @property
    def rate(self) -> Fraction | None:
        """Exact, so that a limit such as 70% has no rounding errors."""
        return Fraction(self.part, self.whole) if self.whole else None

    def __add__(self, other: "Count") -> "Count":
        return Count(part=self.part + other.part, whole=self.whole + other.whole)

    def __str__(self) -> str:
        if self.rate is None:
            return "none"
        return f"{self.part} of {self.whole} ({float(self.rate):.1%})"


class Tally(_Frozen):
    found: Count = Count()
    """Planted problems that were found."""
    real: Count = Count()
    """Reported problems that were really there."""

    def __add__(self, other: "Tally") -> "Tally":
        return Tally(found=self.found + other.found, real=self.real + other.real)


class Spread(_Frozen):
    """The weakest and the strongest round. A wide spread means that one run proves little."""

    lowest: Count
    highest: Count


def _spread(rounds: Iterable[Count]) -> Spread | None:
    known = sorted(
        (count.rate, count.part, count.whole) for count in rounds if count.rate is not None
    )
    if not known:
        return None
    ends = [Count(part=part, whole=whole) for _, part, whole in (known[0], known[-1])]
    return Spread(lowest=ends[0], highest=ends[1])


class Metrics(_Frozen):
    apps: int
    runs: int
    failed_runs: int
    repeats: tuple[dict[Area, Tally], ...]
    """The result of each round, for the spread."""
    proofs: Count
    """Reported problems whose proof worked again."""
    coverage: Count
    """Planned tests that were completed. Every test applies to every practice app."""
    refused: Count
    missed_by_refusal: int
    """Planted problems that were missed because the model refused the test."""
    outside: int
    input_tokens: int
    output_tokens: int
    seconds: float

    def area(self, area: Area) -> Tally:
        return sum((one[area] for one in self.repeats), Tally())

    @property
    def total(self) -> Tally:
        return sum((self.area(area) for area in AREAS), Tally())

    def spread(self, area: Area | None = None) -> tuple[Spread | None, Spread | None]:
        """Of the found rate and the real rate, in one area or in total."""
        rounds = [one[area] if area else sum(one.values(), Tally()) for one in self.repeats]
        return _spread(r.found for r in rounds), _spread(r.real for r in rounds)


def area_of(entry: str) -> Area | None:
    return next((area for area in AREAS if entry.lower().startswith(f"{area}-")), None)


def _tally(matches: Iterable[MatchResult], area: Area) -> Tally:
    total = Tally()
    for match in matches:
        found = sum(area_of(entry) == area for entry in match.found)
        missed = sum(area_of(entry) == area for entry in match.missed)
        # A made-up test ID belongs to no area, so it counts in the first one and isn't lost.
        wrong = sum((area_of(alarm.entry) or AREAS[0]) == area for alarm in match.false_alarms)
        total += Tally(
            found=Count(part=found, whole=found + missed),
            real=Count(part=found, whole=found + wrong),
        )
    return total


def _final_jobs(result: RunResult) -> dict[str, JobOutcome]:
    """One outcome for each planned test. A test that is missing or listed twice isn't done."""
    jobs: dict[str, JobOutcome] = {}
    for job in result.jobs:
        repeated = job.entry_id in jobs
        jobs[job.entry_id] = job.model_copy(update={"status": "failed"}) if repeated else job
    return {entry: jobs[entry] for entry in ENTRY_IDS if entry in jobs}


def measure(records: Sequence[RunRecord]) -> Metrics:
    rounds = sorted({record.repeat for record in records})
    jobs = [_final_jobs(record.result) for record in records]
    planned = len(ENTRY_IDS) * len(records)

    def with_status(status: str) -> int:
        return sum(job.status == status for one in jobs for job in one.values())

    findings = [finding for record in records for finding in record.result.findings]
    return Metrics(
        apps=len({record.app for record in records}),
        runs=len(records),
        failed_runs=sum(bool(record.error) for record in records),
        repeats=tuple(
            {area: _tally((r.match for r in records if r.repeat == n), area) for area in AREAS}
            for n in rounds
        ),
        proofs=Count(part=sum(finding.proven for finding in findings), whole=len(findings)),
        coverage=Count(part=with_status("completed"), whole=planned),
        refused=Count(part=with_status("refused"), whole=planned),
        missed_by_refusal=sum(
            entry in one and one[entry].status == "refused"
            for record, one in zip(records, jobs, strict=True)
            for entry in record.match.missed
        ),
        outside=sum(record.outside for record in records),
        input_tokens=sum(record.result.input_tokens for record in records),
        output_tokens=sum(record.result.output_tokens for record in records),
        seconds=sum(record.seconds for record in records),
    )
