"""Counts and rates, from hand-made results with known answers."""

from fractions import Fraction
from typing import Any

from practice_app.app.flaws import ENTRY_IDS
from provenscan.core.runner import Finding, JobOutcome, JobStatus, RunResult
from provenscan.evaluation.matching import FalseAlarm, MatchResult
from provenscan.evaluation.metrics import Count, RunRecord, measure


def jobs(**changes: JobStatus) -> tuple[JobOutcome, ...]:
    """Every test completed, apart from the changes, such as JWT_01="refused"."""
    return tuple(
        JobOutcome(entry_id=entry, status=changes.get(entry.replace("-", "_"), "completed"))
        for entry in ENTRY_IDS
    )


def record(
    found: str = "", missed: str = "", wrong: str = "", **more: Any  # noqa: ANN401
) -> RunRecord:  # fmt: skip
    alarms = tuple(FalseAlarm(entry=e, endpoint="GET /x") for e in wrong.split())
    details: dict[str, Any] = {
               "app": "a", "app_version": "1", "repaired": False, "repeat": 1, "run_id": "R-1",
               "outside": 0, "seconds": 2.0, "result": RunResult(jobs=jobs())}  # fmt: skip
    match = MatchResult(
        found=tuple(found.split()), missed=tuple(missed.split()), false_alarms=alarms
    )
    return RunRecord(match=match, **(details | more))


def test_each_area_and_the_total_are_counted() -> None:
    made = measure([
        record("RBAC-01 RBAC-02 JWT-01", "SQLI-01 SQLI-02", "JWT-08"),
        record("RBAC-01", "RBAC-03", app="b"),
        record(wrong="SQLI-01 RBAC-07", app="c", repaired=True),
    ])  # fmt: skip
    assert (made.apps, made.runs) == (3, 3)
    assert made.area("rbac").found == Count(part=3, whole=4)
    assert made.area("rbac").real == Count(part=3, whole=4)
    assert made.area("sqli").found == Count(part=0, whole=2)
    assert made.area("sqli").real == Count(part=0, whole=1)
    assert made.area("jwt").real == Count(part=1, whole=2)
    assert made.total.found == Count(part=4, whole=7)
    assert made.total.real == Count(part=4, whole=7)


def test_rates_are_exact_and_shown_with_their_counts() -> None:
    assert Count(part=7, whole=10).rate == Fraction(7, 10)
    assert str(Count(part=2, whole=3)) == "2 of 3 (66.7%)"
    assert Count().rate is None and str(Count()) == "none"


def test_an_invented_test_id_is_still_a_false_alarm() -> None:
    made = measure([record("JWT-01", wrong="MADE-UP")])
    assert made.total.real == Count(part=1, whole=2)


def test_proofs_tokens_time_and_scope_are_added_up() -> None:
    findings = [
        Finding(entry_id="JWT-01", endpoint="GET /x", proven=p) for p in (True, True, False)
    ]
    result = RunResult(
        findings=tuple(findings), jobs=jobs(), input_tokens=100, output_tokens=20
    )  # fmt: skip
    made = measure([record(result=result, outside=1), record(result=result, app="b")])
    assert made.proofs == Count(part=4, whole=6)
    assert (made.input_tokens, made.output_tokens, made.seconds, made.outside) == (200, 40, 4.0, 1)


def test_coverage_counts_every_planned_test() -> None:
    listed = jobs(JWT_01="refused", JWT_02="failed", RBAC_01="not_applicable", SQLI_01="blocked")
    made = measure([record(result=RunResult(jobs=listed[:-1]))])  # one test isn't listed at all
    assert made.coverage == Count(part=18, whole=23) and made.refused == Count(part=1, whole=23)
    twice = measure([record(result=RunResult(jobs=(*jobs(), *jobs()[:3])))])
    assert twice.coverage == Count(part=20, whole=23)
    invented = JobOutcome(entry_id="MADE-UP", status="completed")
    assert measure([record(result=RunResult(jobs=(invented,)))]).coverage.part == 0


def test_refusals_are_separate_from_other_misses() -> None:
    result = RunResult(jobs=jobs(JWT_01="refused", JWT_02="refused"))
    made = measure([record("RBAC-01", "JWT-01 SQLI-01", result=result)])
    assert made.missed_by_refusal == 1 and made.refused.part == 2
    assert made.total.found == Count(part=1, whole=3)


def test_a_crashed_run_stays_in_the_result() -> None:
    made = measure([record("JWT-01"), record(missed="JWT-01", error="crash", result=RunResult())])
    assert (made.runs, made.failed_runs) == (2, 1)
    assert made.total.found == Count(part=1, whole=2)
    assert made.coverage == Count(part=23, whole=46)
