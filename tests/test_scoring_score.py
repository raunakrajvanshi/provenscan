"""The calculation: worked examples, boundaries, and what must always be true."""

import ast
import subprocess
import sys
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from provenscan.findings.models import SEVERITIES, State
from provenscan.scoring.score import Coverage, Ending, ScoredFinding, ScoreError, ScoreResult, score
from tests.scoring_world import RULES, covered, found, result

SOURCE = Path(__file__).parent.parent / "src/provenscan/scoring"
CRITICAL, HIGH = found("critical"), found("high")
SQL, JWT = found("critical", "SQLI"), found("medium", "JWT")


def points(made: ScoreResult) -> list[int]:
    return [area.points for area in made.areas]


# The examples on the plan page


@pytest.mark.parametrize(
    ("findings", "areas", "raw", "total", "label"),
    [
        ([CRITICAL, HIGH, SQL, JWT], [3, 5, 24], 32, 32, "Stop and fix"),
        ([HIGH, SQL, JWT], [28, 5, 24], 57, 39, "Stop and fix"),
        ([HIGH, JWT], [28, 30, 24], 82, 69, "Fix soon"),
        ([JWT], [40, 30, 24], 94, 94, "Strong"),
        ([], [40, 30, 30], 100, 100, "Strong"),
    ],
)
def test_worked_examples(
    findings: list[ScoredFinding], areas: list[int], raw: int, total: int, label: str
) -> None:
    made = result(*findings)
    assert (points(made), made.raw, made.total, made.label) == (areas, raw, total, label)
    assert made.status == "final" and made.completed == made.counted == 23


def test_the_result_explains_itself() -> None:
    made = result(HIGH, JWT, SQL, coverage=covered(option="product_docs_code"))
    assert made.limit and (made.limit.most, made.limit.because) == (39, "critical")
    assert [(one.finding_id, one.area, one.severity, one.points) for one in made.deductions] == [
        ("F-SQLI-critical", "sqli", "critical", 25), ("F-RBAC-high", "rbac", "high", 12),
        ("F-JWT-medium", "jwt", "medium", 6),
    ]  # fmt: skip
    assert made.option == "product_docs_code" and made.rules_version == RULES.version
    limit = result(HIGH).limit
    assert limit and (limit.most, limit.because) == (69, "high")
    assert result(JWT).limit is None


# Areas


def test_an_area_never_goes_below_zero() -> None:
    three = [found("critical", "JWT", name=f"F-{n}") for n in range(3)]
    assert points(result(*three)) == [40, 30, 0] and result(*three).raw == 70
    assert points(result(*three, found("low", "SQLI"))) == [40, 28, 0]


def test_a_grouped_finding_counts_once() -> None:
    made = result(found("medium", endpoints=9))
    assert made.total == 94 and made.deductions[0].endpoints == 9
    with pytest.raises(ScoreError, match="findings given more than once: F-JWT-medium"):
        result(JWT, JWT)


@pytest.mark.parametrize(
    ("state", "total", "status"),
    [
        ("proven", 94, "draft"), ("confirmed", 94, "final"), ("candidate", 100, "draft"),
        ("unproven", 100, "final"), ("rejected", 100, "final"), ("fixed", 100, "final"),
        ("merged", 100, "final"),
    ],
)  # fmt: skip
def test_which_findings_count(state: State, total: int, status: str) -> None:
    made = result(found("medium", state=state))
    assert (made.total, made.status) == (total, status)
    assert len(made.deductions) == (total == 94) and bool(made.waiting) == (status == "draft")


# Labels and limits


@pytest.mark.parametrize(
    ("total", "label"),
    [
        (0, "Stop and fix"), (39, "Stop and fix"), (40, "Fix soon"), (69, "Fix soon"),
        (70, "Good"), (89, "Good"), (90, "Strong"), (100, "Strong"),
    ],
)  # fmt: skip
def test_labels_at_their_boundaries(total: int, label: str) -> None:
    assert RULES.label(total) == label


def many(severity: str, area: str, count: int) -> list[ScoredFinding]:
    return [found(severity, area, name=f"F-{area}-{severity}-{n}") for n in range(count)]


def test_totals_at_the_boundaries() -> None:
    """The same boundaries, but as whole scores."""
    lows = many("low", "RBAC", 9) + many("low", "SQLI", 3) + many("low", "JWT", 3)
    assert [result(*lows[:n]).label for n in (5, 6, 15)] == ["Strong", "Good", "Good"]
    empty = many("medium", "RBAC", 7)
    assert result(*empty).total == 60 and result(*empty).label == "Fix soon"
    assert (result(*empty, *many("medium", "SQLI", 5)).total) == 30
    more = [*empty, *many("medium", "SQLI", 3), found("low", "SQLI")]
    assert (result(*more).total, result(*more).label) == (40, "Fix soon")
    more.append(found("low", "SQLI", name="F-last"))
    assert (result(*more).total, result(*more).label) == (38, "Stop and fix")
    assert result(HIGH).total == 69 and result(CRITICAL).total == 39


# Coverage


def share(completed: int, counted: int) -> Coverage:
    tests = [
        Ending(entry_id=f"{('RBAC', 'SQLI', 'JWT')[n % 3]}-{n:04}",
               how="completed" if n < completed else "missing")
        for n in range(counted)
    ]  # fmt: skip
    return Coverage(tests=tuple(tests), option="product_docs")


def test_coverage_at_its_boundary() -> None:
    below = result(coverage=share(799, 1000))  # 79.9%
    assert (below.status, below.total, below.label, below.areas) == ("incomplete", None, "", ())
    assert below.reasons == ("fewer than 80% of the tests were completed",)
    assert len(below.missing) == 201 and (below.completed, below.counted) == (799, 1000)
    assert result(coverage=share(800, 1000)).total == 100
    assert result(coverage=share(79_999, 100_000)).total is None  # not rounded to 80%


def test_an_incomplete_check_still_lists_its_problems() -> None:
    made = result(SQL, coverage=covered(JWT="missing"))
    assert made.status == "incomplete" and made.deductions[0].finding_id == SQL.id
    assert [one.entry_id for one in made.missing] == [f"JWT-0{n}" for n in range(1, 9)]
    assert made.reasons[1] == "no test of this area was completed: Login tokens (JWT)"


def test_an_area_without_one_completed_test_gives_no_score() -> None:
    """15 of 16 tests were completed, but nobody has looked at login tokens at all."""
    accepted = {f"JWT_0{n}": "not_applicable" for n in range(1, 8)}
    made = result(coverage=covered(JWT_08="missing", **accepted))  # pyright: ignore[reportArgumentType]
    assert (made.completed, made.counted, made.status) == (15, 16, "incomplete")
    # The last one is still open to a decision, so the area isn't left out yet.
    assert result(coverage=covered(JWT_08="undecided", **accepted)).status == "incomplete"  # pyright: ignore[reportArgumentType]
    assert result(coverage=covered(JWT_08="completed", **accepted)).total == 100  # pyright: ignore[reportArgumentType]


def test_an_area_that_does_not_apply_is_left_out() -> None:
    made = result(HIGH, coverage=covered(JWT="not_applicable"))
    assert [(area.applies, area.points) for area in made.areas] == [
        (True, 28), (True, 30), (False, 0)
    ]  # fmt: skip
    assert (made.raw, made.total, made.counted) == (83, 69, 15)  # 58 of 70 points
    assert result(coverage=covered(JWT="not_applicable")).total == 100
    half = result(CRITICAL, coverage=covered(JWT="not_applicable", SQLI="not_applicable"))
    assert half.raw == 38  # 15 of 40 is 37.5, and halves go up
    nothing = covered(RBAC="not_applicable", JWT="not_applicable", SQLI="not_applicable")
    assert result(coverage=nothing).reasons == ("no area applies",)


def test_an_area_nobody_accepted_is_not_left_out() -> None:
    made = result(coverage=covered(JWT_07="undecided"))
    assert (made.status, made.total, made.completed, made.counted) == ("draft", 100, 22, 23)
    assert made.waiting == ('JWT-07 is "not applicable", but nobody has accepted that',)
    assert result(coverage=covered(JWT="undecided")).status == "incomplete"


def test_an_open_problem_in_an_area_that_does_not_apply_is_a_contradiction() -> None:
    without = covered(JWT="not_applicable")
    with pytest.raises(ScoreError, match="JWT.*open findings: F-JWT-medium. One of the two"):
        result(JWT, coverage=without)
    assert result(found("medium", "JWT", state="fixed"), coverage=without).total == 100


def test_anything_that_waits_makes_it_a_draft() -> None:
    made = result(coverage=covered(waiting=("a replay is held",)))
    assert (made.status, made.total, made.waiting) == ("draft", 100, ("a replay is held",))


# Code-only leads


def test_code_only_leads_are_listed_and_cost_nothing() -> None:
    lead = found("critical", name="L-1", state="unproven", code_only=True)
    made = result(lead, JWT)
    assert made.total == 94 and made.limit is None and made.leads == (lead,)
    assert made.status == "final" and len(made.deductions) == 1
    with pytest.raises(ValidationError, match="isn't a code-only lead"):
        found("critical", code_only=True)


# Mistakes


@pytest.mark.parametrize("state", ["confirmed", "rejected"])
def test_unknown_severities_and_areas_are_refused(state: State) -> None:
    with pytest.raises(ScoreError, match="F-RBAC-awful has an unknown severity"):
        result(found("awful", state=state))
    with pytest.raises(ScoreError, match="XSS-01 belongs to no area"):
        result(found("low", "XSS", state=state))
    with pytest.raises(ScoreError, match="XSS-01 belongs to no area"):
        result(coverage=Coverage(tests=(Ending(entry_id="XSS-01", how="completed"),),
                                 option="product_docs"))  # fmt: skip


def test_a_test_counts_once() -> None:
    tests = covered().tests
    with pytest.raises(ScoreError, match="tests given more than once: RBAC-01"):
        result(coverage=Coverage(tests=(*tests, tests[0]), option="product_docs"))
    assert result(coverage=Coverage(tests=(), option="product_docs")).status == "incomplete"


def test_an_impossible_result_cannot_be_written() -> None:
    fields = result().model_dump()
    wrong = ({"total": None}, {"status": "incomplete"}, {"waiting": ("x",)})
    for change in (*wrong, {"status": "incomplete", "total": None}):
        with pytest.raises(ValidationError):
            ScoreResult.model_validate(fields | change)


# What must always be true

AREAS = ("RBAC", "SQLI", "JWT")
STATES: tuple[State, ...] = ("proven", "confirmed", "unproven", "rejected", "fixed", "candidate")
some_findings = st.lists(
    st.tuples(st.sampled_from(SEVERITIES), st.sampled_from(AREAS), st.sampled_from(STATES)),
    max_size=14,
).map(lambda all_: [found(s, a, name=f"F-{n}", state=t) for n, (s, a, t) in enumerate(all_)])
some_coverage = st.lists(
    st.sampled_from(["completed", "completed", "completed", "missing", "undecided",
                     "not_applicable"]), min_size=23, max_size=23,
).map(lambda how: Coverage(option="product_docs", tests=tuple(
    Ending.model_validate({"entry_id": one.entry_id, "how": h})
    for one, h in zip(covered().tests, how, strict=True)
)))  # fmt: skip
left_out = st.sets(st.sampled_from(AREAS), max_size=2)


@given(some_findings, st.randoms())
def test_the_order_changes_nothing(findings: list[ScoredFinding], random: st.DrawFn) -> None:
    """P1."""
    mixed, tests = list(findings), list(covered(JWT_01="missing", RBAC_02="undecided").tests)
    random.shuffle(mixed)  # pyright: ignore
    random.shuffle(tests)  # pyright: ignore
    other = Coverage(tests=tuple(tests), option="product_docs")
    assert result(*mixed, coverage=other) == result(
        *findings, coverage=covered(JWT_01="missing", RBAC_02="undecided")
    )


@given(some_findings, left_out, st.sampled_from(SEVERITIES), st.sampled_from(AREAS))
def test_more_problems_never_raise_the_score(
    findings: list[ScoredFinding], out: set[str], severity: str, area: str
) -> None:
    """P2: adding one never raises it, and fixing one never lowers it."""
    coverage = covered(**dict.fromkeys(out, "not_applicable"))  # pyright: ignore[reportArgumentType]
    findings = [one for one in findings if one.entry_id[:-3] not in out]
    area = area if area not in out else next(one for one in AREAS if one not in out)
    before = result(*findings, coverage=coverage)
    after = result(*findings, found(severity, area, name="F-new"), coverage=coverage)
    assert before.total is not None and after.total is not None
    assert after.total <= before.total and after.total < 100
    for one in findings:
        fixed = [found(f.severity, f.entry_id[:-3], name=f.id, state="fixed") if f is one else f
                 for f in findings]  # fmt: skip
        total = result(*fixed, coverage=coverage).total
        assert total is not None and total >= before.total


@given(some_findings, left_out)
def test_the_total_stays_within_its_limits(findings: list[ScoredFinding], out: set[str]) -> None:
    """P3."""
    findings = [one for one in findings if one.entry_id[:-3] not in out]
    made = result(*findings, coverage=covered(**dict.fromkeys(out, "not_applicable")))  # pyright: ignore[reportArgumentType]
    levels = {one.severity for one in findings if one.state in ("proven", "confirmed")}
    most = 39 if "critical" in levels else 69 if "high" in levels else 100
    assert made.total is not None and 0 <= made.total <= most


@given(some_coverage)
def test_low_coverage_never_gives_a_number(coverage: Coverage) -> None:
    """P4."""
    made = result(coverage=coverage)
    counted = [one for one in coverage.tests if one.how != "not_applicable"]
    done = [one for one in counted if one.how == "completed"]
    if not counted or len(done) / len(counted) < 0.8:
        assert made.total is None and not made.areas and made.status == "incomplete"
    if made.status == "final":
        assert not any(one.how == "undecided" for one in coverage.tests)


# No AI


def test_the_calculation_depends_on_nothing_else() -> None:
    """Requirement 1.3: no model, no database, no network and no clock."""
    allowed = {
        "score.py": {"collections", "collections.abc", "typing", "pydantic",
                     "provenscan.consent.models", "provenscan.findings.models",
                     "provenscan.scoring.rules"},
        "rules.py": {"hashlib", "json", "pathlib", "typing", "yaml", "pydantic",
                     "provenscan.findings.models"},
    }  # fmt: skip
    for name, names in allowed.items():
        for node in ast.walk(ast.parse((SOURCE / name).read_text())):
            if isinstance(node, ast.Import):
                assert {alias.name for alias in node.names} <= names, name
            elif isinstance(node, ast.ImportFrom):
                assert node.module in names, name


def test_scoring_loads_no_ai() -> None:
    """The whole module, with everything that it loads in turn."""
    code = (
        "import sys, provenscan.scoring.service, provenscan.scoring.cli\n"
        "bad = ('anthropic', 'langchain', 'langchain_core', 'langgraph', 'openai',"
        " 'sentence_transformers', 'torch', 'numpy')\n"
        "print([name for name in bad if name in sys.modules])"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert done.stdout.strip() == "[]"


def test_the_same_input_gives_the_same_result() -> None:
    assert score([HIGH, JWT], covered(), RULES) == score([HIGH, JWT], covered(), RULES)
