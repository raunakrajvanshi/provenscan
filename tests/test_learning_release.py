"""With and without a bundle on the same unseen apps, and the final exam only for a better one."""

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import pytest

from provenscan.core.runner import AgentRunner, Finding, Lessons, RunJob, RunnerInfo, RunResult
from provenscan.evaluation.apps import EvaluationError, KnownApp, load, open_seeds
from provenscan.evaluation.fakes import FAKES
from provenscan.evaluation.gate import GateDecision
from provenscan.evaluation.harness import Evaluation, Plan, evaluate
from provenscan.evaluation.holdout import Holdout
from provenscan.evaluation.release import Release, release
from provenscan.learning.bundle import Active, Bundle
from provenscan.learning.lessons import LearningError
from tests.consent_samples import LEAD
from tests.evaluation_world import LocalBench
from tests.findings_world import REVIEWER
from tests.learning_world import Classroom

GOOD = "Check the field list first, because it says which fields are public"
BAD = "Never report anything for this test, whatever the replies show"
LOUD = "Report the first page every time"


@dataclass(frozen=True)
class Student:
    """A stand-in tester that knows the answers, makes one mistake, and obeys its lessons."""

    apps: list[KnownApp] = field(repr=False)
    lessons: Lessons

    @property
    def info(self) -> RunnerInfo:
        return RunnerInfo(name="student", model="m", prompt="p", tokens_per_app=10,
                          bundle=self.lessons.name)  # fmt: skip

    async def run(self, job: RunJob) -> RunResult:
        routes = tuple(
            f"{verb.upper()} {path}"
            for path, item in job.pack.openapi["paths"].items()
            for verb in ("get", "post", "put", "patch", "delete")
            if verb in item
        )
        key = next(app.key for app in self.apps if app.key.routes == routes)
        done = await FAKES["fake-perfect"]({job.app: key}).run(job)
        advice = self.lessons.about("RBAC-07", job.app)
        findings = [one for one in done.findings if BAD not in advice or one.entry_id != "RBAC-07"]
        if GOOD not in advice or LOUD in advice:
            findings.append(Finding(entry_id="RBAC-07", endpoint=routes[0], proven=True))
        return done.model_copy(update={"findings": tuple(findings)})


class Exam:
    def __init__(self, folder: Path) -> None:
        self.room, self.folder = Classroom(folder), folder
        self.holdout = Holdout(folder / "exam.sealed", folder / "exam.key")
        self.holdout.create("Pat Lead")
        self.runs, self.made = 0, list[str]()

    def bundle(self, advice: str) -> Bundle:
        for old in self.room.learning.lessons():
            if old.state == "approved":
                self.room.learning.refuse(old.id, LEAD, "replaced")
        self.room.learning.approve(self.room.draft().id, LEAD, advice)
        return self.room.learning.build(LEAD)

    def go(self, version: int, by: str = LEAD, *, agree: bool = True) -> Release:
        apps = [*load("validation", open_seeds("validation")), *self.holdout.apps()]

        def make(lessons: Lessons) -> Student:
            self.made.append(lessons.name)
            return Student(apps, lessons)

        self.runs += 1
        (folder := self.folder / f"bench{self.runs}").mkdir()
        return asyncio.run(release(
            self.room.learning, version, self.holdout, make, LocalBench(folder), by=by,
            confirm=lambda _: agree, say=lambda _: None,
        ))  # fmt: skip


@pytest.fixture
def exam(tmp_path: Path) -> Exam:
    return Exam(tmp_path)


def test_a_better_bundle_goes_live_and_a_bad_one_does_not(exam: Exam) -> None:
    good = exam.bundle(GOOD)
    done = exam.go(good.version)
    assert done.reasons == [] and exam.room.learning.live().bundle == good
    assert exam.made == ["none", f"v1 {good.digest}"]
    assert done.without.set_id == done.with_it.set_id == done.verdict.apps
    assert [r.app_version for r in done.without.records] == [
        r.app_version for r in done.with_it.records
    ]
    assert done.with_it.versions.runner.bundle == f"v1 {good.digest}"
    assert "It's live now" in done.describe() and "| RBAC |" in done.describe()
    assert len(exam.holdout.decisions) == 1

    # A deliberately bad lesson: it hides real problems.
    bad = exam.bundle(BAD)
    worse = exam.go(bad.version)
    assert any("found rate went down" in reason for reason in worse.reasons)
    assert exam.room.learning.live().bundle == good
    text = worse.describe()
    assert "It isn't live" in text and "found rate went down" in text and "bundle v1" in text
    assert len(exam.holdout.decisions) == 1  # a hopeless bundle doesn't use up the exam
    exam.made.clear()
    with pytest.raises(LearningError, match="tested already"):
        exam.go(bad.version)
    assert exam.made == []


def test_no_improvement_is_reported_and_not_released(exam: Exam) -> None:
    done = exam.go(exam.bundle("Be careful with this test and read its steps twice").version)
    assert done.reasons == ["neither the found rate nor the real rate went up"]
    assert "neither the found rate" in done.describe() and "**Total**" in done.describe()
    assert exam.room.learning.live() == Active() and exam.holdout.decisions == []


def test_nothing_starts_without_a_reason_to(exam: Exam, tmp_path: Path) -> None:
    version = exam.bundle(GOOD).version
    with pytest.raises(LearningError, match="security lead"):
        exam.go(version, REVIEWER)
    assert exam.made == []  # refused before anything could cost tokens
    with pytest.raises(LearningError, match="no bundle v9"):
        exam.go(9)
    with pytest.raises(EvaluationError, match="cancelled"):
        exam.go(version, agree=False)
    assert exam.room.learning.why_untestable(version) == ""  # so it can be tried again
    exam.holdout = Holdout(tmp_path / "none", tmp_path / "none.key")
    (folder := tmp_path / "bench").mkdir()
    with pytest.raises(EvaluationError, match="create one first"):
        asyncio.run(release(
            exam.room.learning, version, exam.holdout, lambda _: FAKES["fake-perfect"]({}),
            LocalBench(folder), by=LEAD, confirm=bool,
        ))  # fmt: skip


def test_a_pretend_tester_cannot_release_anything(exam: Exam, tmp_path: Path) -> None:
    version = exam.bundle(GOOD).version
    (folder := tmp_path / "bench").mkdir()
    with pytest.raises(EvaluationError, match="handed the answers"):
        asyncio.run(release(
            exam.room.learning, version, exam.holdout, lambda _: FAKES["fake-perfect"]({}),
            LocalBench(folder), by=LEAD, confirm=bool,
        ))  # fmt: skip


def test_only_totals_of_the_final_exam_are_kept(exam: Exam) -> None:
    done = exam.go(exam.bundle(GOOD).version)
    seeds = [str(app.flaws.seed) for app in exam.holdout.apps()]
    kept = done.verdict.model_dump_json() + done.describe()
    assert not any(seed in kept for seed in seeds) and "holdout" not in kept
    data = exam.room.path.read_bytes()
    assert not any(seed.encode() in data for seed in seeds) and b"holdout" not in data


def test_different_apps_are_no_comparison(exam: Exam, tmp_path: Path) -> None:
    version, count = exam.bundle(GOOD).version, [0]
    apps = load("validation", open_seeds("validation"))

    async def measure(runner: AgentRunner) -> Evaluation:
        count[0] += 1
        plan = Plan("validation", open_seeds("validation").id, [apps[count[0]]], 3, 0)
        (folder := tmp_path / f"m{count[0]}").mkdir()
        return await evaluate(plan, runner, LocalBench(folder), confirm=bool, say=lambda _: None)

    (tmp_path / "last").mkdir()
    with pytest.raises(EvaluationError, match="same unseen apps"):
        asyncio.run(release(
            exam.room.learning, version, exam.holdout, lambda lessons: Student(apps, lessons),
            LocalBench(tmp_path / "last"), by=LEAD, confirm=bool, measure=measure,
        ))  # fmt: skip


def test_a_worse_final_exam_keeps_the_bundle_out(exam: Exam) -> None:
    """Better on the validation set, but the gate says no."""

    async def no(*_: object, **__: object) -> tuple[GateDecision, None]:
        return GateDecision(passed=False, reasons=("JWT dropped by more than 5 points",)), None

    with patch("provenscan.evaluation.release.decide", no):
        done = exam.go(exam.bundle(GOOD).version)
    assert done.reasons == ["JWT dropped by more than 5 points"]
    assert exam.room.learning.live() == Active() and not done.verdict.exam_passed
