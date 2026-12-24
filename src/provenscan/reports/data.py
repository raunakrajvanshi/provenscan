"""Everything that the pages show. Both reports use the same object, so they can't disagree."""

import hashlib
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Literal, Protocol

import yaml
from pydantic import BaseModel, ConfigDict

from provenscan.code_inspection.service import CodeRecord
from provenscan.consent.lifecycle import State as ConsentState
from provenscan.consent.models import Option
from provenscan.consent.service import ConsentService
from provenscan.core.planner import Job, Ledger
from provenscan.findings.models import CodePlace, Evidence, Finding, FindingError, Severity, State
from provenscan.findings.service import FindingsService
from provenscan.library.catalogue import ENTRY_IDS, CatalogueEntry, LibraryError
from provenscan.reports.cleanup import Agreed
from provenscan.reports.people import People, ReportError
from provenscan.reports.plain import PlainText, PlainTexts
from provenscan.scoring.score import OPEN, ScoreResult
from provenscan.scoring.service import SavedScore, ScoreService

MOST_FIXES = 3


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Source(_Strict):
    title: str
    publisher: str
    url: str


class ReportProof(_Strict):
    endpoint: str
    outcome: str
    accounts: tuple[str, ...]
    claim: str
    reason: str
    evidence: Evidence | None
    """None means that there is none, or that its agreed time is over."""


class ReportFinding(_Strict):
    id: str
    entry_id: str
    severity: Severity
    points: int
    state: State | None
    """None means that the finding itself was deleted or merged since."""
    plain: PlainText
    test: CatalogueEntry | None
    """The technical text. None if nobody has approved it as it is now."""
    sources: tuple[Source, ...] = ()
    endpoints: tuple[str, ...] = ()
    proofs: tuple[ReportProof, ...] = ()
    reviewer: str = ""
    review: str = ""
    code: tuple[CodePlace, ...] = ()


class OtherFinding(_Strict):
    """It was looked at, but it doesn't count."""

    id: str
    entry_id: str
    state: State
    reason: str


class ReportTest(_Strict):
    entry_id: str
    name: str
    ending: str
    reason: str = ""
    known: bool = True
    """False if nobody can say whether the product has this problem."""


class ReportData(_Strict):
    project: str
    project_id: str
    score: SavedScore | None
    main_reason: str
    findings: tuple[ReportFinding, ...] = ()
    others: tuple[OtherFinding, ...] = ()
    tests: tuple[ReportTest, ...] = ()
    changed_since: bool = False
    """Findings aren't the same any more as when the score was calculated."""
    plain_not_approved: str = ""
    code: CodeRecord | None = None
    """What was found in the code, with Option 2. It holds no code and no value of a secret."""

    @property
    def deleted(self) -> bool:
        return self.score is not None and self.score.trimmed

    @property
    def not_tested(self) -> tuple[ReportTest, ...]:
        return tuple(one for one in self.tests if not one.known)

    @property
    def not_applicable(self) -> int:
        return sum(one.known and one.ending != "completed" for one in self.tests)

    @property
    def top_fixes(self) -> tuple[ReportFinding, ...]:
        return self.findings[:MOST_FIXES]


class ProjectSummary(_Strict):
    """Totals only. There is no field that could hold a finding, an endpoint or a reason."""

    project: str
    project_id: str
    status: Literal["final", "draft", "incomplete", "paused", "not checked"]
    total: int | None = None
    label: str = ""
    change: int | None = None
    compare: Literal["", "first", "no number", "other rules", "other tests"] = ""
    """Why there is no change to show."""
    completed: int = 0
    counted: int = 0
    option: Option | None = None
    consent: ConsentState | None = None
    checked_at: datetime | None = None
    rules_version: int | None = None
    tests_version: str = ""


class Entries(Protocol):
    def get(self, entry_id: str) -> CatalogueEntry: ...


def project_id(project: str) -> str:
    return "P-" + hashlib.sha256(project.encode()).hexdigest()[:12]


def read_sources(data: Path) -> dict[str, Source]:
    return {one["id"]: Source(title=one["title"], publisher=one["publisher"], url=one["url"])
            for one in yaml.safe_load((data / "sources.yaml").read_text())}  # fmt: skip


def main_reason(result: ScoreResult, texts: PlainTexts) -> str:
    """One sentence, made only from the stored result."""
    if result.status == "incomplete":
        return f"There is no score, because {' and '.join(result.reasons)}."
    if result.limit and result.raw is not None and result.raw > result.limit.most:
        return (
            f"A {result.limit.because} problem is open. Until it's fixed, the score can't be higher"
            f" than {result.limit.most}. Without this limit it would be {result.raw}."
        )
    if result.deductions:
        worst = result.deductions[0]
        name = texts.texts[worst.entry_id].name
        return f"The most serious open problem is: {name} ({worst.severity}, -{worst.points})."
    if result.total == 100:
        return "No problems were found in the tested areas."
    return "The details behind this score were deleted, as agreed."


class Reports:
    def __init__(
        self, people: People, consent: ConsentService, agreed: Agreed, scores: ScoreService,
        findings: FindingsService, ledger: Callable[[], Ledger], library: Entries,
        texts: PlainTexts, not_approved: str, sources: dict[str, Source],
        code: Callable[[str], CodeRecord | None] = lambda _run: None,
    ) -> None:  # fmt: skip
        """`not_approved` says why the plain texts can't be relied on yet. Empty means they can."""
        self._people, self._consent, self._agreed = people, consent, agreed
        self._scores, self._findings, self._ledger = scores, findings, ledger
        self._library, self._texts, self._not_approved = library, texts, not_approved
        self._sources, self._code = sources, code

    # Every project

    def projects(self) -> list[str]:
        """By name. Never by score, because this isn't a competition."""
        names = {one.details.project for one in self._consent.records()}
        return sorted(names | set(self._scores.projects()), key=lambda one: (one.casefold(), one))

    def find(self, wanted: str) -> str | None:
        return next((one for one in self.projects() if project_id(one) == wanted), None)

    def summaries(self) -> list[ProjectSummary]:
        return [self._summary(project) for project in self.projects()]

    def _summary(self, project: str) -> ProjectSummary:
        permissions = [one for one in self._consent.records() if one.details.project == project]
        permission = self._people.permission(project) or (permissions[-1] if permissions else None)
        summary = ProjectSummary(
            project=project, project_id=project_id(project), status="not checked",
            option=permission.details.option if permission else None,
            consent=permission.state if permission else None,
        )  # fmt: skip
        saved = self._scores.history(project)
        if saved:
            newest, result = saved[-1], saved[-1].result
            change, compare = _change(saved)
            summary = summary.model_copy(update={
                "status": result.status, "total": result.total, "label": result.label,
                "change": change, "compare": compare, "completed": result.completed,
                "counted": result.counted, "option": result.option, "checked_at": newest.at,
                "rules_version": result.rules_version, "tests_version": newest.tests_version,
            })  # fmt: skip
        names = {one.id for one in permissions if one.state == "active"}
        runs = [run for run in self._agreed.runs() if run.consent_id in names]
        if runs and runs[-1].state == "paused":
            nothing = {"status": "paused", "total": None, "label": "", "change": None,
                       "compare": ""}  # fmt: skip
            summary = summary.model_copy(update=nothing)
        return summary

    # One project

    def report(self, project: str) -> ReportData:
        saved = self._scores.history(project)
        report = ReportData(
            project=project, project_id=project_id(project), score=None,
            main_reason="There is no score yet.", plain_not_approved=self._not_approved,
        )  # fmt: skip
        if not saved:
            return report
        newest, over = saved[-1], self._agreed.runs_over()
        if newest.run_id in over or project in self._agreed.projects_over():
            # The time is over, so nothing else is shown, even if it hasn't been deleted yet.
            newest = newest.summary()
            reason = main_reason(newest.result, self._texts)
            return report.model_copy(update={"score": newest, "main_reason": reason})
        known = {one.id: one for one in self._findings.findings(project)}
        counted = {one.finding_id: one for one in newest.result.deductions}
        now = {(one.id, one.severity) for one in known.values() if one.state in OPEN}
        found = tuple(
            self._finding(one.finding_id, one.entry_id, one.severity, one.points,
                          known.get(one.finding_id), over)
            for one in counted.values()
        )  # fmt: skip
        return report.model_copy(update={
            "score": newest, "main_reason": main_reason(newest.result, self._texts),
            "findings": found, "tests": self._tests(newest), "code": self._code(newest.run_id),
            "changed_since": now != {(one.finding_id, one.severity) for one in counted.values()},
            "others": tuple(
                OtherFinding(id=one.id, entry_id=one.entry_id, state=one.state, reason=_why(one))
                for one in known.values() if one.id not in counted
            ),
        })  # fmt: skip

    def _finding(
        self, finding_id: str, entry_id: str, severity: Severity, points: int,
        finding: Finding | None, over: set[str],
    ) -> ReportFinding:  # fmt: skip
        """Severity and points are those of the stored score, whatever happened since."""
        try:
            test = self._library.get(entry_id)
        except LibraryError:
            test = None
        new = ReportFinding(
            id=finding_id, entry_id=entry_id, severity=severity, points=points, state=None,
            plain=self._texts.texts[entry_id], test=test,
            sources=tuple(self._sources[one] for one in (test.sources if test else ())
                          if one in self._sources),
        )  # fmt: skip
        if not finding:
            return new
        proofs = tuple(
            ReportProof(
                endpoint=one.endpoint, outcome=one.outcome, accounts=one.accounts, claim=one.claim,
                reason=one.reason, evidence=self._evidence(one.evidence, over),
            )
            for one in finding.proofs
        )  # fmt: skip
        return new.model_copy(update={
            "state": finding.state, "endpoints": finding.endpoints, "proofs": proofs,
            "reviewer": finding.reviewer, "review": finding.review, "code": finding.code,
        })  # fmt: skip

    def _evidence(self, name: str, over: set[str]) -> Evidence | None:
        try:
            found = self._findings.evidence(name)
        except FindingError:
            return None
        return None if found.run_id in over else found

    def _tests(self, saved: SavedScore) -> tuple[ReportTest, ...]:
        jobs = {job.entry_id: job for job in self._ledger().jobs(saved.run_id)}
        if not jobs:
            raise ReportError(f"the records of run {saved.run_id} are missing")
        return tuple(
            ReportTest(
                entry_id=one,
                name=self._texts.texts[one].name,
                ending=ending,
                reason=reason,
                known=known,
            )
            for one in ENTRY_IDS
            for ending, reason, known in [_ending(jobs.get(one))]
        )


def _why(finding: Finding) -> str:
    return finding.review or next((one.reason for one in finding.proofs if one.reason), "")


def _ending(job: Job | None) -> tuple[str, str, bool]:
    """How it ended, why, and whether that answers the question."""
    if not job:
        return "not planned", "it wasn't part of this run", False
    if job.status == "completed":
        return "completed", "", True
    if job.status != "not_applicable":
        return job.status or "not finished", job.reason, False
    if job.accepted is None:
        return "not applicable, waiting for a reviewer", job.reason, False
    decision = "accepted" if job.accepted else "rejected"
    return f"not applicable, {decision} by {job.reviewer}", job.review, job.accepted


def _change(saved: list[SavedScore]) -> tuple[int | None, str]:
    """The difference from the newest score of an earlier run."""
    newest = saved[-1]
    before = next((one for one in reversed(saved) if one.run_id != newest.run_id), None)
    if not before:
        return None, "first"
    if newest.result.total is None or before.result.total is None:
        return None, "no number"
    if newest.rules_digest != before.rules_digest:
        return None, "other rules"
    if not newest.tests_version or newest.tests_version != before.tests_version:
        return None, "other tests"
    return newest.result.total - before.result.total, ""
