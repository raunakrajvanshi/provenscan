"""Collects what the score needs, and keeps every score exactly as it was."""

from collections.abc import Callable, Collection, Iterable
from datetime import UTC, datetime
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict

from provenscan.consent.models import Option
from provenscan.consent.store import Entry, History, Store
from provenscan.core.planner import Job, Ledger
from provenscan.findings.models import Finding
from provenscan.findings.service import FindingsService
from provenscan.library.catalogue import ENTRY_IDS
from provenscan.scoring.rules import RULES_ID, Rules
from provenscan.scoring.score import (
    Coverage,
    Ending,
    ScoredFinding,
    ScoreError,
    ScoreResult,
    score,
)


class SavedScore(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    project: str
    run_id: str
    at: AwareDatetime
    rules_digest: str
    tests_version: str = ""
    """Scores can be compared only if this and the rules are the same. Empty means unknown."""
    result: ScoreResult
    trimmed: bool = False
    """The agreed time is over, so only the summary was kept."""

    def summary(self) -> "SavedScore":
        """The numbers, but not what was found."""
        nothing: dict[str, Any] = {"deductions": (), "missing": (), "waiting": (), "leads": ()}
        result = self.result.model_copy(update=nothing)
        return self.model_copy(update={"result": result, "trimmed": True})


def scored(finding: Finding) -> ScoredFinding:
    return ScoredFinding(
        id=finding.id, entry_id=finding.entry_id, severity=finding.severity, state=finding.state,
        endpoints=len(finding.endpoints),
    )  # fmt: skip


def endings(jobs: Iterable[Job]) -> tuple[Ending, ...]:
    """All 23 tests. One that wasn't even planned is missing too."""
    planned = {job.entry_id: job for job in jobs}

    def ending(entry_id: str) -> Ending:
        job, found, reason = planned.get(entry_id), "missing", "it wasn't part of this run"
        if job:
            reason = f"{job.status or 'not finished'}: {job.reason}".removesuffix(": ")
            if job.status == "completed":
                found, reason = "completed", ""
            elif job.status == "not_applicable":
                found = {None: "undecided", True: "not_applicable", False: "missing"}[job.accepted]
                reason = job.review or job.reason
        return Ending.model_validate({"entry_id": entry_id, "how": found, "reason": reason})

    return tuple(map(ending, ENTRY_IDS))


class ScoreService:
    def __init__(
        self, store: Store, findings: FindingsService, ledger: Ledger, rules: Rules,
        not_approved: str = "", tests_version: str = "", *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        """`not_approved` says why the rules can't make a final score. Empty means they can."""
        self._store, self._findings, self._ledger = store, findings, ledger
        self._rules, self._not_approved, self._clock = rules, not_approved, clock
        self._tests_version = tests_version

    def make(
        self, project: str, run_id: str, option: Option, leads: Iterable[ScoredFinding] = ()
    ) -> SavedScore:
        """Calculate the score of a run as things are now, and keep it."""
        jobs = self._ledger.jobs(run_id)
        if not jobs:
            raise ScoreError(f"there is no run with ID {run_id}")
        leads = list(leads)
        if any(not lead.code_only for lead in leads):
            raise ScoreError("only code-only leads can be added to the findings")
        waiting = self._findings.waiting(project, self._ledger, run_id)
        if self._not_approved:
            waiting.append(f"{RULES_ID} can't be used for a final score: {self._not_approved}")
        found = [scored(one) for one in self._findings.findings(project)]
        coverage = Coverage(tests=endings(jobs), option=option, waiting=tuple(waiting))
        new = SavedScore(
            project=project, run_id=run_id, at=self._clock(), rules_digest=self._rules.digest,
            tests_version=self._tests_version,
            result=score([*found, *leads], coverage, self._rules),
        )  # fmt: skip
        with self._store.open() as history:
            everything = [one for name in history.newest() for one in _read(history, name)]
            if any(
                one.result.rules_version == self._rules.version
                and one.rules_digest != self._rules.digest
                for one in everything
            ):
                raise ScoreError(
                    f"the rules have changed, but they are still version {self._rules.version}."
                    " Raise the version, so that old scores can be told apart"
                )
            last = next((one for one in reversed(everything) if one.project == project), None)
            if last and last.model_copy(update={"at": new.at}) == new:
                return last  # nothing has changed since
            history.append(
                project, new.at, "code", new.result.status, f"run {run_id}",
                new.model_dump(mode="json"),
            )  # fmt: skip
        return new

    def history(self, project: str) -> list[SavedScore]:
        """Oldest first. Nothing is calculated again, so later rules don't change them."""
        with self._store.open() as history:
            return _read(history, project)

    def projects(self) -> list[str]:
        with self._store.open() as history:
            return list(history.newest())

    def forget(self, runs: Collection[str]) -> int:
        """Keep only a summary of these runs' scores: the numbers, but not what was found."""

        def change(entry: Entry) -> dict[str, Any]:
            saved = SavedScore.model_validate(entry.body)
            if saved.run_id not in runs:
                return entry.body
            return saved.summary().model_dump(mode="json")

        with self._store.open() as history:
            return history.rewrite(change, self._clock(), "code", "the agreed time is over")


def _read(history: History, project: str) -> list[SavedScore]:
    return [SavedScore.model_validate(entry.body) for entry in history.entries(project)]
