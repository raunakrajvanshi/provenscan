"""Delete the details of a check when the time that its owner agreed to is over."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from provenscan.code_inspection.service import CodeInspector
from provenscan.consent.service import ConsentService
from provenscan.core.planner import Ledger
from provenscan.findings.service import FindingsService
from provenscan.gateway.records import Records, Run
from provenscan.learning.service import Learning
from provenscan.reports.people import ReportError
from provenscan.scoring.service import ScoreService


class Agreed:
    """Which runs belong to which permission, and whose time is over."""

    def __init__(
        self, consent: ConsentService, gateway: Records,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        self._consent, self._gateway, self._clock = consent, gateway, clock

    def runs(self) -> list[Run]:
        """Oldest first."""
        with self._gateway.open() as db:
            return db.runs()

    def _over(self) -> dict[str, bool]:
        """For each permission: must its details be gone by now?"""
        found: dict[str, bool] = {}
        for one in self._consent.records():
            ended = self._consent.ended(one.id)
            kept = timedelta(days=one.details.keep_details_days)
            found[one.id] = ended is not None and ended + kept <= self._clock()
        return found

    def runs_over(self) -> set[str]:
        over = self._over()
        if unknown := [run.id for run in self.runs() if run.consent_id not in over]:
            raise ReportError(f"these runs have no permission: {', '.join(unknown)}")
        return {run.id for run in self.runs() if over[run.consent_id]}

    def projects_over(self) -> set[str]:
        """No approved permission allows keeping anything any more. A new draft doesn't either."""
        over = self._over()
        approved = [one for one in self._consent.records() if not one.missing]
        live = {one.details.project for one in approved if not over[one.id]}
        return {one.details.project for one in approved} - live


class Cleanup:
    def __init__(
        self, agreed: Agreed, gateway: Records, findings: FindingsService, scores: ScoreService,
        ledger: Callable[[], Ledger], traces: Path, code: CodeInspector, learning: Learning,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        self._agreed, self._gateway = agreed, gateway
        self._findings, self._scores, self._ledger = findings, scores, ledger
        self._traces, self._code, self._clock = traces, code, clock
        self._learning = learning

    def run(self) -> list[str]:
        """Say what was deleted. It may run at any time, and a second run does what is left."""
        runs, projects = self._agreed.runs_over(), self._agreed.projects_over()
        steps: dict[str, Callable[[], int]] = {
            "records of evidence and decisions": lambda: self._findings.forget(runs),
            "records of findings": lambda: sum(
                self._findings.forget(runs, project) for project in projects
            ),
            "records of runs": lambda: sum(map(self._ledger().forget, runs)),
            "traces": lambda: sum(map(self._drop_trace, runs)),
            "replies and requests kept by the gateway": lambda: sum(map(self._drop_replies, runs)),
            "scores, cut down to a summary": lambda: self._scores.forget(runs),
            "copies of code that were left behind": self._code.clean_up,
            "decisions and lessons for learning": lambda: self._learning.forget(projects),
            "records of code inspections": lambda: self._code.forget(runs),
        }
        notes, problems = list[str](), list[str]()
        for what, step in steps.items():
            try:  # one damaged file mustn't keep the others from being cleaned
                if count := step():
                    notes.append(f"{what}: {count}")
            except Exception as error:
                problems.append(f"{what}: {error}")
        if problems:
            raise ReportError(f"some details couldn't be deleted: {'; '.join(problems)}")
        return notes

    def _drop_trace(self, run_id: str) -> int:
        path = self._traces / f"{run_id}.jsonl"
        there = path.exists()
        path.unlink(missing_ok=True)
        return there

    def _drop_replies(self, run_id: str) -> int:
        with self._gateway.open() as db:
            return db.forget(run_id, self._clock().timestamp(), "the agreed time is over")
