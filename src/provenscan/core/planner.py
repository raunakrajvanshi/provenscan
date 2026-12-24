"""The plan and what became of it. Code owns both, so the AI can't skip a test quietly."""

import json
import sqlite3
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from provenscan.core.recipe import ProofRecipe
from provenscan.core.runner import JobStatus
from provenscan.library.catalogue import ENTRY_IDS

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, tester TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS jobs (
    run_id TEXT NOT NULL, entry_id TEXT NOT NULL, place INTEGER NOT NULL, status TEXT,
    reason TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '[]',
    model_calls INTEGER NOT NULL DEFAULT 0, tool_calls INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
    seconds REAL NOT NULL DEFAULT 0, accepted INTEGER, reviewer TEXT NOT NULL DEFAULT '',
    review TEXT NOT NULL DEFAULT '', PRIMARY KEY (run_id, entry_id));
CREATE TABLE IF NOT EXISTS candidates (
    run_id TEXT NOT NULL, entry_id TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checks (
    run_id TEXT NOT NULL, entry_id TEXT NOT NULL, case_id TEXT NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY (run_id, case_id));
CREATE TABLE IF NOT EXISTS leftovers (
    run_id TEXT NOT NULL, entry_id TEXT NOT NULL, what TEXT NOT NULL);
"""


class RunError(Exception):
    """The run can't start or go on. The message says why."""


class Job(BaseModel):
    """One catalogue test in one run. Without a status, it isn't finished."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    entry_id: str
    status: JobStatus | None = None
    reason: str = ""
    evidence: tuple[str, ...] = ()
    """IDs of saved replies, or exact quotes from the project's documents."""
    model_calls: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0
    accepted: bool | None = None
    """A reviewer's decision on "not applicable". None means nobody has decided."""
    reviewer: str = ""
    review: str = ""

    @property
    def tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class CandidateFinding(BaseModel):
    """What the AI believes it found. It isn't proven until code has repeated it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entry_id: str
    endpoint: str
    accounts: tuple[str, ...]
    claim: str
    evidence_ids: tuple[str, ...]
    control_evidence_ids: tuple[str, ...]
    proven: bool = False
    """Only code sets this, after it has repeated the proof itself."""
    design_risk: bool = False
    """The documents describe this behaviour, so a reviewer rates it."""
    recipe: ProofRecipe | None = None
    """How code can repeat it. None if only the AI says so."""


class Coverage(BaseModel):
    model_config = ConfigDict(frozen=True)

    completed: int
    counted: int
    """Every job except those that a reviewer accepted as not applicable."""

    def __str__(self) -> str:
        share = f" ({self.completed / self.counted:.1%})" if self.counted else ""
        return f"{self.completed} of {self.counted}{share}"


def entries_for(areas: Collection[str]) -> tuple[str, ...]:
    """Every catalogue test in the areas that the owner agreed to."""
    return tuple(entry for entry in ENTRY_IDS if entry.partition("-")[0].lower() in areas)


class Ledger:
    """Kept on disk so that an interrupted run can go on. With no path, only in memory."""

    def __init__(self, path: Path | None) -> None:
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path or ":memory:", isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        self._db.execute("PRAGMA secure_delete = ON")

    def start(self, run_id: str, entries: Sequence[str], tester: str) -> bool:
        """Create one job for each test. Return False if this run was started before."""
        if not entries or len(set(entries)) != len(entries) or set(entries) - set(ENTRY_IDS):
            raise RunError("the plan must list known tests, once each")
        if known := self._db.execute("SELECT tester FROM runs WHERE id = ?", (run_id,)).fetchone():
            if known["tester"] != tester:
                raise RunError("this run was started by another version of the tester")
            if [job.entry_id for job in self.jobs(run_id)] != list(entries):
                raise RunError("this run was started with another plan")
            return False
        with self._db:
            self._db.execute("BEGIN")
            self._db.execute("INSERT INTO runs VALUES (?, ?)", (run_id, tester))
            self._db.executemany(
                "INSERT INTO jobs (run_id, entry_id, place) VALUES (?, ?, ?)",
                [(run_id, entry, place) for place, entry in enumerate(entries)],
            )
        return True

    def jobs(self, run_id: str) -> list[Job]:
        rows = self._db.execute("SELECT * FROM jobs WHERE run_id = ? ORDER BY place", (run_id,))
        found: list[Job] = []
        for row in rows:
            fields: dict[str, Any] = {**dict(row), "evidence": json.loads(row["evidence"])}
            del fields["place"]
            found.append(Job.model_validate(fields))
        return found

    def _job(self, run_id: str, entry_id: str) -> Job:
        found = [job for job in self.jobs(run_id) if job.entry_id == entry_id]
        if not found:
            raise RunError(f"there is no job {entry_id} in run {run_id}")
        return found[0]

    def begin(self, run_id: str, entry_id: str) -> None:
        """Forget what an interrupted attempt reported, because the job starts again.

        What it left behind in the product is not forgotten."""
        for table in ("candidates", "checks"):
            self._db.execute(
                f"DELETE FROM {table} WHERE run_id = ? AND entry_id = ?",  # noqa: S608
                (run_id, entry_id),
            )

    def spend(
        self, run_id: str, entry_id: str, *, model_calls: int = 0, tool_calls: int = 0,
        input_tokens: int = 0, output_tokens: int = 0,
    ) -> None:  # fmt: skip
        """Written at once, so that stopping and resuming doesn't refill a run's limits."""
        self._db.execute(
            "UPDATE jobs SET model_calls = model_calls + ?, tool_calls = tool_calls + ?,"
            " input_tokens = input_tokens + ?, output_tokens = output_tokens + ?"
            " WHERE run_id = ? AND entry_id = ?",
            (model_calls, tool_calls, input_tokens, output_tokens, run_id, entry_id),
        )

    def finish(
        self, run_id: str, entry_id: str, status: JobStatus, reason: str,
        evidence: Sequence[str] = (), seconds: float = 0,
    ) -> None:  # fmt: skip
        """Give a job its one final status."""
        if not reason.strip():
            raise RunError("a job can't end without a reason")
        changed = self._db.execute(
            "UPDATE jobs SET status = ?, reason = ?, evidence = ?, seconds = seconds + ?"
            " WHERE run_id = ? AND entry_id = ? AND status IS NULL",
            (status, reason.strip(), json.dumps(list(evidence)), seconds, run_id, entry_id),
        ).rowcount
        if changed != 1:
            raise RunError(f"{entry_id} has already ended, or it isn't in the plan")

    def add_candidate(self, run_id: str, candidate: CandidateFinding) -> None:
        values = (run_id, candidate.entry_id, candidate.model_dump_json())
        self._db.execute("INSERT INTO candidates VALUES (?, ?, ?)", values)

    def candidates(self, run_id: str) -> list[CandidateFinding]:
        rows = self._db.execute("SELECT body FROM candidates WHERE run_id = ?", (run_id,))
        return [CandidateFinding.model_validate_json(row["body"]) for row in rows]

    def add_check(self, run_id: str, entry_id: str, case_id: str, body: str) -> None:
        """What code found out about one case. A second try replaces the first."""
        values = (run_id, entry_id, case_id, body)
        self._db.execute("INSERT OR REPLACE INTO checks VALUES (?, ?, ?, ?)", values)

    def checks(self, run_id: str) -> list[dict[str, Any]]:
        rows = self._db.execute(
            "SELECT body FROM checks WHERE run_id = ? ORDER BY rowid", (run_id,)
        )
        return [json.loads(row["body"]) for row in rows]

    def add_leftover(self, run_id: str, entry_id: str, what: str) -> None:
        self._db.execute("INSERT INTO leftovers VALUES (?, ?, ?)", (run_id, entry_id, what))

    def clear_leftover(self, run_id: str, entry_id: str, what: str) -> None:
        """Forget the newest one. An older one with the same text is still there."""
        self._db.execute(
            "DELETE FROM leftovers WHERE rowid = (SELECT max(rowid) FROM leftovers"
            " WHERE run_id = ? AND entry_id = ? AND what = ?)",
            (run_id, entry_id, what),
        )

    def forget(self, run_id: str) -> int:
        """Delete everything about a run, once its agreed time is over."""
        with self._db:
            self._db.execute("BEGIN")
            return sum(
                self._db.execute(
                    f"DELETE FROM {table} WHERE {name} = ?",  # noqa: S608
                    (run_id,),
                ).rowcount
                for table, name in (
                    ("candidates", "run_id"), ("checks", "run_id"), ("leftovers", "run_id"),
                    ("jobs", "run_id"), ("runs", "id"),
                )
            )  # fmt: skip

    def leftovers(self, run_id: str) -> list[str]:
        """What tests changed in the product and couldn't put back."""
        rows = self._db.execute(
            "SELECT DISTINCT entry_id, what FROM leftovers WHERE run_id = ?", (run_id,)
        )
        return [f"{row['entry_id']}: {row['what']}" for row in rows]

    def review(self, run_id: str, entry_id: str, *, accept: bool, by: str, reason: str) -> Job:
        """A person decides whether a test really doesn't apply. The AI can't."""
        if not by.strip() or not reason.strip():
            raise RunError("a name and a reason are both needed")
        if self._job(run_id, entry_id).status != "not_applicable":
            raise RunError(f"{entry_id} wasn't marked as not applicable")
        self._db.execute(
            "UPDATE jobs SET accepted = ?, reviewer = ?, review = ?"
            " WHERE run_id = ? AND entry_id = ?",
            (accept, by.strip(), reason.strip(), run_id, entry_id),
        )
        return self._job(run_id, entry_id)

    def coverage(self, run_id: str) -> Coverage:
        jobs = self.jobs(run_id)
        return Coverage(
            completed=sum(job.status == "completed" for job in jobs),
            counted=sum(job.accepted is not True for job in jobs),
        )
