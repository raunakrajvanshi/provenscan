"""One inspection from start to end: ask, copy, hide secrets, look for leads, and delete the copy.

The records here outlive the copy. They say what was read and where something was found, and they
never hold code or the value of a secret.
"""

import fcntl
import logging
import re
import threading
from collections.abc import Callable, Collection, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict

from provenscan.code_inspection import leads as leading
from provenscan.code_inspection import reader, snapshot
from provenscan.code_inspection.leads import Lead
from provenscan.code_inspection.routes import Pages
from provenscan.code_inspection.scanner import Scan, scan
from provenscan.code_inspection.secrets import Search, Secret, clean, hide
from provenscan.code_inspection.snapshot import InspectionError, Snapshot
from provenscan.consent.models import CodeScope
from provenscan.consent.service import ConsentDecision, ConsentService
from provenscan.consent.store import Entry, Store
from provenscan.core.recipe import shape
from provenscan.core.runner import CodeRefused
from provenscan.findings.service import FindingsService
from provenscan.gateway.redaction import Redactor
from provenscan.library.catalogue import ENTRY_IDS
from provenscan.scoring.score import ScoredFinding

BY = "code inspection"
MOST_LEADS = 200
_RUN = re.compile(r"[\w-]{1,100}")
_log = logging.getLogger(__name__)


class CodeRecord(BaseModel):
    """What the owner can see about an inspection, also long after the copy is gone."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    project: str
    consent_id: str
    commit: str
    folders: tuple[str, ...]
    files: int = 0
    left_out: dict[str, int] = {}
    """How many files weren't copied, for each reason."""
    secrets: tuple[Secret, ...] = ()
    not_inspected: tuple[str, ...] = ()
    leads: tuple[Lead, ...] = ()
    deleted_at: AwareDatetime | None = None


class Inspection:
    """An open copy. It's a context manager, and leaving it always deletes the copy."""

    def __init__(
        self, office: "CodeInspector", record: CodeRecord, copy: Snapshot, pages: Pages,
        lock: IO[str],
    ) -> None:  # fmt: skip
        self._office, self._copy, self._pages, self._lock = office, copy, pages, lock
        self.record = record
        self._turn = threading.RLock()
        self._finished = threading.Event()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close("the check is over")

    def _watch(self, every: float) -> None:
        def stop(decision: ConsentDecision) -> None:
            self.close(f"consent ended: {decision.reason}")

        threading.Thread(
            target=self._office.consent.watch,
            args=(self.record.consent_id, stop, self._finished, every), daemon=True,
        ).start()  # fmt: skip

    def close(self, why: str) -> None:
        """Delete the copy and write that down. The second time, there's nothing left to do."""
        with self._turn:
            if self._copy.deleted:
                return
            self._copy.deleted = True  # from now on nothing can be read, even if deleting fails
            self._finished.set()
            self.record = self._office.delete(self.record, self._copy.folder, why)
            _unlock(self._lock)

    def _ask(self) -> None:
        """Before every look: is this still allowed, and still for the same code?"""
        if self._copy.deleted:
            raise CodeRefused("the copy of the code has been deleted")
        try:
            scope = self._office.scope(self.record.consent_id)
            if scope.commit != self.record.commit or scope.folders != self.record.folders:
                raise InspectionError("the owner now approves other code")
        except InspectionError as error:
            self.close(f"not allowed any more: {error}")
            raise CodeRefused(str(error)) from None

    def _look(self, look: Callable[[], str]) -> str:
        with self._turn:
            self._ask()
            try:
                return look()
            except InspectionError as error:
                raise CodeRefused(str(error)) from None

    # What the AI may do. `core` offers these as tools

    def listing(self, folder: str) -> str:
        return self._look(lambda: reader.listing(self._copy, folder))

    def search(self, text: str, folder: str) -> str:
        return self._look(lambda: reader.search(self._copy, text, folder))

    def read(self, file: str, start: int, end: int | None) -> str:
        return self._look(lambda: reader.read(self._copy, file, start, end))

    def leads(self, entry_id: str) -> tuple[str, ...]:
        """What was found so far for one test, as text."""
        return tuple(str(one) for one in self.record.leads if entry_id in one.tests)

    def lead_pages(self, entry_id: str) -> frozenset[str]:
        return frozenset(
            shape(page)
            for one in self.record.leads
            if entry_id in one.tests and len(one.endpoints) <= leading.MANY
            for page in one.endpoints
        )

    def report(self, entry_id: str, file: str, line: int, reason: str, endpoint: str) -> str:
        """Keep a place that the AI points at. It proves nothing and costs no points."""

        def keep() -> str:
            if line > self._copy.read(file).count("\n") + 1:
                raise InspectionError(f"{file} doesn't have a line {line}")
            before = self.record.leads
            if len(before) >= MOST_LEADS:
                raise InspectionError(f"there are {MOST_LEADS} leads already")
            if any((one.entry_id, one.file, one.line) == (entry_id, file, line) for one in before):
                return "This lead is known already."
            # An address from the AI only helps where the code itself doesn't show one.
            pages = self._pages.at(file, line) or ((endpoint,) if endpoint else ())
            why = clean(Redactor().everything(reason, 500))
            lead = leading.new_lead(len(before) + 1, entry_id, file, line, why, pages, "ai")
            self.record = self._office.save(
                self.record.model_copy(update={"leads": (*before, lead)}), "lead", lead.id
            )
            return f"Kept as {lead.id}. {lead.suggested_test}"

        if entry_id not in ENTRY_IDS:
            raise CodeRefused(f"there is no test called {entry_id[:20]!r}")
        return self._look(keep)


def _unlock(lock: IO[str]) -> None:
    Path(lock.name).unlink(missing_ok=True)
    lock.close()


class CodeInspector:
    def __init__(
        self, consent: ConsentService, store: Store, folder: Path, searches: Iterable[Search],
        *, look: Callable[[Snapshot], Scan] = scan,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC), every: float = 0.5,
    ) -> None:  # fmt: skip
        """`folder` holds the copies while they exist. `searches` find secrets."""
        self.consent = consent
        self._store, self._folder, self._searches = store, folder, tuple(searches)
        self._scan, self._clock, self._every = look, clock, every

    def scope(self, consent_id: str) -> CodeScope:
        """The code that may be read right now. Anything but a clear yes is a no."""
        decision = self.consent.check(consent_id)
        if not decision.allowed:
            raise InspectionError(decision.reason)
        if decision.option != "product_docs_code" or decision.code_scope is None:
            raise InspectionError("the owner chose Option 1, so the code can't be read")
        return decision.code_scope

    # Records

    def save(self, record: CodeRecord, action: str, reason: str) -> CodeRecord:
        with self._store.open() as history:
            history.append(
                record.run_id, self._clock(), BY, action, reason, record.model_dump(mode="json")
            )
        return record

    def record(self, run_id: str) -> CodeRecord | None:
        with self._store.open() as history:
            entry = history.latest(run_id)
        return CodeRecord.model_validate(entry.body) if entry else None

    def history(self, run_id: str) -> list[Entry]:
        with self._store.open() as history:
            return history.entries(run_id)

    def delete(self, record: CodeRecord, folder: Path, why: str) -> CodeRecord:
        try:
            snapshot.remove(folder)
        except (InspectionError, OSError):
            # The next clean-up tries again, because the record still says that a copy is there.
            _log.critical("the copy of the code for %s couldn't be deleted", record.run_id)
            self.save(record, "delete failed", why)
            raise
        return self.save(record.model_copy(update={"deleted_at": self._clock()}), "delete", why)

    # Inspecting

    def start(self, consent_id: str, run_id: str) -> Inspection:
        """Everything here happens before any AI sees a line. A fault leaves no copy behind."""
        if not _RUN.fullmatch(run_id):
            raise InspectionError("this isn't the ID of a run")
        scope = self.scope(consent_id)
        self.clean_up()
        if self.record(run_id):
            raise InspectionError(f"the code was already inspected for {run_id}")
        self._folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock = self._claim(run_id)
        if lock is None:
            raise InspectionError(f"another program is reading the code for {run_id}")
        folder = self._folder / run_id
        record = self.save(CodeRecord(
            run_id=run_id, project=self.consent.get(consent_id).details.project,
            consent_id=consent_id, commit=scope.commit, folders=scope.folders,
        ), "copy", f"commit {scope.commit}")  # fmt: skip
        try:
            copy = snapshot.take(scope, folder)
            record = record.model_copy(update={
                "files": len(copy.files), "left_out": snapshot.summary(copy.left_out),
            })  # fmt: skip
            found = hide(copy, self._searches)
            record = self.save(
                record.model_copy(update={"secrets": found}), "hide secrets",
                f"{len(found)} replaced" if found else "none found",
            )  # fmt: skip
            result, pages = self._scan(copy), Pages(copy)
            made = tuple(leading.from_rules(copy, result.spots, pages))
            record = self.save(
                record.model_copy(update={"leads": made, "not_inspected": result.not_inspected}),
                "scan", f"{len(made)} leads",
            )  # fmt: skip
            self.scope(consent_id)  # it may have been withdrawn in the meantime
        except BaseException as error:
            why = str(error) if isinstance(error, InspectionError) else type(error).__name__
            self.delete(record, folder, f"stopped: {why}")
            _unlock(lock)
            raise
        inspection = Inspection(self, record, copy, pages, lock)
        inspection._watch(self._every)  # pyright: ignore[reportPrivateUsage]
        return inspection

    def _claim(self, run_id: str) -> IO[str] | None:
        """Hold a lock for as long as this program lives. Then another can tell a leftover copy."""
        lock = (self._folder / f"{run_id}.lock").open("a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            return None
        return lock

    def clean_up(self) -> int:
        """Delete copies whose program was cut off. A copy in use is watched by its own program."""
        if not self._folder.is_dir():
            return 0
        deleted = 0
        for folder in sorted(one for one in self._folder.iterdir() if one.is_dir()):
            if (lock := self._claim(folder.name)) is None:
                continue
            record = self.record(folder.name)
            if record:
                self.delete(record, folder, "left behind by a program that was cut off")
            else:
                snapshot.remove(folder)
            _unlock(lock)
            deleted += 1
        return deleted

    # Afterwards

    def settle(self, run_id: str, findings: FindingsService) -> CodeRecord:
        """Link the leads that the live tests confirmed. All others need a review."""
        record = self.record(run_id)
        if not record:
            raise InspectionError(f"no code was inspected for {run_id}")
        proven = [
            leading.Proven(one.id, one.entry_id, one.endpoints)
            for one in findings.findings(record.project)
            if one.state in ("proven", "confirmed")
        ]
        done, links = leading.settle(record.leads, proven, record.commit)
        for finding_id, places in links.items():
            if not set(places) <= set(findings.get(finding_id).code):
                findings.link_code(finding_id, places, BY)
        if tuple(done) == record.leads:
            return record
        counted = ", ".join(f"{n} {status}" for status, n in leading.count(done).items())
        return self.save(
            record.model_copy(update={"leads": tuple(done)}), "compare with findings",
            counted.replace("_", " ") or "no leads",
        )  # fmt: skip

    def seen_only(self, run_id: str, severity: Callable[[str], str]) -> list[ScoredFinding]:
        """The leads without a proof, in the form that the score lists. They take no points."""
        record = self.record(run_id)
        return [
            ScoredFinding(id=one.id, entry_id=one.entry_id, severity=severity(one.entry_id),
                          state="unproven", code_only=True)
            for one in (record.leads if record else ())
            if one.status != "confirmed"
        ]  # fmt: skip

    def forget(self, runs: Collection[str]) -> int:
        """Delete these runs' records, when the time that the owner agreed to is over."""

        def change(entry: Entry) -> dict[str, Any] | None:
            return None if entry.record_id in runs else entry.body

        with self._store.open() as history:
            return history.rewrite(change, self._clock(), "code", "the agreed time is over")
