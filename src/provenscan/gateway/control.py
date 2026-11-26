"""What people can do: start a run, answer held requests, stop and resume.

The tester has no route to any of this. It works on the records directly, not through the server.
"""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime

from provenscan.consent.service import ConsentService
from provenscan.gateway import approvals
from provenscan.gateway.addresses import Resolver, look_up, pin
from provenscan.gateway.models import Limits
from provenscan.gateway.records import Hold, Records, Run, RunState, Session
from provenscan.gateway.redaction import Redactor
from provenscan.gateway.scope import check_consent


class ControlError(Exception):
    """The person's request can't be carried out. The message says why."""


class Control:
    def __init__(
        self,
        records: Records,
        consent: ConsentService,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        resolve: Resolver = look_up,
        allow_loopback: bool = False,
    ) -> None:
        self._records, self._consent, self._clock = records, consent, clock
        self._resolve, self._allow_loopback = resolve, allow_loopback
        self._clean = Redactor().everything

    def _now(self) -> float:
        return self._clock().timestamp()

    @staticmethod
    def _find(db: Session, run_id: str) -> Run:
        found = db.runs(run_id) if run_id else []
        if not found:
            raise ControlError(f"there is no run with ID {run_id}")
        return found[0]

    def _reason(self, by: str, reason: str) -> str:
        if not by.strip() or not reason.strip():
            raise ControlError("a name and a reason are both needed")
        return self._clean(reason.strip())

    def start_run(self, consent_id: str, by: str, limits: Limits | None = None) -> Run:
        """Fix the addresses each target name leads to, so a later DNS change can't move them."""
        self._consent.check_in_charge(consent_id, by)
        decision = check_consent(self._consent, consent_id)
        pins = {
            target.host: pin(
                target.host, target.port, self._resolve, allow_loopback=self._allow_loopback
            )
            for target in decision.targets
        }
        now = self._now()
        run = Run(f"R-{uuid.uuid4().hex[:12]}", consent_id, "running", now, limits or Limits(),
                  pins, 0)  # fmt: skip
        with self._records.open() as db:
            db.add_run(run)
            db.log(now, "start", run=run.id, by=by.strip(), consent=consent_id, addresses=pins)
        return run

    def runs(self) -> list[Run]:
        with self._records.open() as db:
            return db.runs()

    def waiting(self) -> list[Hold]:
        with self._records.open() as db:
            approvals.expire(db, self._now())
            return db.holds(state="pending")

    def decide(self, hold_id: str, by: str, *, approve: bool, reason: str = "reviewed") -> Hold:
        with self._records.open() as db:
            approvals.expire(db, self._now())
            found = db.holds(hold_id=hold_id) if hold_id else []
        if not found:
            raise ControlError(f"there is no held request with ID {hold_id}")
        reason = self._reason(by, reason)
        with self._records.open() as db:
            consent_id = self._find(db, found[0].run_id).consent_id
        self._consent.check_in_charge(consent_id, by)
        with self._records.open() as db:
            now = self._now()
            [hold] = db.holds(hold_id=hold_id)
            if hold.state != "pending":
                raise ControlError(f"this request was already {hold.state}")
            db.set_hold(hold_id, "approved" if approve else "rejected", now)
            db.log(now, "approve" if approve else "reject", run=hold.run_id, hold=hold_id,
                   by=by.strip(), reason=reason)  # fmt: skip
            return db.holds(hold_id=hold_id)[0]

    def _change(self, db: Session, run: Run, state: RunState, by: str, reason: str) -> None:
        db.set_state(run.id, state)
        event = "stop" if state == "stopped" else "resume"
        db.log(self._now(), event, run=run.id, by=by.strip(), reason=reason)

    def stop(self, by: str, reason: str, run_id: str | None = None) -> list[str]:
        """Stop one run, or every run. Anyone may do this, and it works without the consent store.

        A stopped run can't be resumed. A person has to start a new one.
        """
        reason = self._reason(by, reason)
        with self._records.open() as db:
            runs = [self._find(db, run_id)] if run_id is not None else db.runs()
            stopping = [run for run in runs if run.state != "stopped"]
            for run in stopping:
                self._change(db, run, "stopped", by, reason)
            return [run.id for run in stopping]

    def resume(self, run_id: str, by: str, reason: str) -> None:
        """Continue a run that paused because the target was struggling."""
        reason = self._reason(by, reason)
        with self._records.open() as db:
            run = self._find(db, run_id)
        self._consent.check_in_charge(run.consent_id, by)
        with self._records.open() as db:
            run = self._find(db, run_id)
            if run.state != "paused":
                raise ControlError(f"only a paused run can be resumed, and this one is {run.state}")
            self._change(db, run, "running", by, reason)
