"""The consent service. Other modules only ever call `check`."""

import logging
import sqlite3
import threading
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from provenscan.consent import approvals, lifecycle
from provenscan.consent.approvals import Approval, ApprovalKind, same_person
from provenscan.consent.lifecycle import State
from provenscan.consent.models import (
    MAX_DAYS,
    Area,
    CodeScope,
    ConsentDetails,
    ConsentError,
    Option,
    Target,
    parse_details,
)
from provenscan.consent.store import Entry, History, Store, TamperedError

_POLICY = "policy"
_log = logging.getLogger(__name__)


class ConsentRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    state: State
    details: ConsentDetails
    approvals: tuple[Approval, ...] = ()

    @property
    def missing(self) -> list[ApprovalKind]:
        return sorted(approvals.missing(self.details, self.approvals))


class Policy(BaseModel):
    """Who the security leads are, and the longest permission they allow."""

    model_config = ConfigDict(frozen=True)

    security_leads: tuple[str, ...] = ()
    max_days: int = Field(default=MAX_DAYS, ge=1, le=MAX_DAYS)


class ConsentDecision(BaseModel):
    """The answer to "may this check run right now?" Scope is included only when it may."""

    model_config = ConfigDict(frozen=True)

    allowed: bool
    reason: str
    state: State | None = None
    option: Option | None = None
    targets: tuple[Target, ...] = ()
    areas: frozenset[Area] = frozenset()
    off_limits: tuple[str, ...] = ()
    code_scope: CodeScope | None = None
    ends_at: datetime | None = None


def _alert(message: str) -> None:
    _log.critical("SECURITY LEAD: %s", message)


class ConsentService:
    def __init__(
        self,
        store: Store,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        alert: Callable[[str], None] = _alert,
    ) -> None:
        self._store, self._clock, self._alert = store, clock, alert

    # Reading and saving

    def _load(self, history: History, consent_id: str) -> ConsentRecord:
        """Get a record, first moving it on if its start or end time has passed."""
        entry = history.latest(consent_id) if consent_id != _POLICY else None
        if entry is None:
            raise ConsentError(f"there is no permission with ID {consent_id}")
        record = ConsentRecord.model_validate({"id": consent_id, **entry.body})
        state = lifecycle.at_time(record.state, record.details, self._clock())
        if state != record.state:
            record = record.model_copy(update={"state": state})
            when = "end" if state == "expired" else "start"
            self._save(history, record, "system", state, f"{when} time passed")
        return record

    def _save(
        self, history: History, record: ConsentRecord, by: str, action: str, reason: str
    ) -> None:
        if not by.strip() or not reason.strip():
            raise ConsentError("a name and a reason are both needed")
        body = record.model_dump(mode="json", exclude={"id"})
        body["details"]["areas"].sort()
        history.append(record.id, self._clock(), by.strip(), action, reason.strip(), body)

    def _policy(self, history: History) -> Policy:
        entry = history.latest(_POLICY)
        return Policy.model_validate(entry.body) if entry else Policy()

    def _check_in_charge(self, history: History, record: ConsentRecord, by: str) -> None:
        people = (record.details.owner, *self._policy(history).security_leads)
        if not any(same_person(by, person) for person in people):
            raise ConsentError("only the owner or a security lead can do this")

    def check_in_charge(self, consent_id: str, by: str) -> None:
        """Refuse anyone but the owner and the security leads. The gateway's controls use this."""
        with self._store.open() as history:
            self._check_in_charge(history, self._load(history, consent_id), by)

    # Changes

    def set_policy(
        self, by: str, reason: str, *, add_lead: str | None = None, max_days: int | None = None
    ) -> Policy:
        """Add a security lead or shorten the limit. After the first lead, only leads may do it."""
        with self._store.open() as history:
            policy = self._policy(history)
            leads = policy.security_leads
            first_lead = not leads and bool(add_lead)
            if not first_lead and not any(same_person(by, lead) for lead in leads):
                raise ConsentError("only a security lead can change the policy")
            if add_lead and add_lead.strip():
                leads = (*leads, add_lead.strip())
            try:
                policy = Policy(security_leads=leads, max_days=max_days or policy.max_days)
            except ValidationError as error:
                raise ConsentError(f"the limit must be 1 to {MAX_DAYS} days") from error
            if not by.strip() or not reason.strip():
                raise ConsentError("a name and a reason are both needed")
            history.append(
                _POLICY, self._clock(), by.strip(), "policy", reason.strip(),
                policy.model_dump(mode="json"),
            )  # fmt: skip
            return policy

    def create(
        self, data: Mapping[str, Any], by: str, reason: str = "new request"
    ) -> ConsentRecord:
        with self._store.open() as history:
            details = parse_details(data, self._policy(history).max_days)
            record = ConsentRecord(id=f"C-{uuid.uuid4().hex[:12]}", state="draft", details=details)
            self._save(history, record, by, "create", reason)
            return record

    def approve(
        self, consent_id: str, kind: ApprovalKind, by: str, reference: str | None = None
    ) -> ConsentRecord:
        with self._store.open() as history:
            now, record = self._clock(), self._load(history, consent_id)
            lifecycle.check_can_approve(record.state, record.details, now)
            new = Approval(kind=kind, by=by.strip(), at=now, reference=reference)
            leads = self._policy(history).security_leads
            approvals.check(record.details, record.approvals, new, leads)
            given = (*record.approvals, new)
            state = lifecycle.after_approval(record.details, given, now)
            record = record.model_copy(update={"approvals": given, "state": state})
            self._save(history, record, by, f"approve {kind}", reference or "approved as written")
            return record

    def edit(
        self, consent_id: str, changes: Mapping[str, Any], by: str, reason: str
    ) -> ConsentRecord:
        """Change the details. Earlier approvals covered other terms, so they no longer count."""
        with self._store.open() as history:
            record = self._load(history, consent_id)
            self._check_in_charge(history, record, by)
            state = lifecycle.after_edit(record.state)
            merged = {**record.details.model_dump(), **changes}
            details = parse_details(merged, self._policy(history).max_days)
            if details == record.details:
                raise ConsentError("nothing was changed")
            record = ConsentRecord(id=record.id, state=state, details=details)
            self._save(history, record, by, "edit", reason)
            return record

    def withdraw(self, consent_id: str, by: str, reason: str) -> ConsentRecord:
        with self._store.open() as history:
            record = self._load(history, consent_id)
            self._check_in_charge(history, record, by)
            state = lifecycle.after_withdrawal(record.state)
            record = record.model_copy(update={"state": state})
            self._save(history, record, by, "withdraw", reason)
            return record

    # Questions

    def get(self, consent_id: str) -> ConsentRecord:
        with self._store.open() as history:
            return self._load(history, consent_id)

    def records(self) -> list[ConsentRecord]:
        """Every permission, oldest first."""
        with self._store.open() as history:
            return [self._load(history, name) for name in history.newest() if name != _POLICY]

    def security_leads(self) -> tuple[str, ...]:
        with self._store.open() as history:
            return self._policy(history).security_leads

    def ended(self, consent_id: str) -> datetime | None:
        """When testing stopped being allowed, or None if it hasn't."""
        with self._store.open() as history:
            record = self._load(history, consent_id)
            if record.state == "withdrawn":
                [*_, last] = history.entries(consent_id)
                return min(datetime.fromisoformat(last.at), record.details.ends_at)
            return record.details.ends_at if record.details.ends_at <= self._clock() else None

    def history(self, consent_id: str) -> list[Entry]:
        with self._store.open() as history:
            return history.entries(consent_id)

    def check(self, consent_id: str) -> ConsentDecision:
        """Say whether testing may go ahead. Any doubt or fault means no, and it never raises."""
        try:
            record = self.get(consent_id)
        except TamperedError as error:
            self._alert(str(error))
            return ConsentDecision(allowed=False, reason=str(error))
        except ConsentError as error:
            return ConsentDecision(allowed=False, reason=str(error))
        except (sqlite3.Error, OSError, ValueError) as error:
            return ConsentDecision(allowed=False, reason=f"consent can't be read: {error}")
        if record.state != "active":
            reason = f"permission is {record.state}"
            if record.state == "draft":
                reason += f", waiting for: {', '.join(record.missing)}"
            return ConsentDecision(allowed=False, reason=reason, state=record.state)
        details = record.details
        return ConsentDecision(
            allowed=True, reason="permission is active", state=record.state, option=details.option,
            targets=details.targets, areas=details.areas, off_limits=details.off_limits,
            code_scope=details.code_scope, ends_at=details.ends_at,
        )  # fmt: skip

    def watch(
        self,
        consent_id: str,
        on_stop: Callable[[ConsentDecision], None],
        finished: threading.Event,
        every: float = 0.5,
    ) -> None:
        """Call `on_stop` once, soon after permission ends for any reason. The gateway uses this."""
        while not finished.is_set():
            decision = self.check(consent_id)
            if not decision.allowed:
                on_stop(decision)
                return
            finished.wait(every)
