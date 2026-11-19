"""Random call sequences, to show that no order of steps gets around the rules."""

import tempfile
from collections import Counter
from contextlib import suppress
from datetime import datetime, timedelta
from pathlib import Path
from typing import ClassVar

from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)

from provenscan.consent.approvals import ApprovalKind, same_person
from provenscan.consent.models import ConsentError
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from tests.consent_samples import LEAD, OTHER_LEAD, OWNER, START, request

PEOPLE = st.sampled_from([OWNER, LEAD, OTHER_LEAD, "Stranger"])
KINDS = st.sampled_from(["owner", "security", "code_sharing", "client"])


class AnyOrder(RuleBasedStateMachine):
    """Keeps its own record of what was approved, and compares it with the service."""

    seen: ClassVar[Counter[str]] = Counter()

    def __init__(self) -> None:
        super().__init__()
        self.folder = tempfile.TemporaryDirectory()
        self.now: datetime = START - timedelta(hours=1)
        self.consent = ""
        self.needed: set[str] = set()
        self.given: dict[str, str] = {}
        self.finished = False

    @initialize(
        option=st.sampled_from([1, 2]), client_owned=st.booleans(), owner_is_lead=st.booleans()
    )
    def create(self, option: int, client_owned: bool, owner_is_lead: bool) -> None:
        store = Store(Path(self.folder.name) / "consent.db")
        self.service = ConsentService(store, lambda: self.now)
        for lead in (LEAD, OTHER_LEAD, *([OWNER] if owner_is_lead else [])):
            by = "Setup" if lead == LEAD else LEAD
            self.service.set_policy(by, "add", add_lead=lead)
        record = self.service.create(request(option, client_owned=client_owned), OWNER)
        self.consent = record.id
        self.needed = {"owner", "security"}
        self.needed |= {"code_sharing"} if option == 2 else set()
        self.needed |= {"client"} if client_owned else set()

    @rule(kind=KINDS, by=PEOPLE, reference=st.sampled_from([None, "DOC-1"]))
    def approve(self, kind: ApprovalKind, by: str, reference: str | None) -> None:
        with suppress(ConsentError):
            self.service.approve(self.consent, kind, by, reference)
            self.given[kind] = by
            assert not self.finished  # P3

    @rule(security_by=st.sampled_from([LEAD, OWNER]))
    def approve_everything(self, security_by: str) -> None:
        """Random single approvals seldom add up to a full set, so also try to give one."""
        self.approve("owner", OWNER, None)
        self.approve("security", security_by, None)
        self.approve("code_sharing", LEAD, None)
        self.approve("client", "Client", "DOC-1")

    @rule(by=PEOPLE, areas=st.sampled_from([["jwt"], ["rbac"], ["rbac", "sqli"]]))
    def edit(self, by: str, areas: list[str]) -> None:
        with suppress(ConsentError):
            record = self.service.edit(self.consent, {"areas": areas}, by, "change")
            self.given = {}
            assert not self.finished  # P3
            assert record.state == "draft" and record.approvals == ()  # P2
            assert self.service.get(self.consent).state == "draft"

    @rule(by=st.sampled_from(["Stranger", "Nobody", OWNER, LEAD]))
    def withdraw(self, by: str) -> None:
        with suppress(ConsentError):
            self.service.withdraw(self.consent, by, "stop")
            self.finished = True

    @precondition(lambda self: self.now < START + timedelta(days=9))
    @rule(hours=st.sampled_from([1, 24]))
    def wait(self, hours: int) -> None:
        self.now += timedelta(hours=hours)

    @precondition(lambda self: self.needed <= self.given.keys() and not self.finished)
    @rule()
    def wait_until_it_ends(self) -> None:
        self.now = max(self.now, START + timedelta(days=7))

    @invariant()
    def active_only_when_everyone_agreed(self) -> None:
        if not self.consent:
            return
        decision = self.service.check(self.consent)
        self.seen[str(decision.state)] += 1
        assert not (decision.allowed and self.finished)  # P3
        self.finished |= decision.state in ("expired", "withdrawn")
        if decision.allowed:  # P1
            assert self.needed <= self.given.keys()
            assert not same_person(self.given["owner"], self.given["security"])
            assert START <= self.now < START + timedelta(days=7)

    def teardown(self) -> None:
        self.folder.cleanup()


def test_no_order_of_steps_gets_around_the_rules() -> None:
    AnyOrder.seen.clear()
    limits = settings(max_examples=100, stateful_step_count=20, deadline=None)
    run_state_machine_as_test(AnyOrder, settings=limits)  # pyright: ignore[reportUnknownMemberType]
    # Without this, the test could pass only because nothing ever became active.
    assert AnyOrder.seen.keys() == {"draft", "approved", "active", "expired", "withdrawn"}
