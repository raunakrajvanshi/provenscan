import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from provenscan.consent.approvals import ApprovalKind
from provenscan.consent.models import ConsentError
from provenscan.consent.service import ConsentDecision, ConsentService
from provenscan.consent.store import Store
from tests.consent_samples import LEAD, OTHER_LEAD, OWNER, START, request


class World:
    """A service with a clock and an alert list that tests control."""

    def __init__(self, folder: Path) -> None:
        self.now: datetime = START + timedelta(hours=1)
        self.alerts: list[str] = []
        self.path = folder / "consent.db"
        self.service = ConsentService(Store(self.path), lambda: self.now, self.alerts.append)
        self.service.set_policy("Setup", "first lead", add_lead=LEAD)

    def active(self, option: int = 1) -> str:
        record = self.service.create(request(option), OWNER)
        self.service.approve(record.id, "owner", OWNER)
        self.service.approve(record.id, "security", LEAD)
        if option == 2:
            self.service.approve(record.id, "code_sharing", LEAD)
        return record.id


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def test_check_returns_state_option_and_scope(world: World) -> None:
    first, second = (world.service.check(world.active(option)) for option in (1, 2))
    assert first.allowed and first.state == "active" and first.option == "product_docs"
    assert first.targets[0].host == "app" and first.areas == {"rbac", "sqli", "jwt"}
    assert first.off_limits == ("/health",) and first.code_scope is None
    assert second.option == "product_docs_code"
    assert second.code_scope is not None and second.code_scope.folders == ("src",)


def test_check_says_no_and_hides_scope_until_every_approval(world: World) -> None:
    record = world.service.create(request(2), OWNER)
    steps: list[tuple[ApprovalKind, str]] = [
        ("owner", OWNER),
        ("security", LEAD),
        ("code_sharing", LEAD),
    ]
    for kind, by in steps:
        decision = world.service.check(record.id)
        assert not decision.allowed and kind in decision.reason
        assert decision.targets == () and decision.option is None
        world.service.approve(record.id, kind, by)
    assert world.service.check(record.id).allowed


def test_the_clock_starts_and_expires_permission_and_history_says_so(world: World) -> None:
    world.now = START - timedelta(days=1)
    consent = world.active()
    assert world.service.check(consent).state == "approved"
    world.now = START
    assert world.service.check(consent).allowed
    world.now = START + timedelta(days=7)
    assert world.service.check(consent).state == "expired"
    world.now = START
    assert not world.service.check(consent).allowed
    actions = [entry.action for entry in world.service.history(consent)]
    assert actions == ["create", "approve owner", "approve security", "active", "expired"]


def test_edit_needs_new_approvals(world: World) -> None:
    consent = world.active()
    edited = world.service.edit(consent, {"areas": ["jwt"]}, OWNER, "less scope")
    assert edited.state == "draft" and edited.approvals == ()
    assert not world.service.check(consent).allowed
    with pytest.raises(ConsentError, match="nothing was changed"):
        world.service.edit(consent, {"areas": ["jwt"]}, OWNER, "again")


def test_only_people_in_charge_can_edit_or_withdraw(world: World) -> None:
    consent = world.active()
    with pytest.raises(ConsentError, match="only the owner or a security lead"):
        world.service.edit(consent, {"areas": ["jwt"]}, "Stranger", "x")
    with pytest.raises(ConsentError, match="only the owner or a security lead"):
        world.service.withdraw(consent, "Stranger", "x")
    assert world.service.withdraw(consent, LEAD, "incident").state == "withdrawn"


def test_only_leads_change_the_policy_and_the_shorter_limit_applies(world: World) -> None:
    with pytest.raises(ConsentError, match="only a security lead"):
        world.service.set_policy("Stranger", "x", add_lead="Stranger")
    with pytest.raises(ConsentError, match="1 to 30"):
        world.service.set_policy(LEAD, "x", max_days=31)
    world.service.set_policy(LEAD, "shorter checks", add_lead=OTHER_LEAD, max_days=3)
    with pytest.raises(ConsentError, match="3 days at most"):
        world.service.create(request(), OWNER)


def test_changes_need_a_name_and_reason(world: World) -> None:
    consent = world.active()
    with pytest.raises(ConsentError, match="reason"):
        world.service.withdraw(consent, OWNER, " ")
    assert world.service.check(consent).allowed


@pytest.mark.parametrize("consent", ["C-missing", "policy", ""])
def test_unknown_ids_are_not_allowed(world: World, consent: str) -> None:
    assert not world.service.check(consent).allowed


def test_altered_records_are_blocked_and_raise_an_alert(world: World) -> None:
    consent = world.active()
    with closing(sqlite3.connect(world.path)) as db:
        db.execute("DROP TRIGGER history_no_update")
        db.execute("UPDATE history SET body = replace(body, '\"app\"', '\"live\"')")
        db.commit()
    decision = world.service.check(consent)
    assert not decision.allowed and "altered" in decision.reason
    assert len(world.alerts) == 1


def test_an_unreadable_store_means_no(world: World) -> None:
    consent = world.active()
    world.path.write_bytes(b"this isn't a database" * 100)
    decision = world.service.check(consent)
    assert not decision.allowed and "can't be read" in decision.reason


def test_withdrawal_reaches_a_watcher_within_five_seconds(world: World) -> None:
    consent = world.active()
    seen: list[ConsentDecision] = []
    # A second service on the same file stands in for the gateway, which runs separately.
    gateway = ConsentService(Store(world.path), lambda: world.now)
    thread = threading.Thread(target=gateway.watch, args=(consent, seen.append, threading.Event()))
    thread.start()
    time.sleep(0.2)
    assert seen == []
    start = time.monotonic()
    world.service.withdraw(consent, OWNER, "changed my mind")
    thread.join(timeout=5)
    assert time.monotonic() - start < 5
    assert [decision.state for decision in seen] == ["withdrawn"]


# When details must be deleted


def test_every_permission_can_be_listed(world: World) -> None:
    first = world.active()
    second = world.service.create(request(2), OWNER).id
    assert [one.id for one in world.service.records()] == [first, second]
    world.service.set_policy(LEAD, "a second lead", add_lead=OTHER_LEAD)
    assert set(world.service.security_leads()) == {LEAD, OTHER_LEAD}
    assert len(world.service.records()) == 2


def test_the_end_is_the_agreed_one_or_the_withdrawal(world: World) -> None:
    first, second = world.active(), world.active()
    end = START + timedelta(days=7)
    assert world.service.ended(first) is None
    world.now += timedelta(hours=1)
    world.service.withdraw(first, OWNER, "enough")
    assert world.service.ended(first) == world.now and world.service.ended(second) is None
    world.now = end - timedelta(seconds=1)
    assert world.service.ended(second) is None
    world.now = end
    assert world.service.ended(second) == end
