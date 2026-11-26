from pathlib import Path

import pytest

from provenscan.consent.models import ConsentError
from provenscan.gateway import approvals
from provenscan.gateway.control import ControlError
from provenscan.gateway.models import Blocked
from tests.consent_samples import LEAD, OWNER
from tests.gateway_world import World


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def ask(world: World, run_id: str, digest: str = "one", *, go: bool = True) -> str:
    """Return the hold's ID, or an empty string when the request may go ahead."""
    with world.records.open() as db:
        [run] = db.runs(run_id)
        shown = {"url": f"/{digest}"}
        hold = approvals.use(db, run, digest, shown, world.now.timestamp(), go=go)
        return hold.id if hold else ""


def test_one_approval_lets_the_same_request_through_once(world: World) -> None:
    run = world.control.start_run(world.consent_id, OWNER).id
    hold = ask(world, run)
    assert hold and ask(world, run) == hold  # asking again doesn't add another
    assert [h.shown for h in world.control.waiting()] == [{"url": "/one"}]
    world.control.decide(hold, OWNER, approve=True)
    assert ask(world, run, "two")  # a different request still waits
    assert ask(world, run, go=False) == ""  # looking doesn't spend it
    assert ask(world, run) == ""
    again = ask(world, run)
    assert again and again != hold


def test_an_approval_belongs_to_one_run(world: World) -> None:
    first, second = (world.control.start_run(world.consent_id, OWNER).id for _ in range(2))
    world.control.decide(ask(world, first), OWNER, approve=True)
    assert ask(world, second)


def test_a_rejected_request_stays_rejected(world: World) -> None:
    run = world.control.start_run(world.consent_id, OWNER).id
    world.control.decide(ask(world, run), LEAD, approve=False, reason="too risky")
    with pytest.raises(Blocked, match="rejected"):
        ask(world, run)


def test_only_people_in_charge_decide_and_only_once(world: World) -> None:
    hold = ask(world, world.control.start_run(world.consent_id, OWNER).id)
    with pytest.raises(ConsentError, match="only the owner or a security lead"):
        world.control.decide(hold, "The Tester", approve=True)
    world.control.decide(hold, OWNER, approve=False)
    with pytest.raises(ControlError, match="already rejected"):
        world.control.decide(hold, OWNER, approve=True)
    for unknown in ("H-none", ""):
        with pytest.raises(ControlError, match="no held request"):
            world.control.decide(unknown, OWNER, approve=True)


def test_requests_waiting_for_a_person_are_limited(world: World) -> None:
    run = world.control.start_run(world.consent_id, OWNER).id
    for number in range(approvals.MAX_WAITING):
        ask(world, run, str(number))
    with pytest.raises(Blocked, match="already waiting"):
        ask(world, run, "one more")


def test_no_answer_in_fifteen_minutes_means_no(world: World) -> None:
    run = world.control.start_run(world.consent_id, OWNER).id
    hold = ask(world, run)
    world.wait(15 * 60 - 1)
    assert [h.id for h in world.control.waiting()] == [hold]
    world.wait(1)
    assert world.control.waiting() == []
    with pytest.raises(ControlError, match="already timed out"):
        world.control.decide(hold, OWNER, approve=True)
    with pytest.raises(Blocked, match="in time"):
        ask(world, run)
    with world.records.open() as db:
        assert [e["hold"] for e in db.entries() if e["event"] == "timeout"] == [hold]


def test_an_unused_approval_also_ends(world: World) -> None:
    run = world.control.start_run(world.consent_id, OWNER).id
    world.control.decide(ask(world, run), OWNER, approve=True)
    world.wait(15 * 60)
    with pytest.raises(Blocked, match="in time"):
        ask(world, run)
