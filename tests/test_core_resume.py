"""An interrupted run goes on after its last finished job, but only with fresh consent."""

import asyncio
from pathlib import Path
from typing import Any

import pytest

from provenscan.core.planner import RunError
from provenscan.core.trace import read_trace
from provenscan.gateway.models import GatewayResult
from tests.agent_world import AgentWorld, finish, get, in_turn, says
from tests.consent_samples import OWNER

pytestmark = pytest.mark.every_runner

PLAN = ("JWT-03", "JWT-04", "JWT-01")


@pytest.fixture
def world(tmp_path: Path) -> AgentWorld:
    """A run whose second job was interrupted while it waited for a reply."""
    world, sent = AgentWorld(tmp_path, *PLAN), asyncio.Event()

    async def hangs(request: dict[str, Any]) -> GatewayResult:
        if request["check_id"] == "JWT-04" and request["url"].endswith("/2"):
            sent.set()
            await asyncio.sleep(60)
        return await world.ask(request)

    async def interrupted() -> None:
        script = in_turn(says(get()), says(get("/notes/2")), says(finish()))
        task = asyncio.create_task(world.runner(script).run(world.job(*PLAN, ask=hangs)))
        await asyncio.wait_for(sent.wait(), 30)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(interrupted())
    return world


def statuses(world: AgentWorld) -> list[str | None]:
    return [job.status for job in world.ledger().jobs(world.live.run)]


def test_a_run_goes_on_after_the_last_finished_job(world: AgentWorld) -> None:
    assert statuses(world) == ["completed", None, None]
    before = world.ledger().jobs(world.live.run)
    world.arrived.clear()
    result = world.go(says(get("/notes/5")), says(finish()), job=world.job(*PLAN))
    assert [job.status for job in result.jobs] == ["completed"] * 3
    assert world.arrived == ["GET /notes/5"] * 2  # the first job wasn't repeated
    after = world.ledger().jobs(world.live.run)
    assert after[0] == before[0]
    # What was used before the interruption still counts.
    assert before[1].model_calls == 2 and after[1].model_calls == 4
    events = [step["event"] for step in read_trace(world.folder / "data/traces", world.live.run)]
    assert events.count("run started") == events.count("run resumed") == 1


def test_a_run_does_not_go_on_without_consent(world: AgentWorld) -> None:
    world.live.consent.withdraw(world.live.consent_id, OWNER, "we changed our mind")
    world.arrived.clear()
    with pytest.raises(RunError, match="can't continue"):
        world.go(says(finish()), job=world.job(*PLAN))
    assert statuses(world) == ["completed", None, None] and not world.arrived
    assert not world.model.seen


def test_no_answer_about_consent_means_no(world: AgentWorld) -> None:
    async def broken() -> str:
        raise OSError("no answer")

    for allowed, why in ((None, "can't be checked"), (broken, "couldn't be checked")):
        with pytest.raises(RunError, match=f"consent {why}"):
            world.go(job=world.job(*PLAN, allowed=allowed))
    assert statuses(world) == ["completed", None, None]


def test_withdrawn_consent_ends_a_run_that_is_going(tmp_path: Path) -> None:
    world = AgentWorld(tmp_path, *PLAN)

    async def withdrawn(request: dict[str, Any]) -> GatewayResult:
        if request["url"].endswith("/2"):
            world.live.consent.withdraw(world.live.consent_id, OWNER, "we changed our mind")
        return await world.ask(request)

    job = world.job(*PLAN, ask=withdrawn)
    result = world.go(says(get()), says(get("/notes/2")), says(finish()), job=job)
    assert [one.status for one in result.jobs] == ["blocked"] * 3
    assert "the gateway stopped the run" in result.jobs[2].reason
    assert world.arrived == ["GET /notes/1"] and len(world.model.seen) == 2


def refusal() -> Any:  # noqa: ANN401
    return says(stop="refusal", stop_details={"type": "refusal", "category": "cyber"})


def test_a_refusal_is_the_result_and_is_not_tried_again(tmp_path: Path) -> None:
    world = AgentWorld(tmp_path, *PLAN)
    message = refusal()
    message.content = [{"type": "refusal", "refusal": "cyber"}]
    result = world.go(says(get()), message, says(finish()), job=world.job("JWT-03", "JWT-04"))
    assert [job.status for job in result.jobs] == ["refused", "refused"]
    assert result.jobs[0].reason == "the model refused this test: cyber"
    # Two calls for each job: nothing was asked again, in these words or in others.
    assert len(world.model.seen) == 4
    first, second = world.model.seen[:2]
    assert second[: len(first)] == first
    [job, _] = world.ledger().jobs(world.live.run)
    assert len(job.evidence) == 1 and job.model_calls == 2
