"""A job and a run can only use so much, and whatever they found before that is kept."""

import asyncio
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from provenscan.core.limits import PER_JOB, PER_RUN, Limits, Used
from provenscan.gateway.models import GatewayResult
from tests.agent_world import AgentWorld, finish, get, says

pytestmark = pytest.mark.every_runner

MANY = Limits(model_calls=99, tool_calls=99, tokens=10**9, seconds=60)


def limits(**changed: Any) -> Limits:  # noqa: ANN401
    return replace(MANY, **changed)


@pytest.fixture
def world(tmp_path: Path) -> AgentWorld:
    return AgentWorld(tmp_path, "JWT-03", "JWT-04")


def notes(count: int) -> list[Any]:
    """Different requests, because the same mistake twice ends a job too."""
    return [says(get(f"/notes/{n}")) for n in range(count)]


@pytest.mark.parametrize(
    ("limit", "name", "sent"),
    [({"model_calls": 3}, "model calls", 3), ({"tool_calls": 2}, "tool calls", 2),
     ({"tokens": 220}, "tokens", 2)],
)  # fmt: skip
def test_a_job_stops_at_its_limit_and_keeps_its_evidence(
    world: AgentWorld, limit: dict[str, int], name: str, sent: int
) -> None:
    result = world.go(*notes(9), per_job=limits(**limit))
    assert (result.jobs[0].status, result.jobs[0].reason) == (
        "failed", f"the job's limit was reached: {name}",
    )  # fmt: skip
    [job] = world.ledger().jobs(world.live.run)
    assert len(world.arrived) == sent == len(job.evidence) == job.tool_calls


def test_the_last_allowed_reply_can_still_finish_the_test(world: AgentWorld) -> None:
    for limit in ({"model_calls": 2}, {"tokens": 220}):
        job = world.job(run_id=world.new_run())
        result = world.go(says(get()), says(finish()), job=job, per_job=limits(**limit))
        assert result.jobs[0].status == "completed"


def test_many_tool_calls_in_one_reply_count_one_by_one(world: AgentWorld) -> None:
    world.go(says(*(get(f"/notes/{n}") for n in range(9))), per_job=limits(tool_calls=4))
    assert len(world.arrived) == 4


def test_a_slow_job_is_stopped_and_keeps_its_evidence(world: AgentWorld) -> None:
    async def slow(request: dict[str, Any]) -> GatewayResult:
        await asyncio.sleep(30 if request["url"].endswith("/2") else 0)
        return await world.ask(request)

    result = world.go(*notes(9), job=world.job(ask=slow), per_job=limits(seconds=8))
    assert result.jobs[0].reason == "the job's limit was reached: time"
    assert len(world.ledger().jobs(world.live.run)[0].evidence) == 2


@pytest.mark.parametrize(
    ("limit", "name"),
    [({"model_calls": 2}, "model calls"), ({"tool_calls": 2}, "tool calls"),
     ({"tokens": 220}, "tokens")],
)  # fmt: skip
def test_a_run_limit_ends_every_job_that_is_left(
    world: AgentWorld, limit: dict[str, int], name: str
) -> None:
    result = world.go(*notes(9), job=world.job("JWT-03", "JWT-04"), per_run=limits(**limit))
    assert {(job.status, job.reason) for job in result.jobs} == {
        ("failed", f"the run's limit was reached: {name}")
    }
    first, second = world.ledger().jobs(world.live.run)
    assert len(first.evidence) == 2 and not second.evidence and second.model_calls == 0


def test_the_run_stops_before_the_gateway_does() -> None:
    assert PER_RUN.seconds < 60 * 60 and PER_JOB.seconds < PER_RUN.seconds
    assert Used(tokens=5).reached(limits(tokens=5)) == "tokens"
    assert Used(tokens=4).reached(limits(tokens=5)) == ""


def test_the_same_mistake_twice_ends_the_job(world: AgentWorld) -> None:
    result = world.go(says(get("//evil.example/")))
    assert result.jobs[0].reason == "the same call to send_request failed twice"
    assert len(world.model.seen) == 2


def test_a_reply_without_token_counts_ends_the_job(world: AgentWorld) -> None:
    """Otherwise the token limit would do nothing."""
    uncounted = says(get())
    uncounted.usage_metadata = None
    result = world.go(uncounted, says(finish()))
    assert "how many tokens" in result.jobs[0].reason and not world.arrived
