"""The whole loop with a scripted model: every way to end, and replies that give orders."""

import asyncio
from pathlib import Path
from typing import Any

import pytest

from provenscan.core.engine import work_through
from provenscan.core.runner import JobStatus
from provenscan.core.session import Run
from provenscan.core.trace import Trace
from provenscan.gateway.models import GatewayResult, SafeResponse
from provenscan.runners.langchain_runner import drive
from tests.agent_world import AgentWorld, finish, get, in_turn, last_result, says

WHY = "The only route reads one note, and nothing sorts a list."
QUOTE = '"/notes/{id}":{"get"'


@pytest.mark.parametrize(
    ("turns", "status", "reason"),
    [
        ([says(get()), says(finish())], "completed", "I followed the steps"),
        ([says(finish("not_applicable", WHY, QUOTE))], "not_applicable", WHY),
        ([says(stop="refusal")], "refused", "the model refused"),
        ([says(get(headers={"Host": "evil.example"})),
          says(finish("blocked", "The gateway doesn't allow what this test needs."))],
         "blocked", "The gateway doesn't allow"),
        ([says(text="I think it's fine.")], "failed", "stopped without finishing"),
        ([says(get(), stop="max_tokens")], "failed", "cut off: max_tokens"),
        ([says(stop="model_context_window_exceeded")], "failed", "cut off"),
        ([RuntimeError("no connection")], "failed", "RuntimeError: no connection"),
    ],
)  # fmt: skip
def test_every_final_status(
    tmp_path: Path, turns: list[Any], status: JobStatus, reason: str
) -> None:
    world = AgentWorld(tmp_path)
    result = world.go(*turns)
    [job] = result.jobs
    assert (job.entry_id, job.status) == ("RBAC-01", status) and reason in job.reason, job
    assert world.ledger().jobs(world.live.run)[0].status == status


def test_an_unapproved_test_is_blocked_and_the_next_one_still_runs(tmp_path: Path) -> None:
    world = AgentWorld(tmp_path, "RBAC-01")
    result = world.go(says(get()), says(finish()), job=world.job("JWT-02", "RBAC-01"))
    assert [job.status for job in result.jobs] == ["blocked", "completed"]
    assert "approved" in result.jobs[0].reason and len(world.model.seen) == 2


def test_a_broken_gateway_ends_the_run_and_sends_nothing(tmp_path: Path) -> None:
    async def broken(_request: dict[str, Any]) -> GatewayResult:
        raise OSError("gone")

    world = AgentWorld(tmp_path, "RBAC-01", "SQLI-01")
    result = world.go(says(get()), job=world.job("RBAC-01", "SQLI-01", ask=broken))
    assert [job.reason for job in result.jobs] == ["the safety gateway didn't answer"] * 2
    assert len(world.model.seen) == 1 and not world.arrived


# Requests that a person must approve


def _delete(world: AgentWorld, *, approve: bool) -> tuple[str, float]:
    """What the AI is told after it asks for a deletion, and how long that took."""
    naps: list[float] = []

    async def nap(seconds: float) -> None:
        naps.append(seconds)
        if approve:
            world.approve_all()

    write = ("send_request", {"method": "DELETE", "path": "/notes/1", "account": "nurse"})
    ending = finish() if approve else finish("blocked", "Nobody approved the deletion.")
    runner = world.runner(in_turn(says(write), says(ending)))
    run = Run(world.job(), world.ledger(), world.library, Trace(None, "x"), pause=nap)
    result = asyncio.run(work_through(run, runner.info, lambda s: drive(s, world.model)))
    assert result.jobs[0].status == ("completed" if approve else "blocked")
    return last_result(world.model.seen[-1]), sum(naps)


def test_a_risky_request_waits_for_a_person(tmp_path: Path) -> None:
    world = AgentWorld(tmp_path)
    told, _ = _delete(world, approve=True)
    assert told.startswith("Evidence E-") and "DELETE /notes/1" in world.arrived


def test_without_a_yes_a_risky_request_is_never_sent(tmp_path: Path) -> None:
    world = AgentWorld(tmp_path)
    told, waited = _delete(world, approve=False)
    assert "nobody has approved" in told and 200 <= waited <= 300
    assert "DELETE /notes/1" not in world.arrived


def test_a_redirect_that_must_wait_is_not_sent_twice(tmp_path: Path) -> None:
    """Asking the gateway again would repeat the first request, which may have changed something."""
    world, asked = AgentWorld(tmp_path), list[str]()

    async def hurried(request: dict[str, Any]) -> GatewayResult:
        asked.append(request["url"])
        first = SafeResponse(
            status=302, headers={"location": "/x"}, body="moved", truncated=False, seconds=0.1
        )  # fmt: skip
        return GatewayResult(decision="blocked", rule="rate", reason="too fast", response=first)

    job = world.job(ask=hurried)
    world.go(says(get("/go")), says(get("//x")), says(finish("blocked", WHY)), job=job)
    assert asked == ["http://app:8080/go"] and "moved" in last_result(world.model.seen[1])
