"""Whatever a check changes is put back, or the owner is told what is left."""

import asyncio
from pathlib import Path
from typing import Any

import pytest

from provenscan.cli import main
from provenscan.core.limits import PER_JOB, Limits
from provenscan.gateway.models import GatewayResult
from provenscan.gateway.scope import Address
from provenscan.gateway.sender import Reply
from provenscan.runners.checks_only import ChecksOnlyRunner
from tests.clinic_world import ClinicWorld


def test_a_record_that_cannot_be_removed_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = ClinicWorld(tmp_path)
    old = set(world.clinic.tables["prescriptions"])
    world.clinic.broken = {"DELETE"}
    result = world.go("RBAC-05")
    left = set(world.clinic.tables["prescriptions"]) - old
    assert left and len(result.leftovers) == len(left)
    for key in left:
        assert any(f"prescriptions record {key}" in text for text in result.leftovers)
    monkeypatch.setenv("PROVENSCAN_RUNS", str(tmp_path / "data"))
    main(["agent", "jobs", world.live.run])
    shown = capsys.readouterr().out
    assert all(text in shown for text in result.leftovers)


def test_a_role_that_cannot_be_given_back_is_reported(tmp_path: Path) -> None:
    world, changed = ClinicWorld(tmp_path, "RBAC-08"), [0]
    original = world.clinic.put_users

    def once(*given: Any) -> None:  # noqa: ANN401
        changed[0] += 1
        if changed[0] == 1:
            original(*given)

    world.clinic.put_users = once  # type: ignore[method-assign]
    [text] = world.go("RBAC-08").leftovers
    assert "its role may have changed" in text


def _interrupting(world: ClinicWorld, moment: str) -> Any:  # noqa: ANN401
    """Hang once, right after the first request that starts with `moment` was answered."""
    hung = [False]

    async def ask(request: dict[str, Any]) -> GatewayResult:
        result = await world.ask(request)
        line = f"{request['method']} {request['url'].removeprefix('http://app:8080')}"
        if line.startswith(moment) and result.decision == "allowed" and not hung[0]:
            hung[0] = True
            await asyncio.sleep(60)
        return result

    return ask


@pytest.mark.parametrize(
    ("entry", "moment"),
    [("RBAC-03", "PATCH /me"), ("RBAC-05", "PUT /prescriptions/"), ("RBAC-08", "PUT /users/")],
)
def test_a_job_that_is_cut_off_still_cleans_up(tmp_path: Path, entry: str, moment: str) -> None:
    world = ClinicWorld(tmp_path, entry)
    before = repr(world.clinic.tables)
    limits = Limits(PER_JOB.model_calls, PER_JOB.tool_calls, PER_JOB.tokens, seconds=2)
    runner = ChecksOnlyRunner(world.library, tmp_path / "data", per_job=limits)
    result = asyncio.run(runner.run(world.job(entry, ask=_interrupting(world, moment))))
    assert result.jobs[0].reason == "the job's limit was reached: time"
    assert repr(world.clinic.tables) == before and not result.leftovers


def test_a_crash_leaves_a_note_of_what_may_have_changed(tmp_path: Path) -> None:
    """The note is written before the change, so even pulling the plug can't lose it."""
    world, off = ClinicWorld(tmp_path, "RBAC-08"), [False]

    async def crash(request: dict[str, Any]) -> GatewayResult:
        if off[0]:
            raise SystemExit
        result = await world.ask(request)
        off[0] = request["method"] == "PUT" and result.decision == "allowed"
        if off[0]:
            raise SystemExit
        return result

    with pytest.raises(SystemExit):
        world.go("RBAC-08", ask=crash)
    [text] = world.ledger().leftovers(world.live.run)
    assert "its role may have changed" in text


def test_a_change_that_ends_in_a_blocked_redirect_may_have_happened(tmp_path: Path) -> None:
    """The gateway refuses the redirect, but the first part was sent."""
    world = ClinicWorld(tmp_path)
    gateway = world.live.gateway
    original = gateway._sender  # pyright: ignore[reportPrivateUsage]

    def redirecting(address: Address, ip: str, method: str, *rest: Any) -> Reply:  # noqa: ANN401
        reply = original(address, ip, method, *rest)
        if (method, address.path) == ("POST", "/prescriptions") and reply.status == 200:
            return Reply(303, 0.01, {"location": "/private/new"}, b"")
        return reply

    gateway._sender = redirecting  # pyright: ignore[reportPrivateUsage]
    result = world.go("RBAC-05")
    assert result.leftovers and all("may have created" in text for text in result.leftovers)


def test_a_record_that_a_denied_user_created_is_removed(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path, "POST")
    before = repr(world.clinic.tables)
    assert not world.go("RBAC-05").leftovers and repr(world.clinic.tables) == before
