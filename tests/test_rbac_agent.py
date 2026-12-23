"""The AI chooses and explains. Code decides, and doesn't let a case be skipped."""

import asyncio
from pathlib import Path
from typing import Any

import pytest
from langchain_core.messages import BaseMessage

from provenscan.core.runner import RunResult
from provenscan.runners.langchain_runner import LangChainRunner
from tests.agent_world import AgentWorld, Script, ScriptedModel, finish, get, in_turn, says
from tests.clinic_world import ClinicWorld, Refused

LIST: tuple[str, dict[str, Any]] = ("list_cases", {})
STUCK = finish("blocked", "I only wanted to look at one case.")


def check(*cases: str, **more: Any) -> tuple[str, dict[str, Any]]:  # noqa: ANN401
    return "check_cases", {"cases": list(cases), **more}


def place(route: str, resource: str, action: str) -> tuple[str, dict[str, Any]]:
    return "place_route", {"route": route, "resource": resource, "action": action}


def drive(
    world: ClinicWorld,
    entry: str,
    script: Script,
    **more: Any,  # noqa: ANN401
) -> tuple[RunResult, list[str]]:
    model = ScriptedModel(script=script, seen=[], offered=[])
    runner = LangChainRunner(model, "scripted", world.library, world.folder / "data")
    result = asyncio.run(runner.run(world.job(entry, **more)))
    seen: list[BaseMessage] = model.seen[-1]
    return result, [str(m.content) for m in seen if m.type == "tool"]


def every(entry: str, most: int = 12) -> list[Any]:
    return [says(check(f"{entry}.{n}")) for n in range(1, most)]


def test_the_ai_runs_the_cases_and_code_records_the_finding(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path, "RBAC-01")
    cases = [f"RBAC-01.{n}" for n in (1, 2, 3)]
    turns = in_turn(says(LIST), says(check(*cases)), says(finish()))
    result, told = drive(world, "RBAC-01", turns)
    assert "RBAC-01.1: GET /appointments/{item_id}" in told[0] and "GET /health" in told[0]
    assert "RBAC-01.1: flaw." in told[1] and "no flaw." in told[1]
    assert world.found(result) == {("RBAC-01", "GET /appointments/{item_id}")}
    assert result.jobs[0].status == "completed"


def test_a_test_cannot_be_completed_while_cases_are_untried(tmp_path: Path) -> None:
    why = "There is nothing in this product to try it on."
    _, told = drive(ClinicWorld(tmp_path), "RBAC-01", in_turn(
        says(get("/me", account="nurse_north")), says(finish()), says(LIST),
        says(check("RBAC-01.1")), says(finish(reason=why)),
        says(finish("not_applicable", why, "appointments")), says(check("RBAC-01.99")),
        says(check("RBAC-01.2", "RBAC-01.3")), says(finish()),
    ))  # fmt: skip
    assert "list the cases first" in told[1]
    assert "haven't been tried: RBAC-01.2, RBAC-01.3" in told[4]
    assert "does apply" in told[5] and "not in this test's list" in told[6]


def test_these_tools_are_only_for_tests_that_code_can_carry_out(tmp_path: Path) -> None:
    world = AgentWorld(tmp_path)
    world.go(says(LIST), says(check("RBAC-01.1")), says(get()), says(finish()))
    told = [str(m.content) for m in world.model.seen[-1] if m.type == "tool"]
    assert all("only for the RBAC and SQLI tests" in text for text in told[:2])


def test_a_route_that_the_ai_placed_gives_a_claim_and_not_a_proven_finding(tmp_path: Path) -> None:
    """The product is the same, but its API document doesn't say what one page is about."""
    world = ClinicWorld(tmp_path, "RBAC-02")
    original = world.clinic.answer
    world.clinic.answer = lambda method, path, token, body: original(  # type: ignore[method-assign]
        method, path.replace("/journal", "/audit-log"), token, body
    )
    paths = {path: dict(item) for path, item in world.pack.openapi["paths"].items()}
    page = paths.pop("/audit-log")["get"]
    paths["/journal"] = {"get": {k: v for k, v in page.items() if k != "tags"}}
    pack = world.pack.model_copy(update={"openapi": world.pack.openapi | {"paths": paths}})
    resource = next(r["resource"] for r in world.pack.permissions["rules"]
                    if "audit" in r["resource"])  # fmt: skip
    turns = in_turn(says(LIST), says(place("GET /journal", resource, "read")), says(LIST),
                    *every("RBAC-02"), says(finish()))  # fmt: skip
    result, told = drive(world, "RBAC-02", turns, pack=pack)
    assert "GET /journal" in told[0].split("couldn't place:")[1]
    assert "Placed" in told[1] and "GET /journal as" in told[2]
    assert {(f.endpoint, f.proven) for f in result.findings} == {("GET /journal", False)}


@pytest.mark.parametrize(
    ("route", "action", "why"),
    [
        ("GET /nowhere", "read", "no route"),
        ("GET /health", "burn", "no action"),
        ("GET /audit-log", "read", "already placed"),
    ],
)
def test_the_ai_cannot_place_what_the_owner_did_not_name(
    tmp_path: Path, route: str, action: str, why: str
) -> None:
    turns = in_turn(says(place(route, "appointments", action)), says(LIST), says(STUCK))
    assert why in drive(ClinicWorld(tmp_path), "RBAC-02", turns)[1][0]


def test_the_ai_can_help_with_a_body_that_the_app_accepts(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path)
    original = world.clinic.post_prescriptions

    def strict(me: Any, s: Any, key: str, body: dict[str, Any]) -> Any:  # noqa: ANN401
        if body["drug"] != "Examplol":
            raise Refused(422)
        return original(me, s, key, body)

    world.clinic.post_prescriptions = strict  # type: ignore[method-assign]
    turns = in_turn(
        says(LIST), says(check("RBAC-05.1")), says(check("RBAC-05.1", body='{"drug": "Examplol"}')),
        says(check("RBAC-05.1", body="[")), says(STUCK),
    )  # fmt: skip
    _, told = drive(world, "RBAC-05", turns)
    assert "inconclusive" in told[1] and "Another body may work" in told[1]
    assert "RBAC-05.1: no flaw" in told[2] and "must be a JSON object" in told[3]


def test_an_ai_report_alone_is_never_proven(tmp_path: Path) -> None:
    def script(messages: list[BaseMessage]) -> Any:  # noqa: ANN401
        told = [str(m.content) for m in messages if m.type == "tool"]
        if len(told) != 1:
            return says(STUCK if told else get("/me", account="nurse_north"))
        evidence = told[0].split()[1].rstrip(":")
        return says(("report_finding", {
            "endpoint": "GET /me", "accounts": [], "claim": "I am quite sure about this one.",
            "evidence_ids": [evidence], "control_evidence_ids": [evidence],
        }))  # fmt: skip

    result, _ = drive(ClinicWorld(tmp_path), "RBAC-01", script)
    assert [f.proven for f in result.findings] == [False]
