"""Repeat real proofs through the real gateway, against products that are repaired or not."""

from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from provenscan.checks.shared import CheckResult
from provenscan.core import session
from provenscan.core.runner import RunJob
from provenscan.core.tools import ToolFault
from provenscan.findings.replay import MOST_EXCHANGES, Outcome, Replay, Replayer
from provenscan.gateway.sender import Reply
from tests.clinic_world import ENTRIES, Clinic, ClinicWorld, Row
from tests.consent_samples import OWNER
from tests.findings_world import REVIEWER, Desk, world_for
from tests.jwt_world import JWT_ENTRIES, PAGES, JwtWorld
from tests.sql_world import SQL_ENTRIES, SqlWorld

ONE_OF_EACH = ("RBAC-01", "SQLI-01", "JWT-01")


@pytest.mark.parametrize("entry", [*ENTRIES, *SQL_ENTRIES, *JWT_ENTRIES])
def test_every_kind_of_finding_can_be_proven_fixed_and_reopened(tmp_path: Path, entry: str) -> None:
    desk = Desk(world_for(tmp_path, entry))
    assert {one.state for one in desk.find(entry)} == {"candidate"}
    [finding] = desk.prove()
    if entry == "SQLI-03":  # one run allows too few delays for two replays
        assert finding.state == "candidate" and finding.proofs[0].worked == 1
        assert "delay tests are allowed" in finding.proofs[0].reason
        [finding] = desk.prove()
    assert (finding.entry_id, finding.state) == (entry, "proven")
    finding = desk.service.confirm(finding.id, REVIEWER)
    assert desk.retest(finding, "1.1").state == "confirmed" and desk.last(finding) == "retest"
    desk.flaws()
    fixed = desk.retest(finding)
    assert fixed.state == "fixed" and fixed.endpoints == finding.endpoints
    desk.flaws(entry)
    assert desk.retest(finding, "3.0").state == "confirmed" and desk.last(finding) == "reopened"
    assert not desk.world.ledger().leftovers(desk.world.live.run)


@pytest.mark.parametrize("entry", ONE_OF_EACH)
def test_a_product_that_is_off_is_never_fixed(tmp_path: Path, entry: str) -> None:
    desk = Desk(world_for(tmp_path, entry))
    finding = desk.confirmed(entry)
    desk.flaws()
    off = Reply(None, 0.01, note="nobody answered")
    with patch.object(desk.world.live.gateway, "_sender", return_value=off):
        after = desk.retest(finding)
    assert after.state == "confirmed" and after.endpoints == finding.endpoints
    assert "retest" in desk.last(finding)


def test_a_product_that_only_answers_errors_is_never_fixed(tmp_path: Path) -> None:
    desk = Desk(world_for(tmp_path, "RBAC-01"))
    finding = desk.confirmed("RBAC-01")
    desk.flaws()
    desk.world.clinic.broken.add("GET /appointments")
    assert desk.retest(finding).state == "confirmed"


def test_a_part_repair_lists_only_what_is_left(tmp_path: Path) -> None:
    desk = Desk(ClinicWorld(tmp_path, "RBAC-05"))
    finding = desk.confirmed("RBAC-05")
    assert {one.partition(" ")[0] for one in finding.endpoints} == {"PUT", "DELETE"}
    real: Callable[..., Row] = Clinic._may_change  # pyright: ignore[reportPrivateUsage]

    def repaired(clinic: Clinic, me: Row, key: str, action: str) -> Row:
        if action == "delete":
            clinic.allow(me, "prescriptions", action, clinic.row("prescriptions", key))
        return real(clinic, me, key, action)

    with patch.object(Clinic, "_may_change", repaired):
        after = desk.retest(finding)
    assert after.state == "confirmed"
    assert [one.partition(" ")[0] for one in after.endpoints] == ["PUT"]


def test_hiding_the_database_error_is_not_a_repair(tmp_path: Path) -> None:
    desk = Desk(world_for(tmp_path, "SQLI-01"))
    finding = desk.confirmed("SQLI-01")
    real = desk.world.clinic.answer

    def hidden(method: str, path: str, token: str, body: Row) -> tuple[int, Any]:
        status, shown = real(method, path, token, body)
        return (200, []) if status == 500 else (status, shown)

    with patch.object(desk.world.clinic, "answer", hidden):
        after = desk.retest(finding)
    assert after.state == "confirmed" and "with SQLI-02" in after.proofs[0].reason


def test_a_key_pair_instead_of_a_weak_secret_is_a_repair(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, "JWT-04")
    desk = Desk(world)
    finding = desk.confirmed("JWT-04")
    desk.flaws()
    page = world.clinic.names.path(PAGES["JWT-04"])
    world.clinic.kinds[page] = "standard"
    with patch.object(
        type(world.clinic.tokens), "standard", world.clinic.tokens.standard, create=True
    ):
        after = desk.retest(finding)
    assert after.state == "fixed" and "no shared secret" in after.proofs[0].reason


def test_a_flaw_that_shows_only_once_is_not_proven(tmp_path: Path) -> None:
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    desk.find("RBAC-01")
    real, tries = Replayer._case, list[str]()  # pyright: ignore[reportPrivateUsage]

    async def flaky(self: Replayer, job: RunJob, *more: Any) -> Any:  # noqa: ANN401
        tries.append("once")
        desk.flaws(*(["RBAC-01"] if len(tries) == 1 else []))
        return await real(self, job, *more)

    with patch.object(Replayer, "_case", flaky):
        [finding] = desk.prove()
    assert finding.state == "unproven" and len(tries) == 2
    assert "it worked once, but not when it was repeated" in finding.proofs[0].reason
    desk.flaws("RBAC-01")
    assert desk.prove()[0].state == "unproven"  # it isn't tried again unless someone asks
    assert desk.prove(again=True)[0].state == "proven"


def _withdraw(desk: Desk) -> str:
    desk.world.live.consent.withdraw(desk.world.live.consent_id, OWNER, "stop")
    return "permission is withdrawn"


def _nobody_approves(desk: Desk) -> str:
    desk.world.approving = False
    return "nobody has approved"


def _stop(desk: Desk) -> str:
    desk.world.live.control.stop(OWNER, "enough", desk.world.live.run)
    return "stopped"


@pytest.mark.parametrize("block", [_withdraw, _nobody_approves, _stop])
def test_a_replay_that_is_held_back_stays_pending(
    tmp_path: Path, block: Callable[[Desk], str]
) -> None:
    desk = Desk(ClinicWorld(tmp_path, "RBAC-05"))
    desk.find("RBAC-05")
    job = desk.job()
    reason = block(desk)
    with patch.object(desk, "job", lambda: job):
        [finding] = desk.prove()
    assert finding.state == "candidate"
    assert all(reason in proof.reason for proof in finding.proofs)


def test_without_a_way_to_ask_for_consent_nothing_is_sent(tmp_path: Path) -> None:
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    desk.find("RBAC-01")
    sent = len(desk.world.clinic.arrived)
    job = desk.world.job()
    assert job.allowed is None
    with patch.object(desk, "job", lambda: job):
        assert desk.prove()[0].state == "candidate"
    assert len(desk.world.clinic.arrived) == sent


def test_the_evidence_is_kept_without_secrets(tmp_path: Path) -> None:
    desk = Desk(JwtWorld(tmp_path, "JWT-01"))
    desk.find("JWT-01")
    [finding] = desk.prove()
    evidence = desk.service.evidence(finding.proofs[0].evidence)
    assert evidence.accounts and evidence.versions.product == "1.0"
    assert evidence.at == desk.world.live.now
    assert {one.part for one in evidence.exchanges} == {"proof", "control"}
    assert any("alg" in one.request or "no-signature" in one.request for one in evidence.exchanges)
    assert len(evidence.exchanges) <= 2 * MOST_EXCHANGES
    saved = (tmp_path / "findings.db").read_bytes()
    assert isinstance(desk.world, JwtWorld)
    secrets = [*desk.world.clinic.issued, *desk.world.clinic.passwords.values()]
    assert secrets and not any(secret.encode() in saved for secret in secrets)


def test_a_result_without_a_working_control_shows_nothing(tmp_path: Path) -> None:
    """The check modules make sure of this too. This is the second lock."""
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    finding = desk.confirmed("RBAC-01")
    real = session.JobSession.repeat

    async def no_control(self: session.JobSession, recipe: Any) -> CheckResult | str:  # noqa: ANN401
        result = await real(self, recipe)
        assert isinstance(result, CheckResult)
        return result.model_copy(update={"control_evidence_ids": ()})

    with patch.object(session.JobSession, "repeat", no_control):
        desk.flaws()
        after = desk.retest(finding)
        assert after.state == "confirmed" and "no control got" in after.proofs[0].reason
        desk.find("RBAC-01")
        desk.flaws("RBAC-01")
        assert "no control got" in desk.retest(finding).proofs[0].reason


def test_a_case_that_is_gone_from_the_documents_is_not_a_fix(tmp_path: Path) -> None:
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    finding = desk.confirmed("RBAC-01")
    paths = {name: item for name, item in desk.world.pack.openapi["paths"].items()
             if not name.startswith(desk.world.clinic.names.path("appointments"))}  # fmt: skip
    desk.world.pack = desk.world.pack.model_copy(update={"openapi": {"paths": paths}})
    after = desk.retest(finding)
    assert after.state == "confirmed" and "no longer have this case" in after.proofs[0].reason


def test_an_input_that_only_a_request_showed_can_be_repeated(tmp_path: Path) -> None:
    """The recipe carries the input, because the API document doesn't have it."""
    world = SqlWorld(tmp_path, "SQLI-01")
    desk = Desk(world)
    path = world.clinic.names.path("doctors")
    whole = world.pack.openapi
    item = whole["paths"][path]
    [name] = [one["name"] for one in item["get"]["parameters"]]
    paths = whole["paths"] | {path: {"get": item["get"] | {"parameters": []}}}
    world.pack = world.pack.model_copy(update={"openapi": whole | {"paths": paths}})

    async def look_and_check(job: session.JobSession) -> None:
        job.check_tools(tool.name for tool in job.tools)
        await job.call("send_request", {"method": "GET", "path": path, "account": "admin_north",
                                        "query": {name: "NORTH"}})  # fmt: skip
        await job.call("list_cases", {})
        await job.call("check_cases", {"cases": job.case_ids})

    with patch("provenscan.runners.checks_only.drive", look_and_check):
        [finding] = desk.find("SQLI-01")
    assert finding.proofs[0].recipe and finding.proofs[0].recipe.seen
    assert desk.prove()[0].state == "proven"


def test_an_unsure_check_is_never_a_fix(tmp_path: Path) -> None:
    """Even if every control worked and nothing was held back."""
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    finding = desk.confirmed("RBAC-01")
    real = session.JobSession.repeat

    async def unsure(self: session.JobSession, recipe: Any) -> CheckResult | str:  # noqa: ANN401
        result = await real(self, recipe)
        assert isinstance(result, CheckResult) and result.control_evidence_ids
        return result.model_copy(update={"verdict": "inconclusive", "reason": "it's hard to say"})

    with patch.object(session.JobSession, "repeat", unsure):
        after = desk.retest(finding)
    assert after.state == "confirmed" and after.proofs[0].reason == "it's hard to say"


def test_a_tool_that_refuses_leaves_the_finding_as_it_was(tmp_path: Path) -> None:
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    finding = desk.confirmed("RBAC-01")

    async def refuse(self: session.JobSession, recipe: Any) -> CheckResult | str:  # noqa: ANN401
        raise ToolFault("sign-in failed\nThe reply before it was: a secret")

    with patch.object(session.JobSession, "repeat", refuse):
        after = desk.retest(finding)
    assert after.state == "confirmed" and after.proofs[0].reason == "sign-in failed"


@pytest.mark.parametrize(
    ("second", "state"), [("gone", "fixed"), ("works", "confirmed"), ("unclear", "confirmed")]
)
def test_one_clear_no_is_not_enough(tmp_path: Path, second: Outcome, state: str) -> None:
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    finding = desk.confirmed("RBAC-01")
    answers = iter([Replay("gone", "refused"), Replay(second, "the second try")])

    async def scripted(*_: object) -> Replay:
        return next(answers)

    with patch.object(Replayer, "_once", scripted):
        after = desk.retest(finding)
    assert (after.state, after.proofs[0].reason) == (state, "the second try")


def test_another_flaw_is_not_a_proof_of_this_one(tmp_path: Path) -> None:
    desk = Desk(ClinicWorld(tmp_path, "RBAC-01"))
    desk.find("RBAC-01")

    async def other(*_: object) -> Replay:
        return Replay("works", "it was read", entry_id="RBAC-05")

    with patch.object(Replayer, "_once", other):
        [finding] = desk.prove()
    assert finding.state == "unproven"
    assert finding.proofs[0].reason == "this time it showed RBAC-05 and not RBAC-01"
