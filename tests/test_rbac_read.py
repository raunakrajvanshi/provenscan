"""The checks that read what they shouldn't: RBAC-01, 02, 04, 06 and 07."""

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from practice_app.app.naming import Naming
from provenscan.core.trace import read_trace
from provenscan.gateway.models import GatewayResult
from tests.clinic_world import ClinicWorld

READS = ("RBAC-01", "RBAC-02", "RBAC-04", "RBAC-06", "RBAC-07")
WHERE = {"RBAC-01": ("appointments", "/{item_id}"), "RBAC-02": ("audit", ""),
         "RBAC-04": ("exports", ""), "RBAC-06": ("notes", "/{item_id}"),
         "RBAC-07": ("patients", "/{item_id}")}  # fmt: skip


def endpoint(entry: str, number: int = 0) -> tuple[str, str]:
    name, rest = WHERE[entry]
    return entry, f"GET {Naming(number).path(name)}{rest}"


@pytest.mark.parametrize("entry", READS)
@pytest.mark.parametrize("number", [0, 7])
def test_each_loophole_is_found_where_it_is_and_nowhere_else(
    tmp_path: Path, entry: str, number: int
) -> None:
    """With other names for everything as well."""
    world = ClinicWorld(tmp_path, entry, number=number)
    assert world.found(world.go(*READS)) == {endpoint(entry, number)}


def test_a_clean_app_gives_no_findings_and_full_coverage(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path)
    result = world.go(*READS)
    assert not result.findings and {job.status for job in result.jobs} == {"completed"}
    assert {check["verdict"] for check in world.ledger().checks(world.live.run)} == {"no_flaw"}
    # Only RBAC-02 changes something: it asks whether others may give out roles.
    changes = {line for line in world.clinic.arrived if not line.startswith(("GET", "POST /login"))}
    assert all(re.fullmatch(r"PUT /users/\d+/role", line) for line in changes)


def test_a_flaw_is_repeated_and_keeps_its_evidence(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path, "RBAC-01")
    world.go("RBAC-01")
    # A visitor, the owner and the denied user, each twice.
    assert world.clinic.arrived.count("GET /appointments/3") == 6
    [check] = [c for c in world.ledger().checks(world.live.run) if c["verdict"] == "flaw"]
    assert len(check["evidence_ids"]) == 2 and len(check["control_evidence_ids"]) == 8
    assert check["accounts"] == ["patient_north_1", "patient_north_2"]
    [candidate] = world.ledger().candidates(world.live.run)
    assert candidate.proven and candidate.evidence_ids == tuple(check["evidence_ids"])
    steps = read_trace(tmp_path / "data/traces", world.live.run)
    assert [s for s in steps if s["event"] == "access case" and s["result"]["proven"]]


Change = Callable[[str, str, int, Any, int], tuple[int, Any]]


def _changed(world: ClinicWorld, change: Change) -> Any:  # noqa: ANN401
    """Let `change(method, path, status, body, request number)` alter each reply."""
    original, count = world.clinic.answer, [0]

    def answer(method: str, path: str, token: str, body: dict[str, Any]) -> tuple[int, Any]:
        count[0] += 1
        return change(method, path, *original(method, path, token, body), count[0])

    return answer


@pytest.mark.parametrize("page", ["<html>Please sign in</html>", [], {"message": "Success"}, ""])
def test_a_friendly_page_instead_of_a_refusal_is_not_a_flaw(tmp_path: Path, page: object) -> None:
    world = ClinicWorld(tmp_path)
    world.clinic.answer = _changed(  # type: ignore[method-assign]
        world, lambda _m, _p, status, shown, _n: (200, page) if status > 400 else (status, shown)
    )
    result = world.go("RBAC-01", "RBAC-02", "RBAC-06")
    assert not result.findings
    assert set(world.verdicts("RBAC-02").values()) == {"no_flaw"}


def test_a_flaw_that_does_not_come_back_is_not_proven(tmp_path: Path) -> None:
    world, stolen = ClinicWorld(tmp_path, "RBAC-01"), [0]
    ask = world.ask

    async def once(request: dict[str, Any]) -> GatewayResult:
        mine = request["as_account"] == "patient_north_1" and request["url"].endswith("ments/3")
        stolen[0] += mine
        if mine and stolen[0] > 1:
            world.clinic.flaws.clear()
        return await ask(request)

    result = world.go("RBAC-01", ask=once)
    assert not result.findings
    [text] = [c["reason"] for c in world.ledger().checks(world.live.run)
              if "/appointments" in c["endpoint"]]  # fmt: skip
    assert "not when it was repeated" in text


def test_a_broken_page_is_inconclusive_and_not_clean(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path, "RBAC-01")
    world.clinic.broken = {"GET /appointments/3"}
    world.go("RBAC-01")
    verdicts = {k.split(" as ")[0]: v for k, v in world.verdicts("RBAC-01").items()}
    assert verdicts["GET /appointments/{item_id}"] == "inconclusive"


def test_if_no_case_gives_an_answer_the_test_is_not_covered(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path)
    original = world.clinic.answer
    world.clinic.answer = lambda method, path, token, body: original(  # type: ignore[method-assign]
        method, path.replace("/patients/", "/gone/"), token, body
    )
    result = world.go("RBAC-07")
    assert result.jobs[0].status == "failed" and "no case gave a clear answer" in (
        result.jobs[0].reason
    )
    assert str(world.ledger().coverage(world.live.run)) == "0 of 1 (0.0%)"


def test_text_that_everybody_sees_is_not_protected_data(tmp_path: Path) -> None:
    """A version number in every signed-in reply isn't the activity log."""
    world = ClinicWorld(tmp_path)

    def add(_m: str, path: str, status: int, shown: Any, _n: int) -> tuple[int, Any]:  # noqa: ANN401
        if path == "/login" or status == 401 or isinstance(shown, str):
            return status, shown
        shown = {"version": "a-long-version-20250101-abcdef-0123456789", "x": shown}
        return (200 if status == 403 else status), shown

    world.clinic.answer = _changed(world, add)  # type: ignore[method-assign]
    assert not world.go("RBAC-02").findings
    pages = {v for k, v in world.verdicts("RBAC-02").items() if "/audit-log" in k}
    assert pages == {"no_flaw"}


def test_a_refusal_means_nothing_if_the_account_cannot_open_its_own_record(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path)
    original = world.clinic.answer
    world.clinic.answer = lambda method, path, token, body: original(  # type: ignore[method-assign]
        method, path.replace("/appointments/1", "/gone/1"), token, body
    )
    world.go("RBAC-01")
    reasons = [c["reason"] for c in world.ledger().checks(world.live.run)
               if c["verdict"] == "inconclusive"]  # fmt: skip
    assert reasons == ["patient_north_1 can't open its own record either"]


def test_a_page_that_is_open_to_everyone_is_for_the_owner(tmp_path: Path) -> None:
    """The rule and the product disagree so much that the rule may be wrong."""
    world = ClinicWorld(tmp_path, "RBAC-02")
    original = world.clinic.answer

    def answer(method: str, path: str, token: str, body: dict[str, Any]) -> tuple[int, Any]:
        if not token and path == "/audit-log":
            return 200, [row | {} for row in world.clinic.tables["audit"].values()]
        return original(method, path, token, body)

    world.clinic.answer = answer  # type: ignore[method-assign]
    result = world.go("RBAC-02")
    pages = {v for k, v in world.verdicts("RBAC-02").items() if "/audit-log" in k}
    assert pages == {"needs_owner"} and not result.findings


@pytest.mark.parametrize("told", [False, True])
def test_the_owner_can_say_what_is_unique_if_code_cannot(tmp_path: Path, told: bool) -> None:
    world = ClinicWorld(tmp_path, "RBAC-01")
    for row in world.clinic.tables["appointments"].values():
        row |= {"title": "visit", "reference": f"plain words {'abcdefgh'[row['id'] % 8]}"}
    records = [
        r | ({"marker": "plain words d"} if (r["resource"], r["id"]) == ("appointments", 3) else {})
        for r in world.pack.records
    ]
    pack = world.pack.model_copy(update={"records": records} if told else {})
    result = world.go("RBAC-01", pack=pack)
    assert len([f for f in result.findings if f.proven]) == told


def test_bad_owner_documents_block_the_test_before_anything_is_sent(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path)
    pack = world.pack.model_copy(update={"accounts": world.pack.accounts[:4]})
    result = world.go("RBAC-01", pack=pack)
    assert result.jobs[0].status == "blocked" and not world.clinic.arrived
    assert "no test account for: admin, doctor, nurse" in result.jobs[0].reason


def test_off_limits_pages_are_left_alone(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path, "RBAC-02")
    result = world.go("RBAC-02", off_limits=("/audit-log",))
    assert not result.findings and "GET /audit-log" not in world.clinic.arrived
    assert not [what for what in world.verdicts("RBAC-02") if "/audit-log" in what]


def test_no_private_value_is_written_down(tmp_path: Path) -> None:
    """Field names are evidence enough for RBAC-07."""
    world = ClinicWorld(tmp_path, "RBAC-07")
    world.go("RBAC-07")
    text = json.dumps(world.ledger().checks(world.live.run))
    assert "national_id" in text and "FAKE-" not in text
