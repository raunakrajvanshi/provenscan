"""The AI chooses and explains. Only code changes tokens, and the AI never sees one."""

import json
from pathlib import Path
from typing import Any

import pytest

from tests.agent_world import finish, get, in_turn, says
from tests.jwt_world import JwtWorld
from tests.test_rbac_agent import LIST, STUCK, check, drive, every

QUOTE = "Signing out only clears the browser. A token stays valid until it ends."


def documented(tmp_path: Path) -> JwtWorld:
    world = JwtWorld(tmp_path, "JWT-07")
    world.document(info={"title": "Clinic", "version": "1", "description": f"Notes. {QUOTE}"})
    return world


@pytest.mark.parametrize("header", ["Authorization", "authorization", "Cookie"])
def test_the_ai_cannot_send_a_token_of_its_own(tmp_path: Path, header: str) -> None:
    world = JwtWorld(tmp_path, "JWT-01")
    own = get("/reports", headers={header: "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."})
    _, told = drive(world, "JWT-01", in_turn(says(own), says(STUCK)))
    assert "only code sends changed tokens" in told[0] and not world.clinic.arrived


def test_the_ai_runs_the_cases_and_sees_no_token(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, "JWT-02")
    turns = [says(LIST), *every("JWT-02", 9), says(get("/billing", account="nurse_north"))]
    result, told = drive(world, "JWT-02", in_turn(*turns, says(finish())))
    assert world.found(result) == {("JWT-02", "GET /billing")}
    assert result.jobs[0].status == "completed"
    assert "with a sign-in token for spare_doctor_north" in told[0]
    text = "\n".join(told)
    assert not [one for one in world.clinic.issued if one in text or one.split(".")[1] in text]


def test_a_case_cannot_be_left_out(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path)
    turns = in_turn(says(LIST), says(check("JWT-01.1")), says(finish()), says(STUCK))
    _, told = drive(world, "JWT-01", turns)
    assert "these cases haven't been tried: JWT-01.2" in told[2]


def claims(world: JwtWorld) -> list[tuple[bool, bool, str]]:
    found = world.ledger().candidates(world.live.run)
    return [(one.proven, one.design_risk, one.claim) for one in found]


def test_a_documented_sign_out_is_a_design_risk(tmp_path: Path) -> None:
    """09: 3.2. It's still reported, and a reviewer rates it."""
    world = documented(tmp_path)
    turns = [says(LIST), *[says(check(f"JWT-07.{n}", quote=QUOTE)) for n in range(1, 8)]]
    result, _ = drive(world, "JWT-07", in_turn(*turns, says(finish())))
    assert world.found(result) == {("JWT-07", "GET /timeline")}
    [(proven, risk, claim)] = claims(world)
    assert proven and risk and QUOTE in claim and "reviewer should rate it" in claim


def test_without_a_quote_it_is_an_ordinary_finding(tmp_path: Path) -> None:
    world = documented(tmp_path)
    drive(world, "JWT-07", in_turn(says(LIST), *every("JWT-07", 8), says(finish())))
    [(proven, risk, _)] = claims(world)
    assert proven and not risk


@pytest.mark.parametrize("quote", ["Signing out doesn't cancel any token.", QUOTE.upper()])
def test_the_quote_must_be_in_the_documents(tmp_path: Path, quote: str) -> None:
    world = documented(tmp_path)
    turns = in_turn(says(LIST), says(check("JWT-07.1", quote=quote)), says(STUCK))
    _, told = drive(world, "JWT-07", turns)
    assert "exact words" in told[1] and not claims(world)


def test_a_quote_excuses_no_other_test(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, "JWT-01")
    world.document(info={"title": "Clinic", "version": "1", "description": QUOTE})
    turns: list[Any] = [says(check(f"JWT-01.{n}", quote=QUOTE)) for n in range(1, 10)]
    drive(world, "JWT-01", in_turn(says(LIST), *turns, says(finish())))
    [(proven, risk, _)] = claims(world)
    assert proven and not risk


def test_the_trace_says_what_was_changed_and_shows_no_token(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path)
    turns = in_turn(says(LIST), says(check("JWT-05.1")), says(STUCK))
    drive(world, "JWT-05", turns)
    [trace] = (world.folder / "data/traces").glob("*")
    written = trace.read_text()
    assert "JWT-05.1" in written
    assert not [one for one in world.clinic.issued if one.split(".")[2] in written]
    with world.live.records.open() as db:
        sent = json.dumps([entry for entry in db.entries() if entry["event"] == "request"])
    assert "eyJ" not in sent
