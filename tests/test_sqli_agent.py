"""The AI may suggest a plain word. Every database text comes from code."""

from pathlib import Path
from typing import Any

import pytest

from provenscan.core import runner
from tests.agent_world import finish, get, in_turn, says
from tests.library_world import TEMPLATES
from tests.sql_world import SQL_ENTRIES, SqlWorld
from tests.test_rbac_agent import LIST, check, drive, place


def _case(told: str, what: str) -> str:
    return next(line.split(":")[0] for line in told.splitlines() if what in line)


@pytest.mark.parametrize(
    "request_",
    [
        get("/doctors", query={"clinic": "x' OR '1'='1"}),
        get("/doctors?clinic=x%2527"),
        get("/doctors", query={"clinic": "x UNION SELECT 1"}),
        get("/doctors", headers={"X-Clinic": "x';--"}),
        get("/notes/1%27"),
        get("/me", body='{"label": "x\\u0027 --"}'),
    ],
)
def test_the_ais_own_database_text_is_never_sent(tmp_path: Path, request_: Any) -> None:  # noqa: ANN401
    world = SqlWorld(tmp_path, *SQL_ENTRIES)
    turns = in_turn(says(request_), says(get("/me", account="nurse_north")), says(finish()))
    _, told = drive(world, "SQLI-01", turns)
    assert "only code sends database tests" in told[0] and "Status 200" in told[1]
    assert set(world.clinic.arrived) == {"POST /login", "GET /me"}


def test_a_value_that_finds_something_gives_the_plainest_proof(tmp_path: Path) -> None:
    """With a real clinic code, one added condition is enough, and no added row is needed."""
    world = SqlWorld(tmp_path, "SQLI-02")
    code = str(next(iter(world.clinic.tables["clinics"].values()))["code"])
    case = "SQLI-02.2"
    result, told = drive(world, "SQLI-02", in_turn(
        says(LIST), says(check(case, value="x' OR 1=1")), says(check(case, value=code)),
        says(finish()),
    ))  # fmt: skip
    assert _case(told[0], "/clinics/exists") == case
    assert "must be a plain word" in told[1] and "flaw. the reply follows" in told[2]
    assert world.found(result) == {("SQLI-02", "GET /clinics/exists")}
    used = {TEMPLATES.which(value) for _, value in world.clinic.values} - {""}
    # The rest are the more direct tests, which are always tried as well.
    assert used >= {"and-true", "and-false", "and-true-again", "and-escaped"}
    assert not {"row-true-again", "row-escaped"} & used


def _without(world: SqlWorld, path: str, *, whole: bool = False) -> runner.TesterPack:
    """The owner's API document, but it says nothing about one page's inputs."""
    paths = {name: dict(item) for name, item in world.pack.openapi["paths"].items()}
    if whole:
        del paths[path]
    else:
        paths[path]["get"] = {**paths[path]["get"], "parameters": []}
    return world.pack.model_copy(update={"openapi": world.pack.openapi | {"paths": paths}})


@pytest.mark.parametrize("whole", [False, True])
def test_an_input_that_the_ai_noticed_is_tested_too(tmp_path: Path, whole: bool) -> None:
    """If the page itself isn't in the owner's documents, the result stays a claim."""
    world = SqlWorld(tmp_path, "SQLI-01")
    seen = get("/doctors", query={"clinic": "a"}, account="nurse_north")
    turns = [says(LIST), says(seen), says(LIST)]
    turns += [says(check(f"SQLI-01.{n}")) for n in range(1, 5)]
    result, told = drive(world, "SQLI-01", in_turn(*turns, says(finish())),
                         pack=_without(world, "/doctors", whole=whole))  # fmt: skip
    assert "/doctors" not in told[0].partition("Inputs that this test skips")[0]
    assert "GET /doctors query clinic, seen in a request" in told[2]
    [finding] = result.findings
    assert (finding.entry_id, finding.endpoint) == ("SQLI-01", "GET /doctors")
    assert finding.proven is not whole


def test_a_route_can_only_be_placed_in_an_access_test(tmp_path: Path) -> None:
    turns = in_turn(says(place("GET /health", "notes", "read")), says(finish()))
    _, told = drive(SqlWorld(tmp_path), "SQLI-01", turns)
    assert "only for the RBAC tests" in told[0]


def test_a_number_that_is_too_long_for_its_template_ends_the_case_cleanly(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path)
    world.clinic.get_notes = lambda _me, _s, key, _b: {"n": key}  # type: ignore[method-assign]
    turns = in_turn(says(LIST), says(check("SQLI-06.3", value="999999999999")), says(finish()))
    _, told = drive(world, "SQLI-06", turns)
    assert _case(told[0], "/notes/") == "SQLI-06.3"
    assert "inconclusive. these parts aren't allowed in sum" in told[1]
