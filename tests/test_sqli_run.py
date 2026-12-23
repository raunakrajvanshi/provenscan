"""The database tests against a stand-in with a real SQL engine, behind the real gateway."""

import re
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from practice_app.app import seed
from practice_app.app.naming import Naming
from provenscan.checks.sqli.templates import is_sample
from provenscan.cli import main
from provenscan.core import session
from tests import library_world
from tests.clinic_world import Refused
from tests.library_world import TEMPLATES
from tests.sql_world import SQL_ENTRIES, SqlWorld


def place(entry: str, number: int = 0) -> tuple[str, str]:
    """Where each loophole is, by its name in this copy of the clinic."""
    path = Naming(number).path
    return entry, {
        "SQLI-01": f"GET {path('doctors')}", "SQLI-02": f"GET {path('clinics')}/exists",
        "SQLI-03": f"GET {path('availability')}", "SQLI-04": f"GET {path('directory')}",
        "SQLI-05": "POST /auth/staff-login", "SQLI-06": f"GET {path('appointments')}",
        "SQLI-07": f"GET {path('me')}/colleagues",
    }[entry]  # fmt: skip


def state(world: SqlWorld) -> str:
    return repr(world.clinic.tables)


# Finding


@pytest.mark.parametrize("entry", SQL_ENTRIES)
def test_each_loophole_is_found_once_and_only_where_it_is(tmp_path: Path, entry: str) -> None:
    world = SqlWorld(tmp_path, entry)
    before = state(world)
    result = world.go()
    assert world.found(result) == {place(entry)}
    assert state(world) == before and not result.leftovers


@pytest.mark.parametrize(
    "how", [{}, {"noisy": True}, {"slow": 0.3}, {"number": 7}], ids=["plain", "noisy", "slow", "7"]
)
def test_all_loopholes_together_are_told_apart(tmp_path: Path, how: dict[str, Any]) -> None:
    world = SqlWorld(tmp_path, *SQL_ENTRIES, **how)
    before = state(world)
    result = world.go()
    assert world.found(result) == {place(entry, how.get("number", 0)) for entry in SQL_ENTRIES}
    assert state(world) == before and not result.leftovers


@pytest.mark.parametrize(
    "how",
    [{}, {"noisy": True}, {"slow": 1.0}, {"noisy": True, "slow": 1.5}],
    ids=["plain", "noisy", "slow", "noisy-slow"],
)
def test_a_repaired_product_has_no_finding(tmp_path: Path, how: dict[str, Any]) -> None:
    """Design properties P2 and P3, with everything else real."""
    world = SqlWorld(tmp_path, **how)
    before = state(world)
    result = world.go()
    assert not result.findings and not result.leftovers and state(world) == before
    assert {job.status for job in result.jobs} == {"completed"}


def test_a_flaw_is_filed_under_its_most_direct_test(tmp_path: Path) -> None:
    """The search page also answers yes or no, but it shows whole rows."""
    world = SqlWorld(tmp_path, "SQLI-04")
    world.go("SQLI-02")
    [finding] = [f for f in world.ledger().candidates(world.live.run) if f.proven]
    assert finding.entry_id == "SQLI-04" and "shows it directly" in finding.claim
    assert finding.evidence_ids and finding.control_evidence_ids


def test_an_error_page_without_a_database_error_is_only_a_lead(tmp_path: Path) -> None:
    """The search page refuses a broken command politely. Another test has to prove it."""
    world = SqlWorld(tmp_path, "SQLI-04")
    assert not world.go("SQLI-01").findings
    [reason] = [c["reason"] for c in world.ledger().checks(world.live.run)
                if c["what"].startswith("GET /directory ")]  # fmt: skip
    assert "only a lead" in reason


# Pages that only look flawed


Page = Callable[[str], Any]


def _pages(world: SqlWorld, page: str, name: str, answer: Page) -> None:
    """Let `answer` decide what a page shows for the value of its input."""

    def shown(*_: Any) -> Any:  # noqa: ANN401
        return answer(world.clinic.value(page, "", name))

    setattr(world.clinic, f"get_{page}", shown)


def test_a_filter_that_refuses_some_texts_is_not_a_flaw(tmp_path: Path) -> None:
    """Many products sit behind a firewall that knows the best known test values."""
    world = SqlWorld(tmp_path)
    original = world.clinic.answer

    def filtered(*given: Any) -> tuple[int, Any]:  # noqa: ANN401
        if any(re.search(r"\b(\d)'?='?\1", value) for _, value in world.clinic.query):
            return 403, {"detail": "Blocked"}
        return original(*given)

    world.clinic.answer = filtered  # type: ignore[method-assign]
    assert not world.go("SQLI-02", "SQLI-04", "SQLI-06").findings


def test_a_page_that_repeats_single_words_is_not_a_flaw(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path)
    _pages(world, "directory", "q", lambda q: [{"word": w} for w in re.findall(r"[\w-]+", q)])
    assert not world.go("SQLI-02", "SQLI-04").findings
    checks = [c for c in world.ledger().checks(world.live.run) if c["entry_id"] == "SQLI-04"]
    [reason] = [c["reason"] for c in checks if c["what"].startswith("GET /directory")]
    assert "repeats any text" in reason


@pytest.mark.parametrize(
    "usual", [("id", "1=2"), ("id", "1=1", "1<2")], ids=["true-is-odd", "false-is-unknown"]
)
def test_an_order_that_changes_for_another_reason_is_not_a_flaw(
    tmp_path: Path, usual: tuple[str, ...]
) -> None:
    world = SqlWorld(tmp_path)

    def rows(sort: str) -> list[int]:
        known = sort == "id" or any(text in sort for text in usual[1:])
        return [1, 2, 3] if known else [3, 2, 1]

    original = world.clinic.get_appointments
    world.clinic.get_appointments = lambda me, s, key, body: (  # type: ignore[method-assign]
        original(me, s, key, body) if key else rows(world.clinic.value("appointments", "", "sort"))
    )
    assert not world.go("SQLI-06").findings


def _numbers(world: SqlWorld, read: Callable[[str], str]) -> None:
    """Appointments are found by a number that `read` puts into the command."""
    original = world.clinic.get_appointments

    def one(me: Any, s: Any, key: str, body: Any) -> Any:  # noqa: ANN401
        if not key:
            return original(me, s, key, body)
        try:
            rows = world.clinic.run(f"SELECT id, title FROM appointments WHERE id = {read(key)}")
        except sqlite3.Error as error:
            raise Refused(400) from error
        if not rows:
            raise Refused(404)
        return rows[0]

    world.clinic.get_appointments = one  # type: ignore[method-assign]


def test_a_number_that_is_worked_out_is_a_flaw(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path)
    _numbers(world, str)
    assert world.found(world.go("SQLI-06")) == {("SQLI-06", "GET /appointments/{item_id}")}
    assert "sum" in {TEMPLATES.which(command.rpartition("= ")[2])
                     for command in world.clinic.commands}  # fmt: skip


def test_an_order_is_found_even_if_the_column_name_is_part_of_the_rows(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path, "SQLI-06")
    for row in world.clinic.tables["appointments"].values():
        row["title"] = f"Video {row['id']}"  # it has "id" in it, like the usual order
    assert world.found(world.go("SQLI-06")) == {place("SQLI-06")}


def test_a_page_that_falls_back_to_the_usual_number_is_not_a_flaw(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path)
    usual = str(next(r["id"] for r in world.pack.records if r["resource"] == "appointments"))
    _numbers(world, lambda key: key if key.isdigit() else usual)
    assert not world.go("SQLI-06").findings


def _reason(world: SqlWorld, what: str) -> str:
    checks = world.ledger().checks(world.live.run)
    return next(c["reason"] for c in checks if c["what"].startswith(what))


def test_a_form_that_takes_any_password_is_no_proof_of_this_flaw(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path, "SQLI-05")
    original = world.clinic._log_in  # pyright: ignore[reportPrivateUsage]
    world.clinic._log_in = lambda path, body: original(  # pyright: ignore[reportPrivateUsage]
        path, {**body, "password": world.clinic.passwords.get(body["username"], "")}
    )
    assert not world.go("SQLI-05").findings
    assert "any password works" in _reason(world, "POST /auth/staff-login")


def test_a_session_of_somebody_else_is_no_proof(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path)
    original = world.clinic._log_in  # pyright: ignore[reportPrivateUsage]
    name, password = next(iter(world.clinic.passwords.items()))

    def first_user(path: str, body: dict[str, str]) -> tuple[int, Any]:
        odd = "'" in body["username"]
        return original(path, {"username": name, "password": password} if odd else body)

    world.clinic._log_in = first_user  # pyright: ignore[reportPrivateUsage]
    assert not world.go("SQLI-05").findings
    assert "A person should look" in _reason(world, "POST /auth/login")


def test_many_server_errors_from_a_test_do_not_look_like_an_outage(tmp_path: Path) -> None:
    """No added row ever fits this page, and each one is answered with status 500."""
    world = SqlWorld(tmp_path)

    def wide(code: str) -> Any:  # noqa: ANN401
        try:
            return world.clinic.run(f"SELECT 1, 2, 3, 4, 5, 6, 7, 8, 9 FROM clinics"
                                    f" WHERE code = '{code}'")  # fmt: skip
        except sqlite3.Error as error:
            raise Refused(500) from error

    _pages(world, "doctors", "clinic", wide)
    result = world.go("SQLI-02", "SQLI-04")
    assert {job.status for job in result.jobs} == {"completed"}
    assert not [e for e in world.live.log() if e["event"] == "pause"]


# Safety


def test_only_plain_values_and_filled_templates_are_sent(tmp_path: Path) -> None:
    """Design property P1, for what really arrives."""
    world = SqlWorld(tmp_path, *SQL_ENTRIES)
    world.go()
    sent = {value for _, value in world.clinic.values}
    assert all(is_sample(value) or TEMPLATES.which(value) for value in sent if value)
    used = {TEMPLATES.which(value) for value in sent} - {""}
    # These go another way, or need a value that finds something. Other tests show them.
    assert used >= {t.id for t in TEMPLATES.templates} - {
        "and-true-again",
        "and-escaped",
        "sign-in-end",
        "sum",
    }


def test_no_command_of_the_run_changes_data_or_reads_another_table(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path, *SQL_ENTRIES)
    world.go()
    assert len(world.clinic.commands) > 100
    for command in world.clinic.commands:
        plain = re.sub(r"'(?:[^']|'')*'", "''", command)
        assert plain.startswith("SELECT")
        assert not re.search(r"\b(?:insert|update|delete|drop|alter|create)\b|;", plain, re.I)
        added = plain.partition("UNION")[2]
        assert " FROM " not in added.partition("--")[0], command


def test_only_spare_accounts_are_signed_in_or_changed(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path, *SQL_ENTRIES)
    world.go("SQLI-05", "SQLI-07")
    assert world.clinic.changed_themselves
    assert world.clinic.changed_themselves <= _spares(world)
    accounts = {a for c in world.ledger().checks(world.live.run) for a in c["accounts"]}
    assert accounts and all(name.startswith("spare_") for name in accounts)


def _spares(world: SqlWorld) -> set[str]:
    aliases = {a["alias"] for a in world.pack.accounts if a.get("spare")}
    return {a.username for a in seed.accounts(0) if a.alias in aliases}


def test_nothing_changes_and_nobody_signs_in_without_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session, "APPROVAL_SECONDS", 0)
    world = SqlWorld(tmp_path, *SQL_ENTRIES)
    world.approving = False
    before = state(world)
    result = world.go("SQLI-05", "SQLI-07")
    assert not result.findings and state(world) == before and not result.leftovers
    assert not [line for line in world.clinic.arrived if line.startswith(("PATCH", "POST /auth"))]
    verdicts = {*world.verdicts("SQLI-05").values(), *world.verdicts("SQLI-07").values()}
    assert verdicts == {"blocked", "skipped"}


def test_every_session_that_was_opened_is_closed_again(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path, "SQLI-05")
    world.go("SQLI-05")
    arrived = world.clinic.arrived
    # Each of the two forms opens one with the right password, and the flawed one two more.
    assert arrived.count("POST /auth/logout") == 4
    # Only the gateway's own sessions, for ordinary requests, are still open.
    assert len(world.clinic.sessions) == arrived.count("POST /login")


def test_a_session_that_stays_open_is_reported(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path)
    original = world.clinic.answer
    world.clinic.answer = lambda method, path, token, body: (  # type: ignore[method-assign]
        (500, "") if path == "/auth/logout" else original(method, path, token, body)
    )
    left = world.go("SQLI-05").leftovers
    assert left and all("session" in text and "may still be open" in text for text in left)


def test_a_text_that_cannot_be_put_back_is_reported(tmp_path: Path) -> None:
    world, saved = SqlWorld(tmp_path), [0]
    original = world.clinic.patch_me

    def forgetful(*given: Any) -> Any:  # noqa: ANN401
        saved[0] += 1
        if saved[0] > 9:
            raise Refused(409)
        return original(*given)

    world.clinic.patch_me = forgetful  # type: ignore[method-assign]
    left = world.go("SQLI-07").leftovers
    assert left and all("may have changed" in text for text in left)


def test_waits_are_few_and_short(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path, *SQL_ENTRIES)
    world.go("SQLI-03")
    waits = [(page, value) for page, value in world.clinic.values
             if TEMPLATES.which(value) == "pause" and "(0)" not in value]  # fmt: skip
    pages = {page for page, _ in waits}
    assert pages and max(sum(p == page for p, _ in waits) for page in pages) <= 4


def test_a_page_that_does_not_wait_is_asked_only_once(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path)
    world.go("SQLI-03")
    waits = [page for page, value in world.clinic.values
             if TEMPLATES.which(value) == "pause" and "(0)" not in value]  # fmt: skip
    assert waits and len(waits) == len(set(waits))


# Records


def test_every_input_has_a_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Requirement 1.3: tested, skipped or blocked, and why."""
    world = SqlWorld(tmp_path)
    world.go()
    checks = world.ledger().checks(world.live.run)
    listed = {c["what"].removesuffix(" (changes data, so a person must approve)") for c in checks}
    for route, item in world.pack.openapi["paths"].items():
        for method, operation in item.items():
            for one in operation.get("parameters", []):
                assert f"{method.upper()} {route} {one['in']} {one['name']}" in listed
    skipped = {(c["entry_id"], c["what"]): c["reason"] for c in checks if c["verdict"] == "skipped"}
    assert "change data" in skipped["SQLI-01", "PUT /users/{item_id}/role body role"]
    assert "put it back" in skipped["SQLI-07", "PUT /users/{item_id}/role body role"]
    assert not [c for c in checks if c["verdict"] == "skipped" and (c["proven"] or c["accounts"])]
    monkeypatch.setenv("PROVENSCAN_RUNS", str(tmp_path / "data"))
    main(["agent", "jobs", world.live.run])
    shown = capsys.readouterr().out
    assert "SQLI-01  skipped: 'POST /prescriptions body drug'. " in shown


def test_without_approved_templates_no_database_test_runs(tmp_path: Path) -> None:
    world = SqlWorld(tmp_path, *SQL_ENTRIES)
    library = library_world.World(tmp_path, SQL_ENTRIES)
    library.approve(*SQL_ENTRIES, templates=False)
    world.library = library.library
    result = world.go("SQLI-01")
    assert result.jobs[0].status == "blocked" and "SQL-TEMPLATES" in result.jobs[0].reason
    assert not world.clinic.arrived and not result.findings
