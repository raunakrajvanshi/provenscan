"""The checks that change something: RBAC-03, 05 and 08, and writes under RBAC-02."""

from pathlib import Path

import pytest

from practice_app.app import seed
from practice_app.app.naming import Naming
from provenscan.core import session
from tests.clinic_world import ClinicWorld

WRITES = ("RBAC-03", "RBAC-05", "RBAC-08")


def endpoints(entry: str, number: int) -> set[tuple[str, str]]:
    names = Naming(number)
    item = f"{names.path('prescriptions')}/{{item_id}}"
    places = {"RBAC-03": [f"PATCH {names.path('me')}"],
              "RBAC-05": [f"PUT {item}", f"DELETE {item}"],
              "RBAC-08": [f"GET {names.path('roster')}"]}  # fmt: skip
    return {(entry, place) for place in places[entry]}


@pytest.mark.parametrize("entry", WRITES)
@pytest.mark.parametrize("number", [0, 7])
def test_each_loophole_is_found_and_everything_is_put_back(
    tmp_path: Path, entry: str, number: int
) -> None:
    world = ClinicWorld(tmp_path, entry, number=number)
    before = repr(world.clinic.tables)
    result = world.go(*WRITES)
    assert world.found(result) == endpoints(entry, number)
    assert repr(world.clinic.tables) == before and not result.leftovers


def test_a_clean_app_is_clean_and_unchanged(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path)
    before = repr(world.clinic.tables)
    result = world.go(*WRITES)
    assert not result.findings and {job.status for job in result.jobs} == {"completed"}
    assert repr(world.clinic.tables) == before
    assert {check["verdict"] for check in world.ledger().checks(world.live.run)} == {"no_flaw"}


@pytest.mark.parametrize(
    ("flaw", "found"),
    [
        ("POST", ("RBAC-05", "POST /prescriptions")),
        ("GRANT", ("RBAC-02", "PUT /users/{item_id}/role")),
    ],
)
def test_creating_and_changing_roles_without_permission_is_found_too(
    tmp_path: Path, flaw: str, found: tuple[str, str]
) -> None:
    world = ClinicWorld(tmp_path, flaw)
    before = repr(world.clinic.tables)
    result = world.go("RBAC-02", "RBAC-05")
    assert world.found(result) == {found} and repr(world.clinic.tables) == before


def test_only_records_made_for_the_test_and_spare_accounts_are_changed(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path, *WRITES)
    first_new = max(1000, *world.clinic.tables["prescriptions"]) + 1
    aliases = {a["alias"] for a in world.pack.accounts if a.get("spare")}
    spares = {a.username for a in seed.accounts(0) if a.alias in aliases}
    ids = {str(u["id"]) for u in world.clinic.tables["users"].values() if u["username"] in spares}
    world.go(*WRITES, "RBAC-02")
    changes = [line for line in world.clinic.arrived if not line.startswith(("GET", "POST"))]
    kinds = set[str]()
    for line in changes:
        kind, _, key = line.removesuffix("/role").rpartition("/")
        kinds.add(kind)
        if kind.endswith("/prescriptions"):
            assert int(key) >= first_new
        elif kind == "PUT /users":
            assert key in ids
        else:
            assert line == "PATCH /me"
    assert len(kinds) == 4 and world.clinic.changed_themselves <= spares


def test_nothing_changes_without_a_persons_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session, "APPROVAL_SECONDS", 0)  # don't wait for a person who won't come
    world = ClinicWorld(tmp_path, *WRITES)
    world.approving = False
    before = repr(world.clinic.tables)
    result = world.go(*WRITES)
    assert not result.findings and repr(world.clinic.tables) == before
    assert {line for line in world.clinic.arrived if not line.startswith("GET")} == {"POST /login"}
    assert {job.status for job in result.jobs} == {"failed"}
    assert all("nobody has approved" in job.reason for job in result.jobs)
    assert not result.leftovers  # nothing was sent, so nothing can be left


def test_an_update_that_never_works_proves_nothing(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path, "RBAC-05")
    world.clinic.broken = {"PUT /prescriptions", "PATCH"}
    result = world.go("RBAC-03", "RBAC-05")
    assert {f.endpoint for f in result.findings} == {"DELETE /prescriptions/{item_id}"}
    assert set(world.verdicts("RBAC-03").values()) == {"inconclusive"}
    changing = {v for k, v in world.verdicts("RBAC-05").items() if k.startswith("PUT")}
    assert changing == {"inconclusive"}


def test_the_old_session_must_really_be_the_old_one(tmp_path: Path) -> None:
    """If it ran out in between, a refusal says nothing about old sessions."""
    world = ClinicWorld(tmp_path, "RBAC-08")
    original = world.clinic.put_users

    def slowly(*given: object) -> None:
        world.live.wait(301)  # longer than the gateway keeps a session
        original(*given)  # type: ignore[arg-type]

    world.clinic.put_users = slowly  # type: ignore[method-assign]
    result = world.go("RBAC-08")
    assert not result.findings and "the old session had ended" in result.jobs[0].reason


def test_a_page_that_the_new_role_may_open_anyway_says_nothing_about_sessions(
    tmp_path: Path,
) -> None:
    """That's another loophole, and this test must not claim it."""
    world = ClinicWorld(tmp_path)
    world.clinic.get_roster = lambda me, *_: world.clinic.of_clinic(  # type: ignore[method-assign]
        "users", me, "id", "reference"
    )
    result = world.go("RBAC-08")
    assert not result.findings and "a new sign-in as" in result.jobs[0].reason


def test_a_role_that_was_not_removed_proves_nothing(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path, "RBAC-08")
    world.clinic.put_users = lambda *_: None  # type: ignore[method-assign]
    result = world.go("RBAC-08")
    assert not result.findings and "couldn't change the role" in result.jobs[0].reason


def test_a_delay_that_the_owner_promised_is_waited_for(tmp_path: Path) -> None:
    waits: dict[int, list[float]] = {}
    for seconds in (0, 45):
        world = ClinicWorld(tmp_path / str(seconds))
        rules = world.pack.permissions | {"role_change_seconds": seconds}
        waits[seconds] = world.waits
        world.go("RBAC-08", pack=world.pack.model_copy(update={"permissions": rules}))
    assert 45 in waits[45] and 45 not in waits[0]


def test_a_promised_delay_that_is_too_long_is_refused(tmp_path: Path) -> None:
    world = ClinicWorld(tmp_path)
    rules = world.pack.permissions | {"role_change_seconds": 121}
    pack = world.pack.model_copy(update={"permissions": rules})
    assert world.go("RBAC-08", pack=pack).jobs[0].status == "blocked"
