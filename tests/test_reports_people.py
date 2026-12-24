"""Accounts, roles, and who may open which report."""

from pathlib import Path

import pytest

from provenscan.reports.people import ReportError
from tests.consent_samples import LEAD, OTHER_LEAD, OWNER
from tests.report_world import DEVELOPER, LEADER, OTHER, PASSWORD, PROJECT, STRANGER, ReportWorld


@pytest.fixture
def world(tmp_path: Path) -> ReportWorld:
    world = ReportWorld(tmp_path)
    world.accounts()
    return world


def test_signing_in(world: ReportWorld) -> None:
    people = world.people
    assert people.sign_in(OWNER, PASSWORD) == OWNER
    assert people.sign_in("  olive   OWNER ", PASSWORD) == OWNER
    for name, password in ((OWNER, PASSWORD + "x"), (OWNER, ""), ("Nobody", PASSWORD), ("", "")):
        assert people.sign_in(name, password) is None


def test_passwords_are_never_kept(world: ReportWorld) -> None:
    kept = (world.folder / "reports.db").read_bytes()
    assert PASSWORD.encode() not in kept and b"salt" in kept
    world.people.set_account("One", PASSWORD, LEAD)
    world.people.set_account("Two", PASSWORD, LEAD)
    one, two = (world.people._account(name) for name in ("One", "Two"))  # pyright: ignore[reportPrivateUsage]
    assert one and two and one["hash"] != two["hash"]


def test_weak_accounts_are_refused(world: ReportWorld) -> None:
    with pytest.raises(ReportError, match="at least 12 characters"):
        world.people.set_account("New", "x" * 11, LEAD)
    for name, by in ((" ", LEAD), ("New", " ")):
        with pytest.raises(ReportError, match="a name is needed"):
            world.people.set_account(name, PASSWORD, by)
    assert not world.people.exists("New")


def test_a_new_password_replaces_the_old_one(world: ReportWorld) -> None:
    world.people.set_account(LEADER, "another long password", LEAD)
    assert world.people.sign_in(LEADER, PASSWORD) is None
    assert world.people.sign_in(LEADER, "another long password")
    assert not world.people.sees_all_totals(LEADER)  # the role is set again each time


def test_a_removed_account_opens_nothing(world: ReportWorld) -> None:
    assert world.people.may_open(OWNER, PROJECT)
    world.people.remove_account(OWNER, LEAD)
    assert world.people.sign_in(OWNER, PASSWORD) is None
    assert not world.people.may_open(OWNER, PROJECT)
    with pytest.raises(ReportError, match="no account"):
        world.people.remove_account(OWNER, LEAD)


@pytest.mark.parametrize(
    ("name", "details", "totals"),
    [
        (OWNER, True, False), (DEVELOPER, True, False), (LEAD, True, True),
        (LEADER, False, True), (STRANGER, False, False), ("Nobody", False, False),
    ],
)  # fmt: skip
def test_who_sees_what(world: ReportWorld, name: str, details: bool, totals: bool) -> None:
    assert world.people.may_open(name, PROJECT) == details
    assert world.people.sees_all_totals(name) == totals
    assert not world.people.may_open(name, "no such project")


def test_a_draft_gives_no_access(world: ReportWorld) -> None:
    """Anyone can write their own name in a draft."""
    world.permission(PROJECT, approve=False, owner=STRANGER)
    world.permission(OTHER, approve=False, owner=STRANGER)
    assert not world.people.may_open(STRANGER, PROJECT)
    assert not world.people.may_open(STRANGER, OTHER)
    assert world.people.may_open(OWNER, PROJECT)
    with pytest.raises(ReportError, match="no approved permission"):
        world.people.set_developer(OTHER, STRANGER, STRANGER)


def test_the_owner_of_the_newest_permission_counts(world: ReportWorld) -> None:
    world.permission(PROJECT, owner="Nina New")
    world.people.set_account("Nina New", PASSWORD, LEAD)
    assert world.people.may_open("Nina New", PROJECT)
    assert not world.people.may_open(OWNER, PROJECT)


def test_a_new_security_lead_counts_at_once(world: ReportWorld) -> None:
    world.people.set_account(OTHER_LEAD, PASSWORD, LEAD)
    assert not world.people.may_open(OTHER_LEAD, PROJECT)
    world.consent.set_policy(LEAD, "a second lead", add_lead=OTHER_LEAD)
    assert world.people.may_open(OTHER_LEAD, PROJECT)


@pytest.mark.parametrize("by", [DEVELOPER, LEADER, STRANGER, ""])
def test_only_the_owner_or_a_lead_names_developers(world: ReportWorld, by: str) -> None:
    with pytest.raises(ReportError, match="only the owner or a security lead"):
        world.people.set_developer(PROJECT, STRANGER, by)
    with pytest.raises(ReportError, match="only the owner or a security lead"):
        world.people.set_developer(PROJECT, DEVELOPER, by, allowed=False)


def test_developers_can_be_named_and_removed(world: ReportWorld) -> None:
    people = world.people
    people.set_developer(PROJECT, STRANGER, LEAD)
    people.set_developer(PROJECT, "otto  OTHER", OWNER)  # the same person
    assert people.developers(PROJECT) == (DEVELOPER, "otto  OTHER")
    assert people.may_open(STRANGER, PROJECT) and people.developers(OTHER) == ()
    people.set_developer(PROJECT, STRANGER, OWNER, allowed=False)
    assert people.developers(PROJECT) == (DEVELOPER,) and not people.may_open(STRANGER, PROJECT)
    with pytest.raises(ReportError, match="a name is needed"):
        people.set_developer(PROJECT, " ", OWNER)


def test_views_are_kept_in_order(world: ReportWorld) -> None:
    world.people.log(OWNER, "view report", PROJECT)
    world.people.log("", "wrong sign-in")
    assert [(one.by, one.action, one.body["project"]) for one in world.people.views()] == [
        (OWNER, "view report", PROJECT), ("nobody", "wrong sign-in", ""),
    ]  # fmt: skip
