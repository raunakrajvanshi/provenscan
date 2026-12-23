"""The owner's rules decide what counts as a flaw, so unclear ones are never guessed."""

from typing import Any

import pytest

from practice_app.app.flaws import FlawSet
from practice_app.builder import variants
from provenscan.checks.rbac.table import Access, TableError, load_access

ACCOUNTS: list[dict[str, Any]] = [
    {"alias": "p1", "role": "patient", "clinic": 1, "patient": 1},
    {"alias": "p2", "role": "patient", "clinic": 1, "patient": 2},
    {"alias": "n", "role": "nurse", "clinic": 1},
]


def rule(role: str, resource: str = "notes", *, allow: bool = True, **more: Any) -> dict[str, Any]:  # noqa: ANN401
    return {"role": role, "action": "read", "resource": resource, "allow": allow, **more}


RULES = [rule("patient", scope="own"), rule("nurse", scope="own_clinic")]


def access(*rules: dict[str, Any], **more: Any) -> Access:  # noqa: ANN401
    details: dict[str, Any] = {"permissions": {"rules": rules or RULES}, "accounts": ACCOUNTS,
                               "records": []}  # fmt: skip
    return load_access(**(details | more))


def test_a_clear_rule_gives_a_clear_answer() -> None:
    table = access(*RULES, rule("patient", "audit", allow=False), rule("nurse", "audit"))
    assert (table.decide("patient", "read", "notes").allow, table.roles) == (
        True, ("patient", "nurse"),
    )  # fmt: skip
    assert table.decide("patient", "read", "audit").allow is False


@pytest.mark.parametrize(
    ("extra", "why"),
    [
        ([], "no rule"),
        ([rule("nurse", "audit"), rule("nurse", "audit", allow=False)], "disagree"),
        ([rule("nurse", "audit", scope="own_ward")], "unclear scope 'own_ward'"),
    ],
)
def test_a_missing_or_unclear_rule_is_for_the_owner_to_decide(
    extra: list[dict[str, Any]], why: str
) -> None:
    decision = access(*RULES, *extra).decide("nurse", "read", "audit")
    assert decision.allow is None and why in decision.why


@pytest.mark.parametrize(
    ("changed", "why"),
    [
        ({"permissions": {}}, "can't be read: rules"),
        ({"permissions": {"rules": []}}, "can't be read"),
        ({"permissions": {"rules": [{"role": "nurse"}]}}, "can't be read"),
        ({"permissions": {"rules": [rule("nurse", allow="perhaps")]}}, "can't be read"),  # type: ignore[arg-type]
        ({"permissions": {"rules": [*RULES, rule("admin")]}}, "no test account for: admin"),
        ({"accounts": [{"alias": "x", "role": "nurse", "password": "p"}]}, "can't be read"),
        ({"accounts": [*ACCOUNTS, ACCOUNTS[0]]}, "same alias"),
        ({"accounts": [ACCOUNTS[0], ACCOUNTS[2] | {"clinic": 1, "patient": 1}]}, "separate"),
        ({"accounts": [{"alias": "p", "role": "patient"}, {"alias": "n", "role": "nurse"}]},
         "separate"),
        ({"records": [{"resource": "notes"}]}, "can't be read"),
    ],
)  # fmt: skip
def test_documents_that_cannot_work_are_refused(changed: dict[str, Any], why: str) -> None:
    with pytest.raises(TableError, match=why):
        access(**changed)


def test_the_practice_app_hands_over_usable_documents() -> None:
    pack = variants.tester_pack(FlawSet(flaws={}, seed=3))
    found = load_access(pack["permissions"], pack["accounts"], pack["records"])
    assert found.roles == ("patient", "nurse", "doctor", "admin")
    assert [account.alias for account in found.accounts if account.spare] == [
        "spare_doctor_north", "spare_doctor_south",
    ]  # fmt: skip
    assert len(found.records) == 16
    assert found.lower_roles("doctor") == ["nurse", "patient"]
    assert found.higher_role("doctor") == "admin" and found.lower_roles("patient") == []
    patients = next(f.resource for f in found.table.private_fields)
    assert len(found.private_from("nurse", patients)) == 2
    assert not found.private_from("doctor", patients)
