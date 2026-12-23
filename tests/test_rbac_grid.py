"""Cases come from the owner's table and the API document, including what no screen shows."""

from functools import cache
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from practice_app.app.flaws import FlawSet
from practice_app.app.naming import Naming
from practice_app.builder import variants
from provenscan.checks.rbac.api import Route, read_api
from provenscan.checks.rbac.grid import AccessCase, Grid, build_grid, number, sort_hidden
from provenscan.checks.rbac.table import Access, TableError, load_access


@cache
def pack(seed: int = 0) -> dict[str, Any]:
    return variants.tester_pack(FlawSet(flaws={}, seed=seed))


def practice(seed: int = 0, **changed: Any) -> tuple[Access, list[Route]]:  # noqa: ANN401
    given = pack(seed) | changed
    access = load_access(given["permissions"], given["accounts"], given["records"])
    return access, read_api(given["openapi"], access)


def grid(seed: int = 0, **changed: Any) -> Grid:  # noqa: ANN401
    return build_grid(*practice(seed, **changed))


def places(cases: tuple[AccessCase, ...], *kinds: str) -> set[tuple[str, str]]:
    return {(case.route.endpoint, case.denied.role) for case in cases if case.kind in kinds}


def test_every_refusal_in_the_table_has_a_case() -> None:
    access, routes = practice()
    refused = {
        (route.endpoint, role)
        for route in routes
        for role in access.roles
        if route.resource and access.decide(role, route.action, route.resource).allow is False
    }
    found = build_grid(access, routes)
    kinds = ("feature", "create", "update", "delete", "grant")
    assert places(found.cases, *kinds) == refused and len(refused) == 23
    assert not found.owner and not found.skipped


def test_all_eight_entries_are_covered_whatever_things_are_called() -> None:
    for seed in range(6):
        names, cases = Naming(seed), grid(seed).cases
        exports = names.path("exports")
        hidden = sort_hidden(cases, {"admin_north": {exports}, "nurse_north": set()})
        assert {case.entry for case in hidden} == {f"RBAC-0{n}" for n in range(1, 9)}, seed
        assert {c.route.path for c in hidden if c.entry == "RBAC-04"} == {exports}


def test_the_same_page_is_never_in_both_entries() -> None:
    cases = [case for case in grid().cases if case.kind == "feature"]
    menus = {case.allowed.alias: {"/audit-log", "/notes"} for case in cases}
    sorted_ = sort_hidden(cases, menus)
    assert len(sorted_) == len(cases)
    assert {c.route.path for c in sorted_ if c.entry == "RBAC-04"} == {
        "/audit-log", "/notes/{item_id}",
    }  # fmt: skip
    everybody = {case.denied.alias: {"/audit-log"} for case in cases} | menus
    assert not [c for c in sort_hidden(cases, everybody) if c.route.path == "/audit-log"
                and c.entry == "RBAC-04"]  # fmt: skip


def test_records_belong_to_the_right_people() -> None:
    for case in grid().cases:
        if case.kind == "record" and case.entry == "RBAC-01":
            assert case.record and case.own and case.denied.clinic == case.allowed.clinic
            assert (case.record.patient, case.own.patient) == (
                case.allowed.patient, case.denied.patient,
            )  # fmt: skip
        if case.entry == "RBAC-06":
            assert case.record and case.denied.role == case.allowed.role
            assert case.record.clinic == case.allowed.clinic != case.denied.clinic
        if case.kind in ("promote", "stale"):
            assert case.denied.spare
        if case.kind == "grant":
            assert case.allowed.spare and case.role == "nurse"


RULE = st.fixed_dictionaries({
    "role": st.sampled_from(["patient", "nurse", "doctor", "admin"]),
    "action": st.sampled_from(["read", "create", "update", "delete"]),
    "resource": st.sampled_from(["notes", "prescriptions", "audit-log", "patients"]),
    "scope": st.sampled_from(["own", "own_clinic", "any", "own_ward"]),
    "allow": st.booleans(),
})  # fmt: skip


@settings(deadline=None)  # the other checks run at the same time
@given(st.lists(RULE, min_size=1, max_size=25))
def test_what_the_table_allows_is_never_a_case(rules: list[dict[str, Any]]) -> None:
    """Design property P1, for any table. Unclear rules never become a case either."""
    try:
        access, routes = practice(permissions={"rules": rules})
    except TableError:
        return
    for case in build_grid(access, routes).cases:
        decision = access.decide(case.denied.role, case.route.action, case.route.resource)
        if case.kind in ("record", "list"):
            assert decision.allow and decision.scope in ("own", "own_clinic")
        elif case.kind in ("feature", "create", "update", "delete"):
            assert decision.allow is False


def test_unclear_rules_go_to_the_owner() -> None:
    rules = [r for r in pack()["permissions"]["rules"]
             if (r["resource"], r["role"]) != ("audit-log", "nurse")]  # fmt: skip
    found = grid(permissions={"rules": rules})
    assert found.owner == ("GET /audit-log: no rule says whether nurse may read audit-log",)
    assert ("GET /audit-log", "nurse") not in places(found.cases, "feature")


def test_what_code_cannot_test_is_said() -> None:
    accounts = [a | {"spare": False} for a in pack()["accounts"]]
    found = grid(records=[], accounts=accounts)
    assert not {c.kind for c in found.cases} & {"record", "list", "promote", "grant", "stale"}
    text = "\n".join(found.skipped)
    for part in ("GET /notes/{item_id}: the owner named no test record", "needs a spare account"):
        assert part in text


def test_routes_are_placed_by_their_tag_or_their_path() -> None:
    access, routes = practice()
    by = {route.endpoint: route for route in routes}
    assert by["PUT /users/{item_id}/role"].action == "update_role"
    assert by["PUT /users/{item_id}/role"].body == {"role": "string"}
    assert by["PATCH /me"].body == {"name": "string", "label": "string"}
    assert by["GET /directory"].query == {"q": "string"}
    assert not by["GET /appointments"].query  # `sort` isn't required
    assert not by["POST /auth/login"].resource
    paths: dict[str, Any] = {
        "/v1/NOTES/{id}": {"get": {}, "parameters": []},
        "/v1/other": {"get": {"tags": [1]}},
    }
    [placed, other] = read_api({"paths": paths}, access)
    assert (placed.resource, placed.action, placed.is_item) == ("notes", "read", True)
    assert other.resource == ""


def test_case_ids_count_within_their_entry() -> None:
    ids = [case.id for case in number(grid().cases)]
    assert len(set(ids)) == len(ids) and "RBAC-01.1" in ids and "RBAC-08.1" in ids
