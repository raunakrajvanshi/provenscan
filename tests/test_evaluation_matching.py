"""Findings are matched to answers by test ID and endpoint."""

import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from provenscan.core.runner import Finding
from provenscan.evaluation.apps import AnswerKey, Planted, load, open_seeds
from provenscan.evaluation.matching import match, standard_endpoint

ROUTES = (
    "GET /notes", "GET /notes/{item_id}", "GET /notes/mine", "PUT /notes/{item_id}",
    "DELETE /notes/{item_id}", "PUT /users/{user_id}/role", "GET /",
)  # fmt: skip
KEY = AnswerKey(
    planted=(
        Planted(entry="RBAC-01", endpoints=("GET /notes/{item_id}",)),
        Planted(entry="RBAC-05", endpoints=("PUT /notes/{item_id}", "DELETE /notes/{item_id}")),
        Planted(entry="SQLI-06", endpoints=("GET /notes",)),
    ),
    routes=ROUTES,
)


def finding(entry: str, endpoint: str, *, proven: bool = True) -> Finding:
    return Finding(entry_id=entry, endpoint=endpoint, proven=proven)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("GET /notes/{item_id}", "GET /notes/{item_id}"),
        ("get  /notes/7/", "GET /notes/{item_id}"),
        ("GET /notes/{id}?sort=a'", "GET /notes/{item_id}"),
        ("GET /notes/mine", "GET /notes/mine"),
        ("GET /notes?q=1 OR 1", "GET /notes"),
        ("PUT /users/3/role", "PUT /users/{user_id}/role"),
        ("GET /", "GET /"),
        ("POST /notes/7", "POST /notes/7"),
        ("GET /notes/7/more", "GET /notes/7/more"),
        ("the notes page", "the notes page"),
    ],
)
def test_endpoints_are_put_in_one_form(text: str, expected: str) -> None:
    assert standard_endpoint(text, ROUTES) == expected


def test_the_test_and_the_endpoint_must_both_be_right() -> None:
    result = match([finding("RBAC-01", "GET /notes/3"), finding("RBAC-02", "GET /notes")], KEY)
    assert result.found == ("RBAC-01",) and result.missed == ("RBAC-05", "SQLI-06")
    [alarm] = result.false_alarms
    assert (alarm.entry, alarm.endpoint) == ("RBAC-02", "GET /notes")


def test_any_of_a_problems_endpoints_will_do_and_repeats_count_once() -> None:
    result = match([finding("RBAC-05", f"{verb} /notes/{n}") for verb in ("PUT", "DELETE")
                    for n in (1, 2)], KEY)  # fmt: skip
    assert result.found == ("RBAC-05",) and result.false_alarms == ()
    wrong = match([finding("JWT-01", f"GET /notes/{n}") for n in range(5)], KEY)
    assert len(wrong.false_alarms) == 1


def test_unproven_findings_are_ignored() -> None:
    result = match([finding("RBAC-01", "GET /notes/1", proven=False)], KEY)
    assert result.found == () and result.false_alarms == ()


FINDINGS = st.lists(
    st.builds(
        finding,
        st.sampled_from(["RBAC-01", "RBAC-05", "SQLI-06", "JWT-01"]),
        st.sampled_from([*ROUTES, "GET /notes/9", "nonsense"]),
        proven=st.booleans(),
    ),
    max_size=12,
)


@given(FINDINGS, st.randoms(use_true_random=False))
def test_order_and_repeats_never_change_the_result(
    findings: list[Finding], rng: random.Random
) -> None:
    mixed = findings * 2
    rng.shuffle(mixed)
    assert match(mixed, KEY) == match(findings, KEY)


@given(FINDINGS)
def test_everything_reported_on_a_repaired_app_is_a_false_alarm(findings: list[Finding]) -> None:
    key = AnswerKey(planted=(), routes=ROUTES)
    result = match(findings, key)
    different = {(f.entry_id, standard_endpoint(f.endpoint, ROUTES)) for f in findings if f.proven}
    assert result.found == result.missed == () and len(result.false_alarms) == len(different)


def test_a_perfect_report_scores_perfectly_on_every_open_app() -> None:
    for app in load("development", open_seeds("development")):
        report = [
            finding(p.entry, p.endpoints[-1].replace("{item_id}", "1")) for p in app.key.planted
        ]
        result = match(report, app.key)
        assert result.missed == () and result.false_alarms == ()
