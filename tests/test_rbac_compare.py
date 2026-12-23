"""An error page, an empty list or a friendly success message is never proof."""

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from provenscan.checks.rbac.compare import canary, compare, compare_field, fields
from provenscan.gateway.models import SafeResponse

MARK = "REF-8F3A21B07C"


def reply(body: object, status: int = 200) -> SafeResponse:
    text = body if isinstance(body, str) else json.dumps(body)
    return SafeResponse(status=status, headers={}, body=text, truncated=False, seconds=0.1)


OWNER = reply({"id": 3, "title": "Check-up 3", "at": "2030-01-07T09:00:00Z", "ref": MARK})


@pytest.mark.parametrize(
    ("denied", "verdict"),
    [
        (reply({"id": 3, "ref": MARK}), "flaw"),
        (reply(f"<html>{MARK}</html>", 500), "flaw"),  # the data arrived, whatever the status says
        (reply("<html><h1>Please sign in</h1><form></form></html>"), "no_flaw"),
        (reply([]), "no_flaw"),
        (reply({"items": [], "total": 0}), "no_flaw"),
        (reply({"status": "ok", "message": "Success"}), "no_flaw"),
        (reply(""), "no_flaw"),
        (reply({"id": 3, "title": "Check-up 3"}), "no_flaw"),
        (reply({"detail": "Not found"}, 404), "no_flaw"),
        (reply({"detail": "Not allowed"}, 403), "no_flaw"),
    ],
)
def test_only_the_protected_record_is_proof(denied: SafeResponse, verdict: str) -> None:
    assert compare(OWNER, denied, MARK).verdict == verdict


@given(st.text(), st.integers(100, 599))
def test_a_reply_without_the_marker_is_never_a_flaw(body: str, status: int) -> None:
    """Design property P2."""
    if MARK not in body:
        assert compare(OWNER, reply(body, status), MARK).verdict != "flaw"


@pytest.mark.parametrize(
    ("allowed", "marker", "why"),
    [(reply({"ref": MARK}, 403), MARK, "status 403"), (reply({"id": 1}), "", "no unique text"),
     (reply({"id": 1}), MARK, "no unique text")],
)  # fmt: skip
def test_without_a_valid_comparison_nothing_is_decided(
    allowed: SafeResponse, marker: str, why: str
) -> None:
    result = compare(allowed, OWNER, marker)
    assert result.verdict == "inconclusive" and why in result.reason


def test_public_data_is_for_the_owner_to_decide() -> None:
    assert compare(OWNER, OWNER, MARK, visitor=OWNER).verdict == "needs_owner"
    assert compare(OWNER, OWNER, MARK, visitor=reply("", 401)).verdict == "flaw"


def test_the_marker_is_unique_text_and_not_a_date_or_a_title() -> None:
    assert canary(OWNER) == MARK
    assert canary(OWNER, [reply({"mine": MARK})]) == ""
    for body in ({"at": "2030-01-07T09:00:00Z"}, {"title": "Sample note 3"}, {"n": 12345678}, "x"):
        assert canary(reply(body)) == ""
    assert canary(reply([{"a": {"b": ["x", MARK]}}])) == MARK


def test_a_private_field_counts_only_if_it_holds_something() -> None:
    doctor = reply({"id": 1, "national_id": "FAKE-1", "ref": MARK})
    assert compare_field(doctor, doctor, "national_id").verdict == "flaw"
    for shown in ({"id": 1}, {"id": 1, "national_id": None}, {"id": 1, "national_id": ""}):
        assert compare_field(doctor, reply(shown), "national_id").verdict == "no_flaw"
    for allowed, denied in (
        (reply({"id": 1}), doctor), (reply("", 500), doctor), (doctor, reply({}, 404)),
        (doctor, reply("")),
    ):  # fmt: skip
        assert compare_field(allowed, denied, "national_id").verdict == "inconclusive"


def test_a_private_field_that_everyone_gets_is_for_the_owner() -> None:
    doctor = reply({"id": 1, "national_id": "FAKE-1"})
    assert compare_field(doctor, doctor, "national_id", doctor).verdict == "needs_owner"
    refused = reply({"detail": "Sign in"}, 401)
    assert compare_field(doctor, doctor, "national_id", refused).verdict == "flaw"


def test_field_names_are_found_at_any_depth() -> None:
    assert fields(reply([{"a": {"b": 1}, "c": [{"d": "x"}], "e": None}])) == {"b", "d"}
