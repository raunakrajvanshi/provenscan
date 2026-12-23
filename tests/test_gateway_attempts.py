"""Trying a sign-in form: the gateway fills in the secrets, and a person approves each attempt."""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from provenscan.gateway.models import GatewayResult, Limits
from provenscan.gateway.scope import Address
from provenscan.gateway.sender import Reply
from tests.consent_samples import OWNER
from tests.gateway_world import PASSWORD, Live

SECRET = "opaque-session-of-the-nurse-77"
RIGHT: dict[str, Any] = {"account": "nurse", "password": "right"}
WRONG: dict[str, Any] = {"account": "nurse", "password": "wrong"}


class Forms:
    """A sign-in form that accepts the right password, or anything if the name has an ending."""

    def __init__(self, folder: Path) -> None:
        self.bodies: list[dict[str, str]] = []
        self.tokens: list[str] = []
        self.live = Live(folder, 8080, sender=self._answer)

    def _answer(
        self, address: Address, _ip: str, _method: str, headers: Mapping[str, str],
        body: bytes | None, _limits: Limits,
    ) -> Reply:  # fmt: skip
        if address.path == "/moved":
            return Reply(302, 0.01, {"location": "http://other/"}, b"")
        if address.path != "/staff":
            self.tokens.append({k.lower(): v for k, v in headers.items()}.get("authorization", ""))
            return Reply(200, 0.01, {}, f"a page, {self.tokens[-1][7:]}".encode())
        self.bodies.append(sent := json.loads(body or b"{}"))
        if PASSWORD in sent.values() or any("' --" in value for value in sent.values()):
            return Reply(200, 0.01, {}, json.dumps({"access_token": SECRET}).encode())
        return Reply(401, 0.01, {}, b'{"detail": "no"}')

    def attempt(self, *, approve: bool = True, **attempt: Any) -> GatewayResult:  # noqa: ANN401
        result = self.live.ask("/staff", "POST", attempt=attempt)
        if approve and result.hold_id:
            self.live.control.decide(result.hold_id, OWNER, approve=True)
            result = self.live.ask("/staff", "POST", attempt=attempt)
        return result


@pytest.fixture
def forms(tmp_path: Path) -> Forms:
    return Forms(tmp_path)


def test_the_gateway_fills_in_the_name_and_the_password(forms: Forms) -> None:
    assert forms.attempt(**RIGHT).session
    assert forms.bodies == [{"username": "nurse.1", "password": PASSWORD}]
    named: dict[str, Any] = WRONG | {
        "ending": "' -- ",
        "username_field": "email",
        "password_field": "code",
    }
    forms.attempt(**named)
    last = forms.bodies[-1]
    assert last["email"] == "nurse.1' -- " and set(last) == {"email", "code"}
    assert last["code"].startswith("wrong-") and last["code"] != PASSWORD


def test_every_wrong_password_is_a_new_one(forms: Forms) -> None:
    for _ in range(3):
        assert not forms.attempt(**WRONG).session
    assert len({body["password"] for body in forms.bodies}) == 3


def test_a_person_approves_every_single_attempt(forms: Forms) -> None:
    held = forms.attempt(approve=False, **RIGHT)
    assert held.decision == "held" and not forms.bodies
    forms.attempt(**RIGHT)
    assert forms.attempt(approve=False, **RIGHT).decision == "held" and len(forms.bodies) == 1
    [waiting] = forms.live.control.waiting()
    assert waiting.shown["attempt"] == RIGHT | {
        "ending": "", "username_field": "username", "password_field": "password",
    }  # fmt: skip


def test_an_opened_session_is_used_by_its_name(forms: Forms) -> None:
    name = forms.attempt(**RIGHT).session
    result = forms.live.ask("/me", session=name)
    assert result.decision == "allowed" and result.session == name
    assert forms.tokens == [f"Bearer {SECRET}"]


def test_a_session_of_another_run_or_an_invented_one_is_refused(forms: Forms) -> None:
    name = forms.attempt(**RIGHT).session
    assert forms.live.ask("/me", session="S-made-up").rule == "account"
    live = forms.live
    live.run = live.control.start_run(live.consent_id, OWNER, Limits(per_second=10)).id
    assert live.ask("/me", session=name).rule == "account" and not forms.tokens


def test_no_secret_is_shown_or_logged(forms: Forms, tmp_path: Path) -> None:
    results = [forms.attempt(**RIGHT), forms.attempt(**WRONG)]
    results.append(forms.live.ask("/me", session=results[0].session))
    wrong = forms.bodies[-1]["password"]
    shown = repr(results) + json.dumps(forms.live.log())
    with forms.live.records.open() as db:
        shown += repr([db.evidence(r.evidence_id) for r in results if r.evidence_id])
    assert not [text for text in (PASSWORD, SECRET, wrong) if text in shown]


@pytest.mark.parametrize(
    "more",
    [
        {"attempt": RIGHT, "as_account": "nurse"},
        {"attempt": RIGHT, "session": "S-1"},
        {"attempt": RIGHT, "body": "{}"},
        {"attempt": RIGHT, "method": "GET"},
        {"attempt": RIGHT | {"password": "guess-1"}},
        {"attempt": RIGHT | {"username": "admin"}},
        {"attempt": RIGHT | {"ending": "x" * 101}},
        {"session": "S-1", "as_account": "nurse"},
        {"session": "S-1", "new_session": True},
    ],
)
def test_unclear_requests_are_refused(forms: Forms, more: dict[str, Any]) -> None:
    assert forms.live.ask("/staff", **({"method": "POST"} | more)).rule == "malformed"
    assert not forms.bodies


def test_only_known_accounts_can_be_tried(forms: Forms) -> None:
    assert forms.attempt(account="admin", password="right").rule == "account"
    refused = forms.live.ask("/staff", "POST", attempt=RIGHT, headers={"Authorization": "x"})
    assert refused.rule == "headers" and not forms.bodies


def test_an_ending_is_checked_like_any_other_text(forms: Forms) -> None:
    slow = forms.attempt(**WRONG, ending="' AND pg_sleep(9) --")
    assert slow.rule == "limits" and not forms.bodies
    held = forms.attempt(approve=False, **WRONG, ending="'; DROP TABLE users --")
    assert held.decision == "held"


def test_a_session_never_follows_a_redirect_to_another_place(forms: Forms) -> None:
    name = forms.attempt(**RIGHT).session
    result = forms.live.ask("/moved", session=name)
    assert result.decision == "blocked" and SECRET not in repr(result)
