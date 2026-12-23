import json
import sqlite3
from collections.abc import Generator, Mapping
from functools import partial
from pathlib import Path

import pytest

from provenscan.gateway.scope import Address
from provenscan.gateway.sender import Reply, Sender
from tests.consent_samples import OWNER
from tests.gateway_world import PASSWORD, TOKEN, Live
from tests.web import Site, site


@pytest.fixture
def target() -> Generator[Site]:
    with site() as running:
        running.pages["/login"] = (200, {}, json.dumps({"access_token": TOKEN}).encode())
        yield running


@pytest.fixture
def live(tmp_path: Path, target: Site) -> Live:
    return Live(tmp_path, target.port)


def scripted(replies: list[Reply]) -> Sender:
    def answer(*_: object) -> Reply:
        return replies.pop(0)

    return answer


def test_an_approved_request_gets_a_reply_and_evidence(live: Live, target: Site) -> None:
    result = live.ask("/notes/7?q=%27")
    assert result.decision == "allowed" and result.response and result.response.body == "ok"
    assert target.paths == ["GET /notes/7?q=%27"]
    with live.records.open() as db:
        evidence = db.evidence(result.evidence_id or "")
    assert evidence and evidence["response"]["status"] == 200


def test_the_gateway_signs_in_and_hides_the_password_and_token(live: Live, target: Site) -> None:
    target.pages["/me"] = (
        200,
        {},
        f'{{"t": "{TOKEN}", "p": "{PASSWORD}", "name": "Ann"}}'.encode(),
    )
    first, second = live.ask("/me", as_account="nurse"), live.ask("/me", as_account="nurse")
    assert target.paths == ["POST /login", "GET /me", "GET /me"]  # one sign-in, then reuse
    assert json.loads(target.arrived[0][3]) == {"username": "nurse.1", "password": PASSWORD}
    assert target.arrived[1][2]["Authorization"] == f"Bearer {TOKEN}"
    for result in (first, second):
        shown = result.model_dump_json()
        assert "Ann" in shown and TOKEN not in shown and "Lab-12" not in shown


def test_a_rejected_session_is_replaced_on_the_next_request(live: Live, target: Site) -> None:
    target.pages["/me"] = (401, {}, b"")
    live.ask("/me", as_account="nurse")
    live.ask("/me", as_account="nurse")
    assert target.paths == ["POST /login", "GET /me"] * 2


def test_a_fresh_sign_in_leaves_the_kept_session_alone(live: Live, target: Site) -> None:
    """A check for old sessions needs both, and must be able to tell them apart."""
    tokens = iter(["opaque-session-1", "opaque-session-2", "opaque-session-3"])
    replies = {"/login": lambda: json.dumps({"access_token": next(tokens)}).encode()}

    def answer(
        address: Address, _ip: str, _m: str, headers: Mapping[str, str], *_: object
    ) -> Reply:
        if address.path in replies:
            return Reply(200, 0.01, {}, replies[address.path]())
        used.append(headers["Authorization"])
        return Reply(401 if address.path == "/no" else 200, 0.01, {}, b"ok")

    used: list[str] = []
    live.gateway._sender = answer  # type: ignore[assignment, attr-defined]
    ask = partial(live.ask, "/me", as_account="nurse")
    names = [ask().session, ask(new_session=True).session, ask().session]
    assert names[0] and names[0] == names[2] != names[1]
    live.ask("/no", as_account="nurse", new_session=True)  # its 401 says nothing about the kept one
    assert ask().session == names[0]
    assert [text.removeprefix("Bearer opaque-session-") for text in used] == list("12131")
    assert "opaque-session" not in json.dumps([live.log(), names])


def test_a_signed_out_request_has_no_session(live: Live, target: Site) -> None:
    assert live.ask("/me").session is None


def test_accounts_are_not_used_for_requests_that_would_be_refused(live: Live, target: Site) -> None:
    assert live.ask("/private", as_account="nurse").rule == "scope"
    assert live.ask("/notes", "DELETE", as_account="nurse").decision == "held"
    assert live.ask("/me", as_account="nobody").rule == "account"
    both = live.ask("/me", as_account="nurse", headers={"authorization": "Bearer x"})
    assert both.rule == "headers"
    assert target.arrived == []


def test_a_change_waits_for_a_person_then_goes_once(live: Live, target: Site) -> None:
    held = live.ask("/notes/7", "DELETE")
    assert held.decision == "held" and target.arrived == []
    live.control.decide(held.hold_id or "", OWNER, approve=True)
    assert live.ask("/notes/8", "DELETE").decision == "held"
    assert live.ask("/notes/7", "DELETE").decision == "allowed"
    assert live.ask("/notes/7", "DELETE").decision == "held"
    assert target.paths == ["DELETE /notes/7"]


def test_every_redirect_is_checked_again(live: Live, target: Site) -> None:
    with site() as other:
        target.pages["/ok"] = (302, {"Location": "/end"}, b"")
        target.pages["/away"] = (302, {"Location": f"http://app:{other.port}/"}, b"")
        target.pages["/hidden"] = (302, {"Location": "/private/1"}, b"")
        target.pages["/loop"] = (302, {"Location": "/loop"}, b"")
        target.pages["/post"] = (307, {"Location": "/other"}, b"")
        good = live.ask("/ok")
        assert good.decision == "allowed" and good.response and good.response.status == 200
        for path in ("/away", "/hidden", "/loop"):
            result = live.ask(path)
            assert result.decision == "blocked" and result.rule == "scope"
            assert result.response and result.response.status == 302
        held = live.ask("/post", "POST")
        live.control.decide(held.hold_id or "", OWNER, approve=True)
        assert live.ask("/post", "POST").decision == "held"  # approval was for /post, not /other
        assert other.arrived == []
    assert "GET /private/1" not in target.paths and "POST /other" not in target.paths


def test_credentials_do_not_follow_a_redirect_elsewhere(tmp_path: Path, target: Site) -> None:
    with site() as second:
        places = [
            {"scheme": "http", "host": "app", "port": p, "path_prefix": "/", "environment": "test"}
            for p in (target.port, second.port)
        ]
        live = Live(tmp_path, target.port, targets=places)
        target.pages["/go"] = (302, {"Location": f"http://app:{second.port}/x"}, b"")
        assert live.ask("/go", as_account="nurse").decision == "allowed"
        live.ask("/go", headers={"Authorization": "Bearer abc", "Cookie": "a=b", "X-Kept": "1"})
        for _, _, headers, _ in second.arrived:
            assert not {"Authorization", "Cookie"} & headers.keys()
        assert second.arrived[1][2]["X-Kept"] == "1"


def test_a_stop_blocks_everything_after_it(live: Live, target: Site) -> None:
    other = live.control.start_run(live.consent_id, OWNER).id
    assert live.ask().decision == "allowed"
    assert live.control.stop("Anyone", "looks wrong", live.run) == [live.run]
    assert live.ask().rule == "stop"
    assert live.ask(run_id=other).decision == "allowed"
    assert live.control.stop("Anyone", "stop it all") == [other]
    assert live.ask(run_id=other).rule == "stop"
    entries = live.log()
    stopped = next(e["seq"] for e in entries if e["event"] == "stop" and e["run"] == live.run)
    allowed = [e["seq"] for e in entries if e.get("decision") == "allowed" and e["run"] == live.run]
    assert allowed and max(allowed) < stopped
    assert len(target.arrived) == 2


def test_a_stop_during_the_decision_still_wins(live: Live, target: Site) -> None:
    """The stop arrives after the first look at the run, while the address is being looked up."""

    def slow_lookup(host: str, port: int) -> list[str]:
        live.control.stop("Anyone", "now")
        return live.resolve(host, port)

    live.gateway._resolve = slow_lookup  # pyright: ignore[reportPrivateUsage]
    assert live.ask().rule == "stop" and target.arrived == []


def test_the_end_of_consent_blocks_the_next_request(live: Live, target: Site) -> None:
    live.consent.withdraw(live.consent_id, OWNER, "changed my mind")
    assert live.ask().rule == "consent" and target.arrived == []


@pytest.mark.parametrize("broken", ["consent.db", "gateway.db", "consent.key"])
def test_a_broken_store_blocks_everything(
    live: Live, target: Site, tmp_path: Path, broken: str
) -> None:
    if broken == "consent.key":
        live.consent._store._key = b"x" * 32  # pyright: ignore[reportPrivateUsage]
    else:
        (tmp_path / broken).write_bytes(b"not a database " * 500)
    assert live.ask().decision == "blocked" and target.arrived == []


def test_a_full_or_locked_log_blocks_everything(live: Live, target: Site, tmp_path: Path) -> None:
    db = sqlite3.connect(tmp_path / "gateway.db")
    db.execute("CREATE TRIGGER full BEFORE INSERT ON log BEGIN SELECT RAISE(ABORT, 'full'); END")
    db.commit()
    db.close()
    result = live.ask()
    assert result.rule == "internal-error" and target.arrived == []


def test_a_struggling_target_pauses_the_run_until_a_person_resumes_it(tmp_path: Path) -> None:
    replies = [Reply(500, 0.1)] * 5 + [Reply(200, 0.1)] * 5
    live = Live(tmp_path, 80, sender=scripted(replies))
    for _ in range(5):
        assert live.ask().decision == "allowed"
    assert live.ask().reason == "this run is paused"
    assert len(replies) == 5
    live.control.resume(live.run, OWNER, "restarted the app")
    assert live.ask().decision == "allowed"
    assert [e["reason"] for e in live.log() if e["event"] == "pause"] == [
        "5 of the last 5 requests failed"
    ]


def test_a_delay_test_is_not_mistaken_for_a_slow_target(tmp_path: Path) -> None:
    live = Live(tmp_path, 80, sender=scripted([Reply(200, 3.1)] * 20))
    for name in "abcdef":
        assert live.ask(f"/{name}?q=pg_sleep(3)").decision == "allowed"
    for name in "abcde":
        live.ask(f"/{name}")
    assert live.ask().reason == "this run is paused"


def test_an_unanswered_request_is_a_result_and_is_not_repeated(tmp_path: Path) -> None:
    sent: list[str] = []

    def silent(address: object, *_: object) -> Reply:
        sent.append(str(address))
        return Reply(None, 15, note="the target didn't answer within 15 seconds")

    result = Live(tmp_path, 80, sender=silent).ask()
    assert result.decision == "allowed" and result.response is None
    assert "didn't answer" in result.reason and len(sent) == 1


@pytest.mark.parametrize("raw", [None, [], "x", {}, {"run_id": "R"}, {"extra": 1}, 7])
def test_malformed_requests_are_blocked_and_logged(live: Live, raw: object) -> None:
    assert live.gateway.handle(raw).rule == "malformed"
    assert live.log()[-1]["rule"] == "malformed"
