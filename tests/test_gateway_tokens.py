"""The gateway keeps tokens, changes them on request, and never shows one."""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import jwt
import pytest

from provenscan.gateway.models import GatewayResult, Limits
from provenscan.gateway.scope import Address
from provenscan.gateway.sender import Reply
from tests.consent_samples import OWNER
from tests.gateway_world import Live

HOST = "http://keyhost:8081"
RANDOM = {"kind": "random-signature"}


class Tokens:
    """A product with one page. It gives a token for signing in, and another one at /device."""

    def __init__(self, folder: Path, key_host: str = HOST) -> None:
        self.live = Live(folder, 8080, sender=self._answer, key_host=key_host)
        self.live.names["keyhost"] = ["127.0.0.1"]
        self.issued: list[str] = []
        self.sent: list[tuple[str, str, str]] = []
        """Each host, path and token that arrived."""
        self.published: dict[str, bytes] = {}
        self.page = Reply(200, 0.01, {}, b"a page")
        self.host_status = 204

    def _answer(
        self, address: Address, _ip: str, method: str, headers: Mapping[str, str],
        body: bytes | None, _limits: Limits,
    ) -> Reply:  # fmt: skip
        token = {k.lower(): v for k, v in headers.items()}.get("authorization", "")[7:]
        self.sent.append((address.host, address.path, token))
        if address.host == "keyhost":
            assert method == "PUT"
            self.published[address.path] = body or b""
            return Reply(self.host_status, 0.01, {}, b"")
        if address.path in ("/login", "/device"):
            name = json.loads(body)["username"] if body else "device"
            claims = {"sub": name, "jti": str(len(self.issued)), "iat": 1000, "exp": 1300}
            self.issued.append(jwt.encode(claims, "changeme", "HS256"))
            shown = json.dumps({"access_token": self.issued[-1]})
            return Reply(200, 0.01, {}, shown.encode())
        return self.page

    def open(self) -> str:
        found = self.live.ask(as_account="nurse", new_session=True)
        assert found.session
        return found.session

    def ask(self, session: str, path: str = "/", method: str = "GET", **more: Any) -> GatewayResult:  # noqa: ANN401
        result = self.live.ask(path, method, session=session, **more)
        if result.hold_id:
            self.live.control.decide(result.hold_id, OWNER, approve=True)
            result = self.live.ask(path, method, session=session, **more)
        return result


@pytest.fixture
def tokens(tmp_path: Path) -> Tokens:
    return Tokens(tmp_path)


def test_a_new_session_has_a_name_and_a_few_facts(tokens: Tokens) -> None:
    result = tokens.live.ask(as_account="nurse", new_session=True)
    assert result.session and result.token
    assert (result.token.alg, result.token.lasts, result.token.weak_secret) == ("HS256", 300, True)
    shown = result.model_dump_json()
    assert tokens.issued[0] not in shown and "changeme" not in shown
    assert tokens.live.ask(as_account="nurse", new_session=True).session != result.session


def test_a_token_from_the_product_is_kept_for_this_run_only(tokens: Tokens) -> None:
    first = tokens.open()
    waiting = tokens.live.ask("/device", "POST", session=first, keep_token=True)
    assert waiting.decision == "held" and len(tokens.issued) == 1  # it may change something
    kept = tokens.ask(first, "/device", "POST", keep_token=True)
    assert kept.session and kept.session != first and kept.token
    assert kept.response and tokens.issued[-1] not in kept.model_dump_json()
    tokens.ask(kept.session)
    assert tokens.sent[-1][2] == tokens.issued[-1]
    other = tokens.live.control.start_run(tokens.live.consent_id, OWNER, Limits()).id
    refused = tokens.live.ask(session=kept.session, run_id=other)
    assert (refused.decision, refused.rule) == ("blocked", "account")


def test_a_reply_without_a_token_opens_nothing(tokens: Tokens) -> None:
    result = tokens.ask(tokens.open(), "/other", "POST", keep_token=True)
    assert result.decision == "allowed" and result.session is None and result.token is None


def test_a_changed_token_is_sent_and_never_shown(tokens: Tokens) -> None:
    session = tokens.open()
    result = tokens.ask(session, forge=RANDOM)
    sent = tokens.sent[-1][2]
    assert result.decision == "allowed" and sent not in (tokens.issued[0], "")
    assert sent.rpartition(".")[0] == tokens.issued[0].rpartition(".")[0]
    tokens.page = Reply(200, 0.01, {}, f"you sent {sent}".encode())
    repeated = tokens.ask(session, forge={"kind": "no-signature"})
    echoed = tokens.sent[-1][2]
    tokens.page = Reply(200, 0.01, {}, f"you sent {sent} and {echoed}".encode())
    again = tokens.ask(session)
    assert sent not in repeated.model_dump_json() + again.model_dump_json()
    assert echoed[:-1] not in again.model_dump_json()
    log = json.dumps(tokens.live.log())
    assert not [one for one in (*tokens.issued, sent, echoed[:-1]) if one in log]


def test_the_evidence_says_what_was_changed(tokens: Tokens) -> None:
    result = tokens.ask(tokens.open(), forge={"kind": "no-signature", "spelling": "NONE"})
    with tokens.live.records.open() as db:
        saved = json.dumps(db.evidence(result.evidence_id or ""))
    assert '"no-signature"' in saved and '"NONE"' in saved and tokens.issued[0] not in saved


@pytest.mark.parametrize("via", ["jku", "x5u"])
def test_our_key_is_on_the_key_host_before_the_token_is_sent(tokens: Tokens, via: str) -> None:
    result = tokens.ask(tokens.open(), forge={"kind": "own-key", "via": via})
    assert result.decision == "allowed"
    assert [host for host, *_ in tokens.sent[-2:]] == ["keyhost", "app"]
    [(path, content)] = tokens.published.items()
    header = jwt.get_unverified_header(tokens.sent[-1][2])
    assert header[via] == HOST + path and b"PRIVATE" not in content
    assert tokens.sent[-2][2] == ""  # the key host gets no token
    [event] = [e for e in tokens.live.log() if e["event"] == "publish"]
    assert event["where"] == HOST


@pytest.mark.parametrize(
    ("address", "reason"),
    [("8.8.8.8", "private network"), ("169.254.169.254", "may be tested"), (None, "looked up")],
)
def test_the_key_host_must_be_on_our_own_network(
    tokens: Tokens, address: str | None, reason: str
) -> None:
    tokens.live.names = {"app": ["127.0.0.1"]} | ({"keyhost": [address]} if address else {})
    session, before = tokens.open(), len(tokens.sent)
    result = tokens.ask(session, forge={"kind": "own-key", "via": "jku"})
    assert result.decision == "blocked" and reason in result.reason
    assert len(tokens.sent) == before and not tokens.published


def test_without_a_key_host_only_that_change_is_refused(tmp_path: Path) -> None:
    tokens = Tokens(tmp_path, key_host="")
    session = tokens.open()
    refused = tokens.ask(session, forge={"kind": "own-key", "via": "jku"})
    assert (refused.rule, "no key host" in refused.reason) == ("forge", True)
    assert tokens.ask(session, forge={"kind": "own-key", "via": "jwk"}).decision == "allowed"


def test_if_the_key_host_fails_the_token_is_not_sent(tokens: Tokens) -> None:
    tokens.host_status, session = 500, tokens.open()
    result = tokens.ask(session, forge={"kind": "own-key", "via": "x5u"})
    assert result.rule == "forge" and tokens.sent[-1][0] == "keyhost"


def test_nothing_is_published_for_a_request_that_the_rules_refuse(tokens: Tokens) -> None:
    result = tokens.ask(tokens.open(), "/private/x", forge={"kind": "own-key", "via": "jku"})
    assert result.decision == "blocked" and not tokens.published


@pytest.mark.parametrize(
    "request_",
    [
        {"forge": RANDOM},
        {"forge": RANDOM, "as_account": "nurse"},
        {"forge": RANDOM, "session": "S-1", "method": "POST"},
        {"forge": RANDOM, "session": "S-1", "method": "DELETE"},
        {"forge": RANDOM, "session": "S-1", "keep_token": True},
        {"forge": {"kind": "own-key", "via": "http://evil.example"}, "session": "S-1"},
        {"forge": {"kind": "edited", "claims": {"role": "admin"}}, "session": "S-1"},
        {"keep_token": True},
    ],
)
def test_other_combinations_are_malformed(tokens: Tokens, request_: dict[str, Any]) -> None:
    result = tokens.live.ask(**request_)
    assert result.rule == "malformed" and not tokens.sent


def test_a_changed_token_does_not_follow_a_redirect_elsewhere(tokens: Tokens) -> None:
    session = tokens.open()
    tokens.live.names["other"] = ["127.0.0.1"]
    tokens.page = Reply(302, 0.01, {"location": "http://other:8080/x"}, b"")
    assert tokens.ask(session, forge=RANDOM).rule == "scope"
    assert {host for host, *_ in tokens.sent} == {"app"}


def test_a_changed_token_stays_changed_after_a_redirect(tokens: Tokens) -> None:
    session = tokens.open()
    tokens.page = Reply(302, 0.01, {"location": "/again"}, b"")
    before = len(tokens.sent)
    tokens.ask(session, forge=RANDOM)
    after = tokens.sent[before:]
    assert len(after) > 1 and tokens.issued[0] not in {token for *_, token in after}


def test_a_stopped_run_forgets_its_tokens(tokens: Tokens) -> None:
    session, control = tokens.open(), tokens.live.control
    tokens.ask(session, forge={"kind": "own-key", "via": "jwk"})
    gateway: Any = tokens.live.gateway
    assert gateway._opened and gateway._keys
    control.stop(OWNER, "enough", tokens.live.run)
    assert tokens.ask(session).rule == "stop"
    assert not gateway._opened and not gateway._keys and not gateway._sessions


def test_a_new_run_wipes_the_tokens_of_one_that_ended(tokens: Tokens) -> None:
    tokens.open()
    tokens.live.control.stop(OWNER, "enough", tokens.live.run)
    old = tokens.live.run
    tokens.live.run = tokens.live.control.start_run(tokens.live.consent_id, OWNER, Limits()).id
    tokens.open()
    gateway: Any = tokens.live.gateway
    assert {run for run, _ in gateway._opened} == {tokens.live.run} != {old}
