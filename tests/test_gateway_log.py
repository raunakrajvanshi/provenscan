import json
from collections.abc import Generator
from pathlib import Path

import pytest

from provenscan.gateway.redaction import GONE, Redactor
from tests.consent_samples import OWNER
from tests.gateway_world import PASSWORD, TOKEN, Live
from tests.web import Site, site

FORGED = "eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."


@pytest.fixture
def target() -> Generator[Site]:
    with site() as running:
        running.pages["/login"] = (200, {}, json.dumps({"access_token": TOKEN}).encode())
        yield running


@pytest.fixture
def live(tmp_path: Path, target: Site) -> Live:
    return Live(tmp_path, target.port)


def test_every_decision_is_logged_with_its_result(live: Live) -> None:
    live.ask("/notes/7", as_account="nurse")
    live.ask("/private")
    live.ask("/notes/7", "DELETE")
    requests = [e for e in live.log() if e["event"] == "request"]
    assert [(e["check"], e["decision"], e["rule"]) for e in requests] == [
        ("sign-in", "allowed", "sign-in"),
        ("RBAC-01", "allowed", "in-scope"),
        ("RBAC-01", "blocked", "scope"),
        ("RBAC-01", "held", "approval"),
    ]
    assert all(e["run"] == live.run and e["time"] and e["request"] for e in requests)
    assert requests[1]["where"].endswith("/notes/*") and requests[1]["account"] == "nurse"
    replies = [e for e in live.log() if e["event"] == "reply"]
    assert [e["status"] for e in replies] == [200, 200]
    assert replies[1]["evidence"] == requests[1]["evidence"]


def test_people_are_named_in_the_log(live: Live) -> None:
    held = live.ask("/a", "DELETE")
    live.control.decide(held.hold_id or "", OWNER, approve=False, reason="not needed")
    live.control.stop("Pat", "call +1 555 010 9999 or a@b.test")
    people = [(e["event"], e["by"], e.get("reason")) for e in live.log() if "by" in e]
    assert people == [
        ("start", OWNER, None),
        ("reject", OWNER, "not needed"),
        ("stop", "Pat", f"call {GONE} or {GONE}"),
    ]


def test_no_secret_or_personal_data_reaches_the_log(live: Live, target: Site) -> None:
    target.pages["/me"] = (200, {}, f"Ann Example, ann@example.test, {TOKEN}".encode())
    live.ask("/me", as_account="nurse")
    live.ask(f"/ann@example.test/1990-01-02?email=ann@example.test&token={FORGED}")
    live.ask("/a", "POST", body=json.dumps({"password": "guess-123", "note": FORGED}))
    live.ask("/a", headers={"Authorization": f"Bearer {FORGED}"})
    live.ask("http://user:pw-in-url@app/ann@example.test")
    live.ask(run_id="ann@example.test")
    log = json.dumps(live.log())
    for secret in (PASSWORD, "Lab-12", TOKEN, FORGED, "ann@", "Ann", "guess-123", "pw-in-url",
                   "1990", "nurse.1"):  # fmt: skip
        assert secret not in log


def test_evidence_and_held_requests_hide_secrets_but_keep_the_finding(live: Live) -> None:
    held = live.ask("/a", "POST", body=json.dumps({"password": "guess-123", "role": "admin"}))
    [waiting] = live.control.waiting()
    assert waiting.id == held.hold_id and "admin" in waiting.shown["body"]
    assert "guess-123" not in json.dumps(waiting.shown)
    result = live.ask("/a", headers={"Authorization": f"Bearer {FORGED}", "X": FORGED})
    with live.records.open() as db:
        evidence = json.dumps(db.evidence(result.evidence_id or ""))
    assert FORGED not in evidence and "/a" in evidence


@pytest.mark.parametrize(
    ("text", "gone"),
    [
        (f"x {TOKEN} y", TOKEN),
        (f"x {FORGED} y", FORGED),
        ('{"new_password": "a\\"b", "x": 1}', 'a\\"b'),
        ("user=a&api_key=zzz9&b=1", "zzz9"),
        ("Authorization: Bearer abcdef123", "abcdef123"),
        ("s3cret%26", "s3cret%26"),
    ],
)
def test_secrets_are_found_in_many_forms(text: str, gone: str) -> None:
    clean = Redactor(["s3cret&"]).secrets(text)
    assert gone not in clean and GONE in clean


def test_ordinary_replies_are_left_alone() -> None:
    text = '{"id": 7, "name": "Ann", "phone": "+1 555 010 9999", "n": "public-key"}'
    assert Redactor().secrets(text) == text
