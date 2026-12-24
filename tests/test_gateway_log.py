import json
import re
import sqlite3
from collections.abc import Generator
from contextlib import closing
from pathlib import Path

import pytest

from provenscan.cli import main
from provenscan.gateway.records import LogError, Records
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
                   "1990-01", "nurse.1"):  # fmt: skip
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


def tamper(path: Path, *statements: str) -> None:
    with closing(sqlite3.connect(path)) as db:
        db.execute("DROP TRIGGER log_no_update")
        db.execute("DROP TRIGGER log_no_delete")
        for statement in statements:
            db.execute(statement)
        db.commit()


@pytest.mark.parametrize(
    "statements",
    [
        ["UPDATE log SET entry = replace(entry, 'blocked', 'allowed')"],
        ["UPDATE log SET entry = replace(entry, 'Olive', 'Other') WHERE seq = 2"],
        ["DELETE FROM log WHERE seq = 3"],
        ["DELETE FROM log WHERE seq = (SELECT max(seq) FROM log)"],
        ["DELETE FROM log", "DELETE FROM head"],
        ["DELETE FROM log WHERE seq > 1", "DELETE FROM head"],
        ["DELETE FROM head"],
        ["UPDATE evidence SET body = replace(body, '200', '403')"],
        ["DELETE FROM evidence"],
    ],
)
def test_missing_or_altered_entries_are_detected(
    live: Live, tmp_path: Path, statements: list[str]
) -> None:
    live.ask("/a")
    live.ask("/private")
    with live.records.open() as db:
        assert db.verify()[0] == len(db.entries()) == 5
    tamper(tmp_path / "gateway.db", *statements)
    with pytest.raises(LogError), live.records.open() as db:
        db.verify()


def test_a_log_cut_short_blocks_new_requests(live: Live, target: Site, tmp_path: Path) -> None:
    live.ask("/a")
    tamper(tmp_path / "gateway.db", "DELETE FROM log WHERE seq = (SELECT max(seq) FROM log)")
    assert live.ask("/a").rule == "internal-error" and len(target.arrived) == 1


def test_a_removed_database_is_noticed(tmp_path: Path) -> None:
    Records(tmp_path / "g.db")
    (tmp_path / "g.db").unlink()
    with pytest.raises(LogError, match="missing"), Records(tmp_path / "g.db").open() as db:
        db.verify()


def test_the_command_line(live: Live, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def run(*words: str) -> tuple[int, str]:
        stores = [
            "--db",
            str(tmp_path / "gateway.db"),
            "--consent-db",
            str(tmp_path / "consent.db"),
        ]
        code = main(["gateway", *stores, *words])
        output = capsys.readouterr()
        return code, output.out + output.err

    held = live.ask("/a", "DELETE", body="\x1b[2Jhidden").hold_id or ""
    assert f"{live.run}  running" in run("runs")[1]
    assert run("stop", "--all", "--by", "Pat", "--reason", "test") == (0, f"stopped: {live.run}\n")
    assert run("resume", live.run, "--by", OWNER, "--reason", "x")[0] == 1
    assert run("stop", "R-none", "--by", "Pat", "--reason", "x")[0] == 1
    assert run("start-run", live.consent_id, "--by", OWNER)[0] == 1  # not active by the real clock
    code, output = run("start-run", live.consent_id, "--by", OWNER, "--total", "99999")
    assert code == 1 and "total" in output
    assert "stop" in run("log", "--run", live.run)[1] and "\x1b" not in run("log")[1]
    code, output = run("verify")
    assert code == 0 and re.match(r"the log is complete: \d+ entries", output)
    tamper(
        tmp_path / "gateway.db", "UPDATE holds SET since = since", "DELETE FROM log WHERE seq = 2"
    )
    assert run("verify") == (1, "error: the log was altered at entry 2\n")
    assert held


# Deleting replies whose agreed time is over


def test_forgotten_replies_leave_a_whole_log(live: Live, tmp_path: Path, target: Site) -> None:
    target.pages["/a"] = (200, {}, b"a-private-reply")
    live.ask("/a")
    first = live.run
    live.run = live.control.start_run(live.consent_id, OWNER).id
    kept = live.ask("/a").evidence_id or ""
    waiting = live.ask("/a", "DELETE").hold_id
    with live.records.open() as db:
        before = db.entries()
        assert db.forget(first, 5.0, "the time is over") == 2  # a reply and a record of sending
        assert db.forget(first, 6.0, "again") == 0
        assert db.entries()[:-1] == before  # what was asked is still known
        note = {"event": "forget", "run": first, "reason": "the time is over", "removed": 2}
        assert db.entries()[-1].items() >= note.items()
        assert db.evidence(kept) and db.verify()[0] == len(before) + 1
    assert [hold.id for hold in live.control.waiting()] == [waiting]
    with live.records.open() as db:
        db.forget(live.run, 7.0, "the time is over")
        assert db.evidence(kept) is None and db.verify()
    assert live.control.waiting() == []
    assert not [one for one in tmp_path.glob("gateway*") if b"a-private-reply" in one.read_bytes()]


def _lost(live: Live, tmp_path: Path, statement: str) -> str:
    tamper(tmp_path / "gateway.db", statement)
    with pytest.raises(LogError) as error, live.records.open() as db:
        db.verify()
    return str(error.value)


def test_deleting_one_run_does_not_cover_for_another(live: Live, tmp_path: Path) -> None:
    live.ask("/a")
    first = live.run
    live.run = live.control.start_run(live.consent_id, OWNER).id
    live.ask("/a")
    with live.records.open() as db:
        db.forget(first, 5.0, "the time is over")
    assert "is missing or altered" in _lost(live, tmp_path, "DELETE FROM evidence")


def test_a_reply_after_the_deletion_must_still_be_there(live: Live, tmp_path: Path) -> None:
    live.ask("/a")
    with live.records.open() as db:
        db.forget(live.run, 5.0, "the time is over")
    live.ask("/a")
    assert "is missing or altered" in _lost(live, tmp_path, "DELETE FROM evidence")


def test_an_altered_reply_is_not_a_deleted_one(live: Live, tmp_path: Path) -> None:
    name = live.ask("/a").evidence_id
    with live.records.open() as db:
        body = json.dumps(db.evidence(name or ""))
        db.forget(live.run, 5.0, "the time is over")
    changed = body.replace("200", "403")
    put_back = f"INSERT INTO evidence SELECT '{name}', '{changed}'"
    assert "is missing or altered" in _lost(live, tmp_path, put_back)


def test_new_requests_can_wait_after_a_deletion(live: Live) -> None:
    held = [live.ask(path, "DELETE").hold_id for path in ("/a", "/b")]
    old = live.run
    live.run = live.control.start_run(live.consent_id, OWNER).id
    held += [live.ask(path, "DELETE").hold_id for path in ("/c", "/d")]
    with live.records.open() as db:
        db.forget(old, 5.0, "the time is over")
    held.append(live.ask("/e", "DELETE").hold_id)
    assert [hold.id for hold in live.control.waiting()] == held[2:]
